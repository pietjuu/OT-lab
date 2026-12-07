"""
otlab.modbus - a small, readable Modbus/TCP implementation (server + client).

Modbus was created in 1979 for serial links between a PLC and its devices.
Modbus/TCP puts the same PDU (function code + data) behind a 7-byte MBAP header:

    +----------------+-----------------+-----------+---------+---------------------+
    | Transaction ID | Protocol ID (0) | Length    | Unit ID | PDU: function, data |
    | 2 bytes        | 2 bytes         | 2 bytes   | 1 byte  | 1 + n bytes         |
    +----------------+-----------------+-----------+---------+---------------------+

Notice what is NOT in that header: no user name, no password, no session,
no signature and no encryption. Any host that can open TCP port 502 on a
device can read and write its data. That single fact explains most of OT
network security: segmentation, allowlisting and monitoring are the controls
because the protocol itself has none.

Data model (four tables, each addressed 0..65535):

    Coils              1 bit, read/write   (FC 1 read, FC 5/15 write)
    Discrete inputs    1 bit, read-only    (FC 2 read)
    Holding registers 16 bit, read/write   (FC 3 read, FC 6/16 write)
    Input registers   16 bit, read-only    (FC 4 read)

Only the function codes this lab uses are implemented, plus FC 43/14
(Read Device Identification) because asset-inventory tools rely on it.
"""

from __future__ import annotations

import logging
import socket
import socketserver
import struct
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Iterable

log = logging.getLogger("modbus")

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

FUNCTION_NAMES = {
    1: "Read Coils",
    2: "Read Discrete Inputs",
    3: "Read Holding Registers",
    4: "Read Input Registers",
    5: "Write Single Coil",
    6: "Write Single Register",
    7: "Read Exception Status",
    8: "Diagnostics",
    15: "Write Multiple Coils",
    16: "Write Multiple Registers",
    17: "Report Server ID",
    22: "Mask Write Register",
    23: "Read/Write Multiple Registers",
    43: "Encapsulated Interface (Device Identification)",
}

WRITE_FUNCTIONS = {5, 6, 15, 16, 22, 23}

ILLEGAL_FUNCTION = 0x01
ILLEGAL_DATA_ADDRESS = 0x02
ILLEGAL_DATA_VALUE = 0x03
SERVER_DEVICE_FAILURE = 0x04

EXCEPTION_NAMES = {
    0x01: "Illegal Function",
    0x02: "Illegal Data Address",
    0x03: "Illegal Data Value",
    0x04: "Server Device Failure",
    0x05: "Acknowledge",
    0x06: "Server Device Busy",
    0x0A: "Gateway Path Unavailable",
    0x0B: "Gateway Target Device Failed to Respond",
}

DEVICE_ID_OBJECTS = {
    0x00: "VendorName",
    0x01: "ProductCode",
    0x02: "MajorMinorRevision",
    0x03: "VendorUrl",
    0x04: "ProductName",
    0x05: "ModelName",
    0x06: "UserApplicationName",
}


class Table(Enum):
    COILS = "coil"
    DISCRETE_INPUTS = "discrete_input"
    HOLDING_REGISTERS = "holding_register"
    INPUT_REGISTERS = "input_register"


READ_TABLE = {1: Table.COILS, 2: Table.DISCRETE_INPUTS, 3: Table.HOLDING_REGISTERS, 4: Table.INPUT_REGISTERS}


class ModbusError(Exception):
    """Raised inside the server to turn a request into an exception response."""

    def __init__(self, code: int):
        super().__init__(EXCEPTION_NAMES.get(code, f"exception {code}"))
        self.code = code


class ModbusException(Exception):
    """Raised by the client when the server answered with an exception response."""

    def __init__(self, function: int, code: int):
        super().__init__(f"{FUNCTION_NAMES.get(function, function)} -> exception {code:#04x} "
                         f"({EXCEPTION_NAMES.get(code, 'unknown')})")
        self.function = function
        self.code = code


# --------------------------------------------------------------------------
# Data bank: the device memory that the server exposes
# --------------------------------------------------------------------------

class DataBank:
    """Device memory, organised as mapped blocks per table.

    Reading or writing an address that is not inside a mapped block gives
    exception 0x02 (Illegal Data Address), exactly like a real device.
    """

    def __init__(self) -> None:
        self.lock = threading.RLock()
        self._blocks: dict[Table, list[tuple[int, list[int]]]] = {t: [] for t in Table}

    def add_block(self, table: Table, start: int, size: int, initial: int = 0) -> None:
        with self.lock:
            self._blocks[table].append((start, [initial] * size))

    def _locate(self, table: Table, address: int, count: int) -> tuple[list[int], int]:
        for start, values in self._blocks[table]:
            if start <= address and address + count <= start + len(values):
                return values, address - start
        raise ModbusError(ILLEGAL_DATA_ADDRESS)

    def read(self, table: Table, address: int, count: int) -> list[int]:
        with self.lock:
            values, offset = self._locate(table, address, count)
            return values[offset:offset + count]

    def write(self, table: Table, address: int, new_values: Iterable[int]) -> None:
        new_values = list(new_values)
        with self.lock:
            values, offset = self._locate(table, address, len(new_values))
            for i, v in enumerate(new_values):
                values[offset + i] = int(v) & 0xFFFF

    # Convenience accessors for application code (PLC logic, simulators).
    def get(self, table: Table, address: int) -> int:
        return self.read(table, address, 1)[0]

    def set(self, table: Table, address: int, value: int | bool) -> None:
        self.write(table, address, [int(value)])


# --------------------------------------------------------------------------
# Server
# --------------------------------------------------------------------------

@dataclass
class RequestInfo:
    """Everything the server knows about one request (used for audit logging)."""
    peer: str
    unit: int
    function: int
    table: Table | None = None
    address: int | None = None
    count: int | None = None
    values: list[int] = field(default_factory=list)
    exception: int | None = None

    @property
    def is_write(self) -> bool:
        return self.function in WRITE_FUNCTIONS

    @property
    def function_name(self) -> str:
        return FUNCTION_NAMES.get(self.function, f"FC{self.function}")


WriteGuard = Callable[[RequestInfo], bool]
RequestHook = Callable[[RequestInfo], None]


def _pack_bits(bits: list[int]) -> bytes:
    out = bytearray((len(bits) + 7) // 8)
    for i, bit in enumerate(bits):
        if bit:
            out[i // 8] |= 1 << (i % 8)
    return bytes(out)


def _unpack_bits(data: bytes, count: int) -> list[int]:
    return [(data[i // 8] >> (i % 8)) & 1 for i in range(count)]


def _recv_exact(sock: socket.socket, n: int) -> bytes | None:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


class ModbusServer:
    """Threaded Modbus/TCP server.

    write_guard(request) -> bool   decides whether a write is allowed
                                   (return False -> exception 0x01)
    on_request(request)            called after every request (audit hook)
    """

    def __init__(self, bank: DataBank, host: str = "0.0.0.0", port: int = 502,
                 identity: dict[int, str] | None = None,
                 write_guard: WriteGuard | None = None,
                 on_request: RequestHook | None = None,
                 on_connect: Callable[[str, bool], None] | None = None,
                 max_connections: int = 32) -> None:
        self.bank = bank
        self.host, self.port = host, port
        self.identity = identity or {0: "OT-Lab", 1: "GENERIC", 2: "1.0"}
        self.write_guard = write_guard
        self.on_request = on_request
        self.on_connect = on_connect
        self.max_connections = max_connections
        self._active = 0
        self._active_lock = threading.Lock()
        self._server: socketserver.ThreadingTCPServer | None = None

    # ---- request processing (pure function of PDU -> response PDU) -------
    def process(self, pdu: bytes, unit: int, peer: str) -> bytes:
        fc = pdu[0]
        req = RequestInfo(peer=peer, unit=unit, function=fc)
        try:
            response = self._dispatch(fc, pdu[1:], req)
        except ModbusError as exc:
            req.exception = exc.code
            response = bytes([fc | 0x80, exc.code])
        except (struct.error, IndexError):
            req.exception = ILLEGAL_DATA_VALUE
            response = bytes([fc | 0x80, ILLEGAL_DATA_VALUE])
        if self.on_request:
            try:
                self.on_request(req)
            except Exception:  # never let a hook break the protocol
                log.exception("on_request hook failed")
        return response

    def _guard(self, req: RequestInfo) -> None:
        if self.write_guard and not self.write_guard(req):
            raise ModbusError(ILLEGAL_FUNCTION)

    def _dispatch(self, fc: int, data: bytes, req: RequestInfo) -> bytes:
        if fc in (1, 2, 3, 4):
            address, count = struct.unpack(">HH", data[:4])
            req.table, req.address, req.count = READ_TABLE[fc], address, count
            limit = 2000 if fc in (1, 2) else 125
            if not 1 <= count <= limit:
                raise ModbusError(ILLEGAL_DATA_VALUE)
            values = self.bank.read(req.table, address, count)
            if fc in (1, 2):
                payload = _pack_bits(values)
            else:
                payload = struct.pack(f">{count}H", *values)
            return bytes([fc, len(payload)]) + payload

        if fc == 5:  # write single coil: value must be 0xFF00 (ON) or 0x0000 (OFF)
            address, raw = struct.unpack(">HH", data[:4])
            if raw not in (0x0000, 0xFF00):
                raise ModbusError(ILLEGAL_DATA_VALUE)
            req.table, req.address, req.count, req.values = Table.COILS, address, 1, [1 if raw else 0]
            self.bank.read(Table.COILS, address, 1)  # address check before the guard
            self._guard(req)
            self.bank.write(Table.COILS, address, req.values)
            return bytes([fc]) + data[:4]

        if fc == 6:  # write single register
            address, value = struct.unpack(">HH", data[:4])
            req.table, req.address, req.count, req.values = Table.HOLDING_REGISTERS, address, 1, [value]
            self.bank.read(Table.HOLDING_REGISTERS, address, 1)
            self._guard(req)
            self.bank.write(Table.HOLDING_REGISTERS, address, [value])
            return bytes([fc]) + data[:4]

        if fc == 15:  # write multiple coils
            address, count, byte_count = struct.unpack(">HHB", data[:5])
            if not 1 <= count <= 1968 or byte_count != (count + 7) // 8 or len(data) < 5 + byte_count:
                raise ModbusError(ILLEGAL_DATA_VALUE)
            values = _unpack_bits(data[5:5 + byte_count], count)
            req.table, req.address, req.count, req.values = Table.COILS, address, count, values
            self.bank.read(Table.COILS, address, count)
            self._guard(req)
            self.bank.write(Table.COILS, address, values)
            return bytes([fc]) + struct.pack(">HH", address, count)

        if fc == 16:  # write multiple registers
            address, count, byte_count = struct.unpack(">HHB", data[:5])
            if not 1 <= count <= 123 or byte_count != count * 2 or len(data) < 5 + byte_count:
                raise ModbusError(ILLEGAL_DATA_VALUE)
            values = list(struct.unpack(f">{count}H", data[5:5 + byte_count]))
            req.table, req.address, req.count, req.values = Table.HOLDING_REGISTERS, address, count, values
            self.bank.read(Table.HOLDING_REGISTERS, address, count)
            self._guard(req)
            self.bank.write(Table.HOLDING_REGISTERS, address, values)
            return bytes([fc]) + struct.pack(">HH", address, count)

        if fc == 43 and data[:1] == b"\x0e":  # Read Device Identification
            read_code, object_id = data[1], data[2]
            if read_code == 4:            # one specific object
                ids = [object_id] if object_id in self.identity else []
                if not ids:
                    raise ModbusError(ILLEGAL_DATA_ADDRESS)
            elif read_code == 1:          # basic: objects 0..2
                ids = [i for i in (0, 1, 2) if i in self.identity]
            elif read_code in (2, 3):     # regular / extended
                ids = sorted(self.identity)
            else:
                raise ModbusError(ILLEGAL_DATA_VALUE)
            body = bytearray([0x0E, read_code, 0x82, 0x00, 0x00, len(ids)])
            for oid in ids:
                value = self.identity[oid].encode()[:64]
                body += bytes([oid, len(value)]) + value
            return bytes([fc]) + bytes(body)

        raise ModbusError(ILLEGAL_FUNCTION)

    # ---- TCP plumbing ------------------------------------------------------
    def _make_handler(self):
        server = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                peer = self.client_address[0]
                with server._active_lock:
                    if server._active >= server.max_connections:
                        log.warning("connection limit reached, refusing %s", peer)
                        return
                    server._active += 1
                if server.on_connect:
                    server.on_connect(peer, True)
                sock: socket.socket = self.request
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                try:
                    while True:
                        header = _recv_exact(sock, 7)
                        if header is None:
                            return
                        tid, proto, length, unit = struct.unpack(">HHHB", header)
                        if proto != 0 or not 2 <= length <= 254:
                            log.warning("malformed MBAP header from %s, closing", peer)
                            return
                        pdu = _recv_exact(sock, length - 1)
                        if pdu is None:
                            return
                        reply = server.process(pdu, unit, peer)
                        sock.sendall(struct.pack(">HHHB", tid, 0, len(reply) + 1, unit) + reply)
                except (ConnectionError, OSError):
                    return
                finally:
                    with server._active_lock:
                        server._active -= 1
                    if server.on_connect:
                        server.on_connect(peer, False)

        return Handler

    def start(self) -> threading.Thread:
        socketserver.ThreadingTCPServer.allow_reuse_address = True
        socketserver.ThreadingTCPServer.daemon_threads = True
        self._server = socketserver.ThreadingTCPServer((self.host, self.port), self._make_handler())
        thread = threading.Thread(target=self._server.serve_forever, name="modbus-server", daemon=True)
        thread.start()
        log.info("Modbus/TCP server listening on %s:%d", self.host, self.port)
        return thread

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()


# --------------------------------------------------------------------------
# Client
# --------------------------------------------------------------------------

class ModbusClient:
    """Blocking Modbus/TCP client with automatic reconnect. Thread-safe."""

    def __init__(self, host: str, port: int = 502, unit: int = 1, timeout: float = 2.0) -> None:
        self.host, self.port, self.unit, self.timeout = host, port, unit, timeout
        self._sock: socket.socket | None = None
        self._tid = 0
        self._lock = threading.Lock()

    # connection management
    def connect(self) -> None:
        self.close()
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.settimeout(self.timeout)
        self._sock = sock

    def close(self) -> None:
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        self._sock = None

    @property
    def connected(self) -> bool:
        return self._sock is not None

    def _transact(self, pdu: bytes) -> bytes:
        with self._lock:
            for attempt in (1, 2):
                try:
                    if self._sock is None:
                        self.connect()
                    self._tid = (self._tid + 1) & 0xFFFF
                    adu = struct.pack(">HHHB", self._tid, 0, len(pdu) + 1, self.unit) + pdu
                    self._sock.sendall(adu)
                    while True:
                        header = _recv_exact(self._sock, 7)
                        if header is None:
                            raise ConnectionError("connection closed by server")
                        tid, _proto, length, _unit = struct.unpack(">HHHB", header)
                        body = _recv_exact(self._sock, length - 1)
                        if body is None:
                            raise ConnectionError("connection closed by server")
                        if tid == self._tid:
                            break  # ignore stale replies from earlier timeouts
                    if body[0] & 0x80:
                        raise ModbusException(body[0] & 0x7F, body[1])
                    return body
                except ModbusException:
                    raise
                except (OSError, ConnectionError, struct.error):
                    self.close()
                    if attempt == 2:
                        raise ConnectionError(f"Modbus device {self.host}:{self.port} not reachable")
        raise ConnectionError("unreachable")

    # read functions
    def _read_bits(self, fc: int, address: int, count: int) -> list[bool]:
        body = self._transact(struct.pack(">BHH", fc, address, count))
        return [bool(b) for b in _unpack_bits(body[2:2 + body[1]], count)]

    def _read_regs(self, fc: int, address: int, count: int) -> list[int]:
        body = self._transact(struct.pack(">BHH", fc, address, count))
        return list(struct.unpack(f">{count}H", body[2:2 + 2 * count]))

    def read_coils(self, address: int, count: int = 1) -> list[bool]:
        return self._read_bits(1, address, count)

    def read_discrete_inputs(self, address: int, count: int = 1) -> list[bool]:
        return self._read_bits(2, address, count)

    def read_holding_registers(self, address: int, count: int = 1) -> list[int]:
        return self._read_regs(3, address, count)

    def read_input_registers(self, address: int, count: int = 1) -> list[int]:
        return self._read_regs(4, address, count)

    # write functions
    def write_coil(self, address: int, value: bool) -> None:
        self._transact(struct.pack(">BHH", 5, address, 0xFF00 if value else 0x0000))

    def write_register(self, address: int, value: int) -> None:
        self._transact(struct.pack(">BHH", 6, address, int(value) & 0xFFFF))

    def write_coils(self, address: int, values: list[bool]) -> None:
        packed = _pack_bits([1 if v else 0 for v in values])
        self._transact(struct.pack(">BHHB", 15, address, len(values), len(packed)) + packed)

    def write_registers(self, address: int, values: list[int]) -> None:
        payload = struct.pack(f">{len(values)}H", *[int(v) & 0xFFFF for v in values])
        self._transact(struct.pack(">BHHB", 16, address, len(values), len(payload)) + payload)

    def read_device_identification(self, read_code: int = 2) -> dict[str, str]:
        body = self._transact(bytes([43, 0x0E, read_code, 0x00]))
        count, pos, result = body[6], 7, {}
        for _ in range(count):
            oid, length = body[pos], body[pos + 1]
            result[DEVICE_ID_OBJECTS.get(oid, f"Object{oid:#04x}")] = body[pos + 2:pos + 2 + length].decode(errors="replace")
            pos += 2 + length
        return result


def wait_for_device(client: ModbusClient, what: str, retry_s: float = 2.0) -> None:
    """Block until a Modbus device answers (used at service start-up)."""
    while True:
        try:
            client.connect()
            return
        except OSError:
            log.info("waiting for %s at %s:%d ...", what, client.host, client.port)
            time.sleep(retry_s)
