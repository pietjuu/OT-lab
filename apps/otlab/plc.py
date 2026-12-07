"""
plc: a soft PLC (Level 1 controller).

Like a real PLC it runs a cyclic scan:

    1. read inputs from the remote I/O module      (Modbus client -> field-io)
    2. execute the control program                 (plc/program.py)
    3. write outputs to the remote I/O module      (Modbus client -> field-io)

and at the same time serves its own memory to the HMI, the OPC UA gateway
and engineering tools (Modbus server on TCP/502).

Security-relevant options (see docs/EXERCISES.md, "Harden the PLC"):

    PLC_WRITE_ALLOWLIST   comma-separated IPs allowed to write (empty = anyone!)
    PLC_PROTECT_STATUS    1 = reject writes to PLC-owned status/value areas
    PLC_AUTOSTART         1 = start the plant automatically after a PLC restart
"""

from __future__ import annotations

import importlib.util
import time
import zlib
from pathlib import Path

from . import tags as T
from .common import env_bool, env_int, env_list, env_str, setup_logging
from .modbus import DataBank, ModbusClient, ModbusError, ModbusServer, RequestInfo, Table
from .plcrt import IOImage

log = setup_logging("plc")

TAG_NAMES = {(tag.table, tag.address): tag.name for tag in T.PLC_TAGS}
PLC_FAULT_STATE = 5


class DB:
    """What the control program sees: named access to the PLC memory."""

    def __init__(self, bank: DataBank) -> None:
        self.bank = bank

    def coil(self, address: int) -> bool:
        return bool(self.bank.get(Table.COILS, address))

    def set_coil(self, address: int, value: bool) -> None:
        self.bank.set(Table.COILS, address, bool(value))

    def hr(self, address: int) -> int:
        return self.bank.get(Table.HOLDING_REGISTERS, address)

    def set_hr(self, address: int, value: int) -> None:
        self.bank.set(Table.HOLDING_REGISTERS, address, int(value) & 0xFFFF)


def load_program(path: Path):
    source = path.read_bytes()
    crc = zlib.crc32(source) & 0xFFFFFFFF
    spec = importlib.util.spec_from_file_location("plc_program", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module, crc


def describe(req: RequestInfo) -> str:
    """Human-readable audit line for a write request."""
    parts = []
    for i, value in enumerate(req.values[:8]):
        address = (req.address or 0) + i
        name = TAG_NAMES.get((req.table, address), "?")
        parts.append(f"{req.table.value}[{address}]({name})={value}")
    if len(req.values) > 8:
        parts.append(f"... +{len(req.values) - 8} more")
    return ", ".join(parts)


def main() -> None:
    program_path = Path(env_str("PLC_PROGRAM", "/etc/otlab/plc/program.py"))
    if not program_path.exists():
        program_path = Path(__file__).resolve().parents[2] / "plc" / "program.py"
    field_io_host = env_str("FIELD_IO_HOST", "10.10.1.20")
    field_io_port = env_int("FIELD_IO_PORT", 502)
    scan_s = env_int("PLC_SCAN_MS", 100) / 1000
    io_s = env_int("PLC_IO_MS", 500) / 1000
    allowlist = set(env_list("PLC_WRITE_ALLOWLIST"))
    protect_status = env_bool("PLC_PROTECT_STATUS", False)
    autostart = env_bool("PLC_AUTOSTART", False)

    module, crc = load_program(program_path)
    log.info("program %s v%s loaded from %s (CRC32 %08X)",
             getattr(module, "PROGRAM_NAME", "?"), getattr(module, "PROGRAM_VERSION", "?"), program_path, crc)

    # ---- PLC memory ---------------------------------------------------------
    bank = DataBank()
    bank.add_block(Table.COILS, *T.PLC_COIL_BLOCK)
    bank.add_block(Table.HOLDING_REGISTERS, *T.PLC_HR_PV_BLOCK)
    bank.add_block(Table.HOLDING_REGISTERS, *T.PLC_HR_SP_BLOCK)
    db = DB(bank)
    for reg, (_name, default, _lo, _hi) in T.SETPOINTS.items():
        db.set_hr(reg, int(default * 100))
    db.set_coil(T.C_AUTO_MODE, True)
    db.set_coil(T.C_PLANT_RUN, autostart)
    db.set_hr(T.HR_PROGRAM_CRC_HI, crc >> 16)
    db.set_hr(T.HR_PROGRAM_CRC_LO, crc & 0xFFFF)

    # ---- Modbus server (what the HMI / gateway / engineers talk to) ----------
    def owned_by_plc(req: RequestInfo) -> bool:
        first, last = req.address, req.address + max(1, req.count or 1) - 1
        if req.table is Table.COILS:
            return last >= T.C_PUMP_RUNNING
        return first < 1024

    def write_guard(req: RequestInfo) -> bool:
        if allowlist and req.peer not in allowlist:
            log.warning("WRITE REJECTED (not in allowlist) from %s: %s %s",
                        req.peer, req.function_name, describe(req))
            return False
        if protect_status and owned_by_plc(req):
            log.warning("WRITE REJECTED (PLC-owned area) from %s: %s %s",
                        req.peer, req.function_name, describe(req))
            return False
        return True

    def on_request(req: RequestInfo) -> None:
        if req.is_write and req.exception is None:
            log.info("WRITE from %s: %s %s", req.peer, req.function_name, describe(req))
        elif req.exception is not None and req.exception != 0x01:
            log.info("exception %#04x to %s for %s (addr %s)", req.exception, req.peer,
                     req.function_name, req.address)

    def on_connect(peer: str, opened: bool) -> None:
        log.info("Modbus client %s %s", peer, "connected" if opened else "disconnected")

    identity = {0: "OT-Lab Automation", 1: "SPLC-100", 2: "3.2.1", 3: "https://example.invalid/splc",
                4: "SoftPLC", 5: "SPLC-100 CPU",
                6: f"{getattr(module, 'PROGRAM_NAME', 'program')} v{getattr(module, 'PROGRAM_VERSION', '?')}"}
    ModbusServer(bank, env_str("MODBUS_BIND", "0.0.0.0"), env_int("MODBUS_PORT", 502), identity=identity,
                 write_guard=write_guard, on_request=on_request, on_connect=on_connect).start()
    if allowlist:
        log.info("write allowlist active: %s", ", ".join(sorted(allowlist)))
    else:
        log.warning("no write allowlist - ANY host that reaches TCP/502 can change the process")

    # ---- remote I/O client ---------------------------------------------------
    rio = ModbusClient(field_io_host, field_io_port, timeout=0.5)
    io = IOImage()
    program = module.Program(plc=type("PLCContext", (), {"log": log})())

    started = time.monotonic()
    last_scan = started
    next_io = started
    heartbeat = 0
    pump_starts = 0
    pump_run_s = 0.0
    prev_pump = False
    faulted = False
    comm_was_ok = None
    last_sample_t = None

    log.info("scan %.0f ms, I/O update %.0f ms, remote I/O %s:%d, plant %s on start-up",
             scan_s * 1000, io_s * 1000, field_io_host, field_io_port, "RUNNING" if autostart else "STOPPED")

    while True:
        t0 = time.monotonic()
        dt = t0 - last_scan
        last_scan = t0
        do_io = t0 >= next_io
        io.fresh = False

        # 1. read inputs
        if do_io:
            next_io = t0 + io_s
            try:
                di = rio.read_discrete_inputs(0, 8)
                ir = rio.read_input_registers(0, 3)
                (io.lshh, io.lsll, io.pump_running, io.valve_open, io.sis_trip, io.io_watchdog) = di[:6]
                io.level, io.inflow, io.outflow = ir[0] / 100, ir[1] / 10, ir[2] / 10
                io.sample_dt = (t0 - last_sample_t) if last_sample_t else 0.0
                last_sample_t = t0
                io.fresh = True
                io.comm_ok = True
            except (ConnectionError, ModbusError, Exception) as exc:  # noqa: BLE001 - keep scanning
                io.comm_ok = False
                if comm_was_ok is not False:
                    log.error("remote I/O %s not responding: %s", field_io_host, exc)
            if comm_was_ok is False and io.comm_ok:
                log.info("remote I/O communication restored")
            comm_was_ok = io.comm_ok

        # 2. execute program
        if not faulted:
            try:
                program.scan(io, db, dt)
            except Exception:  # a real PLC goes to FAULT mode on a program error
                log.exception("PROGRAM FAULT - control program stopped, outputs forced OFF")
                faulted = True
        if faulted:
            io.pump_cmd = io.valve_cmd = False
            db.set_hr(T.HR_PLANT_STATE, PLC_FAULT_STATE)

        # 3. write outputs
        if do_io and io.comm_ok:
            try:
                rio.write_coils(0, [io.pump_cmd, io.valve_cmd])
            except (ConnectionError, Exception) as exc:  # noqa: BLE001
                io.comm_ok = False
                log.error("writing outputs failed: %s", exc)

        # diagnostics (PLC-owned registers)
        if io.pump_running and not prev_pump:
            pump_starts += 1
        prev_pump = io.pump_running
        if io.pump_running:
            pump_run_s += dt
        heartbeat = (heartbeat + 1) & 0xFFFF
        db.set_hr(T.HR_PUMP_STARTS, pump_starts)
        db.set_hr(T.HR_PUMP_RUNTIME_MIN, int(pump_run_s // 60))
        db.set_hr(T.HR_HEARTBEAT, heartbeat)
        db.set_hr(T.HR_UPTIME_MIN, int((t0 - started) // 60))
        db.set_hr(T.HR_PROGRAM_CRC_HI, crc >> 16)      # cannot be overwritten for long
        db.set_hr(T.HR_PROGRAM_CRC_LO, crc & 0xFFFF)
        elapsed = time.monotonic() - t0
        db.set_hr(T.HR_SCAN_TIME, int(elapsed * 10000))  # ms x10

        time.sleep(max(0.0, scan_s - elapsed))


if __name__ == "__main__":
    main()
