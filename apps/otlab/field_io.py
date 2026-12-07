"""
field-io: the physical process (Level 0) and its remote I/O module (Level 1).

Process: raw-water storage tank T-101 (2000 L)

        source ──► P-101 pump ──FT-101──►┌────────┐  LT-101 level transmitter
                                          │ T-101  │  LSHH-101 high-high switch (95 %)
                                          │        │  LSLL-101 low-low switch  (5 %)
                                          └───┬────┘
                                              └──► XV-102 valve ──FT-102──► town demand

The remote I/O module exposes the instruments over Modbus/TCP to the PLC.

Two protective layers live HERE, independent of the PLC - like real plants:

  * SIS (safety instrumented function): if LSHH-101 trips, a hard-wired
    safety relay stops P-101 no matter what the PLC commands. The trip
    latches and can only be reset locally in the field (not over the
    network):   ./labctl.sh sis-reset   (sends SIGUSR1 to this container)

  * Comms watchdog: if the PLC stops writing outputs for WATCHDOG_S seconds
    the module forces the pump off (fail-safe state on loss of control).
"""

from __future__ import annotations

import math
import random
import signal
import threading
import time

from . import tags as T
from .common import env_float, env_int, env_list, env_str, setup_logging
from .modbus import DataBank, ModbusServer, RequestInfo, Table

log = setup_logging("field-io")


class TankProcess:
    CAPACITY_L = 2000.0
    PUMP_FLOW_LPM = 900.0           # nominal pump flow
    PUMP_START_DELAY_S = 1.0        # contactor + motor start
    VALVE_TRAVEL_S = 3.0            # full stroke time
    LSHH_ON, LSHH_OFF = 95.0, 93.0  # high-high switch with hysteresis
    LSLL_ON, LSLL_OFF = 5.0, 7.0
    SIS_RESET_MAX_LEVEL = 90.0      # reset is refused while level is still high

    def __init__(self) -> None:
        self.level = 45.0
        self.pump_cmd = False
        self.valve_cmd = False
        self.pump_running = False
        self.pump_flow = 0.0
        self.pump_timer = 0.0
        self.valve_pos = 0.0
        self.outflow = 0.0
        self.lshh = False
        self.lsll = False
        self.sis_trip = False
        self.watchdog_tripped = False
        self.t = 0.0

    def demand_lpm(self) -> float:
        """Town water demand: a compressed 'day' every 10 minutes plus noise."""
        return max(0.0, 380.0 + 170.0 * math.sin(2 * math.pi * self.t / 600.0) + random.gauss(0, 12))

    def step(self, dt: float) -> None:
        self.t += dt

        # --- Safety layer (hard-wired, independent of the PLC) -------------
        if self.lshh and not self.sis_trip:
            self.sis_trip = True
            log.warning("SIS TRIP: LSHH-101 high-high level - pump P-101 forced OFF "
                        "(local reset required: ./labctl.sh sis-reset)")

        pump_permitted = not self.sis_trip and not self.watchdog_tripped
        want_run = self.pump_cmd and pump_permitted

        # --- Pump P-101 dynamics --------------------------------------------
        if want_run:
            self.pump_timer += dt
            self.pump_running = self.pump_timer >= self.PUMP_START_DELAY_S
        else:
            self.pump_timer = 0.0
            self.pump_running = False
        target_flow = self.PUMP_FLOW_LPM if self.pump_running else 0.0
        ramp = self.PUMP_FLOW_LPM * dt / (2.0 if self.pump_running else 1.0)
        if self.pump_flow < target_flow:
            self.pump_flow = min(target_flow, self.pump_flow + ramp)
        else:
            self.pump_flow = max(target_flow, self.pump_flow - ramp)

        # --- Valve XV-102 dynamics -------------------------------------------
        target = 1.0 if self.valve_cmd else 0.0
        stroke = dt / self.VALVE_TRAVEL_S
        if self.valve_pos < target:
            self.valve_pos = min(target, self.valve_pos + stroke)
        else:
            self.valve_pos = max(target, self.valve_pos - stroke)

        # --- Mass balance ------------------------------------------------------
        head_factor = min(1.0, self.level / 3.0)  # almost empty tank -> little outflow
        self.outflow = self.demand_lpm() * self.valve_pos * head_factor
        volume = self.level / 100.0 * self.CAPACITY_L
        volume += (self.pump_flow - self.outflow) / 60.0 * dt
        self.level = max(0.0, min(100.0, volume / self.CAPACITY_L * 100.0))

        # --- Level switches (with hysteresis) --------------------------------
        if self.level >= self.LSHH_ON:
            self.lshh = True
        elif self.level <= self.LSHH_OFF:
            self.lshh = False
        if self.level <= self.LSLL_ON:
            self.lsll = True
        elif self.level >= self.LSLL_OFF:
            self.lsll = False

    def sis_reset(self) -> None:
        if not self.sis_trip:
            log.info("SIS reset pushbutton pressed - no trip active")
        elif self.level > self.SIS_RESET_MAX_LEVEL:
            log.warning("SIS reset REFUSED: level %.1f %% still above %.0f %%",
                        self.level, self.SIS_RESET_MAX_LEVEL)
        else:
            self.sis_trip = False
            log.warning("SIS reset by field operator (level %.1f %%) - pump permitted again", self.level)


def main() -> None:
    speed = env_float("SIM_SPEED", 1.0)          # >1 = faster than real time
    watchdog_s = env_float("WATCHDOG_S", 5.0)
    port = env_int("MODBUS_PORT", 502)
    host = env_str("MODBUS_BIND", "0.0.0.0")
    allowlist = set(env_list("MODBUS_WRITE_ALLOWLIST"))

    process = TankProcess()
    bank = DataBank()
    bank.add_block(Table.DISCRETE_INPUTS, 0, 8)
    bank.add_block(Table.COILS, 0, 8)
    bank.add_block(Table.INPUT_REGISTERS, 0, 8)

    state = {"last_write": time.monotonic(), "writer": None}

    def write_guard(req: RequestInfo) -> bool:
        if allowlist and req.peer not in allowlist:
            log.warning("WRITE REJECTED from %s (%s) - not in MODBUS_WRITE_ALLOWLIST", req.peer, req.function_name)
            return False
        return True

    def on_request(req: RequestInfo) -> None:
        if req.is_write and req.exception is None:
            state["last_write"] = time.monotonic()
            if state["writer"] != req.peer:
                log.info("outputs now written by %s", req.peer)
                state["writer"] = req.peer

    def on_connect(peer: str, opened: bool) -> None:
        log.info("Modbus client %s %s", peer, "connected" if opened else "disconnected")

    server = ModbusServer(
        bank, host, port,
        identity={0: "OT-Lab Instruments", 1: "RIO-8", 2: "2.1.0", 3: "https://example.invalid/rio8",
                  4: "Remote I/O module", 5: "RIO-8 8DI/8DO/8AI", 6: "T-101 field I/O"},
        write_guard=write_guard, on_request=on_request, on_connect=on_connect)
    server.start()

    reset_requested = threading.Event()
    signal.signal(signal.SIGUSR1, lambda *_: reset_requested.set())

    log.info("process simulation started (speed x%.1f, watchdog %.0f s)", speed, watchdog_s)
    dt_real = 0.1
    next_report = time.monotonic() + 60
    while True:
        loop_start = time.monotonic()

        # Outputs written by the PLC (coils) -> actuators
        process.pump_cmd = bool(bank.get(Table.COILS, T.FIO_CO_PUMP_RUN))
        process.valve_cmd = bool(bank.get(Table.COILS, T.FIO_CO_VALVE_OPEN))

        silent = time.monotonic() - state["last_write"] > watchdog_s
        if silent and not process.watchdog_tripped:
            log.warning("I/O watchdog: no output update for %.0f s - forcing pump OFF (fail-safe)", watchdog_s)
        elif not silent and process.watchdog_tripped:
            log.info("I/O watchdog: output updates resumed")
        process.watchdog_tripped = silent

        if reset_requested.is_set():
            reset_requested.clear()
            process.sis_reset()

        process.step(dt_real * speed)

        # Sensors -> inputs read by the PLC
        bank.write(Table.DISCRETE_INPUTS, 0, [
            process.lshh, process.lsll, process.pump_running, process.valve_pos >= 0.98,
            process.sis_trip, process.watchdog_tripped,
        ])
        level_raw = int(round(max(0.0, min(100.0, process.level + random.gauss(0, 0.03))) * 100))
        bank.write(Table.INPUT_REGISTERS, 0, [
            level_raw, int(round(process.pump_flow * 10)), int(round(process.outflow * 10)),
            int(time.monotonic()) & 0xFFFF,          # heartbeat: lets a PLC detect frozen I/O
        ])

        if time.monotonic() >= next_report:
            next_report += 60
            log.info("level %.1f %% | pump %s %.0f L/min | valve %.0f %% | outflow %.0f L/min | SIS %s",
                     process.level, "RUN" if process.pump_running else "OFF", process.pump_flow,
                     process.valve_pos * 100, process.outflow, "TRIPPED" if process.sis_trip else "ok")

        time.sleep(max(0.0, dt_real - (time.monotonic() - loop_start)))


if __name__ == "__main__":
    main()
