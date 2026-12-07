"""
T-101 water tank - PLC control program
======================================

This file IS the PLC program. The soft PLC (container "plc") loads it at
start-up and calls Program.scan() every scan cycle (default 100 ms).

    Edit it, then restart the PLC:      ./labctl.sh restart plc

The PLC publishes a CRC32 of this file in holding registers 8/9. The
historian and the SOC dashboard watch that value, so every program change is
visible to monitoring - like code-integrity checks on real controllers.

Control narrative
-----------------
* After a PLC restart the plant is STOPPED until an operator starts it (safe state).
* AUTO:   pump P-101 starts at or below SP PumpStart and stops at or above SP PumpStop.
          Outlet XV-102 opens above SP ValveMin + 2 % and closes at SP ValveMin.
* MANUAL: the operator drives P-101 and XV-102 from the HMI. Interlocks still apply.
* Interlocks: the pump never runs on LSHH, SIS trip, I/O fault or level-sensor fault.
              The valve never opens on LSLL (protects the tank from running dry).

Secure PLC coding practices used (see docs/EXERCISES.md)
--------------------------------------------------------
* Validate HMI inputs: setpoints are range-checked; invalid writes are reverted + alarmed.
* Plausibility check: impossible level changes raise LT_FAULT and stop the pump.
* Safe state after restart, restart alarm, heartbeat, scan time, uptime, program CRC.
"""

from otlab import tags as T
from otlab.plcrt import R_TRIG, TON

PROGRAM_NAME = "T101_LEVEL_CTRL"
PROGRAM_VERSION = "1.0.0"

MAX_LEVEL_RATE = 10.0      # %/s - the pump can physically do < 1 %/s
LT_FAULT_HOLD_S = 10.0     # keep LT_FAULT active this long after the last bad reading


class Program:
    def __init__(self, plc):
        self.log = plc.log
        self.t = 0.0
        self.pump_latch = False
        self.valve_latch = False
        self.pump_fail = TON(5.0)          # commanded but no run feedback
        self.valve_fail = TON(6.0)         # commanded but limit switch disagrees
        self.ack = R_TRIG()
        self.prev_level = None
        self.lt_fault_until = -1.0
        self.prev_active = 0
        self.latched = 1 << 10             # PLC_RESTART: stays until acknowledged
        self.unacked = 1 << 10
        self.valid_sp = {reg: int(default * 100) for reg, (_n, default, _lo, _hi) in T.SETPOINTS.items()}

    # ------------------------------------------------------------------
    def validate_setpoints(self, db):
        """Never trust values written over the network: range- and consistency-check them."""
        rejected = False
        for reg, (name, _default, lo, hi) in T.SETPOINTS.items():
            value = db.hr(reg)
            if not int(lo * 100) <= value <= int(hi * 100):
                self.log.warning("setpoint %s = %.2f %% outside %.0f..%.0f %% - REJECTED, keeping %.2f %%",
                                 name, value / 100, lo, hi, self.valid_sp[reg] / 100)
                db.set_hr(reg, self.valid_sp[reg])
                rejected = True
        start, stop = db.hr(T.HR_SP_PUMP_START), db.hr(T.HR_SP_PUMP_STOP)
        if stop < start + 1000:            # stop level must be >= start level + 10 %
            self.log.warning("PumpStart %.2f %% / PumpStop %.2f %% inconsistent - REJECTED",
                             start / 100, stop / 100)
            db.set_hr(T.HR_SP_PUMP_START, self.valid_sp[T.HR_SP_PUMP_START])
            db.set_hr(T.HR_SP_PUMP_STOP, self.valid_sp[T.HR_SP_PUMP_STOP])
            rejected = True
        for reg, (name, *_rest) in T.SETPOINTS.items():
            if db.hr(reg) != self.valid_sp[reg]:
                self.log.info("setpoint %s changed %.2f -> %.2f %%",
                              name, self.valid_sp[reg] / 100, db.hr(reg) / 100)
                self.valid_sp[reg] = db.hr(reg)
        return rejected

    # ------------------------------------------------------------------
    def scan(self, io, db, dt):
        self.t += dt

        # ---- commands and setpoints -------------------------------------
        plant_run = db.coil(T.C_PLANT_RUN)
        auto = db.coil(T.C_AUTO_MODE)
        sp_rejected = self.validate_setpoints(db)
        sp_start = db.hr(T.HR_SP_PUMP_START) / 100
        sp_stop = db.hr(T.HR_SP_PUMP_STOP) / 100
        sp_hi = db.hr(T.HR_SP_ALARM_HI) / 100
        sp_lo = db.hr(T.HR_SP_ALARM_LO) / 100
        sp_valve = db.hr(T.HR_SP_VALVE_MIN) / 100

        # ---- plausibility check of LT-101 -------------------------------
        if io.fresh:
            if not 0.0 <= io.level <= 100.0:
                self.lt_fault_until = self.t + LT_FAULT_HOLD_S
            elif self.prev_level is not None and io.sample_dt > 0:
                if abs(io.level - self.prev_level) / io.sample_dt > MAX_LEVEL_RATE:
                    self.log.warning("LT-101 implausible: %.2f -> %.2f %% in %.2f s",
                                     self.prev_level, io.level, io.sample_dt)
                    self.lt_fault_until = self.t + LT_FAULT_HOLD_S
            self.prev_level = io.level
        lt_fault = self.t < self.lt_fault_until
        io_fault = not io.comm_ok or io.io_watchdog

        # ---- pump P-101 ----------------------------------------------------
        if not plant_run or io.lshh or io.sis_trip or io_fault or lt_fault:
            self.pump_latch = False
        elif auto:
            if io.level <= sp_start:
                self.pump_latch = True
            if io.level >= sp_stop:
                self.pump_latch = False
        else:
            self.pump_latch = db.coil(T.C_MAN_PUMP)
        io.pump_cmd = self.pump_latch

        # ---- outlet valve XV-102 -----------------------------------------
        if not plant_run or io_fault or io.lsll:
            self.valve_latch = False
        elif auto:
            if io.level >= sp_valve + 2.0:
                self.valve_latch = True
            if io.level <= sp_valve:
                self.valve_latch = False
        else:
            self.valve_latch = db.coil(T.C_MAN_VALVE)
        io.valve_cmd = self.valve_latch

        # ---- alarms ---------------------------------------------------------
        active = 0
        conditions = {
            0: io.level >= sp_hi,
            1: io.level <= sp_lo,
            2: self.pump_fail(io.pump_cmd and not io.pump_running and io.comm_ok, dt),
            3: self.valve_fail(io.valve_cmd != io.valve_open and io.comm_ok, dt),
            4: io_fault,
            5: io.sis_trip,
            6: io.lshh,
            7: io.lsll,
            9: lt_fault,
        }
        for bit, on in conditions.items():
            if on:
                active |= 1 << bit
        if sp_rejected:
            self.latched |= 1 << 8         # event alarm: latched until acknowledged
            self.unacked |= 1 << 8
        self.unacked |= active & ~self.prev_active   # new alarms need an acknowledgement
        self.prev_active = active

        if self.ack(db.coil(T.C_ALARM_ACK)):
            self.log.info("alarms acknowledged")
            self.unacked = 0
            self.latched = 0
        if db.coil(T.C_ALARM_ACK):
            db.set_coil(T.C_ALARM_ACK, False)       # momentary push-button

        alarm_word = active | self.latched

        # ---- status for the HMI ------------------------------------------
        db.set_hr(T.HR_ALARM_WORD, alarm_word)
        db.set_coil(T.C_PUMP_RUNNING, io.pump_running)
        db.set_coil(T.C_VALVE_OPEN, io.valve_open)
        db.set_coil(T.C_LSHH, io.lshh)
        db.set_coil(T.C_LSLL, io.lsll)
        db.set_coil(T.C_SIS_TRIP, io.sis_trip)
        db.set_coil(T.C_ALARM_ACTIVE, alarm_word != 0)
        db.set_coil(T.C_ALARM_UNACK, self.unacked != 0)
        db.set_coil(T.C_COMM_FAULT, io_fault)
        db.set_hr(T.HR_LEVEL, int(round(max(0.0, min(100.0, io.level)) * 100)))
        db.set_hr(T.HR_INFLOW, int(round(io.inflow * 10)))
        db.set_hr(T.HR_OUTFLOW, int(round(io.outflow * 10)))

        if io.sis_trip:
            state = 3
        elif io_fault:
            state = 4
        elif not plant_run:
            state = 0
        else:
            state = 1 if auto else 2
        db.set_hr(T.HR_PLANT_STATE, state)
