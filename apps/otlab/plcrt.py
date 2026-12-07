"""
Small PLC runtime library: the function blocks a control program uses.

These mirror IEC 61131-3 standard function blocks so the Python program in
plc/program.py reads like Structured Text:

    TON     on-delay timer      (output goes TRUE after IN has been TRUE for PT seconds)
    R_TRIG  rising-edge detect  (Q is TRUE for exactly one scan when CLK goes FALSE->TRUE)
    F_TRIG  falling-edge detect
"""

from __future__ import annotations


class TON:
    """On-delay timer. Call every scan: q = timer(input, dt)."""

    def __init__(self, preset_s: float) -> None:
        self.pt = preset_s
        self.et = 0.0
        self.q = False

    def __call__(self, inp: bool, dt: float) -> bool:
        if inp:
            self.et = min(self.pt, self.et + dt)
        else:
            self.et = 0.0
        self.q = inp and self.et >= self.pt
        return self.q


class R_TRIG:
    def __init__(self) -> None:
        self._prev = False
        self.q = False

    def __call__(self, clk: bool) -> bool:
        self.q = clk and not self._prev
        self._prev = clk
        return self.q


class F_TRIG:
    def __init__(self) -> None:
        self._prev = False
        self.q = False

    def __call__(self, clk: bool) -> bool:
        self.q = self._prev and not clk
        self._prev = clk
        return self.q


def clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


class IOImage:
    """Process image: inputs read from the remote I/O before the scan,
    outputs written to the remote I/O after the scan."""

    def __init__(self) -> None:
        # inputs
        self.level = 0.0            # %
        self.inflow = 0.0           # L/min
        self.outflow = 0.0          # L/min
        self.lshh = False
        self.lsll = False
        self.pump_running = False
        self.valve_open = False
        self.sis_trip = False
        self.io_watchdog = False
        self.comm_ok = False        # set by the runtime, not by the field
        self.fresh = False          # True on the scan right after an input update
        self.sample_dt = 0.0        # seconds between the last two input updates
        # outputs
        self.pump_cmd = False
        self.valve_cmd = False
