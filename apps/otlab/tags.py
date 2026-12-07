"""
Register maps ("tag database") for the lab.

Two devices speak Modbus in Level 1:

  * the REMOTE I/O module (field-io, 10.10.1.20) - wired to the instruments,
  * the PLC (plc, 10.10.1.10) - runs the control program and serves the HMI.

The PLC map is laid out so that it is also valid for OpenPLC (see
openplc/README.md): commands/status are coils (%QX), process values are
holding registers 0.. (%QW) and setpoints are holding registers 1024.. (%MW).

Keeping register blocks separated by purpose (commands / status / setpoints)
is one of the "Top 20 Secure PLC Coding Practices": it makes allowlisting
and monitoring of writes much easier.
"""

from __future__ import annotations

from dataclasses import dataclass

from .modbus import Table

# ---------------------------------------------------------------------------
# Remote I/O module (field-io) - unit 1
# ---------------------------------------------------------------------------
FIO_DI_LSHH = 0          # LSHH-101 tank level high-high switch
FIO_DI_LSLL = 1          # LSLL-101 tank level low-low switch
FIO_DI_PUMP_RUNNING = 2  # P-101 running feedback (motor contactor)
FIO_DI_VALVE_OPEN = 3    # XV-102 open limit switch
FIO_DI_SIS_TRIP = 4      # hard-wired safety trip active (SIS relay)
FIO_DI_WATCHDOG = 5      # I/O module comms watchdog tripped (outputs forced safe)

FIO_CO_PUMP_RUN = 0      # P-101 run command
FIO_CO_VALVE_OPEN = 1    # XV-102 open command

FIO_IR_LEVEL = 0         # LT-101 level, 0..10000 = 0.00..100.00 %
FIO_IR_INFLOW = 1        # FT-101 inflow,  L/min x10
FIO_IR_OUTFLOW = 2       # FT-102 outflow, L/min x10
FIO_IR_HEARTBEAT = 3     # module heartbeat, +1 per second (a frozen value = stale I/O)

# ---------------------------------------------------------------------------
# PLC - unit 1
# ---------------------------------------------------------------------------
# Coils 0..7: operator commands (written by the HMI)
C_PLANT_RUN = 0
C_AUTO_MODE = 1
C_MAN_PUMP = 2
C_MAN_VALVE = 3
C_ALARM_ACK = 4          # momentary: the PLC resets it after processing

# Coils 8..15: status (owned by the PLC program, overwritten every scan)
C_PUMP_RUNNING = 8
C_VALVE_OPEN = 9
C_LSHH = 10
C_LSLL = 11
C_SIS_TRIP = 12
C_ALARM_ACTIVE = 13
C_ALARM_UNACK = 14
C_COMM_FAULT = 15

# Holding registers 0..11: process values and diagnostics (owned by the PLC)
HR_LEVEL = 0             # % x100
HR_INFLOW = 1            # L/min x10
HR_OUTFLOW = 2           # L/min x10
HR_PUMP_STARTS = 3
HR_PUMP_RUNTIME_MIN = 4
HR_ALARM_WORD = 5        # bit field, see ALARM_BITS
HR_HEARTBEAT = 6         # +1 every scan
HR_PLANT_STATE = 7       # see PLANT_STATES
HR_PROGRAM_CRC_HI = 8    # CRC32 of the PLC program (code integrity)
HR_PROGRAM_CRC_LO = 9
HR_SCAN_TIME = 10        # ms x10
HR_UPTIME_MIN = 11

# Holding registers 1024..1028: setpoints (written by the HMI, validated by the PLC)
HR_SP_PUMP_START = 1024  # % x100  pump starts below this level
HR_SP_PUMP_STOP = 1025   # % x100  pump stops above this level
HR_SP_ALARM_HI = 1026    # % x100
HR_SP_ALARM_LO = 1027    # % x100
HR_SP_VALVE_MIN = 1028   # % x100  outlet closes below this level

PLC_COIL_BLOCK = (0, 16)
PLC_HR_PV_BLOCK = (0, 12)
PLC_HR_SP_BLOCK = (1024, 5)

ALARM_BITS = {
    0: ("LEVEL_HI", "T-101 level high"),
    1: ("LEVEL_LO", "T-101 level low"),
    2: ("PUMP_FAIL", "P-101 commanded but not running"),
    3: ("VALVE_FAIL", "XV-102 did not reach position"),
    4: ("COMM_FAULT", "PLC lost communication with remote I/O"),
    5: ("SIS_TRIP", "Safety trip: high-high level (field reset required)"),
    6: ("LSHH", "LSHH-101 high-high level switch"),
    7: ("LSLL", "LSLL-101 low-low level switch"),
    8: ("SP_REJECTED", "Invalid setpoint write rejected by PLC"),
    9: ("LT_FAULT", "LT-101 reading implausible"),
    10: ("PLC_RESTART", "PLC restarted (program loaded)"),
}

PLANT_STATES = {0: "STOPPED", 1: "RUNNING (AUTO)", 2: "RUNNING (MANUAL)", 3: "TRIPPED", 4: "I/O FAULT",
                5: "PLC FAULT"}

# Setpoint metadata: register -> (name, default %, min %, max %)
SETPOINTS = {
    HR_SP_PUMP_START: ("PumpStart", 30.0, 10.0, 70.0),
    HR_SP_PUMP_STOP: ("PumpStop", 80.0, 20.0, 90.0),
    HR_SP_ALARM_HI: ("AlarmHigh", 90.0, 50.0, 94.0),
    HR_SP_ALARM_LO: ("AlarmLow", 10.0, 2.0, 40.0),
    HR_SP_VALVE_MIN: ("ValveMin", 15.0, 5.0, 50.0),
}


# ---------------------------------------------------------------------------
# Tag list used by the HMI, the OPC UA gateway and the historian
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Tag:
    name: str
    table: Table
    address: int
    kind: str = "bool"        # bool | int | float
    scale: float = 1.0
    unit: str = ""
    description: str = ""
    group: str = "Plant"


PLC_TAGS: list[Tag] = [
    Tag("PlantRun", Table.COILS, C_PLANT_RUN, description="Plant run command", group="Commands"),
    Tag("AutoMode", Table.COILS, C_AUTO_MODE, description="1 = AUTO, 0 = MANUAL", group="Commands"),
    Tag("ManualPump", Table.COILS, C_MAN_PUMP, description="Manual pump command", group="Commands"),
    Tag("ManualValve", Table.COILS, C_MAN_VALVE, description="Manual valve command", group="Commands"),
    Tag("AlarmAck", Table.COILS, C_ALARM_ACK, description="Alarm acknowledge (momentary)", group="Commands"),
    Tag("PumpRunning", Table.COILS, C_PUMP_RUNNING, description="P-101 running", group="P101"),
    Tag("ValveOpen", Table.COILS, C_VALVE_OPEN, description="XV-102 open", group="XV102"),
    Tag("LSHH", Table.COILS, C_LSHH, description="High-high level switch", group="T101"),
    Tag("LSLL", Table.COILS, C_LSLL, description="Low-low level switch", group="T101"),
    Tag("SisTrip", Table.COILS, C_SIS_TRIP, description="Safety trip active", group="Plant"),
    Tag("AlarmActive", Table.COILS, C_ALARM_ACTIVE, description="Any alarm active", group="Plant"),
    Tag("AlarmUnacked", Table.COILS, C_ALARM_UNACK, description="Unacknowledged alarm", group="Plant"),
    Tag("IoCommFault", Table.COILS, C_COMM_FAULT, description="Remote I/O comm fault", group="PLC"),
    Tag("Level", Table.HOLDING_REGISTERS, HR_LEVEL, "float", 0.01, "%", "LT-101 tank level", "T101"),
    Tag("Inflow", Table.HOLDING_REGISTERS, HR_INFLOW, "float", 0.1, "L/min", "FT-101 inflow", "P101"),
    Tag("Outflow", Table.HOLDING_REGISTERS, HR_OUTFLOW, "float", 0.1, "L/min", "FT-102 outflow", "XV102"),
    Tag("PumpStarts", Table.HOLDING_REGISTERS, HR_PUMP_STARTS, "int", description="P-101 start counter", group="P101"),
    Tag("PumpRuntime", Table.HOLDING_REGISTERS, HR_PUMP_RUNTIME_MIN, "int", unit="min", description="P-101 run time", group="P101"),
    Tag("AlarmWord", Table.HOLDING_REGISTERS, HR_ALARM_WORD, "int", description="Alarm bit field", group="Plant"),
    Tag("Heartbeat", Table.HOLDING_REGISTERS, HR_HEARTBEAT, "int", description="Scan counter", group="PLC"),
    Tag("PlantState", Table.HOLDING_REGISTERS, HR_PLANT_STATE, "int", description="Plant state", group="Plant"),
    Tag("ProgramCrcHi", Table.HOLDING_REGISTERS, HR_PROGRAM_CRC_HI, "int", description="Program CRC32 (high word)", group="PLC"),
    Tag("ProgramCrcLo", Table.HOLDING_REGISTERS, HR_PROGRAM_CRC_LO, "int", description="Program CRC32 (low word)", group="PLC"),
    Tag("ScanTime", Table.HOLDING_REGISTERS, HR_SCAN_TIME, "float", 0.1, "ms", "PLC scan time", "PLC"),
    Tag("Uptime", Table.HOLDING_REGISTERS, HR_UPTIME_MIN, "int", unit="min", description="PLC uptime", group="PLC"),
] + [
    Tag(name, Table.HOLDING_REGISTERS, reg, "float", 0.01, "%", f"Setpoint {name}", "Setpoints")
    for reg, (name, _d, _lo, _hi) in SETPOINTS.items()
]


def read_plc_snapshot(client) -> dict:
    """Read the whole PLC map in three requests and return {tag: value}.

    Three requests per poll (FC1 + FC3 + FC3) is typical of a real HMI.
    """
    coils = client.read_coils(*PLC_COIL_BLOCK)
    pv = client.read_holding_registers(*PLC_HR_PV_BLOCK)
    sp = client.read_holding_registers(*PLC_HR_SP_BLOCK)
    values: dict = {}
    for tag in PLC_TAGS:
        if tag.table is Table.COILS:
            values[tag.name] = bool(coils[tag.address])
        else:
            raw = pv[tag.address] if tag.address < 1024 else sp[tag.address - 1024]
            values[tag.name] = round(raw * tag.scale, 2) if tag.kind == "float" else raw
    values["ProgramCrc"] = f"{(values['ProgramCrcHi'] << 16) | values['ProgramCrcLo']:08X}"
    values["PlantStateText"] = PLANT_STATES.get(values["PlantState"], "UNKNOWN")
    values["Alarms"] = [ALARM_BITS[b][0] for b in ALARM_BITS if values["AlarmWord"] & (1 << b)]
    return values
