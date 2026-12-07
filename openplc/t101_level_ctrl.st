(* =========================================================================
   T-101 water tank - PLC control program for the OpenPLC v3 runtime
   -------------------------------------------------------------------------
   IEC 61131-3 Structured Text port of plc/program.py (the soft PLC). It uses
   the SAME Modbus register map, so the HMI, the OPC UA gateway, the historian
   and the IDS rules work unchanged. Setup: see openplc/README.md

   Field I/O comes from RIO-01 (10.10.1.20), configured in OpenPLC as a
   "Slave Device" - OpenPLC maps slave devices from address 100:
     %IX100.0..5  RIO discrete inputs 0..5    %QX100.0..1  RIO coils 0..1
     %IW100..103  RIO input registers 0..3

   Modbus map published by this PLC (OpenPLC standard mapping):
     coils 0..4   %QX0.0..0.4  commands from the HMI
     coils 8..15  %QX1.0..1.7  status
     HR 0..11     %QW0..11     process values and diagnostics
     HR 1024..28  %MW0..4      setpoints (% x100)

   Secure PLC coding practices used (Top 20 Secure PLC Coding Practices):
     validate setpoints from the network, plausibility check of LT-101,
     I/O heartbeat supervision, safe state after restart, restart alarm,
     heartbeat counter for the HMI.
   ========================================================================= *)
PROGRAM t101_level_ctrl
  VAR
    (* ---- field I/O: RIO-01 slave device ---- *)
    rio_lshh        AT %IX100.0 : BOOL;   (* LSHH-101 level high-high *)
    rio_lsll        AT %IX100.1 : BOOL;   (* LSLL-101 level low-low *)
    rio_pump_fb     AT %IX100.2 : BOOL;   (* P-101 running feedback *)
    rio_valve_fb    AT %IX100.3 : BOOL;   (* XV-102 open limit switch *)
    rio_sis_trip    AT %IX100.4 : BOOL;   (* hard-wired safety trip *)
    rio_watchdog    AT %IX100.5 : BOOL;   (* RIO comms watchdog tripped *)
    rio_level       AT %IW100 : UINT;     (* LT-101, % x100 *)
    rio_inflow      AT %IW101 : UINT;     (* FT-101, L/min x10 *)
    rio_outflow     AT %IW102 : UINT;     (* FT-102, L/min x10 *)
    rio_heartbeat   AT %IW103 : UINT;     (* +1 per second while the RIO is alive *)
    rio_pump_cmd    AT %QX100.0 : BOOL;
    rio_valve_cmd   AT %QX100.1 : BOOL;

    (* ---- commands from the HMI (Modbus coils 0..4) ---- *)
    cmd_plant_run   AT %QX0.0 : BOOL;
    cmd_auto        AT %QX0.1 : BOOL;
    cmd_man_pump    AT %QX0.2 : BOOL;
    cmd_man_valve   AT %QX0.3 : BOOL;
    cmd_alarm_ack   AT %QX0.4 : BOOL;     (* momentary: reset by the program *)

    (* ---- status (Modbus coils 8..15) ---- *)
    st_pump_running AT %QX1.0 : BOOL;
    st_valve_open   AT %QX1.1 : BOOL;
    st_lshh         AT %QX1.2 : BOOL;
    st_lsll         AT %QX1.3 : BOOL;
    st_sis_trip     AT %QX1.4 : BOOL;
    st_alarm_active AT %QX1.5 : BOOL;
    st_alarm_unack  AT %QX1.6 : BOOL;
    st_comm_fault   AT %QX1.7 : BOOL;

    (* ---- process values and diagnostics (holding registers 0..11) ---- *)
    hr_level        AT %QW0 : UINT;
    hr_inflow       AT %QW1 : UINT;
    hr_outflow      AT %QW2 : UINT;
    hr_pump_starts  AT %QW3 : UINT;
    hr_pump_runtime AT %QW4 : UINT;       (* minutes *)
    hr_alarm_word   AT %QW5 : UINT;
    hr_heartbeat    AT %QW6 : UINT;
    hr_plant_state  AT %QW7 : UINT;       (* 0 stopped 1 auto 2 manual 3 tripped 4 I/O fault *)
    hr_version_hi   AT %QW8 : UINT;       (* OpenPLC has no program CRC: publish a version *)
    hr_version_lo   AT %QW9 : UINT;
    hr_scan_time    AT %QW10 : UINT;      (* ms x10 *)
    hr_uptime       AT %QW11 : UINT;      (* minutes *)

    (* ---- setpoints (holding registers 1024..1028), % x100 ---- *)
    sp_start        AT %MW0 : UINT;
    sp_stop         AT %MW1 : UINT;
    sp_alarm_hi     AT %MW2 : UINT;
    sp_alarm_lo     AT %MW3 : UINT;
    sp_valve_min    AT %MW4 : UINT;
  END_VAR

  VAR
    initialised   : BOOL := FALSE;
    (* last accepted setpoints = defaults after a restart *)
    ok_start      : UINT := 3000;
    ok_stop       : UINT := 8000;
    ok_alarm_hi   : UINT := 9000;
    ok_alarm_lo   : UINT := 1000;
    ok_valve_min  : UINT := 1500;
    sp_rejected   : BOOL;

    pump_latch    : BOOL;
    valve_latch   : BOOL;
    io_fault      : BOOL;
    lt_fault      : BOOL;
    lt_bad        : BOOL;
    prev_level    : UINT;
    level_delta   : UINT;
    scans_since_change : UINT;
    prev_hb       : UINT;
    plant_state   : UINT;

    active        : WORD;
    prev_active   : WORD;
    latched       : WORD := 16#0400;      (* PLC_RESTART alarm after every restart *)
    unacked       : WORD := 16#0400;
    alarm_word    : WORD;

    run_scans     : UINT;
    up_scans      : UINT;

    hb_stale      : TON;                  (* RIO heartbeat frozen for 3 s *)
    lt_hold       : TOF;                  (* keep LT_FAULT 10 s after the last bad reading *)
    pump_fail_t   : TON;
    valve_fail_t  : TON;
    ack_edge      : R_TRIG;
    pump_start_edge : R_TRIG;
  END_VAR

  (* ---------------------------------------------------------------- start-up *)
  IF NOT initialised THEN
    (* safe state: the plant stays stopped until an operator starts it *)
    cmd_plant_run := FALSE;
    (* keep in-range setpoints (e.g. restored by OpenPLC persistence), else defaults *)
    IF sp_start >= 1000 AND sp_start <= 7000 THEN ok_start := sp_start; ELSE sp_start := ok_start; END_IF;
    IF sp_stop >= 2000 AND sp_stop <= 9000 THEN ok_stop := sp_stop; ELSE sp_stop := ok_stop; END_IF;
    IF sp_alarm_hi >= 5000 AND sp_alarm_hi <= 9400 THEN ok_alarm_hi := sp_alarm_hi; ELSE sp_alarm_hi := ok_alarm_hi; END_IF;
    IF sp_alarm_lo >= 200 AND sp_alarm_lo <= 4000 THEN ok_alarm_lo := sp_alarm_lo; ELSE sp_alarm_lo := ok_alarm_lo; END_IF;
    IF sp_valve_min >= 500 AND sp_valve_min <= 5000 THEN ok_valve_min := sp_valve_min; ELSE sp_valve_min := ok_valve_min; END_IF;
    IF ok_stop < ok_start + 1000 THEN
      ok_start := 3000; ok_stop := 8000; sp_start := 3000; sp_stop := 8000;
    END_IF;
    prev_level := rio_level;
    prev_hb := rio_heartbeat;
    hr_version_hi := 16#0100;             (* T101_LEVEL_CTRL v1.0 for OpenPLC *)
    hr_version_lo := 16#0001;
    initialised := TRUE;
  END_IF;

  (* ------------------------------------- validate setpoints from the network *)
  sp_rejected := FALSE;
  IF sp_start < 1000 OR sp_start > 7000 THEN sp_start := ok_start; sp_rejected := TRUE; END_IF;
  IF sp_stop < 2000 OR sp_stop > 9000 THEN sp_stop := ok_stop; sp_rejected := TRUE; END_IF;
  IF sp_alarm_hi < 5000 OR sp_alarm_hi > 9400 THEN sp_alarm_hi := ok_alarm_hi; sp_rejected := TRUE; END_IF;
  IF sp_alarm_lo < 200 OR sp_alarm_lo > 4000 THEN sp_alarm_lo := ok_alarm_lo; sp_rejected := TRUE; END_IF;
  IF sp_valve_min < 500 OR sp_valve_min > 5000 THEN sp_valve_min := ok_valve_min; sp_rejected := TRUE; END_IF;
  IF sp_stop < sp_start + 1000 THEN       (* stop level must be >= start level + 10 % *)
    sp_start := ok_start; sp_stop := ok_stop; sp_rejected := TRUE;
  END_IF;
  ok_start := sp_start; ok_stop := sp_stop; ok_alarm_hi := sp_alarm_hi;
  ok_alarm_lo := sp_alarm_lo; ok_valve_min := sp_valve_min;

  (* ------------------------------- I/O supervision: the RIO heartbeat must move *)
  hb_stale(IN := rio_heartbeat = prev_hb, PT := T#3s);
  prev_hb := rio_heartbeat;
  io_fault := hb_stale.Q OR rio_watchdog;

  (* ------------------------- plausibility of LT-101: max 10 %/s, plus 1 % noise *)
  scans_since_change := scans_since_change + 1;
  lt_bad := rio_level > 10000;
  IF rio_level <> prev_level THEN
    IF rio_level > prev_level THEN level_delta := rio_level - prev_level;
    ELSE level_delta := prev_level - rio_level; END_IF;
    (* 1 unit = 0.01 %; one scan = 100 ms; 10 %/s = 100 units per scan *)
    IF level_delta > 100 + scans_since_change * 100 THEN lt_bad := TRUE; END_IF;
    prev_level := rio_level;
    scans_since_change := 0;
  END_IF;
  lt_hold(IN := lt_bad, PT := T#10s);
  lt_fault := lt_hold.Q;

  (* ---------------------------------------------------------------- pump P-101 *)
  IF NOT cmd_plant_run OR rio_lshh OR rio_sis_trip OR io_fault OR lt_fault THEN
    pump_latch := FALSE;
  ELSIF cmd_auto THEN
    IF rio_level <= sp_start THEN pump_latch := TRUE; END_IF;
    IF rio_level >= sp_stop THEN pump_latch := FALSE; END_IF;
  ELSE
    pump_latch := cmd_man_pump;
  END_IF;
  rio_pump_cmd := pump_latch;

  (* ------------------------------------------------------- outlet valve XV-102 *)
  IF NOT cmd_plant_run OR io_fault OR rio_lsll THEN
    valve_latch := FALSE;
  ELSIF cmd_auto THEN
    IF rio_level >= sp_valve_min + 200 THEN valve_latch := TRUE; END_IF;
    IF rio_level <= sp_valve_min THEN valve_latch := FALSE; END_IF;
  ELSE
    valve_latch := cmd_man_valve;
  END_IF;
  rio_valve_cmd := valve_latch;

  (* -------------------------------------------------------------------- alarms *)
  pump_fail_t(IN := pump_latch AND NOT rio_pump_fb AND NOT io_fault, PT := T#5s);
  valve_fail_t(IN := (valve_latch <> rio_valve_fb) AND NOT io_fault, PT := T#6s);
  active := 16#0000;
  IF rio_level >= sp_alarm_hi THEN active := active OR 16#0001; END_IF;   (* LEVEL_HI *)
  IF rio_level <= sp_alarm_lo THEN active := active OR 16#0002; END_IF;   (* LEVEL_LO *)
  IF pump_fail_t.Q THEN active := active OR 16#0004; END_IF;             (* PUMP_FAIL *)
  IF valve_fail_t.Q THEN active := active OR 16#0008; END_IF;            (* VALVE_FAIL *)
  IF io_fault THEN active := active OR 16#0010; END_IF;                  (* COMM_FAULT *)
  IF rio_sis_trip THEN active := active OR 16#0020; END_IF;              (* SIS_TRIP *)
  IF rio_lshh THEN active := active OR 16#0040; END_IF;                  (* LSHH *)
  IF rio_lsll THEN active := active OR 16#0080; END_IF;                  (* LSLL *)
  IF lt_fault THEN active := active OR 16#0200; END_IF;                  (* LT_FAULT *)
  IF sp_rejected THEN                                                    (* SP_REJECTED: event alarm *)
    latched := latched OR 16#0100;
    unacked := unacked OR 16#0100;
  END_IF;
  unacked := unacked OR (active AND NOT prev_active);   (* new alarms need an acknowledgement *)
  prev_active := active;

  ack_edge(CLK := cmd_alarm_ack);
  IF ack_edge.Q THEN
    unacked := 16#0000;
    latched := 16#0000;
  END_IF;
  cmd_alarm_ack := FALSE;                  (* momentary push-button *)
  alarm_word := active OR latched;

  (* ---------------------------------------------------------- status for the HMI *)
  st_pump_running := rio_pump_fb;
  st_valve_open := rio_valve_fb;
  st_lshh := rio_lshh;
  st_lsll := rio_lsll;
  st_sis_trip := rio_sis_trip;
  st_alarm_active := alarm_word <> 16#0000;
  st_alarm_unack := unacked <> 16#0000;
  st_comm_fault := io_fault;
  IF rio_level > 10000 THEN hr_level := 10000; ELSE hr_level := rio_level; END_IF;
  hr_inflow := rio_inflow;
  hr_outflow := rio_outflow;
  hr_alarm_word := WORD_TO_UINT(alarm_word);

  IF rio_sis_trip THEN plant_state := 3;
  ELSIF io_fault THEN plant_state := 4;
  ELSIF NOT cmd_plant_run THEN plant_state := 0;
  ELSIF cmd_auto THEN plant_state := 1;
  ELSE plant_state := 2;
  END_IF;
  hr_plant_state := plant_state;

  (* ------------------------------------------------------------- diagnostics *)
  pump_start_edge(CLK := rio_pump_fb);
  IF pump_start_edge.Q THEN hr_pump_starts := hr_pump_starts + 1; END_IF;
  IF rio_pump_fb THEN
    run_scans := run_scans + 1;
    IF run_scans >= 600 THEN hr_pump_runtime := hr_pump_runtime + 1; run_scans := 0; END_IF;
  END_IF;
  up_scans := up_scans + 1;
  IF up_scans >= 600 THEN hr_uptime := hr_uptime + 1; up_scans := 0; END_IF;
  IF hr_heartbeat = 65535 THEN hr_heartbeat := 0; ELSE hr_heartbeat := hr_heartbeat + 1; END_IF;
  hr_scan_time := 1000;                    (* fixed task interval: 100.0 ms *)
END_PROGRAM


CONFIGURATION Config0
  RESOURCE Res0 ON PLC
    TASK MainTask(INTERVAL := T#100ms, PRIORITY := 0);
    PROGRAM Inst0 WITH MainTask : t101_level_ctrl;
  END_RESOURCE
END_CONFIGURATION
