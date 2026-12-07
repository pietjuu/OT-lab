# OT-Lab architecture

This document describes how the lab is built: the zones, the simulated
plant, the register maps, the data flows and the monitoring. Read it next to
the code: every component is small enough to read in one sitting.

- [1. Overview](#1-overview)
- [2. Zones, addresses and conduits](#2-zones-addresses-and-conduits)
- [3. The process](#3-the-process)
- [4. Register maps](#4-register-maps)
- [5. Data flows](#5-data-flows)
- [6. Applications](#6-applications)
- [7. Monitoring](#7-monitoring)
- [8. Running on a Raspberry Pi](#8-running-on-a-raspberry-pi)
- [9. Deliberate weaknesses](#9-deliberate-weaknesses)
- [10. Simplifications compared to a real plant](#10-simplifications-compared-to-a-real-plant)

---

## 1. Overview

A small municipal water plant: one storage tank (T-101) filled by a pump
(P-101) and drained by an outlet valve (XV-102) into the town's network. It is
controlled by a PLC, operated from an HMI and recorded by a historian, all
arranged in Purdue-model zones with a zone firewall between them.

```
 ══ L4 enterprise 10.10.4.0/24 ═══════════════════════════════╗
     corp-ws .10                                              ║
                                                     ┌────────╨─────────┐
 ══ L3 operations 10.10.3.0/24 ══════════════════════╡  zone firewall   │
     historian .10 ── OPC UA (C4) ──┐                │  .254 per zone   │
                                    │                │  default DENY    │
 ══ L2 supervisory 10.10.2.0/24 ════╪════════════════╡  conduits C1-C5  │
     hmi .10   ews .20   opcua-gw .30                │  drops logged    │
        └─────────┴──── Modbus/TCP (C1, C2, C3) ──┐  └────────╥─────────┘
                                                  │           ║
 ══ L1 control 10.10.1.0/24 ══════════════════════╪═══════════╝
     plc .10  ◄──── Modbus/TCP ────►  field-io .20 (remote I/O + simulated process + safety trip)

 ── mgmt 10.10.9.0/24 ── soc (dashboard)      ids (Suricata) sniffs the bridges of
                                              L1, L2, L3 and L4, like SPAN ports

 Your browser reaches the web UIs through ports published on the Pi:
   :8080 HMI (L2)   :8081 historian (L3)   :8082 SOC (mgmt)   :8083 OpenPLC UI via the EWS (optional)
```

| Container | Zone | Address | MAC | Role |
|---|---|---|---|---|
| `otlab-field-io` | L1 | 10.10.1.20 | 02:42:0a:0a:01:14 | Remote I/O module RIO-01. Also runs the process simulation and the hard-wired safety trip. Modbus server :502 |
| `otlab-plc` | L1 | 10.10.1.10 | 02:42:0a:0a:01:0a | Soft PLC PLC-01: cyclic scan of `plc/program.py`. Modbus client to the I/O, Modbus server :502 |
| `otlab-openplc` + `otlab-plc-net` | L1 | 10.10.1.10 | 02:42:0a:0a:01:0a | Optional: OpenPLC v3 instead of the soft PLC (profile `openplc`) |
| `otlab-hmi` | L2 | 10.10.2.10 | 02:42:0a:0a:02:0a | Operator HMI (web, published on :8080). Polls the PLC every second |
| `otlab-ews` | L2 | 10.10.2.20 | 02:42:0a:0a:02:14 | Engineering workstation: shell with Modbus tools, tshark, tcpdump |
| `otlab-ews-webproxy` | L2 | (shares the EWS's IP) | | Optional: relays :8083 to the OpenPLC web UI (EWS as jump host) |
| `otlab-opcua-gw` | L2 | 10.10.2.30 | 02:42:0a:0a:02:1e | OPC UA server :4840: publishes the PLC data, read-only |
| `otlab-historian` | L3 | 10.10.3.10 | 02:42:0a:0a:03:0a | Historian (web, published on :8081). OPC UA client, SQLite storage |
| `otlab-corp-ws` | L4 | 10.10.4.10 | 02:42:0a:0a:04:0a | Corporate PC: shell for testing what IT can reach |
| `otlab-firewall` | all | 10.10.{1,2,3,4}.254 | 02:42:0a:0a:0{1-4}:fe | Zone firewall / router |
| `otlab-ids` | host network | | | Suricata 7 sensor on `br-otl1` … `br-otl4` |
| `otlab-soc` | mgmt | 10.10.9.x | | SOC dashboard (published on :8082) |
| `otlab-contractor-laptop` | L2 | 10.10.2.66 | 02:42:0a:0a:02:42 | Scenario only: an unapproved laptop |
| `otlab-rogue-device` | L1 | 10.10.1.66 | 02:42:0a:0a:01:42 | Scenario only: an unknown device on the control network |
| `otlab-attacker-c2` | L2 | 10.10.2.67 | 02:42:0a:0a:02:43 | Scenario only: a simulated attacker C2 the compromised EWS beacons to (module 4.6) |

MAC addresses are fixed (`02:42:` followed by the four bytes of the IPv4
address in hex), so the asset inventory can check IP-to-MAC bindings the way
real OT monitoring tools do.

---

## 2. Zones, addresses and conduits

### 2.1 How the zones are built

Every zone is a Docker bridge network with a fixed Linux bridge name:

| Zone | Subnet | Bridge | Docker gateway (host) | Firewall leg |
|---|---|---|---|---|
| L1 control | 10.10.1.0/24 | `br-otl1` | 10.10.1.1 | 10.10.1.254 |
| L2 supervisory | 10.10.2.0/24 | `br-otl2` | 10.10.2.1 | 10.10.2.254 |
| L3 operations | 10.10.3.0/24 | `br-otl3` | 10.10.3.1 | 10.10.3.254 |
| L4 enterprise | 10.10.4.0/24 | `br-otl4` | 10.10.4.1 | 10.10.4.254 |
| mgmt | 10.10.9.0/24 | `br-otmgmt` | 10.10.9.1 | (none) |

The **firewall container** has a leg in each of the four plant zones and
routes between them (`ip_forward=1`, strict reverse-path filtering). The
entrypoint of every application container (`apps/entrypoint.sh`) adds one
route, `10.10.0.0/16 via <firewall leg of its zone>`, and then drops all its
privileges. So a packet from the HMI to the PLC goes
`hmi → br-otl2 → firewall → br-otl1 → plc` and must match a conduit.

**Level 1 has no default route.** The PLC, the remote I/O and the rogue
device scenario cannot reach anything outside the lab's networks.
**Levels 2-4 keep Docker's default route** (via the host, `.1`). The web UIs
need it to answer your browser on the home network. See
[section 10](#10-simplifications-compared-to-a-real-plant) for what this
means.

### 2.2 Conduits (firewall policy)

`firewall/policy.sh` is the whole policy. Everything between zones is denied
and logged except:

| Conduit | From | To | Service | Why |
|---|---|---|---|---|
| C1-HMI-to-PLC | HMI 10.10.2.10 | PLC 10.10.1.10 | tcp/502 Modbus | operator screens |
| C2-GW-to-PLC | OPC UA gateway 10.10.2.30 | PLC | tcp/502 Modbus | data for Level 3 |
| C3-EWS-to-PLC | EWS 10.10.2.20 | PLC | tcp/502 Modbus | engineering |
| C3b-EWS-ping-L1 | EWS | 10.10.1.0/24 | ICMP echo | troubleshooting |
| C3c-EWS-to-PLC-web | EWS | PLC | tcp/8080 | OpenPLC web UI (openplc profile) |
| C4-HIST-to-GW | historian 10.10.3.10 | OPC UA gateway | tcp/4840 OPC UA | protocol break between L3 and L1 |
| C5-ENT-to-HIST-web | 10.10.4.0/24 | historian | tcp/8081 | business users read the historian |

Rule order in the `FORWARD` chain (see `firewall/lib.sh`):

1. `ESTABLISHED,RELATED` accepted (replies), `INVALID` dropped
2. one `ACCEPT` rule per conduit, for `NEW` connections only, matching the
   ingress **and** egress interface, source, destination and port
3. per zone pair: `NFLOG` (prefix `DENY L4->L2` etc., rate-limited to 20/s)
   followed by `DROP`
4. a final `NFLOG "DENY other"` + `DROP`

The NFLOG messages are written as JSON by **ulogd2** to
`/var/log/fw/firewall.json` (a RAM disk volume shared with the SOC and the
IDS container). Commands: `./labctl.sh fw-status` (rules with hit counters),
`./labctl.sh fw-log`, `./labctl.sh fw-reload` (re-applies the policy without
restarting anything).

The firewall's own `INPUT` chain only accepts pings. Nothing can log in to
it.

### 2.3 Docker 28.2 or newer is required

Docker 28 added "direct routing" protection: a raw-table rule drops packets
that arrive at a container's address through a different bridge, when the
`br_netfilter` module is loaded (it usually is). A routed packet from L2 to
the PLC is exactly that: it reaches `br-otl1` from the firewall, after being
routed off `br-otl2`. Each zone network therefore sets
`com.docker.network.bridge.trusted_host_interfaces` to the other lab bridges.
This option exists since Docker 28.2. `setup-pi.sh` installs a current
Docker, and `./labctl.sh doctor` checks the version.

---

## 3. The process

```
          FT-101                                    LSHH-101 (95 %)  ─┐ hard-wired
 supply ──►( P-101 )──► ┌──────────────┐                              │ safety trip
           900 L/min    │    T-101     │  LT-101 level 0-100 %        │ (pump OFF)
                        │   2000 L     │                               │
                        │              │  LSLL-101 (5 %)              ─┘
                        └──────┬───────┘
                               │
                           ( XV-102 ) ── FT-102 ──► town network (demand 210-550 L/min,
                                                     a compressed "day" every 10 minutes)
```

| Tag | Equipment | Notes |
|---|---|---|
| T-101 | storage tank | 2000 L |
| P-101 | supply pump | 900 L/min nominal, ramps up/down. Run feedback from the motor contactor |
| XV-102 | outlet valve | open/close with limit switch; stroke a few seconds |
| LT-101 | level transmitter | 0.00-100.00 % |
| FT-101 / FT-102 | flow transmitters | inflow / outflow in L/min |
| LSHH-101 | high-high level switch | trips at 95 %, resets at 93 % |
| LSLL-101 | low-low level switch | trips at 5 %, resets at 7 % |

All of this is simulated in `apps/otlab/field_io.py`, inside the remote I/O
module. The town's demand follows a sine wave over a compressed 10-minute
"day" plus noise. `SIM_SPEED` in `.env` makes it faster.

### 3.1 Control narrative (`plc/program.py`, `openplc/t101_level_ctrl.st`)

- **After a PLC restart the plant is STOPPED** until an operator starts it (safe state; `PLC_AUTOSTART=1` changes that).
- **AUTO:** P-101 starts at or below setpoint *PumpStart* (30 %) and stops at or above *PumpStop* (80 %). XV-102 opens above *ValveMin* + 2 % and closes at *ValveMin* (15 %).
- **MANUAL:** the operator drives the pump and the valve from the HMI. The interlocks still apply.
- **Interlocks:** the pump never runs on LSHH, a safety trip, an I/O fault or an LT-101 fault. The valve never opens on LSLL (the tank must not run dry).
- **Setpoint validation:** every setpoint written over the network is range-checked (table in section 4.3) and *PumpStop* must be at least *PumpStart* + 10 %. An invalid write is reverted and raises the `SP_REJECTED` alarm.
- **Plausibility:** a level change faster than 10 %/s is physically impossible (the pump manages less than 1 %/s). It raises `LT_FAULT` for 10 s and stops the pump.
- **Feedback supervision:** pump commanded but no run feedback for 5 s gives `PUMP_FAIL`. Valve command and limit switch disagreeing for 6 s gives `VALVE_FAIL`.
- **Diagnostics:** heartbeat, scan time, uptime, pump starts and run time, and the CRC32 of the program file (holding registers 8/9).

### 3.2 Layers of protection

| Layer | Where | What it does |
|---|---|---|
| Basic process control | PLC | keeps the level between the setpoints |
| Alarms | PLC → HMI | LEVEL_HI (90 %) / LEVEL_LO (10 %) and equipment alarms; the operator must react |
| Safety trip (SIS) | remote I/O module, **hard-wired** | LSHH-101 at 95 % forces the pump OFF, whatever the PLC commands. It is reset **only in the field** (`./labctl.sh sis-reset`), and only when the level is below 90 %. There is no network command that resets or overrides it |
| I/O watchdog | remote I/O module | if the PLC stops updating the outputs for 5 s, the module forces the pump OFF (fail-safe) and reports `WATCHDOG` |

The safety function is deliberately **independent of the network**: that is
the lesson. Network attacks on a plant become dangerous when the safety
layer depends on the same network and the same controllers.

### 3.3 Alarm word and plant states

`AlarmWord` (PLC holding register 5), one bit per alarm:

| Bit | Name | Meaning |
|---|---|---|
| 0 | LEVEL_HI | T-101 level ≥ AlarmHigh |
| 1 | LEVEL_LO | T-101 level ≤ AlarmLow |
| 2 | PUMP_FAIL | P-101 commanded but not running |
| 3 | VALVE_FAIL | XV-102 did not reach its position |
| 4 | COMM_FAULT | PLC lost communication with the remote I/O |
| 5 | SIS_TRIP | safety trip, field reset required |
| 6 | LSHH | high-high switch |
| 7 | LSLL | low-low switch |
| 8 | SP_REJECTED | an invalid setpoint write was rejected |
| 9 | LT_FAULT | LT-101 reading implausible |
| 10 | PLC_RESTART | PLC restarted (program loaded), until acknowledged |

`PlantState` (holding register 7): 0 STOPPED, 1 RUNNING (AUTO), 2 RUNNING
(MANUAL), 3 TRIPPED, 4 I/O FAULT, 5 PLC FAULT.

---

## 4. Register maps

Both Modbus devices use unit ID 1. Addresses are 0-based, as on the wire.

### 4.1 Remote I/O module RIO-01 (field-io, 10.10.1.20)

| Table | Address | Tag | Notes |
|---|---|---|---|
| Discrete input | 0 | LSHH-101 | high-high level switch |
| Discrete input | 1 | LSLL-101 | low-low level switch |
| Discrete input | 2 | P-101 running | contactor feedback |
| Discrete input | 3 | XV-102 open | limit switch |
| Discrete input | 4 | SIS trip active | hard-wired safety relay |
| Discrete input | 5 | watchdog tripped | outputs forced safe |
| Coil | 0 | P-101 run command | written by the PLC |
| Coil | 1 | XV-102 open command | written by the PLC |
| Input register | 0 | LT-101 level | 0..10000 = 0.00..100.00 % |
| Input register | 1 | FT-101 inflow | L/min × 10 |
| Input register | 2 | FT-102 outflow | L/min × 10 |
| Input register | 3 | heartbeat | +1 per second. A value that stops changing means stale I/O |

`FIO_WRITE_ALLOWLIST` limits which IP addresses may write the coils.

### 4.2 PLC-01 (10.10.1.10)

The map is laid out by purpose, which makes write allowlisting and monitoring
easy (a "secure PLC coding" practice):

| Table | Address | Tags | Written by |
|---|---|---|---|
| Coils | 0-4 | PlantRun, AutoMode, ManualPump, ManualValve, AlarmAck (momentary) | HMI (operator commands) |
| Coils | 8-15 | PumpRunning, ValveOpen, LSHH, LSLL, SisTrip, AlarmActive, AlarmUnacked, IoCommFault | the PLC program only (status) |
| Holding registers | 0-2 | Level (% × 100), Inflow, Outflow (L/min × 10) | the PLC program only |
| Holding registers | 3-4 | PumpStarts, PumpRuntime (min) | the PLC program only |
| Holding registers | 5-7 | AlarmWord, Heartbeat (+1 per scan), PlantState | the PLC program only |
| Holding registers | 8-9 | program CRC32 (high, low word). OpenPLC: version `0x0100 0x0001` | the PLC program only |
| Holding registers | 10-11 | ScanTime (ms × 10), Uptime (min) | the PLC program only |
| Holding registers | 1024-1028 | setpoints (% × 100) | HMI (operator), EWS (engineering) |

In OpenPLC terms: coils are `%QX0.0`-`%QX1.7`, holding registers 0-11 are
`%QW0`-`%QW11` and 1024-1028 are `%MW0`-`%MW4`.

The PLC answers **FC 43/14 Read Device Identification** with vendor
"OT-Lab Automation", product code "SPLC-100", revision 3.2.1, and the name
and version of the running program: asset-inventory data.

### 4.3 Setpoints

| Register | Name | Default | Valid range |
|---|---|---|---|
| 1024 | PumpStart | 30 % | 10-70 % |
| 1025 | PumpStop | 80 % | 20-90 %, and ≥ PumpStart + 10 % |
| 1026 | AlarmHigh | 90 % | 50-94 % |
| 1027 | AlarmLow | 10 % | 2-40 % |
| 1028 | ValveMin | 15 % | 5-50 % |

---

## 5. Data flows

This is the "normal" the SOC dashboard learns as its baseline.

| Client | Server | Protocol | Rate | Content |
|---|---|---|---|---|
| PLC 10.10.1.10 | remote I/O 10.10.1.20:502 | Modbus/TCP | every 0.5 s | FC2 DI 0-7, FC4 IR 0-2, FC15 coils 0-1 |
| HMI 10.10.2.10 | PLC :502 | Modbus/TCP | every 1 s | FC1 coils 0-15, FC3 HR 0-11, FC3 HR 1024-1028; writes with FC5 (commands) and FC6 (setpoints) on operator actions |
| OPC UA gateway 10.10.2.30 | PLC :502 | Modbus/TCP | every 2 s | same three reads, never writes |
| historian 10.10.3.10 | OPC UA gateway :4840 | OPC UA binary | every 2 s | reads all variables |
| EWS 10.10.2.20 | PLC :502 | Modbus/TCP | on demand | engineering (`plc-tags`, `mbpoll`) |
| your browser | HMI :8080, historian :8081, SOC :8082 | HTTP | | through Docker's published ports |

Every operator action on the HMI is logged with the user name and IP address,
and so is every login (audit trail: `./labctl.sh logs hmi`). Every write the
PLC accepts or rejects is logged with the source IP (`./labctl.sh logs plc`).

---

## 6. Applications

All plant applications are Python 3 (`apps/otlab/`) and share one small
Modbus/TCP implementation (`modbus.py`), easy to read with a protocol
capture next to it.

### HMI (`hmi/`)
Flask + waitress. Roles from `HMI_USERS`: **operator** (may command and change
setpoints) and **viewer** (read-only). Login is over plain HTTP (IDS rule
9000040 flags it). After 5 failed logins in 5 minutes an IP address has to
wait (HTTP 429). Sessions are signed with `HMI_SECRET_KEY`, or with a random
key per start when it is empty. API: `/api/state`, `/api/trend`,
`/api/command`, `/api/setpoint` (the last two for operators only).

### OPC UA gateway (`opcua_gw.py`)
asyncua server on `opc.tcp://10.10.2.30:4840/otlab/`, namespace
`urn:otlab:water-plant`. Address space: `Objects/WaterPlant/<group>/<tag>`
with the groups Commands, P101, XV102, T101, Plant, PLC and Setpoints, plus
`ProgramCrc`, `PlantStateText` and `PlcCommOk`. **No variable is writable**:
the gateway is a one-way data diode in software.

- `OPCUA_SECURITY=none` (default): SecurityPolicy None, anonymous. Everything
  is visible in a capture and IDS rule 9000031 flags the session.
- `OPCUA_SECURITY=encrypt`: Basic256Sha256 Sign & Encrypt only, user name and
  password required (`OPCUA_USERS`). The certificates are generated on first
  start and kept in the `opcua-pki` volume.

### Historian (`historian/`)
Reads every 2 s from the OPC UA gateway and stores samples in SQLite
(`historian-data` volume, 3 days retention). It derives **events** from the
data: plant start/stop, AUTO/MANUAL, pump and valve state, setpoint changes,
alarms, communication loss, **PLC restart** (uptime counter reset) and **PLC
program change** (CRC changed). Trends, an event list and a CSV export
(`/export.csv?hours=N`). It does not need a login: business users in Level 4
may read it (conduit C5).

### SOC dashboard (`soc/`)
See [7.3](#73-soc-dashboard).

### Workstations (`apps/workstation/`)
The EWS and the corporate PC have root shells with `tcpdump`, `tshark`,
`mbpoll`, `curl`, `jq`, `pymodbus` and:
- `plc-tags [--watch] [--raw] [--fio]`: read the PLC or the I/O module by tag name
- `lab-change-scenario [--reveal]`: the change-detection exercise

---

## 7. Monitoring

### 7.1 Sensor placement

The IDS container runs in the host's network namespace and captures (AF_PACKET)
on `br-otl1`, `br-otl2`, `br-otl3` and `br-otl4`, like SPAN ports on four zone
switches. Consequences:

- Traffic **inside** a zone (PLC ↔ I/O, a rogue device in L1) is visible. The
  firewall never sees it. This is why OT networks monitor the Level 1 switch.
- A packet that is **routed** between zones appears twice: once on the
  source zone's bridge and once on the destination's. Suricata keeps
  per-interface flow tracking (`livedev.use-for-tracking`). The SOC removes
  duplicate alerts by community ID, transaction and direction.
- A packet that the firewall **drops** appears only on the source zone's
  bridge. The IDS still alerts on it (for example 9000020, "L4 tried to reach
  L2"), and the firewall log shows the drop. Combining both answers "was it
  blocked?".

Suricata 7.0 settings that matter (`ids/suricata.yaml`):

| Setting | Why |
|---|---|
| Modbus app-layer parser on port 502 | `modbus:` rule keywords and Modbus transaction logs |
| `stream.midstream: true` | after a sensor restart, the long-lived Modbus sessions are picked up again instead of ignored |
| `anomaly` output off, sid 2250008 suppressed (`ids/rules/threshold.config`) | the Modbus parser in Suricata 7.0.x reports every read response as a "data mismatch": a known false positive, documented in the file |
| `community-id: true` | the same flow can be matched across interfaces and other tools |
| `stats` every 60 s | packets, kernel drops, rules loaded, alerts, for the SOC "Sensor" tab |
| EVE JSON on a RAM disk | `/var/log/suricata/eve.json`, truncated at `EVE_MAX_MB` (150 MB) |

### 7.2 Rule set (`ids/rules/ot-lab.rules`)

The rules encode the plant's known-good communication (an allowlist). In OT
this works far better than in IT, because the traffic hardly ever changes.

| SID | Priority | Detects | ATT&CK for ICS |
|---|---|---|---|
| 9000001 | 1 | Modbus connection to the PLC from a host that is not HMI/EWS/gateway | T0886 |
| 9000002 | 1 | Modbus write to the PLC from a host not allowed to write | T0855 |
| 9000003 | 3 | Engineering write from the EWS (check for an approved change) | T0836 |
| 9000004 | 2 | write to PLC-owned status coils 8-15 | T0855 |
| 9000005 | 2 | write to PLC process-value registers 0-1023 | T0836 |
| 9000006 | 3 | PLC answered with a Modbus exception | |
| 9000007 | 2 | connection to the PLC on a non-Modbus port (except from the EWS) | T0846 |
| 9000008 | 2 | PLC opened a connection to anything but the I/O module | |
| 9000009 | 2 | high Modbus request rate to the PLC | T0814 |
| 9000010 | 1 | connection to the I/O module from a host other than the PLC | T0886 |
| 9000011 | 1 | write to the I/O module from a host other than the PLC | T0855 |
| 9000012 | 3 | Modbus Read Device Identification (FC 43) | T0888 |
| 9000013 | 2 | Modbus Diagnostics (FC 8) | T0888 |
| 9000014 | 2 | Modbus function code outside the public range | |
| 9000015 | 2 | EWS connection to the PLC on an unexpected port | T0846 |
| 9000016 | 3 | engineering web session EWS → PLC (OpenPLC profile) | |
| 9000020 | 1 | Level 4 host tried to reach L1/L2 | T0886 |
| 9000021 | 1 | Level 3 host tried to reach L1 | T0886 |
| 9000022 | 3 | repeated pings into the control zone | T0846 |
| 9000030 | 2 | OPC UA connection from a client other than the historian | T0886 |
| 9000031 | 3 | OPC UA secure channel with SecurityPolicy None | |
| 9000040 | 3 | HMI login over clear-text HTTP | |
| 9000041 | 2 | repeated failed HMI logins | T0812 |
| 9000090/91 | 4 | `[inventory]` telemetry, not shown as alerts (see below) | |

Most rules have a `threshold: type limit` so that one misbehaving host gives
one alert per minute, not thousands.

Mind the numbering: Suricata 7's `modbus: … address` keyword compares
1-based register *numbers* (the address on the wire + 1, as computed by its
Modbus parser). The status-coil rule therefore says `address >8` for coils 8-15
on the wire. Wireshark, the SOC and this document use wire addresses. Your own rules go into
`ids/rules/local.rules` (SIDs from 9100000), and `./labctl.sh ids-reload`
loads them without stopping the sensor.

**Why the inventory rules?** Suricata writes a `flow` record only when a flow
ends, and it has no OPC UA parser. A permanent OPC UA session would therefore
stay invisible for hours. Rules 9000090/9000091 fire at most once per two
minutes per host pair on any established TCP session or UDP conversation. The
SOC uses them only to keep its communication matrix current.

### 7.3 SOC dashboard

`apps/otlab/soc/app.py` tails `eve.json` and `firewall.json` (it follows
truncation and rotation) and keeps its state in memory. Only the baseline is
stored on disk (`soc-data` volume).

![SOC baseline tab](img/soc-baseline.png)

| Tab | What it shows |
|---|---|
| Alerts | grouped by rule + client + server + port, with severity, count, first/last seen, MITRE technique, the raw EVE record, "reviewed" marking and a timeline |
| Assets | every IP/MAC seen per zone, compared with `config/assets.json`. Unknown devices and MAC changes stand out |
| Communications | who talks to whom on which service, whether the server answered, packets, bytes, baseline status |
| Modbus | per client → server: function codes, address ranges, writes with decoded values, exceptions |
| Firewall | drops per zone pair and the latest denied packets |
| Baseline | learn / clear the baseline, deviations (new device, new MAC, new communication, new Modbus function) with "accept", and expected communications that went silent (300 s) |
| Sensor | packets (total and per minute), sensor drops, rules loaded/failed, last rule reload, alerts raised and suppressed, flow memory |

Details worth knowing:

- **Access traffic.** Your own browser reaches the web UIs through Docker's
  published ports. It shows up from your LAN address, or from the Docker
  gateway `10.10.x.1` when you browse on the Pi itself. The SOC labels these
  hosts *access* and keeps them out of the inventory and the baseline.
- **Direction.** For flows the sensor picked up mid-stream (after a restart)
  the client/server direction is guessed from the ports (ephemeral port =
  client).
- **API.** `GET /api/state`, `GET /api/alert/<id>` and the POST endpoints
  `/api/alerts/ack` and `/api/baseline/{learn,clear,accept}`. The POSTs need
  the header `X-Requested-With: otlab-soc` (a simple CSRF guard). The SOC has
  **no login**: keep it on your own network (see `LAB_BIND`).

---

## 8. Running on a Raspberry Pi

| Decision | Why |
|---|---|
| IDS and firewall logs on tmpfs volumes (192 MB + 32 MB, RAM) | SD cards wear out quickly under continuous log writes |
| `eve.json` truncated at 150 MB, container logs limited to 2 × 5 MB | bounded RAM and disk use |
| historian: SQLite with `synchronous=NORMAL`, a sample every 2 s, 3 days retention | a few MB per day |
| one shared Python image for all plant services, Ubuntu 24.04 base | builds once, runs on arm64 and x86_64 |
| memory | measured in the lab: about 230 MB for all containers (Suricata ~30 MB, OPC UA gateway ~75 MB, historian ~55 MB). With full log volumes, count up to 220 MB more |

Container hardening (look in `docker-compose.yml` and `apps/entrypoint.sh`):
the plant containers run with a **read-only root filesystem**. The
entrypoint gets `CAP_NET_ADMIN` only to add the zone route, then switches to
the unprivileged user `otlab` with **no capabilities** and
`no_new_privs`. The SOC gets no extra capabilities at all.

---

## 9. Deliberate weaknesses

The default configuration is insecure **on purpose**, the way many plants
really are. Each item is a hardening exercise in [EXERCISES.md](EXERCISES.md).

| Weakness | Where | Fix |
|---|---|---|
| Modbus has no authentication: any host that can reach the PLC can write | PLC, I/O module | `PLC_WRITE_ALLOWLIST`, `FIO_WRITE_ALLOWLIST`, firewall conduits |
| PLC accepts writes to its own status and process values | PLC | `PLC_PROTECT_STATUS=1` |
| Default passwords | HMI, OpenPLC | `HMI_USERS`, OpenPLC user settings |
| HMI login over HTTP | HMI | a TLS reverse proxy (discussion), `LAB_BIND` + SSH tunnel |
| OPC UA without security | gateway, historian | `OPCUA_SECURITY=encrypt` |
| EWS may reach the PLC at any time | firewall | time-box conduit C3 |
| Whole enterprise subnet may reach the historian | firewall | narrow C5 to named hosts |
| SOC has no login | SOC | `LAB_BIND=127.0.0.1` + SSH tunnel |
| OpenPLC also runs services the plant does not use | OpenPLC | disable them in its settings |

---

## 10. Simplifications compared to a real plant

Know where the model ends:

- **One host.** All zones are bridges on one Pi. The isolation between them
  is Linux networking inside one kernel, not separate hardware.
- **Published ports bypass the zone firewall.** The HMI (L2), the historian
  (L3) and the SOC are reachable from your home network through Docker. In a
  real plant the HMI is only reachable inside its zone or through a jump
  host. The OpenPLC web UI is the exception that does it right (through the
  EWS). `LAB_BIND=127.0.0.1` limits all of them to the Pi itself.
- **Levels 2-4 have Docker's default route**, so those containers could reach
  the internet through the host's NAT. Level 1 cannot.
- **The Pi itself is in every zone.** Docker gives the host an address in
  each zone network (`10.10.x.1`), so every container, Level 1 included, can
  reach services the Pi listens on, such as SSH. Keep the Pi's own accounts
  strong.
- **No real fieldbus or I/O.** The remote I/O module speaks Modbus/TCP and
  simulates the instruments in software.
- **The SIS is a function inside the I/O simulator**, not a separate safety
  controller. It is still independent of the network in the way that matters
  for the exercises: no Modbus command can reset or override it.
- **The DMZ is not modelled.** Many plants put the historian replica and the
  remote-access jump host in a Level 3.5 DMZ between IT and OT.
