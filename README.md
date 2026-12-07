# OT-Lab: an OT/ICS security lab on a Raspberry Pi

A complete, simulated industrial plant in Docker, built to learn **defending**
operational technology at home: a small water-treatment process with a PLC, a
remote I/O module with a hard-wired safety trip, an operator HMI, an OPC UA
gateway and a historian. The components sit in **Purdue-model zones** behind a
**zone firewall**, with a **Suricata IDS** on every zone and a **SOC dashboard**
for asset inventory, baselining and alert triage.

It runs on a **Raspberry Pi 4 (2 GB or more, 4 GB recommended)** or any 64-bit
Linux machine with Docker.

![HMI](docs/img/hmi.png)

| Historian (Level 3) | SOC dashboard |
|---|---|
| ![Historian](docs/img/historian.png) | ![SOC alerts](docs/img/soc-alerts.png) |

## What you can learn with it

- How a control system is put together: field I/O, PLC scan cycle, HMI, OPC UA, historian
- Modbus/TCP and OPC UA on the wire (captures, Wireshark, tshark)
- Purdue zones and IEC 62443 conduits: read, test and tighten a zone firewall
- Passive asset inventory and baselining: "what is normal on this network?"
- Detection engineering for OT with Suricata, including tuning false positives
- Investigating realistic scenarios: an unapproved laptop, an unknown device in
  the control network, an undocumented engineering change, and a full
  initial-access chain (ClickFix-style compromise of a workstation that then
  pivots to the PLC)
- Hardening a deliberately weak plant, and checking that it still runs afterwards
- Layers of protection: alarms, interlocks, a watchdog and a safety trip that
  no network command can override

The learning path is in **[docs/EXERCISES.md](docs/EXERCISES.md)**, and how
everything works is in **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

## What is inside

```
 L4 enterprise   10.10.4.0/24   corporate PC
 L3 operations   10.10.3.0/24   historian                         ─┐
 L2 supervisory  10.10.2.0/24   HMI, engineering workstation,      ├─ zone firewall: default deny,
                                OPC UA gateway                     │  conduits, every drop logged
 L1 control      10.10.1.0/24   PLC, remote I/O + process + SIS   ─┘
 mgmt            10.10.9.0/24   SOC dashboard        Suricata IDS sniffs the L1-L4 bridges
```

| Component | What it is |
|---|---|
| Process | tank T-101, pump P-101, valve XV-102, level/flow transmitters, high-high and low-low switches, simulated in real time |
| Remote I/O | Modbus/TCP I/O module with a hard-wired safety trip and an output watchdog |
| PLC | soft PLC running `plc/program.py` (100 ms scan), or optionally **OpenPLC v3** running the same logic in Structured Text |
| HMI | web operator screen with operator/viewer roles and an operator journal |
| OPC UA gateway | read-only OPC UA server for Level 3 (security off by default, `encrypt` as an exercise) |
| Historian | trends, event journal (including program-change and restart detection), CSV export |
| Zone firewall | iptables router between the zones, policy in one readable file (`firewall/policy.sh`) |
| IDS | Suricata 7 with the Modbus parser and 23 OT-specific detection rules, mapped to MITRE ATT&CK for ICS |
| SOC dashboard | alerts, asset inventory, communication matrix, Modbus function matrix, firewall drops, baseline and deviations |
| Workstations | engineering workstation (Level 2) and corporate PC (Level 4) shells with tcpdump, tshark, mbpoll |

## Install on a Raspberry Pi

**You need:** a Raspberry Pi 4 with **Raspberry Pi OS (64-bit)** (Lite is
enough; flash it with Raspberry Pi Imager and enable SSH), a 32 GB SD card (or
an SSD), and a network connection. The images need about 2.5 GB of disk.

1. Log in to the Pi (`ssh <user>@<pi>`) and install git:
   ```bash
   sudo apt-get update && sudo apt-get install -y git
   ```
2. Get the lab. This repository is private, so git asks for your GitHub user
   name and, as the password, a
   [personal access token](https://github.com/settings/personal-access-tokens)
   (fine-grained, read-only access to *Contents* of this repository is enough):
   ```bash
   git clone https://github.com/pietjuu/OT-lab.git ot-lab
   ```
3. Prepare the Pi. This installs Docker, adds you to the `docker` group and
   loads the kernel module for the firewall log:
   ```bash
   cd ot-lab && ./setup-pi.sh
   ```
4. Log out and back in (so the `docker` group applies), then start the lab.
   The first start builds the images: 10-20 minutes on a Pi 4.
   ```bash
   cd ot-lab && ./labctl.sh up
   ```
5. Open the HMI, log in as `operator` / `operator`, press **START** and
   **AUTO**, then **ACKNOWLEDGE ALARMS**. The plant always comes up in the safe,
   stopped state, with a PLC_RESTART alarm that tells you the PLC has started.

Then begin with [module 0 of the exercises](docs/EXERCISES.md).

## Web interfaces and accounts

| What | Address | Login |
|---|---|---|
| HMI (operator screen) | `http://<pi>:8080` | `operator` / `operator`, `viewer` / `viewer` |
| Historian | `http://<pi>:8081` | none (read-only) |
| SOC dashboard | `http://<pi>:8082` | none |
| OpenPLC web UI (`openplc` profile only, through the EWS) | `http://<pi>:8083` | `openplc` / `openplc` |
| Engineering workstation | `./labctl.sh shell ews` | root shell |
| Corporate PC | `./labctl.sh shell corp` | root shell |

These defaults are weak on purpose: changing them is part of the exercises.

## Everyday use: `./labctl.sh`

| Command | What it does |
|---|---|
| `up` / `down` / `status` | start (builds the first time) / stop (data is kept) / containers, memory, URLs |
| `logs [service]` | follow the logs (e.g. `plc`, `hmi`, `firewall`, `ids`) |
| `restart <service>` | restart one service, e.g. after editing `plc/program.py` |
| `shell ews` / `shell corp` | a shell on the engineering workstation / corporate PC |
| `tags` | live PLC tag view |
| `sis-reset` | reset the safety trip "in the field" (refused while the level is above 90 %) |
| `alerts [-f]` | IDS alerts on the console |
| `ids-test` / `ids-reload` | check / load your rules in `ids/rules/local.rules` |
| `fw-status` / `fw-log [-f]` / `fw-reload` | firewall counters / drop log / apply `firewall/policy.sh` |
| `capture <l1\|l2\|l3\|l4\|mgmt> [s]` | record a zone to `captures/*.pcap` for Wireshark |
| `scenario contractor\|rogue\|change\|reveal\|foothold\|stop` | the investigation scenarios (`foothold` = ClickFix initial access + pivot) |
| `doctor` | check the Pi and the lab for common problems |
| `build` / `update` | rebuild after code changes / `git pull` + rebuild + restart |
| `reset` | stop and delete all lab data (historian, baseline, certificates) |

## Settings (`.env`)

The first `./labctl.sh up` copies `.env.example` to `.env`. Edit `.env`, then
run `./labctl.sh up` again to apply your changes. `.env` is not tracked by
git, so passwords you put there stay on the Pi.

| Setting | Default | Meaning |
|---|---|---|
| `COMPOSE_PROFILES` | `softplc,monitoring` | `softplc` or `openplc`; `monitoring` = IDS + SOC |
| `LAB_BIND` | `0.0.0.0` | `127.0.0.1` = web UIs only reachable through an SSH tunnel |
| `SIM_SPEED` | `1.0` | process speed (2.0 = twice as fast) |
| `PLC_AUTOSTART` | `0` | 1 = the plant restarts by itself after a PLC restart |
| `PLC_WRITE_ALLOWLIST` | empty | IP addresses allowed to write to the PLC (empty = anyone) |
| `PLC_PROTECT_STATUS` | `0` | 1 = the PLC rejects writes to its own status and process values |
| `FIO_WRITE_ALLOWLIST` | empty | IP addresses allowed to drive the I/O module's outputs |
| `HMI_USERS` | `operator:operator:operator,viewer:viewer:viewer` | HMI accounts `user:password:role` |
| `HMI_SECRET_KEY` | empty | fixed session key, so logins survive restarts |
| `OPCUA_SECURITY` | `none` | `encrypt` = Basic256Sha256 Sign & Encrypt with a password |
| `OPCUA_USERS` / `OPCUA_HISTORIAN_LOGIN` | `historian:historian` | OPC UA accounts on the gateway / the historian's login |

**Profiles.** `softplc` (default) runs the built-in soft PLC. `openplc` runs
OpenPLC v3 instead (see [openplc/README.md](openplc/README.md); the first
build takes 20-30 minutes and about 1.5 GB). Remove `monitoring` on a Pi with
1-2 GB of RAM. The `scenarios` profile is started for you by
`./labctl.sh scenario …`.

## Resource use

Measured on a 64-bit test machine with all default services running: about
**230 MB of RAM** for the containers; expect about the same on a Pi. The IDS and firewall logs live on RAM disks (up to 224 MB) to
spare the SD card. The historian keeps 3 days of history in a few MB per day.

## Troubleshooting

Start with `./labctl.sh doctor`.

| Problem | Fix |
|---|---|
| `permission denied … docker.sock` | log out and back in after `setup-pi.sh` (group `docker`) |
| HMI shows *PLC COMM LOST*, doctor says the HMI cannot reach the PLC | Docker must be 28.2 or newer (doctor checks it). Then `./labctl.sh logs firewall` |
| The firewall drop log stays empty | `sudo modprobe nfnetlink_log` (setup-pi.sh loads it at every boot) |
| The build stops with a network error | run `./labctl.sh up` again: it continues where it stopped |
| Port 8080-8083 already used on the Pi | stop the other service, or change the left-hand port numbers in `docker-compose.yml` |
| Wrong times in the logs | the Pi's clock: `timedatectl` |
| Start completely fresh | `./labctl.sh reset`, then `./labctl.sh up` |

## Safety and scope

- **Defensive learning only.** The lab teaches monitoring, detection,
  investigation and hardening. Everything is simulated; there is no real
  process.
- **Keep it at home.** The default configuration is insecure on purpose. Run it
  on your own network, never forward its ports (8080-8083) to the internet,
  and consider `LAB_BIND=127.0.0.1` with an SSH tunnel.
- **Never point the lab's tools at real industrial equipment.** Even read-only
  Modbus requests can upset real devices.

## Repository layout

```
apps/otlab/          plant applications (Python): field_io, plc, hmi, opcua_gw, historian, soc, scenarios
apps/workstation/    tools on the EWS / corporate PC (plc-tags, lab-change-scenario)
plc/program.py       the PLC program (edit it, then ./labctl.sh restart plc)
openplc/             the same program in IEC 61131-3 Structured Text + OpenPLC guide
firewall/policy.sh   the zone firewall policy (conduits)
ids/rules/           Suricata rules: ot-lab.rules, local.rules (yours), threshold.config
ids/suricata.yaml    sensor configuration
config/assets.json   the as-designed asset register used by the SOC
docs/                ARCHITECTURE.md, EXERCISES.md, screenshots
labctl.sh            lab control
setup-pi.sh          Raspberry Pi preparation
```

## Third-party software

The images are built on your Pi from official sources: Ubuntu 24.04 packages
(Suricata, iptables, ulogd2, tcpdump, tshark, mbpoll, socat), Python packages
from PyPI (Flask, waitress, asyncua, pymodbus) and, for the optional profile,
OpenPLC v3 from its GitHub repository at a pinned commit. Each keeps its own
license.
