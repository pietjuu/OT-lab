# Optional: run the plant on OpenPLC instead of the soft PLC

[OpenPLC v3](https://autonomylogic.com/) is an open-source PLC runtime that
runs IEC 61131-3 programs. Using it in the lab gives you a "real" PLC
experience: a web-based engineering interface, compiled Structured Text,
default credentials and extra industrial protocol servers to harden.

`t101_level_ctrl.st` is a Structured Text version of the soft PLC's program
(`plc/program.py`). It uses the **same Modbus register map**, so the HMI, the
OPC UA gateway, the historian, the IDS rules and the SOC work unchanged.

> Tested in this lab: the program compiles in OpenPLC, reads the remote I/O,
> runs AUTO control and rejects out-of-range setpoints (SP_REJECTED alarm).

## 1. Switch the profile

In `.env`:

```
COMPOSE_PROFILES=openplc,monitoring
```

Then:

```bash
./labctl.sh down
./labctl.sh up      # the first time this BUILDS OpenPLC from source: 20-30 min on a Pi 4, ~1.5 GB
```

The OpenPLC container shares the network of the `plc-net` container, so it
gets the PLC's address 10.10.1.10 and the zone route through the firewall.

Its web interface (port 8080 on the PLC) is **not** published directly: a
Level 1 device must not be reachable from your home network. Instead the
engineering workstation acts as a **jump host**: port 8083 on the Pi is
relayed by the EWS (10.10.2.20, container `otlab-ews-webproxy`) through
firewall conduit `C3c-EWS-to-PLC-web`. Open **http://&lt;pi&gt;:8083**.

    your browser ──► Pi :8083 ──► EWS 10.10.2.20 (L2) ──► firewall C3c ──► PLC 10.10.1.10:8080 (L1)

Every web session is therefore visible to the firewall (conduit hit counter in
`./labctl.sh fw-status`) and to the IDS (alert 9000016 "Engineering web
session to the PLC from EWS", at most once per 10 minutes).

## 2. Log in and change the default password

Open http://&lt;pi&gt;:8083, log in with **openplc / openplc** - then go to
**Users** and change it. (Default credentials on an engineering interface are
one of the most common findings in real OT assessments: ATT&CK for ICS T0812.)

## 3. Add the remote I/O module as a slave device

**Slave Devices → Add new device**

| Field | Value |
|---|---|
| Device name | RIO-01 |
| Device type | Generic Modbus TCP Device |
| Slave ID | 1 |
| IP address | 10.10.1.20 |
| IP port | 502 |
| Discrete Inputs (%IX100.0) | start 0, size 6 |
| Coils (%QX100.0) | start 0, size 2 |
| Input Registers (%IW100) | start 0, size 4 |
| Holding Registers - Read | start 0, size 0 |
| Holding Registers - Write | start 0, size 0 |

OpenPLC maps slave devices from address 100: the tank level arrives in
`%IW100`, the heartbeat of the I/O module in `%IW103`, and the pump command
goes out through `%QX100.0`.

## 4. Upload, compile and start the program

1. Download `openplc/t101_level_ctrl.st` to the computer you browse from
   (on GitHub: open the file → *Download raw file*).
2. **Programs → Upload Program** → choose the file → **Upload program**.
   OpenPLC compiles it (about a minute on a Pi).
3. **Dashboard → Start PLC**.
4. Open the HMI (http://&lt;pi&gt;:8080): it shows the plant again. Start it from
   the HMI as usual.

Optional: **Settings → Start OpenPLC in RUN mode** so the PLC program runs
again after a reboot. (The plant itself always comes up STOPPED - safe state.)

## 5. Differences with the soft PLC (worth discussing)

* **No program CRC.** OpenPLC does not publish a checksum of the running
  program; the ST program publishes a version number in HR 8/9 instead
  (`0100 0001`). A changed program is only visible if whoever changes it
  also bumps the version - a much weaker integrity signal. How would you detect
  an unauthorised program download (ATT&CK for ICS T0843) here?
* **I/O supervision by heartbeat.** The program watches input register 3 of
  the I/O module (`%IW103`), which counts up every second. When it stops
  changing for 3 s the PLC raises COMM_FAULT and stops the pump.
* **More services.** Depending on its settings OpenPLC also listens for
  DNP3 (20000), EtherNet/IP (44818) and S7comm (102) besides Modbus (502).
  The firewall does not allow them from other zones, but a device inside
  Level 1 can reach them. Check **Settings** and disable what the plant does
  not use, then verify with the SOC dashboard and `./labctl.sh capture l1`.
* **A web interface on the controller.** The firewall policy has a conduit
  `C3c-EWS-to-PLC-web` that lets only the engineering workstation reach it,
  and you reach it through the EWS. Note what this still allows: anyone who
  can open port 8083 on the Pi can reach the PLC's engineering interface. In
  a plant the jump host would require its own login (ideally with MFA) and
  record the session. Discuss: what would you add here?

## Going back to the soft PLC

Set `COMPOSE_PROFILES=softplc,monitoring` in `.env`, then
`./labctl.sh down && ./labctl.sh up`. OpenPLC's programs and settings stay in
the `openplc-data` volume for next time.
