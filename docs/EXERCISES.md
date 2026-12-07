# OT-Lab exercises: a blue-team learning path

These modules take you from "what is this plant?" to monitoring, detection
engineering, incident investigation and hardening. Work through them in
order; each one builds on the previous one. Answers and hints are folded away
under **Check your answers**.

Keep a logbook while you work (a text file is enough): time, what you did,
what you saw, what you concluded. That habit is half of OT security work.

> **Scope.** Everything here is defensive: you observe, detect, investigate
> and harden. The scenarios create *unapproved but harmless* activity for you
> to find. Use the lab's tools only on the lab.

**Before every session:** `./labctl.sh up`, open the HMI
(`http://<pi>:8080`), log in as `operator` / `operator`, press **START**
and **AUTO**, then **ACKNOWLEDGE ALARMS**. The plant is always stopped after a
PLC restart (safe state), and the PLC_RESTART alarm tells you it restarted.

| Module | Topic | Time |
|---|---|---|
| [0](#module-0--meet-the-plant) | Meet the plant | 30 min |
| [1](#module-1--asset-inventory) | Asset inventory | 45 min |
| [2](#module-2--zones-and-conduits) | Zones and conduits | 1 h |
| [3](#module-3--know-your-normal) | Know your normal: protocols and baseline | 1 h |
| [4](#module-4--detect-and-investigate) | Detect and investigate (scenarios, incl. initial access) | 2.5 h |
| [5](#module-5--write-detection-rules) | Write detection rules | 1.5 h |
| [6](#module-6--triage-and-tuning) | Triage and tuning | 45 min |
| [7](#module-7--harden-the-plant) | Harden the plant | 2-3 h |
| [8](#module-8--map-it-to-the-frameworks) | Map it to IEC 62443, ATT&CK for ICS, secure PLC coding | 1 h |

---

## Module 0 – Meet the plant

**Goal:** know what normal looks like before you try to defend it.

1. On the HMI, watch one full cycle: the pump fills the tank, stops, and the
   town's demand drains it again.
2. Read the control narrative: the text at the top of `plc/program.py`, and
   [ARCHITECTURE.md, section 3](ARCHITECTURE.md#3-the-process).
3. Watch the PLC's tags live from the engineering workstation:
   `./labctl.sh tags` (Ctrl-C to stop). Then look at the I/O module:
   `./labctl.sh shell ews`, then `plc-tags --host 10.10.1.20 --fio`.
4. Open the historian (`http://<pi>:8081`). Filter the event journal on
   *process*, and download the CSV of the last hour.

**Questions**
- At which levels does the pump start and stop? How long does filling take, and why does it vary?
- What is the difference between the alarm LEVEL_HI (90 %) and the switch LSHH-101 (95 %)?
- Who decides that the pump runs: the HMI, the PLC or the I/O module?

<details><summary>Check your answers</summary>

- It starts at or below 30 % and stops at or above 80 % (setpoints PumpStart
  and PumpStop). The pump delivers 900 L/min while the town takes 210-550 L/min
  over a compressed 10-minute "day", so filling 50 % of the 2000 L tank takes
  roughly 1.5 to 3 minutes.
- LEVEL_HI is an alarm in the PLC: it asks the operator to act. LSHH-101 is a
  separate switch wired to the safety trip in the I/O module, which stops the
  pump by itself. They are different layers of protection.
- The PLC runs the control logic. The HMI only sends commands and setpoints.
  The I/O module executes the PLC's outputs, unless its safety trip or its
  watchdog overrides them.
</details>

---

## Module 1 – Asset inventory

**Goal:** build an inventory from passive observation. You cannot protect
what you do not know is there.

![SOC asset view](img/soc-assets.png)

1. SOC dashboard (`http://<pi>:8082`), **Assets** tab. For every device note
   IP, MAC, zone, services and peers.
2. Compare it with `config/assets.json`, the "as-designed" asset register.
3. **Communications** tab: who talks to whom, on which service?
4. Fill in an asset register for the plant:

   | Asset ID | IP | MAC | Zone | Function | Vendor / model | Firmware | Protocols | Talks to | Criticality |
   |---|---|---|---|---|---|---|---|---|---|
   | PLC-01 | 10.10.1.10 | | L1 | | | | | | |

   The PLC's identification (vendor, product code, revision) is in
   [ARCHITECTURE.md, section 4.2](ARCHITECTURE.md#42-plc-01-1010110).

**Questions**
- Some devices may be missing or "not seen" (the EWS, the corporate PC). Why? What does that tell you about passive discovery?
- Packets from the HMI arrive in Level 1 with which source MAC address? Why?
- Which asset is the most critical, and why?

<details><summary>Check your answers</summary>

- Passive monitoring only sees devices that send traffic. An idle workstation
  is invisible until someone uses it. Real inventories combine passive
  monitoring with documentation and carefully planned active checks.
- With the firewall's L1 MAC (`02:42:0a:0a:01:fe`): the packet was routed. A
  MAC address only means something inside its own layer-2 segment, which is
  why the SOC only links a MAC to an IP inside the same zone.
- PLC-01 and RIO-01: they control the process, and the I/O module also
  carries the safety trip. Losing the historian is an inconvenience; losing
  the I/O module stops the plant.
</details>

---

## Module 2 – Zones and conduits

**Goal:** understand the segmentation, and prove that it works.

1. Read `firewall/policy.sh`. Match each conduit to a data flow in
   [ARCHITECTURE.md, section 5](ARCHITECTURE.md#5-data-flows).
2. `./labctl.sh fw-status`: which conduits have counters that go up? Which never do?
3. Test the policy from the corporate PC in Level 4 (`./labctl.sh shell corp`):
   ```bash
   curl -s -o /dev/null -w "%{http_code}\n" http://10.10.3.10:8081/   # historian: 200 (conduit C5)
   curl -m 3 http://10.10.2.10:8080/                                  # HMI: no answer (L4 -> L2 denied)
   ping -c 2 10.10.1.10                                               # PLC: no reply (L4 -> L1 denied)
   ```
   Then from the EWS (`./labctl.sh shell ews`): `ping -c 2 10.10.1.10` gets replies (conduit C3b).
4. Find your blocked attempts in `./labctl.sh fw-log`, in the SOC
   **Firewall** tab and in the SOC **Alerts** tab (rule 9000020).
5. Draw the lab as a Purdue diagram with its conduits.

**Questions**
- Why does the IDS raise an alert even though the firewall blocked the traffic? Which of the two tells you it was blocked?
- Why does the historian talk to an OPC UA gateway instead of directly to the PLC?
- The firewall's deny log is rate-limited (20 entries per second). Why?

<details><summary>Check your answers</summary>

- The IDS sees the packet on the Level 4 bridge before the firewall decides.
  The firewall log (and "answered: no" in the Communications tab) shows the
  outcome. Together they give you the attempt and the result.
- It is a protocol break: Level 3 never speaks the control protocol, so a
  compromised historian has no direct Modbus path to the PLC. The gateway is
  also read-only.
- Logging every packet of a flood could exhaust memory or CPU on the firewall.
  In OT, availability comes first.
</details>

---

## Module 3 – Know your normal

**Goal:** see the industrial protocols on the wire, and learn a baseline.

1. Record 60 seconds of Level 2: `./labctl.sh capture l2 60`. Analyse it on
   the EWS (`./labctl.sh shell ews`):
   ```bash
   tshark -r /captures/<file>.pcap -Y modbus -T fields \
     -e ip.src -e ip.dst -e modbus.func_code -e modbus.reference_num -e modbus.word_cnt -e modbus.bit_cnt \
     | sort | uniq -c | sort -rn
   ```
   Or copy the file to your computer (`scp <user>@<pi>:ot-lab/captures/*.pcap .`)
   and open it in Wireshark. Who polls the PLC, how often, with which function
   codes and address ranges?
2. Record Level 1 (`./labctl.sh capture l1 30`): the PLC and the I/O module.
3. Record Level 3 (`./labctl.sh capture l3 30`): open it in Wireshark with the
   display filter `opcua`. Can you find tag names and values?
4. SOC, **Modbus** tab: the same picture, built by the IDS.

   ![SOC Modbus view](img/soc-modbus.png)
5. Once the plant has run normally for at least 15 minutes: SOC, **Baseline**
   tab, **Learn baseline now**.

**Questions**
- How many Modbus requests per minute does the PLC answer, and from whom?
- Which function codes are writes? Who writes in normal operation?
- What would a new Modbus client look like in these views?
- Why is OPC UA with "SecurityPolicy None" a finding (rule 9000031)?

<details><summary>Check your answers</summary>

- The HMI sends 3 requests per second (FC1 coils 0-15, FC3 registers 0-11,
  FC3 registers 1024-1028): 180 per minute. The gateway sends the same 3
  every 2 seconds: 90 per minute. In Level 1 the PLC is itself a client of
  the I/O module: FC2, FC4 and FC15 every half second.
- FC5, FC6, FC15 and FC16 are writes. Normally the PLC writes the I/O
  module's coils (FC15) continuously, and the HMI writes only when an operator
  acts (FC5 for commands, FC6 for setpoints).
- New device, new communication and new Modbus function deviations on the
  Baseline tab, a new card on the Modbus tab, and alert 9000001.
- Anyone on the network path can read the values, and nothing proves who sent
  them or that they were not changed (no integrity protection).
</details>

---

## Module 4 – Detect and investigate

**Goal:** work like an analyst. For every scenario, answer:
*What happened? When (first and last)? Which device (IP, MAC, zone)? What did
it do (protocol, function codes, addresses)? Did it succeed? Which control
stopped it, if any? What would you do next?*

### 4.1 The contractor laptop

`./labctl.sh scenario contractor`, wait one or two minutes, then investigate
with the SOC (Assets, Alerts, Firewall, Communications, Baseline). Finish with
`./labctl.sh scenario stop`.

<details><summary>Check your answers</summary>

- 10.10.2.66, MAC `02:42:0a:0a:02:42`, Level 2, not in the asset register
  (UNKNOWN), a "new device" deviation.
- It tries Modbus/TCP to the PLC: alert 9000001 (priority 1). The firewall
  drops it (`DENY L2->L1`: there is no conduit for this host) and the
  conversation shows as not answered.
- In a real plant: find the switch port by the MAC address, disconnect it,
  find the owner and check whether there was an approved work order.
- Lesson: conduits that name individual hosts (not whole zones) prevented it;
  the IDS told you it happened.
</details>

### 4.2 A device on the control network

`./labctl.sh scenario rogue`, then investigate. `./labctl.sh scenario stop` when done.

<details><summary>Check your answers</summary>

- 10.10.1.66 (MAC `…:01:42`) in Level 1. It identifies the PLC (FC 43,
  alert 9000012), then reads coils and registers every 5 seconds.
- It succeeds: it is in the same zone, so its traffic never crosses the
  firewall (no firewall log entries at all).
- It does not write: no writes on the Modbus tab, and no `WRITE` lines in
  `./labctl.sh logs plc`.
- Only the sensor on the Level 1 bridge saw it. That is why OT monitoring
  covers the control network itself.
- Preventive controls: disable unused switch ports, port security or 802.1X,
  locked cabinets, and the PLC write allowlist to limit what an intruder can
  change.
</details>

### 4.3 The undocumented change

`./labctl.sh scenario change`. Within 1-4 minutes the EWS changes one setpoint.
Find out what changed, when, from where and with which function code. Then
compare with `./labctl.sh scenario reveal`.

<details><summary>Check your answers</summary>

- SOC, Modbus tab, *Writes and exceptions*: EWS 10.10.2.20 → PLC, FC6 or
  FC16, a register between 1024 and 1028, with the new value. Alerts: 9000003
  "Engineering write to PLC from EWS".
- Historian, event journal (operator): "Setpoint … changed a → b".
- Impact: for example, a higher PumpStop leaves less margin to LEVEL_HI and the
  safety trip.
- Was it authorised? The network cannot tell you. You need change management
  (work orders, change windows) to compare against. This is why an OT SOC
  works with the plant's change process.
</details>

### 4.4 Program change detection

Integrity monitoring of the controller's logic (ATT&CK for ICS: T0843 Program Download).

1. Note the program CRC32 on the HMI (Controller diagnostics) and in the historian.
2. Make a harmless edit to `plc/program.py`, for example change
   `PROGRAM_VERSION = "1.0.0"` to `"1.0.1"`.
3. `./labctl.sh restart plc`
4. Look at the HMI, the historian's event journal (category *security*) and the SOC.
5. Undo it: `git checkout plc/program.py && ./labctl.sh restart plc`, and start the plant again.

**Questions:** why is a PLC restart itself a security-relevant event? What does OpenPLC offer instead of a CRC ([openplc/README.md](../openplc/README.md))?

<details><summary>Check your answers</summary>

- The historian logs "PLC PROGRAM CHANGED: CRC32 old → new" and "PLC
  restarted". The HMI shows the PLC_RESTART alarm and the plant is STOPPED
  (safe state after a restart). The SOC sees the Modbus sessions reconnect.
- Many controllers must restart to load new logic, and an unexpected restart
  can also mean a failure. Either way someone should look at it.
- OpenPLC only has a version number that the programmer maintains, which is
  much weaker. Compare the controller's program with an approved backup, and
  keep the engineering tools' logs.
</details>

### 4.5 Fail-safe behaviour and layers of protection

a) **Controller failure.** `docker pause otlab-plc`, wait 10 seconds,
   `docker unpause otlab-plc`. Look at `./labctl.sh logs field-io` and at the HMI.

b) **Safety trip.** On the HMI as operator: **MANUAL**, P-101 **START**,
   XV-102 **CLOSE**. The level rises about 45 % per minute. Watch the LEVEL_HI
   alarm at 90 %, then LSHH-101 and SIS_TRIP at 95 %. Try to start the pump
   again. Then reset the trip in the field: `./labctl.sh sis-reset`. Read the
   answer, open XV-102 to bring the level below 90 %, reset again,
   **ACKNOWLEDGE ALARMS** and go back to **AUTO**.

**Questions:** which layer stopped the pump in a) and in b)? Why can't the
safety trip be reset over Modbus? What would it mean if the safety function
ran in the same PLC, on the same network, as the control logic?

<details><summary>Check your answers</summary>

- a) The I/O module's watchdog: no output updates for 5 seconds, so it forced
  the pump off by itself. When the PLC came back, the updates resumed and the
  watchdog cleared. The HMI showed the communication loss.
- b) The hard-wired safety trip in the I/O module, plus the PLC's own
  interlock on LSHH: two independent layers. The first reset is refused
  because the level is still above 90 %.
- A reset that needs a person in the field, and only when it is safe, means
  nobody can restart the pump remotely during a dangerous condition. If safety
  and control shared one controller and network, a single compromise could
  defeat both. That is why safety standards (IEC 61511) require independence,
  and why real attacks on safety controllers, such as TRITON in 2017, are taken
  so seriously.
</details>

### 4.6 Initial access and pivot (how the attacker gets in)

The other scenarios drop an attacker straight into the network. Real
intrusions rarely start that way: they begin on an IT or engineering
workstation and *pivot* inward. This scenario models that whole chain so you
can detect it.

The story: an engineer on the workstation (EWS) hits a **ClickFix**-style page
— a fake "verify you are human" / error box that tells them to paste and run a
command. That command is the foothold. The workstation then beacons to an
attacker host (10.10.2.67) and the operator runs a short playbook that pivots
toward the PLC — over the EWS's *own, authorised* Modbus path. That last point
is the hard part: the firewall and the IP allowlist can't help, because the
EWS is allowed to talk to the PLC. Detection has to come from behaviour. (This
is the pattern behind real ICS intrusions such as TRITON.)

> This is a **simulation for detection practice**. The "click" is a described
> step, not a real lure; the implant and C2 are deliberately simple, plain-text
> and lab-only (`apps/workstation/lab-foothold`, `apps/otlab/scenarios/c2.py`).
> The one write re-writes a setpoint with its current value, so the process is
> untouched — the point is that the write is detected anyway.

Run it, watch the attacker's side, and investigate from the defender's side:

```bash
./labctl.sh scenario foothold          # compromise the EWS and run the playbook
docker logs -f otlab-attacker-c2       # the attacker's view (recon -> pivot)
./labctl.sh scenario stop              # clean up when done
```

![SOC baseline during the foothold scenario](img/soc-foothold.png)

**Questions**
- The first sign is on the **Baseline** and **Assets** tabs, not in a red alert. What are the two brand-new communications, and which one is the "beacon"?
- The attacker tried to reach the remote I/O module directly from the EWS. What stopped it, and what still recorded the attempt?
- Reading and writing the PLC from the EWS did *not* trigger the "unauthorised host" alert 9000001. Why? So what actually catches it?
- Which single alert here is priority 1, and why that one and not the PLC writes?
- The firewall and the IP allowlist barely helped. Which controls would? (Think both OT-network and workstation.)

<details><summary>Check your answers</summary>

- Two new communications appear: **EWS → 10.10.2.67 tcp/4444** (the beacon to
  the attacker's C2 — an EWS should *never* open an outbound session like this)
  and **EWS → PLC tcp/502** (the pivot). 10.10.2.67 also shows up as an
  **UNKNOWN device** in L2. The beacon is the earliest and cleanest signal.
- The firewall **dropped** EWS → 10.10.1.20:502 (no conduit allows the EWS to
  reach the I/O module — only the PLC may): see `./labctl.sh fw-log` and the
  Firewall tab. The IDS still saw the attempt on the L2 bridge and raised
  **9000010** (priority 1). Blocked *and* detected.
- The EWS is in `MODBUS_CLIENTS` (it is allowed to talk Modbus to the PLC), so
  9000001 stays quiet. What catches it is **behaviour**: Baseline deviations
  ("new communication", "new Modbus function" for FC1/FC3/FC6/FC43), the
  Modbus matrix showing the EWS as a new client, the device-ID read
  (**9000012**), and the engineering write (**9000003**). On a real site you'd
  also lean on change management: was any EWS work approved for this time?
- **9000010** (connection to the remote I/O from a non-PLC host) is priority 1:
  nothing except the PLC should ever talk to the I/O module, so it is
  unambiguous. The PLC writes from the EWS are only priority 3, because the EWS
  *can* legitimately write during approved engineering — the alert says "check
  for an approved change", not "block".
- OT-network: segment so the workstation can't reach the PLC except during
  approved windows (time-box conduit C3), and `PLC_WRITE_ALLOWLIST=10.10.2.10`
  so only the HMI can write (then the EWS write is rejected and logged — try
  module 7.2 and re-run this scenario). Workstation: application allowlisting /
  execution control is what actually defeats ClickFix at step 1, before any
  network traffic — the gap you can see here (nothing fires until the beacon).

**Detection-engineering follow-up (module 5).** Write a local rule for the
beacon itself: the EWS should never initiate a connection to anything but the
PLC. Sketch: alert on a TCP SYN from `$EWS` to any host that is not the PLC.
Test it by running this scenario again.
</details>

---

## Module 5 – Write detection rules

**Goal:** turn your knowledge of normal traffic into detections.

Anatomy of a rule from `ids/rules/ot-lab.rules`:

```
alert modbus $EWS any -> $PLC any (
    msg:"OT-LAB Engineering write to PLC from EWS - check for an approved change";
    flow:to_server,established;           # client -> server, inside a TCP session
    modbus: access write;                 # Modbus parser: any write function
    threshold:type limit, track by_src, count 1, seconds 60;   # at most 1 alert/min per source
    classtype:protocol-command-decode; priority:3;
    metadata:mitre_ics T0836, zone L1;    # shown in the SOC
    sid:9000003; rev:1;)
```

`$EWS`, `$PLC`, `$HMI`, … are defined in `ids/suricata.yaml`. Keywords:
`modbus: function <n>`, or `modbus: access read|write [coils|holding|…][, address <n>|<n|>n]`.

> **Watch out: Suricata 7 counts Modbus addresses from 1.** In a rule,
> `address` is the register *number*, which is the address on the wire + 1.
> PumpStop is holding register 1025 on the wire (and in Wireshark), so it is
> `address 1026` in a rule, and "all setpoints" (1024-1028 on the wire) is
> `address >1024`. Always test a rule against real traffic before you rely on
> it.

**Workflow:** edit `ids/rules/local.rules` (SIDs from 9100000), then
`./labctl.sh ids-test` (syntax), `./labctl.sh ids-reload` (load), and in a
second terminal `./labctl.sh alerts -f`. Trigger the behaviour and check that
your rule fires, and also that it does **not** fire when it should not.

The `mbpoll` commands below run on the EWS (`./labctl.sh shell ews`) and write
the **default values** back, so they do not change the process. They are
engineering writes, so they also raise alert 9000003.

1. **Enable the example.** Remove the `#` in front of the PumpStop rule in
   `local.rules`. Test it by changing PumpStop on the HMI (80 → 79 → 80).
2. **Setpoints written by anything other than the HMI.** Test:
   `mbpoll -m tcp -0 -a 1 -r 1025 -t 4 10.10.1.10 8000` (one FC6 write, PumpStop = 80.00 %).
3. **FC16.** The HMI only uses FC5 and FC6. Alert on Write Multiple Registers.
   Test: `mbpoll -m tcp -0 -a 1 -r 1024 -t 4 10.10.1.10 3000 8000` (one FC16
   write of PumpStart = 30 % and PumpStop = 80 %).
4. **An HTTP rule.** Alert when the HMI refuses an operator action (HTTP 403),
   for example a viewer account or a request without the HMI's CSRF header.
   Test from the EWS: `curl -s -X POST http://10.10.2.10:8080/api/command`.
5. **Think first.** Why is `alert modbus any any -> any any (modbus: access write; …)` a bad rule here?

<details><summary>Check your answers</summary>

These solutions were tested in this lab.

```
alert modbus !$HMI any -> $PLC any (msg:"LOCAL Setpoint written by a host other than the HMI"; flow:to_server,established; modbus: access write holding, address >1024; classtype:policy-violation; priority:2; sid:9100002; rev:1;)

alert modbus any any -> $PLC any (msg:"LOCAL FC16 write to the PLC (the HMI only uses FC5/FC6)"; flow:to_server,established; modbus: function 16; classtype:protocol-command-decode; priority:3; sid:9100003; rev:1;)

alert http $HMI any -> any any (msg:"LOCAL HMI refused an operator action (403)"; flow:to_client,established; http.stat_code; content:"403"; classtype:policy-violation; priority:3; sid:9100004; rev:1;)
```

- The FC16 test also triggers rule 1 (PumpStop is inside the written range)
  and rule 2 (the EWS wrote a setpoint).
- Rule 5 would fire twice a second, forever: the PLC writes the I/O module's
  outputs with FC15 all the time. A good rule describes what is *abnormal for
  this plant*.
- You will see most alerts twice, once per bridge (`br-otl1`, `br-otl2`),
  because routed packets cross two zones. The SOC merges the copies.
</details>

---

## Module 6 – Triage and tuning

**Goal:** handle alerts efficiently, and reduce noise without going blind.

1. **Alerts** tab: open a few alerts (click the row) and read the raw EVE
   record. Find `community_id`, `in_iface`, `flow` and `metadata`. Mark them
   as reviewed when you have explained them.
2. **A real false positive.** Read `ids/rules/threshold.config`. Put a `#` in
   front of the `suppress` line, run `./labctl.sh ids-reload` and watch the SOC
   (Alerts tab and Sensor tab, "Alerts raised") for one or two minutes. Then
   remove the `#` again and reload.
3. **Thresholds.** Rule 9000001 alerts at most once per minute per source.
   What would you miss with a 24-hour window? What would happen without a
   threshold during the contractor scenario?
4. **Baseline housekeeping.** After the scenarios, should you click *Accept* on
   their deviations?

<details><summary>Check your answers</summary>

- 2: hundreds of "SURICATA Modbus Data mismatch" alerts per minute, all false:
  a bug in the Modbus parser of Suricata 7.0.x checks every read response as
  if it answered a coil read. Suppressing one rule ID is acceptable when you
  know why it fires and the rule cannot fire usefully here. You lose that
  rule everywhere, so write down the decision and review it after upgrades.
  A narrower option is `suppress … track by_src, ip …`.
- 3: a long window hides that the behaviour continues or comes back. Without
  a threshold the contractor's retries produce an alert every few seconds:
  alert fatigue.
- 4: no. *Accept* means "this is approved and normal from now on". Use it
  for approved changes, such as a newly commissioned device, never to make an
  unexplained deviation go away.
</details>

---

## Module 7 – Harden the plant

**Goal:** close the deliberate weaknesses
([ARCHITECTURE.md, section 9](ARCHITECTURE.md#9-deliberate-weaknesses)) one
by one, without breaking the plant.

In OT, availability and safety come first: every hardening step is tested for
side effects. For each change:

1. make the change (`.env` or a file);
2. apply it: `./labctl.sh up` recreates only what changed (a restarted PLC
   comes back STOPPED: start the plant again on the HMI);
3. check that the plant still runs (HMI: PLC COMM OK, AUTO cycling);
4. check that the protection works;
5. note what the SOC and the logs show.

### 7.1 Protect the PLC's own data
`PLC_PROTECT_STATUS=1`. Test from the EWS: `mbpoll -m tcp -0 -a 1 -r 8 -t 0 10.10.1.10 1`
(a write to status coil 8). Before the change the PLC accepts it (and its next
scan overwrites it). After the change the PLC answers with exception 01 and
logs `WRITE REJECTED (PLC-owned area)`. The IDS shows alerts 9000004 and 9000006.

### 7.2 Decide who may write to the PLC
`PLC_WRITE_ALLOWLIST=10.10.2.10` (the HMI only). Test with
`./labctl.sh scenario change` or an mbpoll write from the EWS: rejected,
`WRITE REJECTED (not in allowlist)` in `./labctl.sh logs plc`, an exception on
the SOC's Modbus tab. The HMI still works.
*Discussion:* engineers can no longer change anything from the EWS. How do you
organise engineering work now? (For example: add the EWS during an approved
change window, and remove it afterwards.)

### 7.3 Decide who may drive the outputs
`FIO_WRITE_ALLOWLIST=10.10.1.10`: only the PLC may write the I/O module's
coils. Check that the plant still runs.

### 7.4 Encrypt OPC UA
`OPCUA_SECURITY=encrypt`, and a new password on both sides:
`OPCUA_USERS=historian:<long random>` and `OPCUA_HISTORIAN_LOGIN=historian:<same>`.
After `./labctl.sh up` the historian shows *Security: Sign & Encrypt*, and alert
9000031 no longer fires. Record Level 3 again and compare it with module 3.
*Discussion:* in this lab neither side checks the other's certificate against
a trust list. What would you need in production?

### 7.5 HMI accounts
`HMI_USERS=operator:<strong password>:operator,viewer:<another>:viewer` and
`HMI_SECRET_KEY=` a long random string (`openssl rand -hex 32`). Check that the
default login fails. Type a wrong password five times: HTTP 429 (5-minute
lockout per address) and alert 9000041.
*Discussion:* the login still crosses the network in clear text (alert
9000040). Options: a TLS reverse proxy in front of the HMI, or 7.6.

### 7.6 Keep the web UIs off the network
`LAB_BIND=127.0.0.1`, `./labctl.sh up`. Then reach the lab through an SSH
tunnel from your computer:
```bash
ssh -L 8080:localhost:8080 -L 8081:localhost:8081 -L 8082:localhost:8082 <user>@<pi>
```
and browse `http://localhost:8080`.

### 7.7 Least privilege in the firewall
Edit `firewall/policy.sh`, then `./labctl.sh fw-reload` and check with
`./labctl.sh fw-status` and the tests from module 2:
- **C5:** replace `$ENTERPRISE` with `10.10.4.10`, so only the named corporate PC may read the historian.
- **C3b:** does anyone need to ping Level 1? Remove it, or limit it to the PLC.
- **C3:** engineering access only during approved work: comment it out, and
  enable it again for a change window. What stops working? What keeps working?

### 7.8 OpenPLC (optional)
Follow [openplc/README.md](../openplc/README.md): change the default login,
disable the services the plant does not use, and list what still listens:
`docker exec otlab-plc-net ss -ltn`.

### 7.9 Before and after
Learn the baseline again, run the scenarios from module 4 once more, and fill in:

| Scenario | Detected before? | Prevented before? | Detected after? | Prevented after? |
|---|---|---|---|---|
| contractor laptop | | | | |
| device in Level 1 | | | | |
| undocumented change | | | | |

<details><summary>Check your answers</summary>

- **Contractor:** detected and prevented before (firewall), and still after.
- **Device in Level 1:** detected before but not prevented, because it only
  reads. With the write allowlist it still cannot be prevented from reading.
  Only physical and switch-level controls (port security, 802.1X) stop it from
  joining. Detection is what you have.
- **Undocumented change:** detected before but not prevented. With
  `PLC_WRITE_ALLOWLIST=10.10.2.10` it is prevented (rejected and logged), at the
  cost of a change process for engineering work.
- Seeing *detected but not prevented* is normal in OT: many controls cannot be
  deployed without affecting operations, so monitoring carries the weight.
</details>

---

## Module 8 – Map it to the frameworks

**Goal:** connect what you did to the language auditors, vendors and
standards use.

### IEC 62443-3-3 system requirements

| Requirement | In the lab | Module |
|---|---|---|
| SR 1.1 Human user identification and authentication | HMI accounts, OpenPLC login | 7.5, 7.8 |
| SR 1.5 Authenticator management | default passwords (HMI, OpenPLC, OPC UA) | 7.4, 7.5, 7.8 |
| SR 2.1 Authorization enforcement | HMI roles; PLC and I/O write allowlists | 7.1-7.3 |
| SR 2.8 Auditable events | HMI journal and logins, PLC write log, firewall log | 0, 4 |
| SR 3.1 Communication integrity | OPC UA Sign & Encrypt (Modbus has none) | 7.4 |
| SR 3.4 Software and information integrity | program CRC, historian "program changed" event | 4.4 |
| SR 3.5 Input validation | PLC setpoint validation, SP_REJECTED | 0 |
| SR 3.6 Deterministic output | safe state after restart, I/O watchdog | 4.5 |
| SR 4.1 Information confidentiality | OPC UA encryption, clear-text HMI login | 7.4-7.6 |
| SR 5.1 Network segmentation | Purdue zones | 2 |
| SR 5.2 Zone boundary protection | zone firewall, default deny, conduits | 2, 7.7 |
| SR 6.1 Audit log accessibility | SOC dashboard, `labctl alerts` / `fw-log` | 4, 6 |
| SR 6.2 Continuous monitoring | Suricata in every zone, SOC baseline | 3-6 |
| SR 7.1 Denial of service protection | rate rule 9000009, rate-limited logging | 6 |
| SR 7.6 Network and security configuration settings | `.env` hardening, `policy.sh` | 7 |
| SR 7.7 Least functionality | firewall least privilege, OpenPLC services | 7.7, 7.8 |

### MITRE ATT&CK for ICS (from the defender's side)

| Technique | Where you meet it | Detection in the lab | Mitigation in the lab |
|---|---|---|---|
| T0886 Remote Services | unapproved Modbus / OPC UA clients, L3/L4 reaching down | 9000001, 9000010, 9000020, 9000021, 9000030 | conduits per host |
| T0855 Unauthorized Command Message | writes from unapproved hosts | 9000002, 9000004, 9000011, SOC Modbus writes | write allowlists |
| T0836 Modify Parameter | setpoint changes | 9000003, 9000005, historian events | allowlist, change management, PLC validation |
| T0843 Program Download | new PLC program | historian CRC event, PLC_RESTART alarm | change management, integrity checks |
| T0846 Remote System Discovery | odd ports, pings into Level 1 | 9000007, 9000015, 9000022 | firewall, least functionality |
| T0888 Remote System Information Discovery | Modbus device identification, diagnostics | 9000012, 9000013 | monitoring |
| T0801 Monitor Process State | the device in Level 1 reading the PLC | new Modbus client in the SOC, 9000001 | port security, 802.1X |
| T0814 Denial of Service | Modbus request flood | 9000009 | rate limits, segmentation |
| T0812 Default Credentials | HMI, OpenPLC | 9000041, HMI start-up warning | 7.5, 7.8 |

### Top 20 Secure PLC Coding Practices

From the [Top 20 Secure PLC Coding Practices](https://plc-security.com/) project.
Find each one in `plc/program.py` and in `openplc/t101_level_ctrl.st`:

| Practice | In the lab |
|---|---|
| Track operating modes | AUTO/MANUAL coil and PlantState register; mode changes in the historian |
| Use cryptographic and/or checksum integrity checks for PLC code | CRC32 of the program in registers 8/9 (OpenPLC: a version number only) |
| Validate and alert for paired inputs/outputs | PUMP_FAIL (command vs run feedback), VALVE_FAIL (command vs limit switch) |
| Validate HMI input variables at the PLC level, not only at the HMI | setpoint range and consistency checks, SP_REJECTED |
| Assign designated register blocks by function | commands, status, process values and setpoints in separate blocks |
| Validate inputs based on physical plausibility | LT_FAULT when the level changes faster than 10 %/s |
| Define a safe process state in case of a PLC restart | plant STOPPED after a restart, PLC_RESTART alarm |
| Log PLC uptime and trend it on the HMI | Uptime register; the historian detects restarts |
| Summarize PLC cycle times and trend them on the HMI | ScanTime register, shown on the HMI |
| Restrict third-party data interfaces | read-only OPC UA gateway, write allowlists |
| Disable unneeded / unused communication ports and protocols | OpenPLC exercise (7.8) |

---

## Going further

- Write an incident response playbook for "unknown device in Level 1": who
  is called, what is checked, when the plant is (not) stopped.
- Tabletop: the historian vendor asks for remote access. Design it (DMZ, jump
  host, MFA, time limits, session recording) and express it in `policy.sh`.
- Send `eve.json` to a SIEM on another machine (Security Onion, Wazuh or
  Elastic) and rebuild one SOC view there.
- Extend the plant: add a tag or an alarm in `plc/program.py`, update the
  register map and the IDS rules, and measure how monitoring changes.
