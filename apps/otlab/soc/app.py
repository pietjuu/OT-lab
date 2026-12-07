"""
OT-Lab SOC dashboard (port 8082).

A small OT security-monitoring console, similar to the views that commercial
OT monitoring products give you, built ONLY from passive data:

  * Suricata EVE JSON  (/var/log/suricata/eve.json): alerts, every Modbus
    transaction, flows, HTTP requests and sensor statistics
  * the zone firewall's drop log  (/var/log/fw/firewall.json)

It never talks to the plant. What it does with the data:

  * alerts, grouped and de-duplicated (a packet that crosses the firewall is
    captured on two zone bridges), with MITRE ATT&CK for ICS technique names
  * an asset inventory compared with the as-designed register (config/assets.json)
  * a communication matrix and a Modbus function-code matrix
  * a baseline: learn what "normal" looks like, then list every deviation and
    every expected communication that went silent
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path

from flask import Flask, abort, jsonify, render_template, request
from waitress import serve

from ..common import env_int, env_str, setup_logging

log = setup_logging("soc")

EVE_PATH = Path(env_str("SOC_EVE", "/var/log/suricata/eve.json"))
FW_PATH = Path(env_str("SOC_FWLOG", "/var/log/fw/firewall.json"))
ASSETS_PATH = Path(env_str("SOC_ASSETS", "/etc/otlab/assets.json"))
DATA_DIR = Path(env_str("SOC_DATA_DIR", "/var/lib/otlab"))
BASELINE_PATH = DATA_DIR / "baseline.json"
CSRF = ("X-Requested-With", "otlab-soc")
SILENT_AFTER_S = 300          # a baseline conversation not seen for 5 min is "silent"
REPLAY_BYTES = 20 * 1024 * 1024   # on start-up, read only the last 20 MB of eve.json

# The bridges the IDS listens on, and the subnet behind each of them
IFACE_NET = {"br-otl1": "10.10.1.", "br-otl2": "10.10.2.", "br-otl3": "10.10.3.", "br-otl4": "10.10.4."}
ZONES = {"10.10.1.": "L1", "10.10.2.": "L2", "10.10.3.": "L3", "10.10.4.": "L4", "10.10.9.": "mgmt"}
ZONE_NAMES = {"L1": "L1 control", "L2": "L2 supervisory", "L3": "L3 operations",
              "L4": "L4 enterprise", "mgmt": "management"}
INVENTORY_SIDS = range(9000090, 9000100)    # "[inventory]" rules: telemetry, not alerts
PORT_NAMES = {502: "Modbus/TCP", 4840: "OPC UA", 8080: "HTTP", 8081: "HTTP", 8082: "HTTP",
              80: "HTTP", 443: "HTTPS", 22: "SSH", 102: "S7comm", 20000: "DNP3", 44818: "EtherNet/IP",
              47808: "BACnet", 161: "SNMP", 53: "DNS", 123: "NTP"}

# MITRE ATT&CK for ICS techniques used in the lab's rules and exercises
MITRE_ICS = {
    "T0801": "Monitor Process State", "T0802": "Automated Collection", "T0812": "Default Credentials",
    "T0814": "Denial of Service", "T0831": "Manipulation of Control", "T0836": "Modify Parameter",
    "T0843": "Program Download", "T0846": "Remote System Discovery", "T0855": "Unauthorized Command Message",
    "T0858": "Change Operating Mode", "T0861": "Point & Tag Identification", "T0886": "Remote Services",
    "T0888": "Remote System Information Discovery",
}


def zone_of(ip: str | None) -> str | None:
    for prefix, zone in ZONES.items():
        if ip and ip.startswith(prefix):
            return zone
    return None


def is_access(ip: str | None) -> bool:
    """Your browser reaching a published port: the Docker host (x.x.x.1) or an outside address."""
    return bool(ip) and (zone_of(ip) is None or ip.rsplit(".", 1)[-1] == "1")


def service_label(service: str) -> str:
    proto, _, port = service.partition("/")
    name = PORT_NAMES.get(int(port)) if port.isdigit() else None
    return f"{service} ({name})" if name else service


def eve_time(value: str | None) -> float:
    try:
        return datetime.strptime(value or "", "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
    except ValueError:
        return time.time()


def decode_eve_bytes(data: str) -> bytes:
    """Suricata writes raw protocol bytes as a string with \\xNN escapes."""
    out = bytearray()
    for hexpair, char in re.findall(r"\\x([0-9a-fA-F]{2})|(.)", data, re.S):
        out.append(int(hexpair, 16) if hexpair else ord(char) & 0xFF)
    return bytes(out)


def modbus_value(fc: int, detail: dict):
    """Human-readable value of a Modbus write request."""
    data = detail.get("data")
    if isinstance(data, int):
        if fc == 5:
            return {0xFF00: "ON", 0: "OFF"}.get(data, data)
        return data
    if isinstance(data, str):
        raw, qty = decode_eve_bytes(data), detail.get("quantity") or 0
        if fc == 15:     # coils, least significant bit first
            return "bits " + "".join(str((raw[i // 8] >> (i % 8)) & 1) for i in range(min(qty, len(raw) * 8)))
        if fc == 16:     # 16-bit registers, big endian
            return " ".join(str(int.from_bytes(raw[i:i + 2], "big")) for i in range(0, len(raw) - 1, 2))
        return raw.hex()
    return None


def orient(client, cport, server, sport):
    """An IDS that starts while a session is already open ("midstream") can get its
    direction wrong. Clients use ephemeral ports (32768-60999 on Linux): fix it."""
    if isinstance(cport, int) and isinstance(sport, int) and sport >= 32768 > cport:
        return server, sport, client, cport, True
    return client, cport, server, sport, False


def primary_copy(iface: str, server: str | None) -> bool:
    """Traffic that crosses the firewall is captured on two bridges (once per zone).
    Count it once: on the bridge of the zone where the server lives."""
    prefix = IFACE_NET.get(iface)
    if prefix is None or not server:
        return True
    if server.startswith(prefix):
        return True
    return not any(server.startswith(p) for p in IFACE_NET.values())


class Tail:
    """Follow a growing file like `tail -F`: copes with the file not existing yet,
    being truncated (the IDS truncates eve.json when it gets big) or replaced."""

    def __init__(self, path: Path, replay_bytes: int) -> None:
        self.path, self.replay_bytes = path, replay_bytes
        self.fh = None
        self.inode = None
        self.buf = b""
        self.first_open = True
        self.exists = False

    def read_lines(self, max_bytes: int = 4 * 1024 * 1024) -> list[str]:
        try:
            st = self.path.stat()
        except OSError:
            self.exists = False
            return []
        self.exists = True
        if self.fh is None or st.st_ino != self.inode:
            if self.fh:
                self.fh.close()
            self.fh = open(self.path, "rb")
            self.inode, self.buf = st.st_ino, b""
            if self.first_open and st.st_size > self.replay_bytes:
                self.fh.seek(st.st_size - self.replay_bytes)
                self.fh.readline()                      # skip the partial line
            self.first_open = False
        elif st.st_size < self.fh.tell():               # truncated: start again
            self.fh.seek(0)
            self.buf = b""
        data = self.fh.read(max_bytes)
        if not data:
            return []
        lines = (self.buf + data).split(b"\n")
        self.buf = lines.pop()                          # keep an incomplete last line
        return [line.decode("utf-8", "replace") for line in lines if line.strip()]


def load_assets() -> dict[str, dict]:
    try:
        data = json.loads(ASSETS_PATH.read_text())
        return {a["ip"]: a for a in data.get("assets", [])}
    except (OSError, ValueError, KeyError) as exc:
        log.error("cannot read asset register %s: %s", ASSETS_PATH, exc)
        return {}


class Soc:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.assets = load_assets()
        self.hosts: dict[str, dict] = {}
        self.convs: dict[str, dict] = {}
        self.modbus: dict[str, dict] = {}
        self.modbus_events: deque = deque(maxlen=300)
        self.last_write: dict[tuple, dict] = {}
        self.alert_groups: dict[str, dict] = {}
        self.alert_copies: dict[tuple, dict] = {}
        self.recent_alerts: deque = deque(maxlen=200)
        self.alert_times: deque = deque(maxlen=20000)
        self.fw_groups: dict[str, dict] = {}
        self.fw_recent: deque = deque(maxlen=200)
        self.fw_times: deque = deque(maxlen=20000)
        self.macs_seen: dict[str, float] = {}      # every MAC on any bridge (routers too)
        self.ids = {"last_event": None, "stats": {}, "pkts_per_min": None}
        self.fw = {"last_drop": None}
        self.deviations: dict[str, dict] = {}
        self.baseline: dict | None = None
        self.load_baseline()

    # ------------------------------------------------------------- helpers
    def name(self, ip: str | None) -> str:
        if not ip:
            return "?"
        if ip in self.assets:
            return self.assets[ip]["name"]
        if is_access(ip):
            return "Docker host / your browser" if zone_of(ip) else "outside the lab"
        return "UNKNOWN"

    def touch_host(self, ip: str | None, ts: float, mac: str | None = None, iface: str | None = None,
                   service: str | None = None, peer: str | None = None) -> None:
        if mac:
            self.macs_seen[mac] = max(self.macs_seen.get(mac, 0), ts)
        if not ip:
            return
        host = self.hosts.get(ip)
        if host is None:
            host = self.hosts[ip] = {"ip": ip, "first": ts, "last": ts, "macs": set(), "services": set(),
                                     "peers": set(), "alerts": 0}
            if not is_access(ip):
                self.deviation("host", ip, ts, f"new device {ip} ({self.name(ip)}) in {ZONE_NAMES.get(zone_of(ip))}")
        host["first"] = min(host["first"], ts)
        host["last"] = max(host["last"], ts)
        # A MAC address only belongs to the IP if both are on the bridge where it was captured
        # (a routed packet carries the firewall's MAC).
        if mac and iface in IFACE_NET and ip.startswith(IFACE_NET[iface]) and mac not in host["macs"]:
            host["macs"].add(mac)
            known = (self.baseline or {}).get("hosts", {}).get(ip)
            if known and mac not in known:
                self.deviation("mac", f"{ip} {mac}", ts,
                               f"{ip} ({self.name(ip)}) uses MAC {mac}, baseline: {', '.join(known)} "
                               "(replaced device, or someone spoofing it?)")
        if service:
            host["services"].add(service)
        if peer:
            host["peers"].add(peer)

    def conversation(self, client: str, server: str, service: str, ts: float, first: float | None = None) -> None:
        if not client or not server:
            return
        key = f"{client}>{server} {service}"
        conv = self.convs.get(key)
        if conv is None:
            conv = self.convs[key] = {"key": key, "client": client, "server": server, "service": service,
                                      "first": first or ts, "last": ts, "count": 0}
            if not (is_access(client) or is_access(server)):
                self.deviation("conversation", key, ts,
                               f"new communication {client} ({self.name(client)}) -> {server} "
                               f"({self.name(server)}) {service_label(service)}")
        conv["count"] += 1
        conv["first"] = min(conv["first"], first or ts)
        conv["last"] = max(conv["last"], ts)

    # ------------------------------------------------------------- baseline
    def load_baseline(self) -> None:
        try:
            self.baseline = json.loads(BASELINE_PATH.read_text())
            self.baseline["_conv"] = set(self.baseline.get("conversations", []))
            self.baseline["_modbus"] = set(self.baseline.get("modbus", []))
            log.info("baseline loaded (learned %s)", time.strftime("%Y-%m-%d %H:%M", time.localtime(self.baseline["taken"])))
        except (OSError, ValueError, KeyError):
            self.baseline = None

    def save_baseline(self) -> None:
        data = {k: v for k, v in self.baseline.items() if not k.startswith("_")}
        data["conversations"] = sorted(self.baseline["_conv"])
        data["modbus"] = sorted(self.baseline["_modbus"])
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        tmp = BASELINE_PATH.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=1))
        tmp.replace(BASELINE_PATH)

    def in_baseline(self, kind: str, key: str) -> bool | None:
        if not self.baseline:
            return None
        if kind == "host":
            return key in self.baseline["hosts"]
        if kind == "conversation":
            return key in self.baseline["_conv"]
        if kind == "modbus":
            return key in self.baseline["_modbus"]
        return False

    def deviation(self, kind: str, key: str, ts: float, text: str) -> None:
        if self.baseline is None or self.in_baseline(kind, key):
            return
        dkey = f"{kind}:{key}"
        if dkey not in self.deviations:
            self.deviations[dkey] = {"id": dkey, "kind": kind, "key": key, "text": text, "first": ts}

    def learn_baseline(self) -> None:
        with self.lock:
            self.baseline = {
                "taken": time.time(),
                "hosts": {ip: sorted(h["macs"]) for ip, h in self.hosts.items() if not is_access(ip)},
                "_conv": {k for k, c in self.convs.items() if not (is_access(c["client"]) or is_access(c["server"]))},
                "_modbus": {f"{pair} FC{fc}" for pair, entry in self.modbus.items() for fc in entry["functions"]},
            }
            self.deviations.clear()
            self.save_baseline()
        log.info("baseline learned: %d devices, %d communications, %d Modbus functions",
                 len(self.baseline["hosts"]), len(self.baseline["_conv"]), len(self.baseline["_modbus"]))

    def clear_baseline(self) -> None:
        with self.lock:
            self.baseline = None
            self.deviations.clear()
            BASELINE_PATH.unlink(missing_ok=True)
        log.info("baseline cleared")

    def accept_deviation(self, dev_id: str) -> bool:
        with self.lock:
            dev = self.deviations.pop(dev_id, None)
            if not dev or not self.baseline:
                return False
            kind, key = dev["kind"], dev["key"]
            if kind == "host":
                self.baseline["hosts"][key] = sorted(self.hosts.get(key, {}).get("macs", []))
            elif kind == "mac":
                ip, mac = key.split(" ", 1)
                self.baseline["hosts"].setdefault(ip, []).append(mac)
            elif kind == "conversation":
                self.baseline["_conv"].add(key)
            elif kind == "modbus":
                self.baseline["_modbus"].add(key)
            self.save_baseline()
        log.info("deviation accepted into the baseline: %s", dev_id)
        return True

    # ------------------------------------------------------------- EVE events
    def handle_eve(self, ev: dict) -> None:
        etype = ev.get("event_type")
        ts = eve_time(ev.get("timestamp"))
        self.ids["last_event"] = max(self.ids["last_event"] or 0, ts)
        if etype == "stats":
            self.on_stats(ev.get("stats") or {})
            return
        iface = ev.get("in_iface", "")
        if etype == "alert":
            self.on_alert(ev, ts, iface)
        elif etype == "modbus":
            self.on_modbus(ev, ts, iface)
        elif etype == "flow":
            self.on_flow(ev, ts, iface)
        elif etype == "http":
            self.on_tx(ev, ts, iface)

    def on_stats(self, s: dict) -> None:
        cap, det = s.get("capture") or {}, s.get("detect") or {}
        engine = (det.get("engines") or [{}])[0]
        new = {"uptime": s.get("uptime"), "packets": cap.get("kernel_packets"), "drops": cap.get("kernel_drops"),
               "alerts": det.get("alert"), "suppressed": det.get("alerts_suppressed"),
               "rules_loaded": engine.get("rules_loaded"), "rules_failed": engine.get("rules_failed"),
               "last_reload": engine.get("last_reload"), "flow_memuse": (s.get("flow") or {}).get("memuse")}
        old = self.ids["stats"]
        if old.get("uptime") is not None and new["uptime"] and new["uptime"] > old["uptime"] \
                and new["packets"] is not None and old.get("packets") is not None and new["packets"] >= old["packets"]:
            self.ids["pkts_per_min"] = round((new["packets"] - old["packets"]) * 60 / (new["uptime"] - old["uptime"]))
        self.ids["stats"] = new

    def on_tx(self, ev: dict, ts: float, iface: str) -> None:
        """Application-layer transaction (HTTP): addresses and MACs are client -> server."""
        client, server, port = ev.get("src_ip"), ev.get("dest_ip"), ev.get("dest_port")
        ether = ev.get("ether") or {}
        service = f"tcp/{port}"
        self.touch_host(client, ts, ether.get("src_mac"), iface, peer=server)
        self.touch_host(server, ts, ether.get("dest_mac"), iface, service=service, peer=client)
        if primary_copy(iface, server):
            self.conversation(client, server, service, ts)

    def on_modbus(self, ev: dict, ts: float, iface: str) -> None:
        self.on_tx(ev, ts, iface)
        client, server = ev.get("src_ip"), ev.get("dest_ip")
        if not primary_copy(iface, server):
            return
        mb = ev.get("modbus") or {}
        req, resp = mb.get("request") or {}, mb.get("response") or {}
        fc = req.get("function_raw")
        if fc is None:
            return
        name = req.get("function_code") or f"FC{fc}"
        is_write = "WRITE" in (req.get("access_type") or "")
        pair = f"{client}>{server}"
        entry = self.modbus.setdefault(pair, {"client": client, "server": server, "functions": {}})
        func = entry["functions"].get(fc)
        if func is None:
            func = entry["functions"][fc] = {"fc": fc, "name": name, "write": is_write, "count": 0,
                                             "exceptions": 0, "first": ts, "last": ts}
            self.deviation("modbus", f"{pair} FC{fc}", ts,
                           f"{client} ({self.name(client)}) used Modbus FC{fc} {name} on {server} "
                           f"({self.name(server)}) for the first time")
        func["count"] += 1
        func["last"] = max(func["last"], ts)
        exc = (resp.get("exception") or {}).get("code")
        if exc:
            func["exceptions"] += 1
        if is_write or exc:
            detail = req.get("write") or req.get("read") or {}
            sig = (pair, fc, detail.get("address"), detail.get("quantity"), str(detail.get("data")), exc)
            last = self.last_write.get((pair, fc, detail.get("address")))
            if last and last["sig"] == sig:        # cyclic identical writes (PLC outputs): count them
                last["count"] += 1
                last["last"] = ts
                return
            event = {"sig": sig, "first": ts, "last": ts, "count": 1, "client": client, "server": server,
                     "fc": fc, "name": name, "write": is_write, "address": detail.get("address"),
                     "quantity": detail.get("quantity"), "value": modbus_value(fc, detail) if is_write else None,
                     "exception": exc}
            self.last_write[(pair, fc, detail.get("address"))] = event
            self.modbus_events.appendleft(event)

    def on_flow(self, ev: dict, ts: float, iface: str) -> None:
        proto = (ev.get("proto") or "").lower()
        flow, ether = ev.get("flow") or {}, ev.get("ether") or {}
        smacs, dmacs = ether.get("src_macs") or [], ether.get("dest_macs") or []
        for mac in smacs + dmacs:
            self.macs_seen[mac] = max(self.macs_seen.get(mac, 0), ts)
        client, _cport, server, sport, swapped = orient(ev.get("src_ip"), ev.get("src_port"),
                                                        ev.get("dest_ip"), ev.get("dest_port"))
        if swapped:
            smacs, dmacs = dmacs, smacs
        service = f"{proto}/{sport}" if proto in ("tcp", "udp") else proto
        end, start = eve_time(flow.get("end")), eve_time(flow.get("start"))
        self.touch_host(client, end, smacs[0] if len(smacs) == 1 else None, iface, peer=server)
        if not (flow.get("pkts_toclient") and flow.get("pkts_toserver")):
            return        # never answered (blocked by the firewall, or nobody home): not a conversation
        self.touch_host(server, end, dmacs[0] if len(dmacs) == 1 else None, iface,
                        service=service if proto in ("tcp", "udp") else None, peer=client)
        if primary_copy(iface, server):
            self.conversation(client, server, service, end, first=start)

    def on_alert(self, ev: dict, ts: float, iface: str) -> None:
        alert = ev.get("alert") or {}
        sid = alert.get("signature_id")
        flow = ev.get("flow") or {}
        client = flow.get("src_ip") or ev.get("src_ip")
        server = flow.get("dest_ip") or ev.get("dest_ip")
        port = flow.get("dest_port", ev.get("dest_port"))
        proto = (ev.get("proto") or "").lower()
        ether = ev.get("ether") or {}
        self.touch_host(ev.get("src_ip"), ts, ether.get("src_mac"), iface)
        self.touch_host(None, ts, ether.get("dest_mac"))   # e.g. a firewall leg that only forwards
        if sid in INVENTORY_SIDS:      # telemetry rule: keeps long sessions (OPC UA) in the matrix
            client, _cp, server, port, _sw = orient(client, flow.get("src_port", ev.get("src_port")), server, port)
            service = f"{proto}/{port}" if proto in ("tcp", "udp") else proto
            self.touch_host(server, ts, service=service, peer=client)
            if primary_copy(iface, server):
                self.conversation(client, server, service, ts)
            return

        # the same packet captured on two bridges is ONE alert
        copy_key = (sid, ev.get("community_id"), ev.get("tx_id"), ev.get("direction"))
        prev = self.alert_copies.get(copy_key)
        if prev and abs(ts - prev["ts"]) < 2.0 and iface not in prev["ifaces"]:
            prev["ifaces"].add(iface)
            prev["group"]["ifaces"].add(iface)
            prev["event"]["ifaces"].append(iface)
            return

        gkey = f"{sid}|{client}|{server}|{port}"
        group = self.alert_groups.get(gkey)
        if group is None:
            meta = alert.get("metadata") or {}
            group = self.alert_groups[gkey] = {
                "id": hashlib.sha1(gkey.encode()).hexdigest()[:12], "sid": sid,
                "signature": alert.get("signature", "?"), "category": alert.get("category", ""),
                "severity": alert.get("severity", 3),
                "mitre": [{"id": t, "name": MITRE_ICS.get(t, "")} for t in meta.get("mitre_ics", [])],
                "client": client, "server": server, "port": port, "proto": proto,
                "app_proto": ev.get("app_proto"), "first": ts, "last": ts, "count": 0, "ifaces": set(),
                "acked_at": 0.0, "raw": None}
        group["count"] += 1
        group["last"] = max(group["last"], ts)
        group["ifaces"].add(iface)
        group["raw"] = ev
        event = {"ts": ts, "sid": sid, "severity": group["severity"], "signature": group["signature"],
                 "src": ev.get("src_ip"), "dst": ev.get("dest_ip"), "dport": ev.get("dest_port"),
                 "ifaces": [iface], "group": group["id"]}
        self.recent_alerts.appendleft(event)
        self.alert_times.append((ts, group["severity"]))
        self.alert_copies[copy_key] = {"ts": ts, "ifaces": {iface}, "group": group, "event": event}
        for ip in (client, server):
            if ip in self.hosts:
                self.hosts[ip]["alerts"] += 1

    # ------------------------------------------------------------- firewall log
    def handle_fw(self, rec: dict) -> None:
        ts = (rec.get("oob.time.sec") or 0) + (rec.get("oob.time.usec") or 0) / 1e6 or time.time()
        self.fw["last_drop"] = max(self.fw["last_drop"] or 0, ts)
        proto = {1: "icmp", 6: "tcp", 17: "udp"}.get(rec.get("ip.protocol"), str(rec.get("ip.protocol")))
        port = rec.get("dest_port")
        service = f"{proto}/{port}" if port is not None else proto
        src, dst = rec.get("src_ip"), rec.get("dest_ip")
        rule = rec.get("oob.prefix", "DENY")
        key = f"{rule}|{src}|{dst}|{service}"
        group = self.fw_groups.get(key)
        if group is None:
            group = self.fw_groups[key] = {"rule": rule, "src": src, "dst": dst, "service": service,
                                           "first": ts, "last": ts, "count": 0}
        group["count"] += 1
        group["last"] = max(group["last"], ts)
        self.fw_recent.appendleft({"ts": ts, "rule": rule, "src": src, "dst": dst, "service": service,
                                   "syn": rec.get("tcp.syn")})
        self.fw_times.append(ts)
        self.touch_host(src, ts)

    # ------------------------------------------------------------- housekeeping
    def prune(self) -> None:
        now = time.time()
        for key in [k for k, v in self.alert_copies.items() if now - v["ts"] > 10]:
            del self.alert_copies[key]
        for table, limit in ((self.hosts, 1000), (self.convs, 3000), (self.alert_groups, 1000),
                             (self.fw_groups, 2000), (self.last_write, 2000)):
            if len(table) > limit:
                for key in sorted(table, key=lambda k: table[k].get("last", 0))[: len(table) - limit]:
                    del table[key]

    # ------------------------------------------------------------- API views
    def state(self) -> dict:
        now = time.time()
        with self.lock:
            def badge(kind, key):
                return self.in_baseline(kind, key)

            hosts = []
            for ip in sorted(set(self.assets) | set(self.hosts), key=_ip_sort):
                asset, seen = self.assets.get(ip), self.hosts.get(ip)
                if asset is None and seen and is_access(ip):
                    status = "access"
                elif asset is None:
                    status = "unknown"
                else:
                    status = "seen" if seen else "not seen"
                mac_only = None
                if status == "not seen" and asset.get("mac") in self.macs_seen:
                    status, mac_only = "seen", self.macs_seen[asset["mac"]]   # e.g. the firewall forwarding
                hosts.append({
                    "ip": ip, "name": self.name(ip), "status": status,
                    "zone": ZONE_NAMES.get(zone_of(ip), "outside the lab"),
                    "type": (asset or {}).get("type", "Docker host / browser" if status == "access" else ""),
                    "expected": (asset or {}).get("protocols", ""),
                    "macs": sorted(seen["macs"]) if seen else ([asset["mac"]] if mac_only else []),
                    "expected_mac": (asset or {}).get("mac"),
                    "services": sorted(seen["services"]) if seen else [],
                    "peers": len(seen["peers"]) if seen else 0,
                    "first": seen["first"] if seen else None, "last": seen["last"] if seen else mac_only,
                    "mac_only": bool(mac_only),
                    "alerts": seen["alerts"] if seen else 0,
                    "baseline": None if (is_access(ip) or mac_only) else badge("host", ip)})

            convs = []
            for c in sorted(self.convs.values(), key=lambda c: (_ip_sort(c["client"]), _ip_sort(c["server"]), c["service"])):
                zc, zs = zone_of(c["client"]), zone_of(c["server"])
                convs.append({**c, "client_name": self.name(c["client"]), "server_name": self.name(c["server"]),
                              "service_label": service_label(c["service"]),
                              "zones": f"{zc or 'outside'} → {zs or 'outside'}",
                              "access": is_access(c["client"]) or is_access(c["server"]),
                              "silent": now - c["last"] > SILENT_AFTER_S,
                              "baseline": None if (is_access(c["client"]) or is_access(c["server"]))
                              else badge("conversation", c["key"])})

            modbus = []
            for pair, entry in sorted(self.modbus.items()):
                funcs = [{**f, "baseline": badge("modbus", f"{pair} FC{fc}")}
                         for fc, f in sorted(entry["functions"].items())]
                modbus.append({"client": entry["client"], "server": entry["server"],
                               "client_name": self.name(entry["client"]), "server_name": self.name(entry["server"]),
                               "functions": funcs})
            writes = [{k: v for k, v in e.items() if k != "sig"} | {"client_name": self.name(e["client"]),
                                                                    "server_name": self.name(e["server"])}
                      for e in list(self.modbus_events)[:150]]

            groups = sorted(self.alert_groups.values(), key=lambda g: g["last"], reverse=True)[:300]
            alerts = [{k: v for k, v in g.items() if k not in ("raw", "ifaces")} | {
                "ifaces": sorted(g["ifaces"]), "new": g["last"] > g["acked_at"],
                "client_name": self.name(g["client"]), "server_name": self.name(g["server"])} for g in groups]
            recent = [dict(e, src_name=self.name(e["src"]), dst_name=self.name(e["dst"]))
                      for e in list(self.recent_alerts)[:100]]

            fw = sorted(self.fw_groups.values(), key=lambda g: g["last"], reverse=True)[:300]
            fw = [dict(g, src_name=self.name(g["src"]), dst_name=self.name(g["dst"])) for g in fw]
            fw_recent = [dict(e, src_name=self.name(e["src"]), dst_name=self.name(e["dst"]))
                         for e in list(self.fw_recent)[:100]]

            silent = [c for c in convs if c["baseline"] and c["silent"]]
            if self.baseline:
                seen_keys = set(self.convs)
                for key in sorted(self.baseline["_conv"] - seen_keys):
                    client, _, rest = key.partition(">")
                    server, _, service = rest.partition(" ")
                    silent.append({"key": key, "client": client, "server": server, "service": service,
                                   "service_label": service_label(service), "client_name": self.name(client),
                                   "server_name": self.name(server), "last": None})
            deviations = sorted(self.deviations.values(), key=lambda d: d["first"], reverse=True)

            sev = {1: 0, 2: 0, 3: 0}
            hour_ago = now - 3600
            for t, severity in self.alert_times:
                if t >= hour_ago:
                    sev[min(max(int(severity or 3), 1), 3)] += 1
            return {
                "now": now,
                "ids": {**self.ids, "eve_present": eve_tail.exists, "stale": (self.ids["last_event"] or 0) < now - 120},
                "firewall": {**self.fw, "log_present": fw_tail.exists},
                "kpi": {
                    "alerts_1h": sum(sev.values()),
                    "alerts_1h_by_severity": sev,
                    "unacked": sum(1 for g in self.alert_groups.values() if g["last"] > g["acked_at"]),
                    "unknown_devices": sum(1 for h in hosts if h["status"] == "unknown"),
                    "fw_drops_1h": sum(1 for t in self.fw_times if t >= hour_ago),
                    "deviations": len(deviations), "silent": len(silent),
                },
                "alerts": alerts, "recent_alerts": recent, "assets": hosts, "conversations": convs,
                "modbus": modbus, "modbus_events": writes, "firewall_groups": fw, "firewall_recent": fw_recent,
                "baseline": None if not self.baseline else {
                    "taken": self.baseline["taken"], "hosts": len(self.baseline["hosts"]),
                    "conversations": len(self.baseline["_conv"]), "modbus": len(self.baseline["_modbus"])},
                "deviations": deviations, "silent": silent,
            }

    def alert_raw(self, gid: str) -> dict | None:
        with self.lock:
            for g in self.alert_groups.values():
                if g["id"] == gid:
                    return g["raw"]
        return None

    def ack(self, gid: str | None) -> int:
        now = time.time()
        with self.lock:
            hits = [g for g in self.alert_groups.values() if gid in (None, g["id"])]
            for g in hits:
                g["acked_at"] = max(now, g["last"])
            return len(hits)


def _ip_sort(ip: str | None):
    try:
        return tuple(int(p) for p in (ip or "").split("."))
    except ValueError:
        return (999,)


soc = Soc()
eve_tail = Tail(EVE_PATH, REPLAY_BYTES)
fw_tail = Tail(FW_PATH, 2 * 1024 * 1024)


def reader_loop() -> None:
    """Follow both logs; process in batches so the web UI never waits long for the lock."""
    last_prune = 0.0
    while True:
        busy = False
        for tail, handler in ((eve_tail, soc.handle_eve), (fw_tail, soc.handle_fw)):
            try:
                lines = tail.read_lines()
            except OSError as exc:
                log.warning("reading %s failed: %s", tail.path, exc)
                lines = []
            for start in range(0, len(lines), 2000):
                with soc.lock:
                    for line in lines[start:start + 2000]:
                        try:
                            handler(json.loads(line))
                        except (ValueError, TypeError, AttributeError, KeyError) as exc:
                            log.debug("skipping unreadable log line: %s", exc)
            busy = busy or bool(lines)
        if time.time() - last_prune > 30:
            with soc.lock:
                soc.prune()
            last_prune = time.time()
        if not busy:
            time.sleep(1.0)


def create_app() -> Flask:
    app = Flask(__name__)

    @app.after_request
    def headers(resp):
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    def require_csrf() -> None:
        if request.headers.get(CSRF[0]) != CSRF[1]:
            abort(403)

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/api/state")
    def api_state():
        return jsonify(soc.state())

    @app.get("/api/alert/<gid>")
    def api_alert(gid: str):
        raw = soc.alert_raw(gid)
        if raw is None:
            abort(404)
        return jsonify(raw)

    @app.post("/api/alerts/ack")
    def api_ack():
        require_csrf()
        gid = (request.get_json(silent=True) or {}).get("id")
        return jsonify(acked=soc.ack(gid if gid else None))

    @app.post("/api/baseline/learn")
    def api_learn():
        require_csrf()
        soc.learn_baseline()
        return jsonify(ok=True)

    @app.post("/api/baseline/clear")
    def api_clear():
        require_csrf()
        soc.clear_baseline()
        return jsonify(ok=True)

    @app.post("/api/baseline/accept")
    def api_accept():
        require_csrf()
        dev_id = (request.get_json(silent=True) or {}).get("id", "")
        return jsonify(ok=soc.accept_deviation(dev_id))

    return app


def main() -> None:
    threading.Thread(target=reader_loop, name="log-reader", daemon=True).start()
    port = env_int("SOC_PORT", 8082)
    log.info("SOC dashboard on http://0.0.0.0:%d  (IDS log %s, firewall log %s)", port, EVE_PATH, FW_PATH)
    if not soc.assets:
        log.warning("asset register is empty - every device will show as UNKNOWN")
    serve(create_app(), host=env_str("SOC_BIND", "0.0.0.0"), port=port, threads=4, ident="otlab-soc")


if __name__ == "__main__":
    main()
