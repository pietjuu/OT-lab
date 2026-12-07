"""
historian: plant historian (Level 3 - site operations).

Collects data from the OPC UA gateway (never from the PLC directly), stores
it in SQLite and derives an event journal (state changes, setpoint changes,
alarms, PLC restarts and PLC program changes). The web UI and CSV export are
what the enterprise network (Level 4) is allowed to reach - business users get
plant data without any path to the control system.
"""

from __future__ import annotations

import asyncio
import csv
import io
import logging
import socket
import sqlite3
import threading
import time
from pathlib import Path

from asyncua import Client, ua
from asyncua.crypto.cert_gen import setup_self_signed_certificate
from cryptography.x509.oid import ExtendedKeyUsageOID
from flask import Flask, Response, jsonify, render_template, request
from waitress import serve

from .. import tags as T
from ..common import env_float, env_int, env_str, setup_logging

log = setup_logging("historian")
for noisy in ("asyncua", "asyncua.client", "asyncua.common", "asyncua.uaprotocol", "asyncua.crypto"):
    logging.getLogger(noisy).setLevel(logging.ERROR)

NAMESPACE = "urn:otlab:water-plant"
DATA_DIR = Path(env_str("HISTORIAN_DATA_DIR", "/var/lib/otlab"))
DB_PATH = DATA_DIR / "historian.db"

# (OPC UA tag, column, type)
COLUMNS = [
    ("Level", "level", "REAL"), ("Inflow", "inflow", "REAL"), ("Outflow", "outflow", "REAL"),
    ("PumpRunning", "pump", "INTEGER"), ("ValveOpen", "valve", "INTEGER"),
    ("PlantRun", "plant_run", "INTEGER"), ("AutoMode", "auto", "INTEGER"),
    ("PlantState", "state", "INTEGER"), ("AlarmWord", "alarm_word", "INTEGER"),
    ("PumpStart", "sp_start", "REAL"), ("PumpStop", "sp_stop", "REAL"),
    ("AlarmHigh", "sp_hi", "REAL"), ("AlarmLow", "sp_lo", "REAL"), ("ValveMin", "sp_valve", "REAL"),
    ("Uptime", "plc_uptime", "INTEGER"), ("ProgramCrc", "crc", "TEXT"), ("PlcCommOk", "plc_ok", "INTEGER"),
]
SETPOINT_COLUMNS = {"sp_start": "PumpStart", "sp_stop": "PumpStop", "sp_hi": "AlarmHigh",
                    "sp_lo": "AlarmLow", "sp_valve": "ValveMin"}

status = {"connected": False, "error": "starting", "security": env_str("OPCUA_SECURITY", "none").lower(),
          "url": env_str("OPCUA_URL", "opc.tcp://10.10.2.30:4840/otlab/"), "samples": 0}


def db_connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA synchronous=NORMAL")   # WAL + NORMAL: far fewer SD-card writes
    return conn


def db_init() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with db_connect() as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        cols = ", ".join(f"{col} {typ}" for _tag, col, typ in COLUMNS)
        conn.execute(f"CREATE TABLE IF NOT EXISTS samples (ts REAL PRIMARY KEY, {cols})")
        conn.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, "
                     "category TEXT, message TEXT)")
        conn.execute("CREATE INDEX IF NOT EXISTS events_ts ON events(ts)")


def add_event(conn: sqlite3.Connection, category: str, message: str) -> None:
    conn.execute("INSERT INTO events (ts, category, message) VALUES (?, ?, ?)", (time.time(), category, message))
    log.info("EVENT [%s] %s", category, message)


def derive_events(conn: sqlite3.Connection, prev: dict | None, cur: dict) -> None:
    """Compare two samples and journal what changed."""
    if prev is None:
        add_event(conn, "comms", f"historian collecting - PLC program CRC {cur['crc']}")
        return
    pairs = [("pump", "P-101 started", "P-101 stopped", "process"),
             ("valve", "XV-102 opened", "XV-102 closed", "process"),
             ("plant_run", "Plant STARTED", "Plant STOPPED", "operator"),
             ("auto", "Mode -> AUTO", "Mode -> MANUAL", "operator")]
    for col, on_text, off_text, category in pairs:
        if cur[col] != prev[col]:
            add_event(conn, category, on_text if cur[col] else off_text)
    for col, name in SETPOINT_COLUMNS.items():
        if cur[col] != prev[col]:
            add_event(conn, "operator", f"Setpoint {name} changed {prev[col]:.2f} -> {cur[col]:.2f} %")
    changed = cur["alarm_word"] ^ prev["alarm_word"]
    for bit, (name, text) in T.ALARM_BITS.items():
        if changed & (1 << bit):
            raised = bool(cur["alarm_word"] & (1 << bit))
            add_event(conn, "alarm", f"{'ALARM' if raised else 'cleared'} {name}: {text}")
    if cur["crc"] != prev["crc"]:
        add_event(conn, "security", f"PLC PROGRAM CHANGED: CRC32 {prev['crc']} -> {cur['crc']} "
                                    f"(verify against an approved change)")
    if cur["plc_uptime"] < prev["plc_uptime"]:
        add_event(conn, "security", "PLC restarted (uptime counter reset)")
    if cur["plc_ok"] != prev["plc_ok"]:
        add_event(conn, "comms", "gateway <-> PLC communication " + ("restored" if cur["plc_ok"] else "LOST"))


async def make_client() -> Client:
    client = Client(status["url"], timeout=5)
    client.application_uri = "urn:otlab:historian"
    if status["security"] == "encrypt":
        pki = DATA_DIR / "pki"
        pki.mkdir(parents=True, exist_ok=True)
        key, cert = pki / "historian_key.pem", pki / "historian_cert.der"
        await setup_self_signed_certificate(
            key, cert, "urn:otlab:historian", socket.gethostname(), [ExtendedKeyUsageOID.CLIENT_AUTH],
            {"countryName": "BE", "organizationName": "OT-Lab", "commonName": "historian"})
        await client.set_security_string(f"Basic256Sha256,SignAndEncrypt,{cert},{key}")
        user, _, password = env_str("OPCUA_USER", "historian:historian").partition(":")
        client.set_user(user)
        client.set_password(password)
    return client


async def collect_forever() -> None:
    period = env_float("HISTORIAN_POLL_S", 2.0)
    retention_s = env_float("HISTORIAN_RETENTION_DAYS", 3) * 86400
    prev = None
    last_prune = 0.0
    while True:
        try:
            client = await make_client()
            async with client:
                idx = await client.get_namespace_index(NAMESPACE)
                by_name = {tag.name: f"WaterPlant.{tag.group}.{tag.name}" for tag in T.PLC_TAGS}
                by_name.update({"ProgramCrc": "WaterPlant.ProgramCrc", "PlcCommOk": "WaterPlant.PlcCommOk"})
                nodes = [client.get_node(ua.NodeId(by_name[tag], idx)) for tag, _c, _t in COLUMNS]
                status.update(connected=True, error="")
                log.info("connected to %s (security: %s)", status["url"], status["security"])
                with db_connect() as conn:
                    add_event(conn, "comms", f"OPC UA session established (security: {status['security']})")
                while True:
                    values = await client.read_values(nodes)
                    now = time.time()
                    cur = {col: (int(v) if typ == "INTEGER" else v) for (_t, col, typ), v in zip(COLUMNS, values)}
                    with db_connect() as conn:
                        conn.execute(f"INSERT OR REPLACE INTO samples (ts, {', '.join(cur)}) "
                                     f"VALUES (?, {', '.join('?' * len(cur))})", (now, *cur.values()))
                        derive_events(conn, prev, cur)
                        if now - last_prune > 3600:
                            conn.execute("DELETE FROM samples WHERE ts < ?", (now - retention_s,))
                            conn.execute("DELETE FROM events WHERE ts < ?", (now - 10 * retention_s,))
                            last_prune = now
                    prev = cur
                    status["samples"] += 1
                    await asyncio.sleep(period)
        except Exception as exc:  # noqa: BLE001 - reconnect forever
            msg = str(exc) or type(exc).__name__
            if status["connected"]:
                log.error("OPC UA session lost: %s", msg)
                with db_connect() as conn:
                    add_event(conn, "comms", f"OPC UA session lost: {msg}")
            elif status["error"] in ("", "starting"):
                log.error("cannot connect to %s: %s (retrying every 5 s)", status["url"], msg)
            status.update(connected=False, error=msg)
            await asyncio.sleep(5)


def create_app() -> Flask:
    app = Flask(__name__)

    @app.after_request
    def headers(resp):
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'"
        return resp

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/api/latest")
    def latest():
        with db_connect() as conn:
            row = conn.execute("SELECT * FROM samples ORDER BY ts DESC LIMIT 1").fetchone()
            count = conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0]
            first = conn.execute("SELECT MIN(ts) FROM samples").fetchone()[0]
        sample = dict(row) if row else {}
        if sample:
            sample["state_text"] = T.PLANT_STATES.get(sample.get("state"), "?")
            sample["alarms"] = [n for b, (n, _t) in T.ALARM_BITS.items() if sample["alarm_word"] & (1 << b)]
        return jsonify(status=status, sample=sample, stored=count, since=first)

    @app.get("/api/trend")
    def trend():
        minutes = max(1, min(int(request.args.get("minutes", 60)), 60 * 24 * 7))
        since = time.time() - minutes * 60
        with db_connect() as conn:
            rows = conn.execute("SELECT ts, level, inflow, outflow, sp_start, sp_stop, pump FROM samples "
                                "WHERE ts >= ? ORDER BY ts", (since,)).fetchall()
        step = max(1, len(rows) // 900)
        return jsonify(minutes=minutes, points=[list(r) for r in rows[::step]])

    @app.get("/api/events")
    def events():
        limit = max(1, min(int(request.args.get("limit", 200)), 2000))
        category = request.args.get("category")
        query, args = "SELECT ts, category, message FROM events", []
        if category:
            query += " WHERE category = ?"
            args.append(category)
        with db_connect() as conn:
            rows = conn.execute(query + " ORDER BY id DESC LIMIT ?", (*args, limit)).fetchall()
        return jsonify(events=[dict(r) for r in rows])

    @app.get("/export.csv")
    def export_csv():
        hours = max(1, min(int(request.args.get("hours", 24)), 24 * 30))
        with db_connect() as conn:
            rows = conn.execute("SELECT * FROM samples WHERE ts >= ? ORDER BY ts",
                                (time.time() - hours * 3600,)).fetchall()
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["time_utc"] + [col for _t, col, _ty in COLUMNS])
        for row in rows:
            writer.writerow([time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(row["ts"]))] +
                            [row[col] for _t, col, _ty in COLUMNS])
        return Response(buf.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": f"attachment; filename=t101_last_{hours}h.csv"})

    return app


def main() -> None:
    db_init()
    threading.Thread(target=lambda: asyncio.run(collect_forever()), name="collector", daemon=True).start()
    port = env_int("HISTORIAN_PORT", 8081)
    log.info("historian web UI on http://0.0.0.0:%d", port)
    serve(create_app(), host=env_str("HISTORIAN_BIND", "0.0.0.0"), port=port, threads=6, ident="otlab-historian")


if __name__ == "__main__":
    main()
