"""
hmi: operator HMI (Level 2 - supervisory).

A web HMI in the ISA-101 "high performance" style: grey process graphic,
colour reserved for abnormal situations. It polls the PLC over Modbus/TCP
(three requests per second, like a typical SCADA driver) and writes
commands/setpoints when an operator clicks.

Security features you will look at in the exercises:
  * operator / viewer roles (HMI_USERS) - default credentials, change them!
  * login throttling, session cookies, a CSRF header check, security headers
  * HMI-side setpoint validation (the PLC validates again: never trust the HMI)
  * an operator action journal (who changed what, when)
  * it talks plain HTTP - look at the login in a packet capture
"""

from __future__ import annotations

import collections
import hmac
import secrets
import threading
import time

from flask import Flask, jsonify, render_template, request, session
from waitress import serve

from .. import tags as T
from ..common import env_float, env_int, env_list, env_str, setup_logging
from ..modbus import ModbusClient, ModbusException

log = setup_logging("hmi")

PLC_HOST = env_str("PLC_HOST", "10.10.1.10")
PLC_PORT = env_int("PLC_PORT", 502)
POLL_S = env_float("HMI_POLL_S", 1.0)

ALARM_PRIORITY = {"SIS_TRIP": 1, "LSHH": 1, "LT_FAULT": 1, "COMM_FAULT": 1,
                  "PUMP_FAIL": 2, "VALVE_FAIL": 2, "LEVEL_HI": 2, "LEVEL_LO": 2, "LSLL": 2,
                  "SP_REJECTED": 3, "PLC_RESTART": 3}

COMMANDS = {
    "start": (T.C_PLANT_RUN, True, "Plant START"),
    "stop": (T.C_PLANT_RUN, False, "Plant STOP"),
    "auto": (T.C_AUTO_MODE, True, "Mode AUTO"),
    "manual": (T.C_AUTO_MODE, False, "Mode MANUAL"),
    "pump_on": (T.C_MAN_PUMP, True, "P-101 manual START"),
    "pump_off": (T.C_MAN_PUMP, False, "P-101 manual STOP"),
    "valve_open": (T.C_MAN_VALVE, True, "XV-102 manual OPEN"),
    "valve_close": (T.C_MAN_VALVE, False, "XV-102 manual CLOSE"),
    "ack": (T.C_ALARM_ACK, True, "Alarm ACK"),
}
SETPOINT_BY_NAME = {name: (reg, lo, hi) for reg, (name, _d, lo, hi) in T.SETPOINTS.items()}


def load_users() -> dict[str, tuple[str, str]]:
    users = {}
    for entry in env_list("HMI_USERS", "operator:operator:operator,viewer:viewer:viewer"):
        parts = entry.split(":")
        if len(parts) == 3:
            users[parts[0]] = (parts[1], parts[2])
    return users


class Poller(threading.Thread):
    """Background SCADA driver: reads the PLC once per second."""

    def __init__(self, client: ModbusClient) -> None:
        super().__init__(name="plc-poller", daemon=True)
        self.client = client
        self.values: dict = {}
        self.ok = False
        self.error = "connecting..."
        self.updated = 0.0
        self.trend: collections.deque = collections.deque(maxlen=int(600 / POLL_S))

    def run(self) -> None:
        was_ok = None
        while True:
            started = time.monotonic()
            try:
                values = T.read_plc_snapshot(self.client)
                self.values, self.ok, self.error, self.updated = values, True, "", time.time()
                self.trend.append((round(self.updated, 1), values["Level"], values["Inflow"],
                                   values["Outflow"], values["PumpStart"], values["PumpStop"]))
            except (ConnectionError, ModbusException, OSError) as exc:
                self.ok, self.error = False, str(exc)
            if self.ok != was_ok:
                if self.ok:
                    log.info("PLC %s:%d communication OK", PLC_HOST, PLC_PORT)
                else:
                    log.error("PLC communication lost: %s", self.error)
                was_ok = self.ok
            time.sleep(max(0.05, POLL_S - (time.monotonic() - started)))


def create_app() -> Flask:
    app = Flask(__name__)
    app.secret_key = env_str("HMI_SECRET_KEY") or secrets.token_hex(32)
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")

    users = load_users()
    client = ModbusClient(PLC_HOST, PLC_PORT, timeout=2.0)
    poller = Poller(client)
    poller.start()
    journal: collections.deque = collections.deque(maxlen=200)
    failures: dict[str, collections.deque] = collections.defaultdict(lambda: collections.deque(maxlen=10))

    def record(action: str, result: str) -> None:
        entry = {"ts": time.time(), "user": session.get("user", "-"), "ip": request.remote_addr,
                 "action": action, "result": result}
        journal.appendleft(entry)
        log.info("OPERATOR %s@%s: %s -> %s", entry["user"], entry["ip"], action, result)

    def require_operator():
        if request.headers.get("X-Requested-With") != "otlab-hmi":
            return jsonify(ok=False, error="missing CSRF header"), 403
        if session.get("role") != "operator":
            return jsonify(ok=False, error="log in as an operator to control the plant"), 403
        return None

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
        return resp

    @app.get("/")
    def index():
        return render_template("index.html", plc=f"{PLC_HOST}:{PLC_PORT}")

    @app.post("/login")
    def login():
        ip = request.remote_addr or "?"
        recent = [t for t in failures[ip] if time.time() - t < 300]
        if len(recent) >= 5:
            log.warning("LOGIN throttled for %s (too many failures)", ip)
            return jsonify(ok=False, error="too many failed logins - wait 5 minutes"), 429
        data = request.get_json(silent=True) or {}
        username, password = str(data.get("username", "")), str(data.get("password", ""))
        expected = users.get(username)
        if expected and hmac.compare_digest(expected[0].encode(), password.encode()):
            session.clear()
            session["user"], session["role"] = username, expected[1]
            log.info("LOGIN success user=%s role=%s from %s", username, expected[1], ip)
            return jsonify(ok=True, user=username, role=expected[1])
        failures[ip].append(time.time())
        log.warning("LOGIN failed user=%r from %s", username, ip)
        return jsonify(ok=False, error="invalid user name or password"), 401

    @app.post("/logout")
    def logout():
        session.clear()
        return jsonify(ok=True)

    @app.get("/api/state")
    def state():
        return jsonify(
            ok=poller.ok, error=poller.error, age=round(time.time() - poller.updated, 1) if poller.updated else None,
            values=poller.values, user=session.get("user"), role=session.get("role"),
            alarms=[{"name": name, "text": text, "priority": ALARM_PRIORITY.get(name, 3)}
                    for bit, (name, text) in T.ALARM_BITS.items()
                    if poller.values.get("AlarmWord", 0) & (1 << bit)],
            setpoint_limits={name: [lo, hi] for name, (_r, lo, hi) in SETPOINT_BY_NAME.items()},
            journal=list(journal)[:25])

    @app.get("/api/trend")
    def trend():
        return jsonify(points=list(poller.trend))

    @app.post("/api/command")
    def command():
        denied = require_operator()
        if denied:
            return denied
        action = (request.get_json(silent=True) or {}).get("action", "")
        if action not in COMMANDS:
            return jsonify(ok=False, error="unknown command"), 400
        coil, value, label = COMMANDS[action]
        try:
            client.write_coil(coil, value)
            record(label, "OK")
            return jsonify(ok=True)
        except (ConnectionError, ModbusException) as exc:
            record(label, f"FAILED: {exc}")
            return jsonify(ok=False, error=str(exc)), 502

    @app.post("/api/setpoint")
    def setpoint():
        denied = require_operator()
        if denied:
            return denied
        data = request.get_json(silent=True) or {}
        name = data.get("name")
        if name not in SETPOINT_BY_NAME:
            return jsonify(ok=False, error="unknown setpoint"), 400
        reg, lo, hi = SETPOINT_BY_NAME[name]
        try:
            value = float(data.get("value"))
        except (TypeError, ValueError):
            return jsonify(ok=False, error="not a number"), 400
        label = f"Setpoint {name} -> {value:.2f} %"
        if not lo <= value <= hi:               # HMI-side validation (the PLC checks again)
            record(label, f"REJECTED by HMI (allowed {lo:.0f}..{hi:.0f} %)")
            return jsonify(ok=False, error=f"{name} must be between {lo:.0f} and {hi:.0f} %"), 400
        try:
            client.write_register(reg, int(round(value * 100)))
            record(label, "OK")
            return jsonify(ok=True)
        except (ConnectionError, ModbusException) as exc:
            record(label, f"FAILED: {exc}")
            return jsonify(ok=False, error=str(exc)), 502

    return app


def main() -> None:
    app = create_app()
    port = env_int("HMI_PORT", 8080)
    log.info("HMI on http://0.0.0.0:%d  (PLC %s:%d)", port, PLC_HOST, PLC_PORT)
    if "operator:operator:operator" in env_str("HMI_USERS", "operator:operator:operator"):
        log.warning("default HMI credentials in use (operator/operator) - change HMI_USERS in .env")
    serve(app, host=env_str("HMI_BIND", "0.0.0.0"), port=port, threads=8, ident="otlab-hmi")


if __name__ == "__main__":
    main()
