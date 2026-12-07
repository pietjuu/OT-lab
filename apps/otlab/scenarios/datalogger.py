"""
Scenario: an unapproved data logger polls the PLC.

A contractor connected a laptop with a "handy" logging tool. It only READS
(identifies the device, then polls the process values every few seconds),
but it is not in the asset register, not in the firewall policy and not in
the IDS allowlists. Your job is to notice it and work out what it is doing.

Started by:   ./labctl.sh scenario contractor   (laptop in Level 2)
              ./labctl.sh scenario rogue        (device plugged into the Level 1 switch)
Stopped by:   ./labctl.sh scenario stop
"""

from __future__ import annotations

import time

from .. import tags as T
from ..common import env_float, env_str, setup_logging
from ..modbus import ModbusClient, ModbusException

log = setup_logging("datalogger")


def main() -> None:
    target = env_str("TARGET", "10.10.1.10")
    interval = env_float("INTERVAL_S", 5.0)
    client = ModbusClient(target, 502, timeout=3)
    identified = False
    while True:
        try:
            if not identified:
                identified = True
                try:
                    log.info("device identification: %s", client.read_device_identification(2))
                except ModbusException as exc:
                    log.info("device identification not supported: %s", exc)
            values = T.read_plc_snapshot(client)
            log.info("logged: level %.1f %% | pump %s | state %s",
                     values["Level"], "RUN" if values["PumpRunning"] else "OFF", values["PlantStateText"])
        except (ConnectionError, OSError) as exc:
            log.warning("cannot reach %s: %s", target, exc)
        time.sleep(interval)


if __name__ == "__main__":
    main()
