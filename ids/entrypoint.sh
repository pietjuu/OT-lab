#!/bin/sh
# OT-Lab IDS entrypoint: wait for the zone bridges, keep logs small, run Suricata.
set -eu

LOG_DIR=/var/log/suricata
EVE_MAX_MB="${EVE_MAX_MB:-150}"
IFACES="br-otl1 br-otl2 br-otl3 br-otl4"
mkdir -p "$LOG_DIR"

for iface in $IFACES; do
  tries=0
  until ip link show "$iface" >/dev/null 2>&1; do
    [ "$tries" -eq 0 ] && echo "[ids] waiting for zone bridge $iface (created by docker compose) ..."
    tries=$((tries + 1))
    if [ "$tries" -gt 90 ]; then
      echo "[ids] $iface not found - start the whole lab with ./labctl.sh up"; exit 1
    fi
    sleep 2
  done
done

# Logs live on a RAM disk (protects the SD card). Truncate eve.json when it
# grows too large - Suricata appends, so it simply continues at the start.
(
  while true; do
    sleep 60
    for f in "$LOG_DIR/eve.json" "$LOG_DIR/suricata.log" "$LOG_DIR/stats.log"; do
      if [ -f "$f" ] && [ "$(stat -c %s "$f")" -gt $((EVE_MAX_MB * 1024 * 1024)) ]; then
        echo "[ids] $(basename "$f") larger than ${EVE_MAX_MB} MB - truncating"
        : > "$f"
      fi
    done
  done
) &

umask 022
echo "[ids] Suricata sensor on: $IFACES"
echo "[ids] reload rules after editing ids/rules/*.rules with: ./labctl.sh ids-reload"
exec suricata -c /etc/suricata/otlab.yaml --af-packet -l "$LOG_DIR"
