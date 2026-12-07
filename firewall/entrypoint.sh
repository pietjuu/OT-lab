#!/bin/bash
# OT-Lab zone firewall: routes between the four zones and enforces policy.sh
set -euo pipefail
# shellcheck source=lib.sh
source /usr/local/lib/otlab-fw.sh

umask 022
detect_interfaces
# The firewall must never hand lab traffic to the Docker host / internet.
ip route del default 2>/dev/null || true
start_ulogd
apply_policy || log "WARNING: policy.sh had errors - check the lines above (default deny still active)"

trap 'log "reload requested"; apply_policy || log "WARNING: policy.sh had errors (default deny still active)"' HUP
trap 'log "stopping"; exit 0' TERM INT
log "ready - inter-zone traffic is now routed through this firewall"
while true; do
  sleep 3600 &
  wait $! || true
done
