#!/bin/sh
# Entrypoint for every OT-Lab application container.
#
# 1. Route the other lab zones through the zone firewall. This is the only
#    moment the container needs CAP_NET_ADMIN.
# 2. Level 1 devices get no default route at all (no way out of the plant).
# 3. Drop ALL privileges and run the service as the unprivileged user "otlab".
set -e

if [ -n "${LAB_GATEWAY:-}" ]; then
  ip route replace 10.10.0.0/16 via "$LAB_GATEWAY"
fi
if [ "${LAB_NO_DEFAULT_ROUTE:-0}" = "1" ]; then
  ip route del default 2>/dev/null || true
fi

service="${1:-}"
[ $# -gt 0 ] && shift
case "$service" in
  workstation)
    # interactive machines (EWS, corporate PC): stay root, wait for "docker exec"
    exec sleep infinity ;;
  "")
    echo "usage: otlab-entry <service module> (e.g. plc, hmi.app)"; exit 64 ;;
esac

exec setpriv --reuid=otlab --regid=otlab --init-groups \
     --inh-caps=-all --bounding-set=-all --no-new-privs \
     python3 -m "otlab.${service}" "$@"
