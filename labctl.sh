#!/usr/bin/env bash
# =============================================================================
# labctl.sh - start, stop and operate the OT-Lab
#   ./labctl.sh help
# =============================================================================
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"

ALL=(--profile '*')          # every profile: so down/status also see scenarios and OpenPLC
C_RED=$'\e[31m'; C_GRN=$'\e[32m'; C_YLW=$'\e[33m'; C_BLD=$'\e[1m'; C_OFF=$'\e[0m'
[ -t 1 ] || { C_RED=""; C_GRN=""; C_YLW=""; C_BLD=""; C_OFF=""; }

die()  { echo "${C_RED}error:${C_OFF} $*" >&2; exit 1; }
info() { echo "${C_GRN}==>${C_OFF} $*"; }
warn() { echo "${C_YLW}warning:${C_OFF} $*" >&2; }

compose() { docker compose "$@"; }
running() { [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = "true" ]; }
need()    { running "$1" || die "container $1 is not running (start the lab with: ./labctl.sh up)"; }
lab_ip()  { hostname -I 2>/dev/null | awk '{print $1}'; }

ensure_env() {   # .env holds your settings and passwords; it is not tracked by git
  if [ ! -f .env ]; then
    [ -f .env.example ] || die ".env.example is missing (is this the ot-lab folder?)"
    cp .env.example .env
    info "created .env from .env.example (edit .env to change settings)"
  fi
}

check_docker() {
  command -v docker >/dev/null || die "Docker is not installed - run ./setup-pi.sh first"
  docker info >/dev/null 2>&1 || die "cannot talk to Docker. Is it running? Are you in the 'docker' group (log out and in after setup-pi.sh)?"
  docker compose version >/dev/null 2>&1 || die "the Docker Compose plugin is missing - run ./setup-pi.sh"
  ensure_env
}

urls() {
  local ip; ip=$(lab_ip); ip=${ip:-<pi-address>}
  local bind; bind=$(grep -E '^LAB_BIND=' .env 2>/dev/null | cut -d= -f2); bind=${bind:-0.0.0.0}
  [ "$bind" = "127.0.0.1" ] && ip=localhost
  cat <<EOF

  ${C_BLD}OT-Lab is reachable at:${C_OFF}
    HMI (operator screen)     http://$ip:8080    operator / operator  (viewer / viewer)
    Historian                 http://$ip:8081
    SOC dashboard             http://$ip:8082    (monitoring profile)
    OpenPLC web UI            http://$ip:8083    openplc / openplc     (openplc profile, via the EWS)

  Engineering workstation:    ./labctl.sh shell ews
  Corporate PC (Level 4):     ./labctl.sh shell corp
EOF
}

usage() {
  cat <<EOF
${C_BLD}OT-Lab control${C_OFF}   usage: ./labctl.sh <command> [args]

 Lab
   up                      build (first time) and start the lab
   down                    stop the lab (data is kept)
   status                  containers, memory use and URLs
   urls                    show the web addresses
   logs [service]          follow logs (all, or e.g. plc, hmi, firewall, ids)
   restart <service>       restart one service (e.g. plc)
   shell <ews|corp|name>   open a shell (ews = engineering workstation, corp = corporate PC)
   build                   rebuild the images (after you changed code)
   update                  git pull + rebuild + restart
   reset                   stop and DELETE all lab data (historian, baseline, certificates)
   doctor                  check the host and the lab for common problems

 Plant
   tags                    live PLC tag view (from the engineering workstation)
   sis-reset               reset the safety trip at the field (refused while level > 90 %)

 Security operations
   alerts [-f]             latest IDS alerts on the console (-f = follow)
   ids-test                check the IDS rules for errors (before reloading)
   ids-reload              reload IDS rules after editing ids/rules/*.rules
   fw-status               firewall rules with hit counters + latest drops
   fw-log [-f]             firewall drop log, readable (-f = follow)
   fw-reload               apply firewall/policy.sh without restarting
   capture <l1|l2|l3|l4|mgmt> [seconds]
                           record a zone's traffic to captures/*.pcap (default 60 s)

 Scenarios (see docs/EXERCISES.md)
   scenario contractor     an unapproved laptop appears in Level 2 and polls the PLC
   scenario rogue          an unknown device is plugged into the Level 1 switch
   scenario change         a hidden engineering change is made from the EWS
   scenario reveal         show what the hidden change was
   scenario foothold       simulate ClickFix initial access: the EWS is compromised and pivots to the PLC
   scenario stop           remove the scenario devices
EOF
}

zone_iface() {
  case "$1" in
    l1|L1) echo br-otl1 ;; l2|L2) echo br-otl2 ;; l3|L3) echo br-otl3 ;;
    l4|L4) echo br-otl4 ;; mgmt) echo br-otmgmt ;;
    *) die "unknown zone '$1' (use l1, l2, l3, l4 or mgmt)" ;;
  esac
}

eve_alerts() {   # $1 = number of lines to scan, $2 = follow
  local filter='select(.event_type=="alert" and .alert.signature_id != 9000090 and .alert.signature_id != 9000091)
    | "\(.timestamp[0:19]) [\(.alert.severity)] \(.alert.signature)  \(.src_ip):\(.src_port // "-") -> \(.dest_ip):\(.dest_port // "-")  (\(.in_iface))"'
  if [ "${2:-}" = "-f" ]; then
    docker exec otlab-ids sh -c "tail -n 0 -F /var/log/suricata/eve.json | jq -r --unbuffered '$filter'"
  else
    docker exec otlab-ids sh -c "tail -n $1 /var/log/suricata/eve.json | jq -r '$filter' | tail -n 40"
  fi
}

fw_log() {
  local filter='"\(.timestamp[0:19]) \(.["oob.prefix"])  \(.src_ip) -> \(.dest_ip)  \({"1":"icmp","6":"tcp","17":"udp"}[(.["ip.protocol"]|tostring)] // .["ip.protocol"])/\(.dest_port // "-")"'
  if [ "${1:-}" = "-f" ]; then
    docker exec otlab-ids sh -c "tail -n 0 -F /fwlog/firewall.json | jq -r --unbuffered '$filter'"
  else
    docker exec otlab-ids sh -c "tail -n 40 /fwlog/firewall.json | jq -r '$filter'"
  fi
}

doctor() {
  local ok=0
  pass() { echo "  ${C_GRN}ok${C_OFF}    $*"; }
  fail() { echo "  ${C_RED}FAIL${C_OFF}  $*"; ok=1; }
  note() { echo "  ${C_YLW}note${C_OFF}  $*"; }
  echo "${C_BLD}Host${C_OFF}"
  local ver; ver=$(docker version --format '{{.Server.Version}}' 2>/dev/null || echo 0)
  if printf '%s\n%s\n' "28.2.0" "$ver" | sort -V -C; then pass "Docker $ver"; else
    fail "Docker $ver is older than 28.2: upgrade it (sudo apt-get update && sudo apt-get install --only-upgrade docker-ce)"; fi
  local mem; mem=$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo)
  [ "$mem" -ge 1800 ] && pass "RAM ${mem} MB" || note "RAM ${mem} MB: consider COMPOSE_PROFILES=softplc (no IDS) in .env"
  if [ -e /proc/sys/net/bridge/bridge-nf-call-iptables ] && [ "$(cat /proc/sys/net/bridge/bridge-nf-call-iptables)" = 1 ]; then
    note "br_netfilter is active: fine on Docker >= 28.2 (the lab bridges are marked as trusted)"
  fi
  grep -q nfnetlink_log /proc/net/netfilter/nf_log 2>/dev/null && pass "NFLOG available (firewall drop log)" \
    || note "nfnetlink_log not loaded (the firewall drop log needs it): sudo modprobe nfnetlink_log"
  echo "${C_BLD}Lab${C_OFF}"
  local c
  for c in otlab-firewall otlab-field-io otlab-hmi otlab-opcua-gw otlab-historian; do
    running "$c" && pass "$c running" || fail "$c not running"
  done
  if running otlab-plc; then pass "otlab-plc running (soft PLC)"
  elif running otlab-openplc; then
    pass "otlab-openplc running"
    running otlab-ews-webproxy && pass "OpenPLC web UI relay on the EWS running (port 8083)" \
      || fail "otlab-ews-webproxy not running: the OpenPLC web UI (port 8083) is unreachable"
  else fail "no PLC running (profile softplc or openplc)"; fi
  if running otlab-hmi; then
    if docker logs --tail 200 otlab-hmi 2>&1 | grep -q "communication OK\|communication restored"; then
      pass "HMI (L2) reaches the PLC (L1) through the firewall"
    else fail "HMI cannot reach the PLC: check ./labctl.sh logs firewall"; fi
  fi
  if running otlab-ids; then
    pass "IDS running"
    docker exec otlab-ids sh -c 'test -s /var/log/suricata/eve.json' && pass "IDS is writing events" || fail "IDS writes no events yet"
  else note "IDS not running (monitoring profile off?)"; fi
  running otlab-soc && pass "SOC dashboard running" || note "SOC dashboard not running"
  return $ok
}

cmd=${1:-help}
[ $# -gt 0 ] && shift
case "$cmd" in
  help|-h|--help) usage ;;
  up)
    check_docker
    mkdir -p captures
    info "starting the lab (the first start builds the images: 10-20 minutes on a Pi 4)"
    compose up -d --remove-orphans
    info "waiting for the plant to come up"; sleep 8
    compose ps --format 'table {{.Name}}\t{{.Status}}'
    urls ;;
  down)   check_docker; compose "${ALL[@]}" down ;;
  status)
    check_docker
    compose "${ALL[@]}" ps --format 'table {{.Name}}\t{{.Status}}\t{{.Ports}}'
    mapfile -t ids < <(compose "${ALL[@]}" ps -q)
    if [ ${#ids[@]} -gt 0 ]; then
      echo; docker stats --no-stream --format 'table {{.Name}}\t{{.MemUsage}}\t{{.CPUPerc}}' "${ids[@]}" 2>/dev/null || true
    fi
    urls ;;
  urls)   urls ;;
  logs)   check_docker; compose "${ALL[@]}" logs -f --tail=100 "$@" ;;
  restart) check_docker; [ $# -ge 1 ] || die "usage: ./labctl.sh restart <service>"; compose restart "$@" ;;
  shell)
    target=${1:-ews}
    case "$target" in ews) target=otlab-ews ;; corp|corp-ws) target=otlab-corp-ws ;; otlab-*) ;; *) target="otlab-$target" ;; esac
    need "$target"
    if docker exec "$target" sh -c 'command -v bash' >/dev/null 2>&1; then docker exec -it "$target" bash
    else docker exec -it "$target" sh; fi ;;
  build)  check_docker; compose build ;;
  update)
    check_docker
    git pull --ff-only
    compose build
    compose up -d --remove-orphans ;;
  reset)
    check_docker
    read -r -p "Delete ALL lab data (historian history, SOC baseline, OPC UA certificates)? [y/N] " a
    [ "${a,,}" = "y" ] || exit 0
    compose "${ALL[@]}" down -v --remove-orphans
    info "all lab data deleted. Start fresh with: ./labctl.sh up" ;;
  doctor) check_docker; doctor ;;

  tags)      need otlab-ews; docker exec -it otlab-ews plc-tags --watch ;;
  sis-reset)
    need otlab-field-io
    docker kill -s USR1 otlab-field-io >/dev/null
    sleep 1; docker logs --tail 3 otlab-field-io 2>&1 | grep -i "sis" || true ;;

  alerts)     need otlab-ids; eve_alerts 20000 "${1:-}" ;;
  ids-test)
    need otlab-ids
    docker exec otlab-ids suricata -T -c /etc/suricata/otlab.yaml -l /tmp 2>&1 | grep -Ev '^\s*$' | tail -n 15 ;;
  ids-reload)
    need otlab-ids
    docker kill -s USR2 otlab-ids >/dev/null
    sleep 4; docker logs --tail 5 otlab-ids 2>&1 | grep -i "reload\|error\|warn" || true
    info "rules reloaded (check ./labctl.sh logs ids for rule errors)" ;;
  fw-status)  need otlab-firewall; docker exec otlab-firewall fw-status ;;
  fw-log)     need otlab-ids; fw_log "${1:-}" ;;
  fw-reload)
    need otlab-firewall
    docker kill -s HUP otlab-firewall >/dev/null
    sleep 2; docker logs --tail 15 otlab-firewall 2>&1 | sed -n '/applying policy/,$p' ;;
  capture)
    need otlab-ids
    [ $# -ge 1 ] || die "usage: ./labctl.sh capture <l1|l2|l3|l4|mgmt> [seconds]"
    iface=$(zone_iface "$1"); secs=${2:-60}
    [[ $secs =~ ^[0-9]+$ ]] || die "seconds must be a number"
    file="$1-$(date +%Y%m%d-%H%M%S).pcap"
    info "capturing $iface for $secs s -> captures/$file"
    docker exec otlab-ids timeout "$secs" tcpdump -i "$iface" -nn -U -Z root -w "/captures/$file" || true
    docker exec otlab-ids chown "$(id -u):$(id -g)" "/captures/$file" 2>/dev/null || true
    info "done: captures/$file  (open it in Wireshark, or: ./labctl.sh shell ews -> tshark -r /captures/$file)" ;;

  scenario)
    check_docker
    case "${1:-}" in
      contractor) compose --profile scenarios up -d contractor-laptop
                  info "a contractor laptop (10.10.2.66) is now in Level 2. Find it." ;;
      rogue)      compose --profile scenarios up -d rogue-device
                  info "an unknown device is now on the Level 1 switch. Find it." ;;
      change)     need otlab-ews; docker exec otlab-ews lab-change-scenario ;;
      reveal)     need otlab-ews; docker exec otlab-ews lab-change-scenario --reveal ;;
      foothold)   need otlab-ews
                  compose --profile scenarios up -d attacker-c2
                  cat <<'EOF'

  Simulating initial access (ClickFix-style) - TEACHING SIMULATION:
    1. An engineer on the workstation (EWS) opened a fake "verify you are
       human" page and was told to paste and run a command.
    2. That command is represented here by launching 'lab-foothold' on the EWS.
    3. The workstation now beacons to the attacker host 10.10.2.67 and an
       operator runs a short playbook, pivoting toward the PLC.

  Investigate with:
    ./labctl.sh logs ids        the SOC dashboard (Assets / Alerts / Communications / Modbus / Baseline)
    docker logs -f otlab-attacker-c2    (watch the attacker's side of the session)
EOF
                  docker exec -d otlab-ews lab-foothold 10.10.2.67 4444
                  info "foothold launched on the EWS; it is calling back to 10.10.2.67." ;;
      stop)       running otlab-ews && docker exec otlab-ews pkill -f lab-foothold >/dev/null 2>&1 || true
                  compose --profile scenarios rm -sf contractor-laptop rogue-device attacker-c2 ;;
      *) die "usage: ./labctl.sh scenario <contractor|rogue|change|reveal|foothold|stop>" ;;
    esac ;;
  *) usage; exit 1 ;;
esac
