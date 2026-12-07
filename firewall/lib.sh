# shellcheck shell=bash
# Helper functions for the OT-Lab zone firewall (sourced by the entrypoint).

ZONES="L1 L2 L3 L4"
declare -A ZONE_NET=([L1]=10.10.1 [L2]=10.10.2 [L3]=10.10.3 [L4]=10.10.4)
declare -A ZONE_NAME=([L1]=control [L2]=supervisory [L3]=operations [L4]=enterprise)
declare -A ZONE_IF=()

log() { echo "[firewall] $*"; }

# Which zone does an address or network belong to?  10.10.2.20 -> L2
zone_of() {
  local addr=$1 z
  for z in $ZONES; do
    if [[ $addr == "${ZONE_NET[$z]}."* ]]; then echo "$z"; return 0; fi
  done
  return 1
}

# Docker names interfaces eth0..eth3 in no guaranteed order: map them by subnet.
detect_interfaces() {
  local z iface tries
  for z in $ZONES; do
    tries=0
    while :; do
      iface=$(ip -o -4 addr show | awk -v net="${ZONE_NET[$z]}." 'index($4, net) == 1 {print $2; exit}')
      [ -n "$iface" ] && break
      tries=$((tries + 1))
      [ $tries -gt 30 ] && { log "no interface in ${ZONE_NET[$z]}.0/24 - is the firewall attached to every zone?"; exit 1; }
      sleep 1
    done
    ZONE_IF[$z]=$iface
    log "zone $z (${ZONE_NAME[$z]}) ${ZONE_NET[$z]}.0/24 on $iface"
  done
}

# conduit NAME SRC DST PROTO [PORT]
conduit() {
  local name=$1 src=$2 dst=$3 proto=$4 port=${5:-}
  local zs zd
  zs=$(zone_of "$src") || { log "conduit $name: source $src is not in a lab zone"; return 1; }
  zd=$(zone_of "$dst") || { log "conduit $name: destination $dst is not in a lab zone"; return 1; }
  local rule=(-A FORWARD -i "${ZONE_IF[$zs]}" -o "${ZONE_IF[$zd]}" -s "$src" -d "$dst" -p "$proto")
  case $proto in
    tcp|udp) rule+=(--dport "$port" -m conntrack --ctstate NEW) ;;
    icmp)    rule+=(--icmp-type echo-request) ;;
  esac
  rule+=(-m comment --comment "$name" -j ACCEPT)
  iptables "${rule[@]}"
  printf '[firewall]   ALLOW %-22s %-15s -> %-15s %s %s\n' "$name" "$src" "$dst" "$proto" "$port"
}

apply_policy() {
  log "applying policy /etc/otlab/firewall/policy.sh"
  iptables -P FORWARD DROP
  iptables -P INPUT DROP
  iptables -P OUTPUT ACCEPT
  iptables -F FORWARD
  iptables -F INPUT
  iptables -F OUTPUT

  # the firewall itself: answer pings, nothing else
  iptables -A INPUT -i lo -j ACCEPT
  iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  iptables -A INPUT -p icmp --icmp-type echo-request -j ACCEPT
  iptables -A INPUT -m limit --limit 20/second --limit-burst 50 \
           -j NFLOG --nflog-group 1 --nflog-prefix "DENY to-firewall"

  # stateful: replies of allowed connections pass
  iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  iptables -A FORWARD -m conntrack --ctstate INVALID -j DROP

  # conduits (the allowlist)
  # shellcheck source=/dev/null
  source /etc/otlab/firewall/policy.sh

  # default deny, logged per zone pair
  local a b
  for a in $ZONES; do
    for b in $ZONES; do
      [ "$a" = "$b" ] && continue
      iptables -A FORWARD -i "${ZONE_IF[$a]}" -o "${ZONE_IF[$b]}" -m limit --limit 20/second --limit-burst 50 \
               -j NFLOG --nflog-group 1 --nflog-prefix "DENY $a->$b"
      iptables -A FORWARD -i "${ZONE_IF[$a]}" -o "${ZONE_IF[$b]}" -j DROP
    done
  done
  iptables -A FORWARD -m limit --limit 20/second --limit-burst 50 -j NFLOG --nflog-group 1 --nflog-prefix "DENY other"
  iptables -A FORWARD -j DROP
  log "policy active: $(iptables -S FORWARD | grep -c ' -j ACCEPT') accept rules, default DENY (logged)"
}

start_ulogd() {
  local plugdir
  plugdir=$(dirname "$(ls /usr/lib/*/ulogd/ulogd_inppkt_NFLOG.so | head -1)")
  mkdir -p /var/log/fw
  cat > /etc/ulogd-otlab.conf <<EOF
[global]
logfile="/var/log/fw/ulogd.log"
loglevel=5
plugin="$plugdir/ulogd_inppkt_NFLOG.so"
plugin="$plugdir/ulogd_raw2packet_BASE.so"
plugin="$plugdir/ulogd_filter_IFINDEX.so"
plugin="$plugdir/ulogd_filter_IP2STR.so"
plugin="$plugdir/ulogd_output_JSON.so"
stack=log1:NFLOG,base1:BASE,ifi1:IFINDEX,ip2str1:IP2STR,json1:JSON

[log1]
group=1

[json1]
sync=1
file="/var/log/fw/firewall.json"
EOF
  ulogd -d -c /etc/ulogd-otlab.conf
  log "drop log (JSON): /var/log/fw/firewall.json"
}
