#!/usr/bin/env bash
# =============================================================================
# setup-pi.sh - prepare a Raspberry Pi (or any Debian/Ubuntu machine) for OT-Lab
#
#   * checks the hardware (64-bit OS, RAM, disk)
#   * installs Docker Engine + the Compose plugin (official get.docker.com script)
#   * adds your user to the "docker" group
#   * loads the kernel module the lab firewall needs for its drop log
#
# Safe to run more than once. Run it as your normal user (it uses sudo).
# =============================================================================
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"

C_GRN=$'\e[32m'; C_YLW=$'\e[33m'; C_RED=$'\e[31m'; C_OFF=$'\e[0m'
info() { echo "${C_GRN}==>${C_OFF} $*"; }
warn() { echo "${C_YLW}warning:${C_OFF} $*"; }
die()  { echo "${C_RED}error:${C_OFF} $*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || die "this script is for Linux (Raspberry Pi OS, Debian, Ubuntu)"
[ "$(id -u)" -ne 0 ] || die "run it as your normal user, not as root (it calls sudo where needed)"
command -v sudo >/dev/null || die "sudo is required"

# ---------------------------------------------------------------- hardware
arch=$(uname -m)
case "$arch" in
  aarch64|x86_64) info "architecture $arch: OK" ;;
  armv7l|armv6l)  die "32-bit OS detected ($arch). Install Raspberry Pi OS (64-bit) - Raspberry Pi Imager > Raspberry Pi OS (64-bit)" ;;
  *)              warn "untested architecture $arch" ;;
esac
mem=$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo)
if [ "$mem" -lt 1800 ]; then
  warn "only ${mem} MB RAM: set COMPOSE_PROFILES=softplc in .env (runs without the IDS/SOC)"
else
  info "RAM ${mem} MB: OK (the full lab uses about 400-600 MB)"
fi
free_gb=$(df -Pk . | awk 'NR==2 {printf "%d", $4/1048576}')
[ "$free_gb" -ge 4 ] && info "free disk ${free_gb} GB: OK" || warn "only ${free_gb} GB free disk: the images need about 2.5 GB"

# ---------------------------------------------------------------- Docker
if command -v docker >/dev/null 2>&1; then
  info "Docker is installed: $(docker --version)"
else
  info "installing Docker Engine with the official script from get.docker.com"
  curl -fsSL https://get.docker.com -o /tmp/get-docker.sh
  sudo sh /tmp/get-docker.sh
  rm -f /tmp/get-docker.sh
fi
if ! docker compose version >/dev/null 2>&1 && ! sudo docker compose version >/dev/null 2>&1; then
  info "installing the Docker Compose plugin"
  sudo apt-get update && sudo apt-get install -y docker-compose-plugin
fi
ver=$(sudo docker version --format '{{.Server.Version}}' 2>/dev/null || echo 0)
if ! printf '%s\n%s\n' "28.2.0" "$ver" | sort -V -C; then
  warn "Docker $ver is older than 28.2 - upgrading (the lab's zone routing needs 28.2+)"
  sudo apt-get update && sudo apt-get install -y --only-upgrade docker-ce docker-ce-cli containerd.io docker-compose-plugin
fi
sudo systemctl enable --now docker >/dev/null 2>&1 || true

if id -nG "$USER" | grep -qw docker; then
  info "user $USER is in the docker group"
else
  sudo usermod -aG docker "$USER"
  NEED_RELOGIN=1
  info "added $USER to the docker group"
fi

# ---------------------------------------------------------------- kernel modules
# The firewall container logs dropped packets through NFLOG (nfnetlink_log).
# Containers cannot load kernel modules themselves, so load it here and at boot.
for m in nfnetlink_log xt_NFLOG; do
  sudo modprobe "$m" 2>/dev/null || warn "could not load kernel module $m (the firewall drop log may stay empty)"
done
printf '%s\n' "# OT-Lab: firewall drop log (NFLOG)" nfnetlink_log xt_NFLOG | sudo tee /etc/modules-load.d/otlab.conf >/dev/null
info "kernel modules nfnetlink_log + xt_NFLOG load at boot (/etc/modules-load.d/otlab.conf)"

# ---------------------------------------------------------------- time
if command -v timedatectl >/dev/null && [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" != "yes" ]; then
  warn "the clock is not NTP-synchronised yet: log timestamps may be off (check: timedatectl)"
fi

chmod +x labctl.sh setup-pi.sh 2>/dev/null || true
if [ ! -f .env ]; then
  cp .env.example .env
  info "created .env from .env.example (your settings; not tracked by git)"
fi
echo
info "setup complete."
if [ "${NEED_RELOGIN:-0}" = 1 ]; then
  echo "   1. Log out and back in (or reboot) so the docker group applies to you."
  echo "   2. Start the lab:  ./labctl.sh up"
else
  echo "   Start the lab:  ./labctl.sh up"
fi
