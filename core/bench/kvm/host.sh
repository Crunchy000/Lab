#!/usr/bin/env bash
# Host setup and teardown for kvm.py (needs sudo).
#   host.sh up    stop the fuzz campaign, governor performance, tap-bench up
#                 (WIDE_PORTS=1: also tcp_tw_reuse=1 and ports 1024-65535)
#   host.sh down  undo all of it (safe to run more than once)
# The state before `up` is kept in $STATE so `down` restores exactly that.
set -uo pipefail
STATE="${STATE:-$HOME/.lab-bench-host-state}"
GUEST_MAC=52:54:00:12:34:56   # QEMU's default MAC for the first NIC
case "${1:-}" in
up)
  if [[ ! -f $STATE ]]; then
    { echo "fuzz_active=$(systemctl --user is-active fuzz-campaign)"
      echo "governor=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor)"
      echo "tw_reuse=$(sysctl -n net.ipv4.tcp_tw_reuse)"
      echo "port_range=\"$(sysctl -n net.ipv4.ip_local_port_range)\""; } > "$STATE"
  fi
  . "$STATE"
  if [[ $fuzz_active == active ]]; then
    systemctl --user stop fuzz-campaign
    sleep 2; pkill -f -- "$HOME/projects/fuzz-campaign/Lab/core" 2>/dev/null || true
  fi
  echo performance | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor >/dev/null
  if ! ip link show tap-bench >/dev/null 2>&1; then
    sudo ip tuntap add tap-bench mode tap user "$USER"
    sudo ip addr add 10.0.2.2/24 dev tap-bench
    sudo ip link set tap-bench address 52:55:0a:00:02:02 up
  fi
  sudo ip neigh replace 10.0.2.15 lladdr $GUEST_MAC dev tap-bench nud permanent
  # A Connection: close load against one address (the lambda runs) leaves the
  # host's TIME_WAIT sockets filling its ephemeral port range within seconds
  # whenever the host closes first, and every connect() then searches it for
  # a free port (540 us a call, 80% of wrk's time). This widens the range and
  # allows reuse; it only delays that, so keep the runs short or few.
  if [[ ${WIDE_PORTS:-} == 1 ]]; then
    sudo sysctl -qw net.ipv4.tcp_tw_reuse=1 net.ipv4.ip_local_port_range="1024 65535"
  fi
  echo "up: fuzz was $fuzz_active (now $(systemctl --user is-active fuzz-campaign)), governor $governor -> $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor), tap-bench up"
  ;;
down)
  ip link show tap-bench >/dev/null 2>&1 && sudo ip link del tap-bench
  if [[ -f $STATE ]]; then
    . "$STATE"
    echo "$governor" | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor >/dev/null
    [[ -n ${tw_reuse:-} ]] && sudo sysctl -qw net.ipv4.tcp_tw_reuse="$tw_reuse"
    [[ -n ${port_range:-} ]] && sudo sysctl -qw net.ipv4.ip_local_port_range="$port_range"
    [[ $fuzz_active == active ]] && systemctl --user start fuzz-campaign
    rm -f "$STATE"
  fi
  echo "down: governor $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor), fuzz-campaign $(systemctl --user is-active fuzz-campaign), tap-bench $(ip link show tap-bench >/dev/null 2>&1 && echo present || echo removed)"
  ;;
*) echo "usage: host.sh up|down"; exit 2 ;;
esac
