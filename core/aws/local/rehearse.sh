#!/usr/bin/env bash
# The AWS tests, rehearsed on one Linux machine: three network namespaces
# stand in for the three instances (each its own address, its own iptables
# and tc, so a cut is a real dropped packet), each runs the node agent
# (node/labnode.py), and the driver (driver/lab.py) runs here as the client
# instance does on AWS. The same stages and scenarios, the same driver code;
# what differs is the network (a local bridge, not three zones) and the disk.
#
#   sudo local/rehearse.sh [stage NAME... | scenario NAME... | all]   (default: all)
#
# Needs root (namespaces, iptables, tc), python3, iperf3, fio, iproute2,
# iptables, and the Linux builds of sqlrep and objstore:
#   (cd ../guest/linux/sqlrep && ./build.sh host)
#   (cd ../guest/linux/objstore && cargo build --release --target "$(rustc -vV | sed -n 's/host: //p')")
# or LAB_SQLREP=... LAB_OBJSTORE=... pointing at them. boto3 for the S3 suite
# (pip install boto3), else that check is skipped. LAB_BUNDLE=DIR (an
# unpacked core-kvm-<arch> nightly bundle) adds the core's own boot tests.
# LAB_RAW=1 puts each node's object store and database on raw block devices
# (loop devices here; partitions of an EBS volume on AWS) instead of files.
# Results: LAB_RESULTS (default ./results-local).
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
core="$(dirname "$here")"
(( EUID == 0 )) || { echo "rehearse.sh: run as root (network namespaces, iptables)"; exit 2; }
for t in ip iptables tc iperf3 fio python3; do command -v "$t" >/dev/null || { echo "rehearse.sh: need $t"; exit 2; }; done
host="$(rustc -vV 2>/dev/null | sed -n 's/host: //p' || true)"
host="${host:-$(uname -m)-unknown-linux-gnu}"
sqlrep="${LAB_SQLREP:-$core/guest/linux/sqlrep/target/$host/release/sqlrep}"
objstore="${LAB_OBJSTORE:-$core/guest/linux/objstore/target/$host/release/objstore}"
for b in "$sqlrep" "$objstore"; do [[ -x $b ]] || { echo "rehearse.sh: no $b (see the top of this script)"; exit 2; }; done

tmp="$(mktemp -d /tmp/lab-rehearse.XXXXXX)"
br=labbr0 net=10.77.0
token="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
echo "$token" > "$tmp/token"
pids=()
cleanup() {
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  for i in 0 1 2; do
    ip netns pids "lab$i" 2>/dev/null | xargs -r kill -9 2>/dev/null || true
    ip netns del "lab$i" 2>/dev/null || true
  done
  ip link del "$br" 2>/dev/null || true
  iptables -D FORWARD -i "$br" -o "$br" -j ACCEPT 2>/dev/null || true
  for l in "${loops[@]}"; do losetup -d "$l" 2>/dev/null || true; done
  rm -f /dev/labraw-*
  [[ -n ${LAB_KEEP:-} ]] || rm -rf "$tmp"
}
loops=()
trap cleanup EXIT
cleanup_old() { for i in 0 1 2; do ip netns del "lab$i" 2>/dev/null || true; done; ip link del "$br" 2>/dev/null || true; }
cleanup_old

ip link add "$br" type bridge
# Where Docker has set FORWARD to DROP with br_netfilter loaded (GitHub's
# runners), bridged frames between the namespaces would be dropped.
iptables -I FORWARD -i "$br" -o "$br" -j ACCEPT 2>/dev/null || true
ip addr add "$net.1/24" dev "$br"
ip link set "$br" up
for i in 0 1 2; do
  ns="lab$i" a="$net.$((11 + i))"
  ip netns add "$ns"
  ip link add "vlab$i" type veth peer name eth0 netns "$ns"
  ip link set "vlab$i" master "$br" up
  ip -n "$ns" addr add "$a/24" dev eth0
  ip -n "$ns" link set eth0 up
  ip -n "$ns" link set lo up
  ip -n "$ns" route add default via "$net.1"
  mkdir -p "$tmp/n$i"
  ip netns exec "$ns" python3 "$here/node/labnode.py" agent --listen "$a:7999" --token-file "$tmp/token" --home "$tmp/n$i" \
    > "$tmp/agent$i.log" 2>&1 &
  pids+=($!)
  disown
done
for i in 0 1 2; do
  for _ in $(seq 50); do
    curl -sf -H "X-Lab-Token: $token" "http://$net.$((11 + i)):7999/ping" > /dev/null && break
    sleep 0.1
  done
done

raw=null
if [[ -n ${LAB_RAW:-} ]]; then
  for i in 0 1 2; do
    for what in obj:1G sql:512M; do
      truncate -s "${what#*:}" "$tmp/n$i/${what%%:*}.img"
      l=$(losetup -f --show "$tmp/n$i/${what%%:*}.img")
      loops+=("$l")
      ln -sf "$l" "/dev/labraw-n$i-${what%%:*}"
    done
  done
  raw='{"objstore": "/dev/labraw-n{id}-obj", "sqlrep": "/dev/labraw-n{id}-sql"}'
fi
arch="$(uname -m)"
bundle="{}"
[[ -n ${LAB_BUNDLE:-} ]] && bundle="{\"$arch\": \"$LAB_BUNDLE\"}"
cat > "$tmp/cluster.json" <<EOF
{
  "name": "local",
  "token": "$token",
  "agent_port": 7999,
  "nodes": [
    {"id": 0, "ip": "$net.11", "az": "ns-a", "arch": "$arch", "type": "netns"},
    {"id": 1, "ip": "$net.12", "az": "ns-b", "arch": "$arch", "type": "netns"},
    {"id": 2, "ip": "$net.13", "az": "ns-c", "arch": "$arch", "type": "netns"}
  ],
  "bin": {"sqlrep": "$sqlrep", "objstore": "$objstore"},
  "app": "$here/node/labapp.py",
  "data": "$tmp/n{id}/data",
  "raw": $raw,
  "fio": null,
  "bundle": $bundle,
  "s3test": "$core/guest/linux/objstore/test/s3test.py",
  "lease_ms": 1000,
  "hb_ms": 100
}
EOF
args=("$@")
(( ${#args[@]} )) || args=(all)
LAB_RESULTS="${LAB_RESULTS:-$PWD/results-local}" python3 "$here/driver/lab.py" "$tmp/cluster.json" "${args[@]}"
