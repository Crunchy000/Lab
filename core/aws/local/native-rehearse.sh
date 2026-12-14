#!/usr/bin/env bash
# lab.py's stages and scenarios against three native nodes, on this
# machine: each node the core in a QEMU VM with the node stage
# (images/node-stage.sh), its "instance" handled by local/qemuctl.py in
# place of driver/ec2ctl.py. So NativeCluster (kills as power cuts,
# restarts from the same disk, cuts, new empty nodes) runs here before it
# runs against instances (lab-aws native).
#
#   aws/local/native-rehearse.sh stage NAME... | scenario NAME... | all
#
# Needs QEMU (aarch64), nc, and the repository's toolchains (the core,
# objstore, sqlrep through Zig).
set -euo pipefail
# To fix: this runs Linux programs on the core, which has no Linux layer
# any more (core/ROADMAP.md, "Removing the Linux layer").
echo "native-rehearse.sh: to fix: the core has no Linux layer (core/ROADMAP.md)" >&2
exit 2
here="$(cd "$(dirname "$0")" && pwd)"
core="$(dirname "$(dirname "$here")")"
tmp="$(mktemp -d)"
port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
ctl=""
cleanup() { [[ -n $ctl ]] && kill "$ctl" 2>/dev/null; pkill -KILL -f "file:$tmp/vm" 2>/dev/null || true; rm -rf "$tmp"; }
trap cleanup EXIT
(cd "$core/guest" && cargo build --release --features isolation,linux -q)
cp "$core/guest/target/aarch64-unknown-none/release/core" "$tmp/core"
for i in 0 1 2; do "$core/images/node-stage.sh" "$tmp/stage$i.img" "10.42.$((i + 1)).51/16" > /dev/null; done
python3 "$here/qemuctl.py" "$port" "$tmp" > "$tmp/qemuctl.log" 2>&1 &
ctl=$!
sleep 1
python3 - "$port" > "$tmp/cluster.json" <<'PY'
import json, sys
print(json.dumps({"name": "native-rehearse", "native": {"ctl": f"http://127.0.0.1:{sys.argv[1]}", "boot_timeout": 120},
                  "nodes": [{"id": i, "ip": f"127.0.0.{11 + i}", "node_ip": f"10.42.{i + 1}.51", "az": "local", "type": "qemu"} for i in range(3)],
                  "app": "", "lease_ms": 1000, "hb_ms": 100}))
PY
sed -i "s|\"app\": \"\"|\"app\": \"$core/aws/node/labapp.py\"|" "$tmp/cluster.json"
rc=0
LAB_RESULTS="${LAB_RESULTS:-$tmp/results}" python3 "$core/aws/driver/lab.py" "$tmp/cluster.json" "$@" || rc=$?
echo "--- qemuctl"; cat "$tmp/qemuctl.log"
exit "$rc"
