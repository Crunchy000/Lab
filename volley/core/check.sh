#!/usr/bin/env bash
# volley on the isolation core under QEMU (TCG, no KVM needed): N parts, one
# process per core (core=I), each running its own TCP (tcp=own), load a
# `volley serve` on the host (10.0.2.2 from the guest, the one destination
# out= allows). The parts print their results to the console, the core
# powers off when the last one exits, and `volley merge` adds them up.
#
#   core/check.sh            2 parts on 2 cores, 3 s
#   N=4 SECS=5 core/check.sh
#
# Needs qemu-system-aarch64, the core (built here from ../core/guest) and a
# host build of volley (cargo build --release).
set -euo pipefail
# To fix: volley ran on the core as a Linux program (svc #0, apptcp), and the
# core has no Linux layer any more. It needs a port to the capability ABI
# (core/CAPABI.md) before this runs again.
echo "volley/core/check.sh: to fix: the core has no Linux layer (core/ROADMAP.md)" >&2
exit 2
here="$(cd "$(dirname "$0")" && pwd)"
guest="$here/../../core/guest"
n="${N:-2}" secs="${SECS:-3}" conns="${CONNS:-8}"
host_volley="$here/../target/release/volley"
[[ -x $host_volley ]] || (cd "$here/.." && cargo build --release -q)
[[ -x $here/out/volley ]] || "$here/build.sh"
(cd "$guest" && cargo build --release --features isolation,linux -q)
tmp="$(mktemp -d)"
spid=
trap 'kill $spid 2>/dev/null || true; rm -rf "$tmp"' EXIT

port="$("$guest/port.sh")"
"$host_volley" serve -p "$port" -w 2 2>/dev/null &
spid=$!

tar --format=ustar --owner=0 --group=0 -C "$guest/linux/rootfs" -cf "$tmp/base.tar" .
dev=()
for ((i = 0; i < n; i++)); do
  printf '%s\0' "volley image=0 core=$i tcp=own out=10.0.2.2:$port run http://10.0.2.2:$port/ -c $conns -d ${secs}s --warmup 1s --part $i/$n --timeout 5s" > "$tmp/cmd$i"
  dev+=(-device "loader,file=$tmp/cmd$i,addr=$(printf '0x%x' $((0x46ff0000 + i * 0x1000))),force-raw=on")
done
log="$tmp/serial.log"
timeout $((secs * 20 + 120)) "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 512M -smp "$n" -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-$guest/target/aarch64-unknown-none/release/core}" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -device "loader,file=$here/out/volley,addr=0x47000000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" "${dev[@]}" \
  -netdev user,id=n0 -device virtio-net-pci,romfile=,netdev=n0 || { cat "$log"; echo "FAIL  QEMU did not power off cleanly"; exit 1; }
[[ -n ${CHECK_LOG:-} ]] && cp "$log" "$CHECK_LOG"
fail() { grep -av "volley-part" "$log" | tail -40; echo "FAIL  $1"; exit 1; }
grep -aq "powering off" "$log" || fail "the core did not finish"
"$host_volley" merge --json "$tmp/merged.json" "$log" || fail "volley merge"
python3 - "$tmp/merged.json" "$n" <<'PY' || fail "the results"
import json, sys
r, n = json.load(open(sys.argv[1])), int(sys.argv[2])
assert r["workers"] == n, r["workers"]
assert r["requests"] > 0, "no requests"
assert r["failures"] == 0, f'{r["failures"]} failures: {r.get("errors")}'
print(f'ok    volley on the core: {n} parts on {n} cores, {r["requests"]} requests, no failures ({r["rps"]:.0f}/s under TCG)')
PY
