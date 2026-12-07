#!/usr/bin/env bash
# Verify all proofs, then run the driver against QEMU's virtio-blk device:
# from the host over qtest, then inside an aarch64 VM guest (QEMU -M virt,
# virtio-pci); then serve HTTP with picoserve over the verified virtio-net
# driver, and attack it under the verified isolation core.
#   ./verify.sh            verify + host test + all guests
#   ./verify.sh --verify   proofs only
#   ./verify.sh --host     verify + host test only
# Needs qemu-system-aarch64 on PATH.
set -euo pipefail
cd "$(dirname "$0")"
VERUS="${VERUS:-$(tools/get-verus.sh)}"

echo "== verifying (Verus + Z3) =="
# VERUS_CFG='feature="pi5"' verifies the Raspberry Pi 5 layout (mmu::DEV_PA).
"$VERUS" src/main.rs ${VERUS_CFG:+--cfg "$VERUS_CFG"} --output-json > target.verify.json 2> target.verify.log || {
  cat target.verify.log; exit 1; }
python3 - <<'PY'
import json
r = json.load(open("target.verify.json"))["verification-results"]
print(f"verified: {r['verified']}  errors: {r['errors']}  success: {r['success']}")
assert r["success"] and r["errors"] == 0 and r["verified"] > 0
PY
rm -f target.verify.json target.verify.log
[[ "${1:-}" == "--verify" ]] && exit 0

echo "== building =="
mkdir -p target
"$VERUS" src/main.rs --compile -- -C opt-level=2 -o target/virtio-blk-test >/dev/null 2>&1 \
  || "$VERUS" src/main.rs --compile -- -C opt-level=2 -o target/virtio-blk-test

echo "== testing against QEMU virtio-blk (qemu-system-aarch64 -M virt, qtest) =="
./target/virtio-blk-test
[[ "${1:-}" == "--host" ]] && exit 0

echo "== testing inside an aarch64 VM guest (QEMU -M virt,highmem-ecam=off) =="
guest/run.sh

echo "== picoserve over virtio-net inside an aarch64 VM guest =="
guest/httpd.sh

echo "== isolation core: picoserve at EL0, attacked from the host (aarch64) =="
guest/isolation.sh

echo "== isolation core: a std program at EL0 through the Linux-style syscalls =="
guest/linux.sh

echo "== isolation core: a tokio HTTP server at EL0, attacked from the host =="
guest/web.sh

echo "== isolation core: two isolated processes, one attacked (aarch64) =="
guest/procs.sh

echo '== persistent volume: /data survives crashes and reboots, a corrupt copy falls back =='
guest/persist.sh

echo '== per-tenant caps: two processes of one tenant share its sockets, disk and heap =='
guest/tenants.sh

echo '== environment files and tenant secrets; tenant numbers nobody wrote stop the boot =='
guest/secrets.sh

echo '== one container cannot stop the machine: unknown system calls, a volume sync or reload, LOAD, a scratch disk, a crash on any of four cores =='
guest/hostile.sh

echo '== getrandom: bytes from the entropy device or a wait, never weaker ones =='
guest/entropy.sh

echo '== UDP through the verified UDP/IP layer, two processes =='
guest/udp.sh

echo "== UDP over the core's rings (verified ring arithmetic) =="
guest/uring.sh

echo '== HTTP/3 (quinn + h3) at EL0 over the UDP rings =='
guest/h3.sh

echo '== signed task bundles: only what the release key signed boots, and nothing unsigned =='
guest/bundle.sh

echo '== per-tenant control: a control task loads only its tenant-signed updates, only into its own tenant =='
guest/control.sh

echo '== threads: clone, futex, condvar, barriers, sleeps under the verified thread table =='
guest/threads.sh

echo '== one TCP server per container: one crashes, the other never notices =='
guest/containers.sh

echo '== TCP server process crashing under load: the core and the app carry on =='
guest/netd.sh

echo '== TLS with ALPN, terminated inside the isolated process =='
guest/tls.sh
