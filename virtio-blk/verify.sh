#!/usr/bin/env bash
# Verify all proofs, then run the driver against QEMU's virtio-blk device:
# from the host over qtest, then inside aarch64 and x86_64 VM guests.
#   ./verify.sh            verify + host test + both guests
#   ./verify.sh --verify   proofs only
#   ./verify.sh --host     verify + host test only
# Needs qemu-system-aarch64 and qemu-system-x86_64 on PATH.
set -euo pipefail
cd "$(dirname "$0")"
VERUS="${VERUS:-$(tools/get-verus.sh)}"

echo "== verifying (Verus + Z3) =="
"$VERUS" src/main.rs --output-json > target.verify.json 2> target.verify.log || {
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

for arch in aarch64 x86_64; do
  echo "== testing inside a $arch VM guest =="
  guest/run.sh "$arch"
done
