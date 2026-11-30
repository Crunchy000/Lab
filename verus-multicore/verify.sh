#!/usr/bin/env bash
# Verify all proofs, then build and run the multicore demo.
#   ./verify.sh            verify + build + run (2 lanes, 10M items each)
#   ./verify.sh --verify   proofs only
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

echo "== building (opt-level=3) =="
mkdir -p target
"$VERUS" src/main.rs --compile -- -C opt-level=3 -C codegen-units=1 -o target/verus-multicore >/dev/null 2>&1 \
  || "$VERUS" src/main.rs --compile -- -C opt-level=3 -C codegen-units=1 -o target/verus-multicore

echo "== running =="
./target/verus-multicore "${LANES:-2}" "${ITEMS:-10000000}" "${CAP:-1024}" "${BATCH:-64}"
