#!/usr/bin/env bash
# One command, the whole story, on QEMU:
#   1. the proofs run (Verus), and with --mutants every planted bug is rejected
#   2. a real tokio + hyper web server runs at EL0 in the VM and answers
#      HTTP/1.1 and HTTP/2
#   3. two such processes run side by side, isolated from each other; the host
#      attacks one (panic, bad memory access, hang) and the other carries on
# See ASSURANCE.md for what is proven, tested and trusted.
#   ./demo.sh             proofs + both guest demos
#   ./demo.sh --mutants   also plant 40 bugs and show each is rejected (slow)
# Needs qemu-system-aarch64 on PATH (see tools/ for a build recipe).
set -euo pipefail
cd "$(dirname "$0")"
VERUS="${VERUS:-$(tools/get-verus.sh)}"
bar() { printf '\n\033[1m== %s ==\033[0m\n' "$1"; }

bar "1. proofs (Verus)"
./verify.sh --verify
if [[ "${1:-}" == "--mutants" ]]; then
  bar "1b. do the proofs have teeth? plant 40 bugs"
  python3 tests/mutants.py "$VERUS" | tail -4
fi

bar "2. a tokio + hyper server at EL0: HTTP/1.1, HTTP/2, attacks, restarts"
guest/web.sh 2>&1 | grep -E "^(ok|FAIL)" | grep -vE "^ok    (clock|MMU|device|scheduler|process)"

bar "3. two isolated processes; attack one, the other carries on"
guest/procs.sh 2>&1 | grep -E "^(ok|FAIL)" | grep -vE "^ok    (clock|MMU|device|scheduler|process [0-9] loaded)"

bar "done"
echo "Proven, tested and trusted: ASSURANCE.md"
