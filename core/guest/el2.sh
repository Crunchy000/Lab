#!/usr/bin/env bash
# The core started at EL2 (`-M virt,virtualization=on`, through
# qemu-el2.sh), as on bare metal, on a CPU with VHE (Neoverse N1, AWS
# Graviton 2's core): it stays at EL2 with HCR_EL2.E2H and TGE, where it
# can later host VMs, and runs exactly as at EL1 (asm/el2.S):
#   * web.sh on four cores: EL0 processes, faults and restarts, the tick
#     and nap timers, PSCI CPU_ON (SMC) for the other cores, wake-up SGIs
#   * hostile.sh: containers crashing on four cores, restarted there
#   * threads.sh on four cores: an unmap under a reading thread (TLB invalidation)
#   * the same web.sh with a GICv3 (system registers at EL2)
# and on a CPU without VHE (the Cortex-A57) the core drops to EL1 (run.sh).
set -euo pipefail
cd "$(dirname "$0")"
export QEMU_AARCH64="$PWD/qemu-el2.sh"
out="$(mktemp)"
trap 'rm -f "$out"' EXIT
check() {
  grep -aq "$1" "$out" || { echo "FAIL  $2"; exit 1; }
  echo "ok    $2"
}

QEMU_SMP=4 ./web.sh 2>&1 | tee "$out"
check "level: EL2 with VHE" "web: the core runs at EL2 with VHE"
check "smp: 4 core(s)" "web: four cores started (PSCI over SMC)"
check "/hang: contained" "web: a hung process is preempted by the tick and restarted"
check "core: app exited normally" "web: the server at EL0 ran to the end"

./hostile.sh 2>&1 | tee "$out"
check "one container could not stop the machine" "hostile: crashing containers on four cores, at EL2"

QEMU_SMP=4 ./threads.sh 2>&1 | tee "$out"
grep -aE "ok    shootdown: unmapping stopped a thread reading on the same pinned core [0-9]+ at once" "$out" >/dev/null \
  || { echo "FAIL  threads: an unmap under a reading thread, at EL2"; exit 1; }
echo "ok    threads: an unmap under a reading thread, at EL2"

QEMU_GIC3_REAL="$PWD/qemu-el2.sh" QEMU_AARCH64="$PWD/qemu-gic3.sh" QEMU_SMP=4 ./web.sh 2>&1 | tee "$out"
check "level: EL2 with VHE" "web, GICv3: the core runs at EL2 with VHE"
check "interrupts: GICv3" "web, GICv3: the core drives a GICv3 from EL2"
check "core: app exited normally" "web, GICv3: the server at EL0 ran to the end"

QEMU_EL2_CPU=cortex-a57 ./run.sh 2>&1 | tee "$out"
check "guest: all tests passed" "no VHE (Cortex-A57): started at EL2, the guest drops to EL1 and passes"
echo "ok    the core runs at EL2 with VHE: processes, timers, cores, TLB shootdown, GICv2 and GICv3"
