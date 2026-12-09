#!/usr/bin/env bash
# The core with a GICv3 (`-M virt,gic-version=3`, through qemu-gic3.sh), as
# on AWS Graviton, instead of QEMU's default GICv2. The core reads which
# controller it has from the device tree and drives a GICv3 through its
# system registers, each core's redistributor and affinity routing:
#   * web.sh on four cores: the tick and nap timers, wake-up SGIs between
#     cores, and the network card's MSI-X vector, through the ITS as an LPI
#     (8192 and up), routed to a sleeping core
#   * hostile.sh: containers crashing on four cores, restarted there
#   * threads.sh on four cores: an unmap under a reading thread,
#     and on twenty: every vCPU runs, those of the second cluster too
set -euo pipefail
cd "$(dirname "$0")"
export QEMU_AARCH64="$PWD/qemu-gic3.sh"
out="$(mktemp)"
trap 'rm -f "$out"' EXIT
check() {
  grep -aq "$1" "$out" || { echo "FAIL  $2"; exit 1; }
  echo "ok    $2"
}

QEMU_SMP=4 ./web.sh 2>&1 | tee "$out"
check "interrupts: GICv3" "web: the core drives a GICv3"
check "smp: 4 core(s), each process pinned to one" "web: four cores started, each process pinned to one"
grep -aE "the network card's interrupt \(GIC [0-9]+\) woke a sleeping core [1-9]" "$out" >/dev/null \
  || { echo "FAIL  web: the network card's interrupt never woke a sleeping core through the GICv3"; exit 1; }
echo "ok    web: the network card's interrupt, routed by affinity, woke sleeping cores"
check "affinity routing, ITS for MSIs" "web: the ITS is set up"
grep -aE "woken by (the network card's|its) MSI-X vector \(GIC (8[0-9]{3}|9[0-9]{3})\)" "$out" >/dev/null \
  || { echo "FAIL  web: the network card's MSI-X vector is not an LPI through the ITS"; exit 1; }
echo "ok    web: the network card's MSI-X vector is an LPI, through the ITS"

./hostile.sh 2>&1 | tee "$out"
check "one container could not stop the machine" "hostile: crashing containers on four cores, with a GICv3"

QEMU_SMP=4 ./threads.sh 2>&1 | tee "$out"
grep -aE "ok    shootdown: unmapping stopped a thread reading on the same pinned core [0-9]+ at once" "$out" >/dev/null \
  || { echo "FAIL  threads: an unmap under a reading thread, with a GICv3"; exit 1; }
echo "ok    threads: an unmap under a reading thread, with a GICv3"
# More cores than a GICv2 reaches and than one QEMU cluster holds (16):
# cores 16 to 19 have Aff1 = 1 (arch::mpidr_of), as a Graviton's many do.
QEMU_SMP=20 ./threads.sh 2>&1 | tee "$out"
check "smp: 20 core(s) running" "threads: all 20 vCPUs run, past QEMU's cluster of 16"
check "threads: all ok" "threads: the program passes on 20 cores"
echo "ok    the core runs on a GICv3: timers, SGIs between cores, MSI-X through the ITS"
