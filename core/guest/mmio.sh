#!/usr/bin/env bash
# The core over virtio-mmio instead of virtio-pci: the guest tests below
# run unchanged through qemu-mmio.sh, which swaps each virtio-pci device
# for its virtio-mmio twin (Firecracker's transport). The core finds no
# virtio device on the PCI bus and takes the slots' instead:
#   * isolation.sh: the probe's HTTP server attacked at EL0 (net and rng
#     in slots)
#   * web.sh on four cores: the probe at EL0, an idle core woken by the
#     network card's slot interrupt (level-triggered)
#   * entropy.sh: random_get from virtio-rng-device
# (The volume on virtio-blk-device was the Linux layer's: to fix with
# objstore and sqlrep.)
set -euo pipefail
cd "$(dirname "$0")"
export QEMU_AARCH64="$PWD/qemu-mmio.sh"
out="$(mktemp)"
trap 'rm -f "$out"' EXIT
check() {
  grep -aq "$1" "$out" || { echo "FAIL  $2"; exit 1; }
  echo "ok    $2"
}

./isolation.sh 2>&1 | tee "$out"
check "device up: virtio-mmio v2 network device" "isolation: the network card is virtio-mmio"

QEMU_SMP=4 ./web.sh 2>&1 | tee "$out"
check "device up: virtio-mmio v2 network device" "web: the network card is virtio-mmio"
grep -aE "the network card's interrupt \(GIC [0-9]+\) woke a sleeping core [1-9]" "$out" >/dev/null \
  || { echo "FAIL  web: the slot's interrupt never woke a sleeping core"; exit 1; }
echo "ok    web: the slot's interrupt woke sleeping cores"

./entropy.sh 2>&1 | tee "$out"
check "random_get gives the entropy device" "entropy: virtio-rng-device"
echo "ok    the core runs over virtio-mmio: network and entropy"
