#!/usr/bin/env bash
# The isolation core over virtio-pci instead of virtio-mmio: the guest tests
# below run unchanged, through qemu-pci.sh, which swaps each virtio-mmio
# device for its virtio-pci twin on QEMU's PCI root bus (and keeps ECAM
# below 1 GiB). The core finds the devices on the bus, puts their BARs in
# the PCI memory window and gives each queue its own MSI-X vector through
# the GICv2m frame:
#   * isolation.sh: the web app attacked at EL0 (net and rng over PCI)
#   * web.sh on four cores: tokio at EL0, an idle core woken by the network
#     card's receive-queue MSI-X vector
#   * netd.sh: the TCP stack in netd, under load
#   * persist.sh: the volume on virtio-blk-pci, across crashes and reboots
set -euo pipefail
cd "$(dirname "$0")"
export QEMU_AARCH64="$PWD/qemu-pci.sh"
out="$(mktemp)"
trap 'rm -f "$out"' EXIT
check() {
  grep -aq "$1" "$out" || { echo "FAIL  $2"; exit 1; }
  echo "ok    $2"
}

./isolation.sh 2>&1 | tee "$out"
check "device up: virtio-pci (MSI-X) network device" "isolation: the network card is virtio-net-pci with MSI-X"
check "entropy: virtio-rng" "isolation: the entropy device is virtio-rng-pci"

QEMU_SMP=4 ./web.sh 2>&1 | tee "$out"
check "device up: virtio-pci (MSI-X) network device" "web: the network card is virtio-net-pci with MSI-X"
check "woken by the network card's MSI-X vector (GIC" "web: idle cores wait for the receive queue's MSI-X vector"
grep -aE "the network card's interrupt \(GIC [0-9]+\) woke a sleeping core [1-9]" "$out" >/dev/null \
  || { echo "FAIL  web: the MSI-X vector never woke a sleeping core"; exit 1; }
echo "ok    web: the MSI-X vector woke sleeping cores"

./netd.sh 2>&1 | tee "$out"
check "device up: virtio-pci (MSI-X) network device" "netd: the network card is virtio-net-pci with MSI-X"

./persist.sh 2>&1 | tee "$out"
check "persistent volume: synced data survives" "persist: the volume on virtio-blk-pci"
echo "ok    the core runs over virtio-pci: network, entropy and disk"
