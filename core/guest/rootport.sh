#!/usr/bin/env bash
# Devices behind PCIe root ports, as on an AWS Graviton metal instance
# (and a Raspberry Pi 5, whose RP1 is behind its root complex's port):
# each guest test runs through qemu-rootport.sh, which puts every PCI
# device behind a `pcie-root-port` of its own, so bus 0 has only the host
# bridge and the ports. The core gives each port bus `slot + 1` and the
# slot's part of the memory window (hw::PciHost::function), and finds the
# device behind it there; the device's MSI-X writes come up through the
# port (its bus mastering on).
#   * web.sh: virtio-net behind a port, MSI-X through the GICv2m frame
#   * web.sh on a GICv3: the same MSI-X vector as an LPI through the ITS,
#     with the requester id of the bus behind the port (bus << 8)
#   * nvme.sh: the volumes on an NVMe controller behind a port
#   * persist.sh: the volumes on virtio-blk behind a port
set -euo pipefail
cd "$(dirname "$0")"
export QEMU_AARCH64="$PWD/qemu-rootport.sh"
out="$(mktemp)"
plog="$(mktemp)"
trap 'rm -f "$out" "$plog"' EXIT
check() {
  grep -aqE "$1" "$out" || { echo "FAIL  $2"; tail -60 "$out"; exit 1; }
  echo "ok    $2"
}

./web.sh > "$out" 2>&1 || { tail -60 "$out"; echo "FAIL  web.sh behind a root port"; exit 1; }
check "ok    pci: 00:0[0-9a-f]\.0 root port 1b36:000c, bus 0[0-9a-f] behind it: 0[0-9a-f]:00\.0 1af4:1041 virtio network card" "web: the network card is found behind a root port"
check "ok    device up: virtio-pci \(MSI-X\) network device" "web: its MSI-X vectors are set up, through the GICv2m frame"
check "the network card's interrupt \(GIC [0-9]+\) woke a sleeping core" "web: and its interrupts arrive"
echo "ok    web.sh behind a root port"

QEMU_ROOTPORT_REAL="$PWD/qemu-gic3.sh" QEMU_SMP=4 ./web.sh > "$out" 2>&1 || { tail -60 "$out"; echo "FAIL  web.sh on a GICv3 behind a root port"; exit 1; }
check "interrupts: GICv3 .*ITS for MSIs" "gic3: the ITS is set up"
check "root port 1b36:000c, bus 0[0-9a-f] behind it: 0[0-9a-f]:00\.0 1af4:1041 virtio network card" "gic3: the network card is found behind a root port"
check "woken by (the network card's|its) MSI-X vector \(GIC (8[0-9]{3}|9[0-9]{3})\)" "gic3: its MSI-X vector is an LPI through the ITS"
check "the network card's interrupt \(GIC (8[0-9]{3}|9[0-9]{3})\) woke a sleeping core" "gic3: and the LPI arrives (the ITS maps the requester id of the bus behind the port)"
echo "ok    web.sh on a GICv3 behind a root port"

PERSIST_LOG="$plog" ./nvme.sh > "$out" 2>&1 || { tail -60 "$out"; echo "FAIL  nvme.sh behind a root port"; exit 1; }
cat "$plog" >> "$out"
check "root port 1b36:000c, bus 0[0-9a-f] behind it: 0[0-9a-f]:00\.0 1b36:0010 NVMe disk controller" "nvme: the NVMe controller is found behind a root port"
check "ok    the core's volumes run on an NVMe disk" "nvme: the volumes run on it"

PERSIST_LOG="$plog" ./persist.sh > "$out" 2>&1 || { tail -60 "$out"; echo "FAIL  persist.sh behind a root port"; exit 1; }
cat "$plog" >> "$out"
check "root port 1b36:000c, bus 0[0-9a-f] behind it: 0[0-9a-f]:00\.0 1af4:1042 virtio disk" "persist: the virtio disk is found behind a root port"
check "ok    persistent volume: synced data survives" "persist: the volumes run on it"
echo "ok    devices behind PCIe root ports: network (GICv2m and ITS) and disks (NVMe, virtio-blk)"
