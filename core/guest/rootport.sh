#!/usr/bin/env bash
# Devices behind PCIe root ports, as on an AWS Graviton metal instance:
# each guest test runs through qemu-rootport.sh, which puts every PCI
# device behind a `pcie-root-port` of its own, so bus 0 has only the host
# bridge and the ports. The core gives each port bus `slot + 1` and the
# slot's part of the memory window (hw::PciHost::function), and finds the
# device behind it there; the device's MSI-X writes come up through the
# port (its bus mastering on).
#   * web.sh: virtio-net behind a port, MSI-X through the GICv2m frame
#   * web.sh on a GICv3: the same MSI-X vector as an LPI through the ITS,
#     with the requester id of the bus behind the port (bus << 8)
#   * an NVMe controller and a virtio-blk disk, each behind a port, found
#     there (the volumes that ran on them were the Linux layer's: to fix
#     with objstore and sqlrep, ROADMAP.md)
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

# The disks: found behind their ports with the probe running beside them.
(cd linux/probe && cargo build --release -q --target aarch64-unknown-none)
printf 'restarts=0 probe\0' > "$plog.cmd"
truncate -s 1M "$plog.nvme" "$plog.blk"
timeout 120 "$QEMU_AARCH64" -M virt,highmem-ecam=off -cpu cortex-a57 -m 256M -display none \
  -nodefaults -no-reboot -serial "file:$out" -semihosting-config enable=on,target=native \
  -kernel target/aarch64-unknown-none/release/core \
  -device "loader,file=linux/probe/target/aarch64-unknown-none/release/probe,addr=0x47000000,force-raw=on" \
  -device "loader,file=$plog.cmd,addr=0x46ff0000,force-raw=on" \
  -drive "if=none,file=$plog.nvme,format=raw,id=d0" -device nvme,drive=d0,serial=lab0 \
  -drive "if=none,file=$plog.blk,format=raw,id=d1" -device virtio-blk-pci,drive=d1 || true
rm -f "$plog.cmd" "$plog.nvme" "$plog.blk"
check "root port 1b36:000c, bus 0[0-9a-f] behind it: 0[0-9a-f]:00\.0 1b36:0010 NVMe disk controller" "disks: the NVMe controller is found behind a root port"
check "root port 1b36:000c, bus 0[0-9a-f] behind it: 0[0-9a-f]:00\.0 1af4:1042 virtio disk" "disks: the virtio disk is found behind a root port"
check "probe: all checks passed" "disks: the probe ran beside them"
echo "ok    devices behind PCIe root ports: network (GICv2m and ITS) and disks (NVMe, virtio-blk) found"
