#!/usr/bin/env bash
# QEMU with each PCI device of the command line behind a PCIe root port of
# its own (`-device pcie-root-port`), as on an AWS Graviton metal instance,
# whose NVMe disks and network card sit behind root ports, not on bus 0:
# rootport.sh runs guest tests through it (QEMU_AARCH64=.../qemu-rootport.sh).
# Bus 0 then holds the host bridge and the root ports only; the core sets
# each port up (bus numbers, memory window) and finds the device behind it.
# QEMU_ROOTPORT_REAL is the QEMU to run (default: qemu-system-aarch64).
set -euo pipefail
args=()
n=0
for a in "$@"; do
  case "$a" in
    virtio-net-pci|virtio-net-pci,*|virtio-rng-pci|virtio-rng-pci,*|virtio-blk-pci,*|nvme,*)
      n=$((n + 1))
      args+=(pcie-root-port,id=rp$n,chassis=$n,slot=$n -device)
      a="$a,bus=rp$n" ;;
  esac
  args+=("$a")
done
exec "${QEMU_ROOTPORT_REAL:-qemu-system-aarch64}" "${args[@]}"
