#!/usr/bin/env bash
# QEMU with each virtio-mmio device of the command line swapped for its
# virtio-pci twin on the PCI root bus, and the PCI configuration space
# (ECAM) below 1 GiB where the core maps devices (`highmem-ecam=off`).
# pci.sh runs the guest tests through it (QEMU_AARCH64=.../qemu-pci.sh).
# With PCI_DISK=nvme the disk is an NVMe controller instead (nvme.sh), as on
# an AWS Nitro instance.
set -euo pipefail
args=()
for a in "$@"; do
  case "$a" in
    virt) a="virt,highmem-ecam=off" ;;
    virtio-net-device,*) a="virtio-net-pci,romfile=,${a#virtio-net-device,}" ;;
    virtio-rng-device,*) a="virtio-rng-pci,${a#virtio-rng-device,}" ;;
    virtio-blk-device,*)
      if [[ "${PCI_DISK:-}" == nvme ]]; then a="nvme,serial=lab-nvme0,${a#virtio-blk-device,}"
      else a="virtio-blk-pci,${a#virtio-blk-device,}"; fi ;;
  esac
  args+=("$a")
done
exec "${QEMU_PCI_REAL:-qemu-system-aarch64}" "${args[@]}"
