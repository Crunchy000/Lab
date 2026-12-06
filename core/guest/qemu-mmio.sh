#!/usr/bin/env bash
# QEMU with each virtio-pci device of the command line swapped for its
# virtio-mmio twin (version 2, not legacy) in one of `-M virt`'s 32 slots,
# as Firecracker gives its guests. mmio.sh runs guest tests through it
# (QEMU_AARCH64=.../qemu-mmio.sh); the core finds no virtio device on the
# PCI bus and falls back to the slots, as Linux does.
set -euo pipefail
args=()
for a in "$@"; do
  case "$a" in
    virtio-net-pci,*) a="virtio-net-device,${a#virtio-net-pci,}"; a="${a/romfile=,/}" ;;
    virtio-rng-pci) a="virtio-rng-device" ;;
    virtio-rng-pci,*) a="virtio-rng-device,${a#virtio-rng-pci,}" ;;
    virtio-blk-pci,*) a="virtio-blk-device,${a#virtio-blk-pci,}" ;;
  esac
  args+=("$a")
done
exec "${QEMU_MMIO_REAL:-qemu-system-aarch64}" -global virtio-mmio.force-legacy=false "${args[@]}"
