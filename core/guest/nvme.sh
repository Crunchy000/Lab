#!/usr/bin/env bash
# The core's disk on an NVMe controller (QEMU's `-device nvme`), as on an
# AWS Nitro instance, where storage is NVMe on PCI and there is no virtio:
# persist.sh runs unchanged through qemu-pci.sh with PCI_DISK=nvme. The
# core finds the controller on the PCI root bus by its class code, puts its
# registers in the memory window, resets and enables it, reads namespace 1
# (Identify) and creates one polled I/O queue pair; the volumes' reads and
# writes (with Force Unit Access) go through the verified driver
# (src/nvme.rs): crashes, reboots and a corrupted copy, as on virtio-blk.
set -euo pipefail
cd "$(dirname "$0")"
export QEMU_AARCH64="$PWD/qemu-pci.sh" PCI_DISK=nvme PERSIST_DISK=NVMe
out="$(mktemp)"
trap 'rm -f "$out"' EXIT
./persist.sh 2>&1 | tee "$out"
grep -aq "persistent volume: synced data survives" "$out" || { echo "FAIL  persist.sh over NVMe"; exit 1; }
echo "ok    the core's volumes run on an NVMe disk"
