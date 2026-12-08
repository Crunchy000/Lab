#!/usr/bin/env bash
# QEMU booting the core through UEFI firmware (edk2, QEMU_EFI_FD), as AWS
# Graviton does, with a GICv3: uefi.sh runs guest tests through it
# (QEMU_AARCH64=.../qemu-uefi.sh). `-kernel CORE` becomes the EFI loader
# (../uefi, built by uefi.sh with CORE built in: UEFI_LOADER), which the
# firmware starts; the core then finds the machine in the ACPI tables the
# loader copies for it, not in a device tree.
#
# The RAM is QEMU_UEFI_MEM (default 1G, the gigabyte of RAM below 4 GiB a
# Graviton instance has), in place of the test's own `-m`: the firmware
# keeps tens of MiB at the top of RAM for itself, which the core now leaves
# alone (the memory map), so the 256M most tests ask for would leave room
# for one process only.
set -euo pipefail
fw="${QEMU_EFI_FD:-/usr/share/qemu-efi-aarch64/QEMU_EFI.fd}"
args=()
skip=0
for a in "$@"; do
  case $skip in
    1) args+=("$UEFI_LOADER"); skip=0; continue ;;
    2) args+=("${QEMU_UEFI_MEM:-1G}"); skip=0; continue ;;
  esac
  case "$a" in
    virt|virt,*) a="$a,gic-version=3" ;;
    -kernel) skip=1 ;;
    -m) skip=2 ;;
  esac
  args+=("$a")
done
exec "${QEMU_UEFI_REAL:-qemu-system-aarch64}" -bios "$fw" "${args[@]}"
