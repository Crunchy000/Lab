#!/usr/bin/env bash
# QEMU booting the core through UEFI firmware (edk2, QEMU_EFI_FD), as AWS
# Graviton does, with a GICv3: uefi.sh runs guest tests through it
# (QEMU_AARCH64=.../qemu-uefi.sh). `-kernel CORE` becomes the EFI loader
# (../uefi, built by uefi.sh with CORE built in: UEFI_LOADER), which the
# firmware starts; the core then finds the machine in the ACPI tables the
# loader copies for it, not in a device tree.
set -euo pipefail
fw="${QEMU_EFI_FD:-/usr/share/qemu-efi-aarch64/QEMU_EFI.fd}"
args=()
skip=0
for a in "$@"; do
  if [ $skip = 1 ]; then
    args+=("$UEFI_LOADER")
    skip=0
    continue
  fi
  case "$a" in
    virt|virt,*) a="$a,gic-version=3" ;;
    -kernel) skip=1 ;;
  esac
  args+=("$a")
done
exec "${QEMU_UEFI_REAL:-qemu-system-aarch64}" -bios "$fw" "${args[@]}"
