#!/usr/bin/env bash
# QEMU with a GICv3 (`-M virt,gic-version=3`) in place of the default GICv2,
# as on AWS Graviton: gic3.sh runs guest tests through it
# (QEMU_AARCH64=.../qemu-gic3.sh). QEMU_GIC3_REAL is the QEMU (or another
# wrapper, such as qemu-pci.sh) to run.
set -euo pipefail
args=()
for a in "$@"; do
  case "$a" in
    virt|virt,*) a="$a,gic-version=3" ;;
  esac
  args+=("$a")
done
exec "${QEMU_GIC3_REAL:-qemu-system-aarch64}" "${args[@]}"
