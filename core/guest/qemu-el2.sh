#!/usr/bin/env bash
# QEMU with the virtualization extensions on (`-M virt,virtualization=on`)
# and a CPU that has VHE (Neoverse N1, AWS Graviton 2's core) in place of
# the Cortex-A57: the core is then started at EL2, as on bare metal, and
# runs there. el2.sh runs guest tests through it
# (QEMU_AARCH64=.../qemu-el2.sh). QEMU_EL2_CPU picks another CPU (one
# without VHE, cortex-a57, makes the core drop to EL1); QEMU_EL2_REAL is
# the QEMU to run (default: qemu-system-aarch64).
set -euo pipefail
args=()
cpu=0
for a in "$@"; do
  if [[ $cpu == 1 ]]; then a="${QEMU_EL2_CPU:-neoverse-n1}"; cpu=0; fi
  case "$a" in
    virt|virt,*) a="$a,virtualization=on" ;;
    -cpu) cpu=1 ;;
  esac
  args+=("$a")
done
exec "${QEMU_EL2_REAL:-qemu-system-aarch64}" "${args[@]}"
