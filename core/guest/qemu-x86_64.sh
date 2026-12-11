#!/usr/bin/env bash
# QEMU for the x86-64 guests: `-M q35` with the exit device the guests use
# (arch/x86_64.rs `exit`), under KVM where the host has it (an x86-64 host
# with a usable /dev/kvm, such as a GitHub runner), else QEMU's emulation.
# run.sh and httpd.sh run their x86_64 guests through it.
#
#   X86_ACCEL=kvm|tcg     default kvm when /dev/kvm is usable on an x86-64 host
#   QEMU_X86_64=PROGRAM   the QEMU to run (default qemu-system-x86_64)
#   X86_RAW=1             exec QEMU itself, so that a script which kills this
#                         one's pid kills QEMU, and its status stays QEMU's
#                         (x86.sh, the other guest scripts run as x86-64)
#
# The guests are linked where the aarch64 ones are, from 0x4000_0000 (one
# memory layout for both architectures), and a PC's RAM starts at 0: the
# RAM asked for with `-m` is given on top of that first gigabyte, which the
# guests leave alone, and 16 MiB more, because the firmware keeps the last
# pages of RAM below 4 GiB for its ACPI tables and the isolation core hands
# out memory in whole 64 MiB units (`-m 256M` becomes `-m 1296M`, and the
# core has the same units to hand out as on aarch64).
#
# The guest leaves through isa-debug-exit: QEMU then ends with status
# ((code + 16) << 1) | 1, which no failure of QEMU's own gives, and this
# script ends with the guest's `code`. If QEMU ends any other way (a reset
# after a triple fault, a QEMU error), this script fails.
set -uo pipefail
accel="${X86_ACCEL:-}"
if [[ -z $accel ]]; then
  if [[ $(uname -m) == x86_64 && -r /dev/kvm && -w /dev/kvm ]]; then accel=kvm; else accel=tcg; fi
fi
case "$accel" in
  kvm) cpu=(-accel kvm -cpu host) ;;
  tcg) cpu=(-accel tcg -cpu max) ;;
  *) echo "qemu-x86_64.sh: X86_ACCEL=$accel (kvm or tcg)" >&2; exit 2 ;;
esac
args=()
mem=0
for a in "$@"; do
  if [[ $mem == 1 ]]; then
    mem=0
    case "$a" in
      *G) a="$(( ${a%G} * 1024 + 1040 ))M" ;;
      *M) a="$(( ${a%M} + 1040 ))M" ;;
      *[!0-9]*) echo "qemu-x86_64.sh: -m $a: a size in M or G" >&2; exit 2 ;;
      *) a="$(( a + 1040 ))M" ;;
    esac
  elif [[ $a == -m ]]; then
    mem=1
  fi
  args+=("$a")
done
[[ -n ${X86_RAW:-} ]] && exec "${QEMU_X86_64:-qemu-system-x86_64}" -M q35 "${cpu[@]}" -device isa-debug-exit,iobase=0xf4,iosize=4 "${args[@]}"
"${QEMU_X86_64:-qemu-system-x86_64}" -M q35 "${cpu[@]}" -device isa-debug-exit,iobase=0xf4,iosize=4 "${args[@]}"
rc=$?
if (( rc >= 33 && rc % 2 == 1 )); then
  exit $(( (rc >> 1) - 16 ))
fi
echo "qemu-x86_64.sh: QEMU ended with status $rc and the guest did not exit ($accel)" >&2
exit $(( rc == 0 ? 70 : rc ))
