#!/usr/bin/env bash
# Boot the Graviton disk image (graviton.sh) the way an instance does: edk2
# (AAVMF, with a variable store that lasts from boot to boot) finds the EFI
# system partition on an NVMe disk and starts \EFI\BOOT\BOOTAA64.EFI, on a
# Neoverse N1 with a GICv3 and 1 GiB of RAM below 4 GiB. Checks:
#   * hello: the loader prints the tables (in hex too: tables-from-log.py
#     gets them back whole) and the memory map; the core runs the program
#     to the end and powers off
#   * crash: the program's panic ends the run (restarts=0, exit 3)
#   * hang: the deadline ends the run though the program never does (exit 4)
#   * boot limit: the same instance booted again and again: the loader
#     starts the core BOOT_LIMIT times (3), then powers off at once
#   * threads, on 4 cores
#   images/graviton-test.sh [OUT]     OUT: default images/out/graviton-test
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="${1:-$here/out/graviton-test}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
code="${AAVMF_CODE:-/usr/share/AAVMF/AAVMF_CODE.fd}"
vars0="${AAVMF_VARS:-/usr/share/AAVMF/AAVMF_VARS.fd}"
[[ -f $code && -f $vars0 ]] || { echo "graviton-test.sh: need edk2's AAVMF_CODE.fd and AAVMF_VARS.fd (apt install qemu-efi-aarch64)"; exit 1; }

boot() { # boot DIR LOG [SMP]: one boot of DIR's disk, with DIR's variables
  local d="$1" rc=0
  timeout 300 qemu-system-aarch64 -M virt,gic-version=3 -cpu neoverse-n1 -m 1G -smp "${3:-2}" -display none \
    -nodefaults -no-reboot -serial "file:$2" -semihosting-config enable=on,target=native \
    -drive "if=pflash,format=raw,readonly=on,file=$code" -drive "if=pflash,format=raw,file=$d/vars.fd" \
    -drive "if=none,file=$d/disk.raw,format=raw,id=d0" -device nvme,drive=d0,serial=lab0 || rc=$?
  tr -d '\r' < "$2" | sed 's/\x1b\[[0-9;=]*[a-zA-Z]//g' > "$2.txt"
  echo "$rc"
}
fresh() { # fresh TEST: build TEST's image, and an instance of it
  local d="$out/$1"
  DEADLINE="${2:-300}" "$here/graviton.sh" "$1" "$d" >/dev/null
  cp "$d/core-graviton.raw" "$d/disk.raw"
  cp "$vars0" "$d/vars.fd"
  echo "$d"
}
need() { # need COND-STATUS WHAT LOG
  if [[ $1 != 0 ]]; then tail -40 "$3"; echo "FAIL  $2"; exit 1; fi
  echo "ok    $2"
}
has() { grep -aq -- "$1" "$2"; echo $?; }

d=$(fresh hello)
rc=$(boot "$d" "$d/boot1.log")
l="$d/boot1.log.txt"
need "$(has 'starting Boot0001 "UEFI QEMU NVMe' "$l")" "edk2 booted the image from the NVMe disk's EFI system partition" "$l"
need "$(has 'core-uefi: boot 00000001 of at most 00000003' "$l")" "the loader counted the boot in a UEFI variable" "$l"
need "$(has "core-uefi: the firmware's memory map" "$l")" "the loader printed the memory map" "$l"
python3 "$here/../uefi/tables-from-log.py" "$l" "$d/tables.acpi" > "$d/tables.txt" || { cat "$d/tables.txt"; exit 1; }
need "$(has 'APIC' "$d/tables.txt")" "the tables printed in hex come back whole: $(cat "$d/tables.txt")" "$l"
need "$(has 'core-uefi: boot services left; jumping to the core' "$l")" "the loader left boot services and said so on the SPCR's UART" "$l"
need "$(has 'ok    deadline: the run ends after 300 s' "$l")" "the run has a deadline" "$l"
need "$(has 'all pointer checks held' "$l")" "the program the image carries ran" "$l"
need "$(has 'core: app exited normally' "$l")" "and ended, and the core powered off" "$l"
[[ $rc == 0 ]]; need $? "exit 0" "$l"

rc=$(boot "$d" "$d/boot2.log")
need "$(has 'core-uefi: boot 00000002 of at most 00000003' "$d/boot2.log.txt")" "booted again, the count is 2" "$d/boot2.log.txt"
rc=$(boot "$d" "$d/boot3.log")
rc=$(boot "$d" "$d/boot4.log")
l="$d/boot4.log.txt"
need "$(has 'core-uefi: this machine has booted the core more times than BOOT_LIMIT' "$l")" "the fourth boot: the loader refuses to start the core" "$l"
need "$([[ $(has 'core: verified isolation core' "$l") != 0 ]]; echo $?)" "and the core did not run" "$l"
[[ $rc == 0 ]]; need $? "and the machine powered off (ResetSystem), exit 0" "$l"

d=$(fresh crash)
rc=$(boot "$d" "$d/boot.log")
l="$d/boot.log.txt"
need "$(has 'no restarts left (restarts=0' "$l")" "crash: the program's panic ends the run, no restart" "$l"
[[ $rc == 3 ]]; need $? "crash: exit 3 (got $rc)" "$l"

d=$(fresh hang 5)
rc=$(boot "$d" "$d/boot.log")
l="$d/boot.log.txt"
need "$(has "FAIL  core: the run's deadline passed" "$l")" "hang: the deadline ends a run that would last 10 minutes" "$l"
[[ $rc == 4 ]]; need $? "hang: exit 4 (got $rc)" "$l"

d=$(fresh threads)
rc=$(boot "$d" "$d/boot.log" 4)
l="$d/boot.log.txt"
need "$(has 'smp: 4 core(s) running' "$l")" "threads: four cores" "$l"
[[ $rc == 0 ]]; need $? "threads: exit 0 (got $rc)" "$l"
echo "ok    the Graviton disk image boots through edk2 from NVMe, and no run can go on for ever"
