#!/usr/bin/env bash
# Run the nightly core in a VM and check what it printed (images/README.md).
# On a host of the bundle's own architecture with /dev/kvm (for arm64 a
# Raspberry Pi 5, a Graviton instance, any arm64 Linux box; for x86-64 any
# Intel or AMD Linux box) it runs under KVM; anywhere else it falls back
# to QEMU's emulation, which is slower but runs the same thing.
#
# The bundle's file ARCH says which core this is (aarch64 when there is
# none). What differs on x86_64: QEMU's `-M q35`, a local APIC in place of
# a GIC (GIC= is ignored), no --uefi yet, and the core leaves through
# QEMU's exit device, so this script writes the `=== exit N` line that an
# arm64 core prints itself.
#
#   ./run.sh [--uefi] [TEST ...]     TEST: threads (default), hello, shootdown,
#                                    resources, all
#
#   --uefi        boot through UEFI firmware (edk2): the EFI loader in uefi/
#                 hands the core the ACPI tables, as on Graviton. Without it,
#                 QEMU starts the core directly (-kernel core, a device tree).
#
# Environment:
#   KVM_ACCEL=kvm|tcg   default kvm when /dev/kvm is usable on a host of the
#                       bundle's architecture
#   KVM_SMP=N           vCPUs, default 4 (threads and shootdown want 3 or more)
#   GIC=2|3|host        default host under KVM (a Pi 5 has a GICv2), 2 under tcg
#   QEMU_EFI_FD=FILE    the edk2 firmware for --uefi (apt install qemu-efi-aarch64)
#   VM_MEM=SIZE         the VM's RAM, default 256M; 1G with --uefi, since edk2
#                       keeps its runtime memory at the top of RAM; 8G for
#                       resources (seven processes of 896 MiB)
#   RESULTS=DIR         where the logs and the summary go, default ./results
#   TIMEOUT=SECONDS     per test, default 600
#
# Each test is the core with one stage image (stage/TEST.img, loaded at
# 0x4600_0000), checked by check.sh. Exit status 0 if every test passed.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
arch="$(cat "$here/ARCH" 2>/dev/null || echo aarch64)"
case "$arch" in
  aarch64) qemu_bin=qemu-system-aarch64; qemu_pkg=qemu-system-arm ;;
  x86_64)  qemu_bin=qemu-system-x86_64; qemu_pkg=qemu-system-x86 ;;
  *) echo "run.sh: ARCH says $arch (aarch64 or x86_64)"; exit 2 ;;
esac

boot=direct
if [[ ${1:-} == --uefi ]]; then boot=uefi; shift; fi
tests=("$@")
(( ${#tests[@]} )) || tests=(threads)
[[ ${tests[*]} == all ]] && tests=(threads hello shootdown resources)

accel="${KVM_ACCEL:-}"
if [[ -z $accel ]]; then
  if [[ $(uname -m) == "$arch" && -r /dev/kvm && -w /dev/kvm ]]; then accel=kvm; else accel=tcg; fi
fi
export KVM_ACCEL=$accel X86_ACCEL=$accel
smp="${KVM_SMP:-4}"
gic="${GIC:-}"
[[ -n $gic ]] || { [[ $accel == kvm ]] && gic=host || gic=2; }
[[ $arch == aarch64 ]] || gic="none (a local APIC)"
results="${RESULTS:-$PWD/results}"
mkdir -p "$results"
results="$(cd "$results" && pwd)"

command -v "$qemu_bin" >/dev/null || { echo "run.sh: no $qemu_bin (apt install $qemu_pkg)"; exit 2; }
if [[ $accel == kvm && ! -w /dev/kvm ]]; then
  echo "run.sh: KVM_ACCEL=kvm but /dev/kvm is not usable (sudo usermod -aG kvm \$USER, then log in again)"; exit 2
fi

kernel="$here/core"
fw=()
if [[ $boot == uefi ]]; then
  [[ $arch == aarch64 ]] || { echo "run.sh: --uefi is for the arm64 bundle only so far"; exit 2; }
  kernel="$here/uefi/core-uefi.efi"
  [[ -f $kernel ]] || { echo "run.sh: no uefi/core-uefi.efi in this build"; exit 2; }
  efi="${QEMU_EFI_FD:-}"
  if [[ -z $efi ]]; then
    for f in /usr/share/qemu-efi-aarch64/QEMU_EFI.fd /usr/share/AAVMF/AAVMF_CODE.fd /usr/share/edk2/aarch64/QEMU_EFI.fd; do
      [[ -f $f ]] && { efi=$f; break; }
    done
  fi
  [[ -n $efi && -f $efi ]] || { echo "run.sh: no edk2 firmware for --uefi (apt install qemu-efi-aarch64, or QEMU_EFI_FD=...)"; exit 2; }
  fw=(-bios "$efi")
fi
# Through UEFI the core leaves the firmware's memory at the top of RAM
# alone (the memory map): 1G, as on Graviton, leaves room for every test.
mem0="${VM_MEM:-}"
[[ -n $mem0 ]] || { [[ $boot == uefi ]] && mem0=1G || mem0=256M; }
mem=$mem0

echo "run.sh: $(cat "$here/COMMIT" 2>/dev/null | head -1)"
echo "run.sh: $arch, $boot boot, $accel, $smp vCPU(s), $mem0 (resources: ${VM_MEM:-8G}), gic-version=$gic, $("$qemu_bin" --version | head -1)"
: > "$results/summary"
fail=0
for t in "${tests[@]}"; do
  stage="$here/stage/$t.img"
  [[ -f $stage ]] || { echo "run.sh: no test $t (threads, hello, shootdown, resources, all)"; exit 2; }
  log="$results/$boot-$t.log"
  # resources: the most RAM, and a network card and an NVMe disk each
  # behind a PCIe root port, as on a Graviton metal instance: the core
  # lists what it found (check.sh resources).
  mem=$mem0
  devs=()
  m=virt,highmem-ecam=off,gic-version=$gic
  if [[ $t == resources ]]; then
    [[ -n ${VM_MEM:-} ]] || mem=8G
    disk="$results/resources-disk.raw"
    truncate -s 64M "$disk"
    devs=(-device pcie-root-port,id=rp1,chassis=1,slot=1 -device pcie-root-port,id=rp2,chassis=2,slot=2
          -netdev user,id=n0 -device virtio-net-pci,romfile=,netdev=n0,bus=rp1
          -drive "if=none,file=$disk,format=raw,id=d0" -device nvme,drive=d0,serial=lab0,bus=rp2)
  fi
  start=$(date +%s)
  # arm64: qemu (guest/kvm/qemu) turns -cpu into host under KVM (cortex-a76
  # under tcg), drops semihosting and asks the core to leave by PSCI
  # SYSTEM_OFF after "=== exit N", which it turns back into its exit status.
  # x86-64: qemu (guest/qemu-x86_64.sh) picks the machine and the CPU, gives
  # the first gigabyte the core leaves alone on top of -m, and ends with
  # the status the core gave QEMU's exit device.
  machine=(-M "$m" -cpu cortex-a76)
  [[ $arch == aarch64 ]] || machine=()
  timeout "${TIMEOUT:-600}" "$here/qemu" "${machine[@]}" \
    -m "$mem" -smp "$smp" -display none -nodefaults -no-reboot -serial "file:$log" "${fw[@]}" \
    -kernel "$kernel" -device "loader,file=$stage,addr=0x46000000,force-raw=on" "${devs[@]}" 2> "$log.qemu"
  rc=$?
  secs=$(( $(date +%s) - start ))
  cat "$log.qemu" >&2
  [[ $rc == 124 ]] && echo "run.sh: $t timed out after ${TIMEOUT:-600} s" >> "$log"
  # The x86-64 core's status came through the exit device, unless the
  # wrapper (which names itself on stderr) says QEMU ended some other way,
  # or the time ran out.
  if [[ $arch == x86_64 && $rc != 124 ]] && ! grep -q '^qemu-x86_64.sh:' "$log.qemu"; then
    printf '\n=== exit %s\n' "$rc" >> "$log"
  fi
  rm -f "$log.qemu"
  verdict=pass
  "$here/check.sh" "$t" "$log" > "$results/$boot-$t.check" 2>&1 || verdict=FAIL
  if [[ $boot == uefi ]]; then
    if grep -aq '^ok    firmware: ACPI tables (booted through UEFI)' "$log"; then
      echo "ok    the core found the machine in the ACPI tables the EFI loader copied" >> "$results/$boot-$t.check"
    else
      echo "FAIL  the core did not say it booted through UEFI (no 'firmware: ACPI tables' line)" >> "$results/$boot-$t.check"
      verdict=FAIL
    fi
  fi
  [[ $verdict == pass ]] || fail=1
  sed 's/^/  /' "$results/$boot-$t.check"
  echo "$verdict  $t ($boot boot, $accel, exit $rc, ${secs} s): $log" | tee -a "$results/summary"
done
echo "run.sh: summary in $results/summary"
exit $fail
