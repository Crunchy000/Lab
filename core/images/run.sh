#!/usr/bin/env bash
# Run the nightly core in a VM and check what it printed (images/README.md).
# On an arm64 host with /dev/kvm (a Raspberry Pi 5, a Graviton instance,
# any arm64 Linux box) it runs under KVM; anywhere else it falls back to
# QEMU's emulation, which is slower but runs the same thing.
#
#   ./run.sh [--uefi] [TEST ...]     TEST: threads (default), hello, shootdown,
#                                    resources, all
#
#   --uefi        boot through UEFI firmware (edk2): the EFI loader in uefi/
#                 hands the core the ACPI tables, as on Graviton. Without it,
#                 QEMU starts the core directly (-kernel core, a device tree).
#
# Environment:
#   KVM_ACCEL=kvm|tcg   default kvm when /dev/kvm is usable on an arm64 host
#   KVM_SMP=N           vCPUs, default 4 (threads and shootdown want 3 or more)
#   GIC=2|3|host        default host under KVM (a Pi 5 has a GICv2), 2 under tcg
#   QEMU_EFI_FD=FILE    the edk2 firmware for --uefi (apt install qemu-efi-aarch64)
#   VM_MEM=SIZE         the VM's RAM, default 256M; 1G with --uefi, since edk2
#                       keeps its runtime memory at the top of RAM; 8G for
#                       resources (seven processes of 896 MiB)
#   RESULTS=DIR         where the logs and the summary go, default ./results
#   TIMEOUT=SECONDS     per test, default 600
#
# Each test is the core with one stage image (stage/TEST.img, the same file
# a bare Pi 5 boots, loaded at 0x4600_0000), checked by check.sh as on the
# Pi, without the lines only a Pi prints. Exit status 0 if every test passed.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"

boot=direct
if [[ ${1:-} == --uefi ]]; then boot=uefi; shift; fi
tests=("$@")
(( ${#tests[@]} )) || tests=(threads)
[[ ${tests[*]} == all ]] && tests=(threads hello shootdown resources)

accel="${KVM_ACCEL:-}"
if [[ -z $accel ]]; then
  if [[ $(uname -m) == aarch64 && -r /dev/kvm && -w /dev/kvm ]]; then accel=kvm; else accel=tcg; fi
fi
export KVM_ACCEL=$accel
smp="${KVM_SMP:-4}"
gic="${GIC:-}"
[[ -n $gic ]] || { [[ $accel == kvm ]] && gic=host || gic=2; }
results="${RESULTS:-$PWD/results}"
mkdir -p "$results"
results="$(cd "$results" && pwd)"

command -v qemu-system-aarch64 >/dev/null || { echo "run.sh: no qemu-system-aarch64 (apt install qemu-system-arm)"; exit 2; }
if [[ $accel == kvm && ! -w /dev/kvm ]]; then
  echo "run.sh: KVM_ACCEL=kvm but /dev/kvm is not usable (sudo usermod -aG kvm \$USER, then log in again)"; exit 2
fi

kernel="$here/core"
fw=()
if [[ $boot == uefi ]]; then
  kernel="$here/uefi/core-uefi.efi"
  [[ -f $kernel ]] || { echo "run.sh: no uefi/core-uefi.efi in this build (UEFI boot is in it from the first nightly after it reached main)"; exit 2; }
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
echo "run.sh: $boot boot, $accel, $smp vCPU(s), $mem0 (resources: ${VM_MEM:-8G}), gic-version=$gic, $(qemu-system-aarch64 --version | head -1)"
: > "$results/summary"
fail=0
for t in "${tests[@]}"; do
  stage="$here/stage/$t.img"
  [[ -f $stage ]] || { echo "run.sh: no test $t (threads, hello, shootdown, all)"; exit 2; }
  log="$results/$boot-$t.log"
  # resources: the most RAM, and a network card and an NVMe disk each
  # behind a PCIe root port, as on a Graviton metal instance: the core
  # lists what it found (pi5/check.sh resources).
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
  # qemu (guest/kvm/qemu) turns -cpu into host under KVM (cortex-a76 under
  # tcg), drops semihosting and asks the core to leave by PSCI SYSTEM_OFF
  # after "=== exit N", which it turns back into its exit status.
  timeout "${TIMEOUT:-600}" "$here/qemu" -M "$m" -cpu cortex-a76 \
    -m "$mem" -smp "$smp" -display none -nodefaults -no-reboot -serial "file:$log" "${fw[@]}" \
    -kernel "$kernel" -device "loader,file=$stage,addr=0x46000000,force-raw=on" "${devs[@]}"
  rc=$?
  secs=$(( $(date +%s) - start ))
  [[ $rc == 124 ]] && echo "run.sh: $t timed out after ${TIMEOUT:-600} s" >> "$log"
  verdict=pass
  CHECK_BOARD=vm "$here/check.sh" "$t" "$log" > "$results/$boot-$t.check" 2>&1 || verdict=FAIL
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
