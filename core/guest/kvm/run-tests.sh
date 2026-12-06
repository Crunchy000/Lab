#!/usr/bin/env bash
# The guest tests under KVM on a Raspberry Pi 5 (or any arm64 Linux host
# with KVM and a GICv2): checks the host, then runs each test through
# kvm/qemu, first with the virtio-mmio devices, then over virtio-pci
# (guest/qemu-pci.sh). Writes a log per test and a summary to
# kvm-results/ (or $KVM_RESULTS) and exits non-zero if any test failed.
#
#   core/guest/kvm/run-tests.sh                 # the whole list below
#   core/guest/kvm/run-tests.sh linux.sh web.sh # just these (virtio-mmio)
#   KVM_SMP=3 core/guest/kvm/run-tests.sh       # leave a host core free
#
# See kvm/README.md for the setup.
set -uo pipefail
cd "$(dirname "$0")/.."
guest="$PWD"
out="${KVM_RESULTS:-$guest/kvm-results}"
smp="${KVM_SMP:-4}"
mkdir -p "$out"
: > "$out/summary"
say() { echo "$*" | tee -a "$out/summary"; }

# ---- the host ----------------------------------------------------------
fail=0
[[ $(uname -m) == aarch64 ]] || { echo "not an arm64 host ($(uname -m)): set KVM_ACCEL=tcg to try the command lines under emulation"; [[ ${KVM_ACCEL:-} == tcg ]] || exit 1; }
if [[ ${KVM_ACCEL:-kvm} == kvm ]]; then
  [[ -e /dev/kvm ]] || { echo "no /dev/kvm: KVM is not in this kernel, or it did not start (sudo dmesg | grep -i kvm)"; exit 1; }
  [[ -r /dev/kvm && -w /dev/kvm ]] || { echo "/dev/kvm is not usable by $(id -un): sudo usermod -aG kvm $(id -un), then log in again"; exit 1; }
fi
qemu="${QEMU_REAL:-qemu-system-aarch64}"
command -v qemu-system-aarch64 >/dev/null || { echo "no qemu-system-aarch64: sudo apt install qemu-system-arm"; exit 1; }
ver=$(qemu-system-aarch64 --version | head -1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1)
say "host:   $(uname -srm), page size $(getconf PAGESIZE), $(nproc) cores, $(grep -m1 -i 'model' /proc/device-tree/model 2>/dev/null | tr -d '\0' || true)"
say "qemu:   $ver ($(command -v qemu-system-aarch64))"
say "rustc:  $(cd "$guest" && rustc --version 2>/dev/null || echo 'missing: install rustup')"
case $ver in 1.*|2.*|3.*|4.*|5.*|6.*|7.*|8.0*|8.1*) say "QEMU $ver is older than 8.2, which the tests were written against" ;; esac

# One boot before anything else: if KVM cannot run this guest, say so plainly.
cargo build --release -q || exit 1
smoke="$out/smoke.log"
timeout 60 "$guest/kvm/qemu" -M virt -cpu cortex-a57 -m 256M -display none -nodefaults -no-reboot \
  -serial "file:$smoke" -kernel target/aarch64-unknown-none/release/guest > "$out/smoke.qemu" 2>&1
rc=$?
if grep -aq "guest: verified virtio-blk driver" "$smoke" && grep -aq "^=== exit" "$smoke"; then
  say "smoke:  the guest booted under ${KVM_ACCEL:-kvm} and powered off by PSCI (exit $rc; it has no disk, so 1 is expected)"
else
  say "smoke:  FAILED to boot (status $rc). QEMU said:"; cat "$out/smoke.qemu" | tee -a "$out/summary"
  say "        the guest said:"; cat "$smoke" 2>/dev/null | tee -a "$out/summary"
  exit 1
fi

# ---- the tests ---------------------------------------------------------
mmio=(run.sh httpd.sh isolation.sh linux.sh procs.sh threads.sh "QEMU_SMP=$smp threads.sh"
      "QEMU_SMP=$smp hostile.sh" "QEMU_SMP=$smp web.sh" "QEMU_SMP=$smp containers.sh"
      heap.sh entropy.sh backoff.sh bundle.sh control.sh secrets.sh udp.sh clock.sh netd.sh persist.sh)
pci=(isolation.sh "QEMU_SMP=$smp web.sh" netd.sh persist.sh)
(($#)) && { mmio=("$@"); pci=(); }

run() { # transport, then "VAR=value script.sh"
  local tr=$1 t=$2 name log start rc vars=""
  [[ $t == *" "* ]] && vars=${t% *}
  name="$tr-$(echo "$t" | tr ' =' '__')"; log="$out/$name.log"; start=$(date +%s)
  if [[ $tr == pci ]]; then
    env QEMU_AARCH64="$guest/kvm/qemu" QEMU_REAL="$guest/qemu-pci.sh" QEMU_PCI_REAL="$qemu" \
      bash -c "env $vars ./${t##* }" > "$log" 2>&1
  else
    env QEMU_AARCH64="$guest/kvm/qemu" QEMU_REAL="$qemu" bash -c "env $vars ./${t##* }" > "$log" 2>&1
  fi
  rc=$?
  if [[ $rc == 0 ]]; then say "ok     $tr  $t ($(( $(date +%s) - start )) s)"
  else say "FAIL   $tr  $t (status $rc, $(( $(date +%s) - start )) s): $log"; fail=1; fi
}
for t in "${mmio[@]}"; do run mmio "$t"; done
for t in "${pci[@]}"; do run pci "$t"; done
[[ $fail == 0 ]] && say "all passed" || say "some failed: send $out (summary and the FAIL logs)"
exit $fail
