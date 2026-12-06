#!/usr/bin/env bash
# The hypervisor spike: build it, fetch a stock Debian arm64 kernel and a
# static busybox (pinned by SHA-256), and boot Linux as a guest under it on
# QEMU -M virt,virtualization=on,gic-version=3. Passes when the guest's
# shell runs commands typed on the serial port and the guest powers off
# through the hypervisor's PSCI.
#
#   hyp/run.sh            the check (what CI runs)
#   hyp/run.sh -i         an interactive shell in the guest (Ctrl-A X quits)
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release -q
elf="target/aarch64-unknown-none-softfloat/release/hyp"

work="work"
mkdir -p "$work"
# From the Debian mirror while it still carries these versions, then from
# snapshot.debian.org, which keeps every file by its SHA-1 forever.
fetch() { # pool-path sha1 sha256 file
  if [[ -f "$work/$4" ]] && echo "$3  $work/$4" | sha256sum -c --quiet 2>/dev/null; then return; fi
  curl -fsSL --retry 3 -o "$work/$4" "https://deb.debian.org/debian/pool/main/$1" ||
    curl -fsSL --retry 3 -o "$work/$4" "https://snapshot.debian.org/file/$2"
  echo "$3  $work/$4" | sha256sum -c --quiet
}
fetch l/linux-signed-arm64/linux-image-6.1.0-50-cloud-arm64_6.1.176-1_arm64.deb \
  2b72aae72ae7a3efad15793ad25de23905126146 9d41a53f5d687ae1a33cf546d0ed8be955f72e5f9e97b2b4e45e41dff3353b97 kernel.deb
fetch b/busybox/busybox-static_1.35.0-4+deb12u1+b1_arm64.deb \
  87bf504541e6583e6fef6ec0bc67537f53c327f2 732c9135564fc71337e0e05fb4da4d11e6c28c1834bce3e405e575afef2a52f5 busybox.deb

if [[ ! -f "$work/Image" ]]; then
  rm -rf "$work/k" && mkdir "$work/k" && dpkg-deb -x "$work/kernel.deb" "$work/k"
  cp "$work"/k/boot/vmlinuz-* "$work/Image" && rm -rf "$work/k"
fi
if [[ ! -f "$work/initrd.gz" ]]; then
  rm -rf "$work/bb" "$work/rootfs" && mkdir -p "$work/bb" "$work/rootfs"/{bin,proc,sys,dev}
  dpkg-deb -x "$work/busybox.deb" "$work/bb"
  cp "$work/bb/bin/busybox" "$work/rootfs/bin/"
  cat > "$work/rootfs/init" <<'INIT'
#!/bin/busybox sh
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev 2>/dev/null
echo "guest: Linux $(uname -r) up"
exec setsid cttyhack sh
INIT
  chmod +x "$work/rootfs/init"
  (cd "$work/rootfs" && find . | cpio -o -H newc --quiet | gzip > ../initrd.gz)
  rm -rf "$work/bb" "$work/rootfs"
fi
size=$(stat -c %s "$work/initrd.gz")

qemu=("${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,virtualization=on,gic-version=3 -cpu "${HYP_CPU:-cortex-a57}" -smp 1 -m 1G
  -nographic -nodefaults -no-reboot -semihosting-config enable=on,target=native
  -kernel "$elf"
  -device "loader,file=$work/Image,addr=0x48200000,force-raw=on"
  -device "loader,file=$work/initrd.gz,addr=0x50000000,force-raw=on"
  -device "loader,addr=0x47ff0000,data=$size,data-len=8")

if [[ "${1:-}" == -i ]]; then
  exec "${qemu[@]}" -serial mon:stdio
fi

out="$(mktemp)"
trap 'rm -f "$out"' EXIT
fail() { echo "FAIL  $1"; exit 1; }

# Boot the guest and type commands into its shell once it is up (QEMU's
# PL011 has a 16-byte FIFO and drops what does not fit).
boot() {
  (
    for _ in $(seq 600); do grep -q "^guest: Linux" "$out" 2>/dev/null && break; sleep 0.5; done
    sleep 2
    for c in "$@"; do printf '%s\n' "$c"; sleep 1; done
  ) | timeout 600 "${qemu[@]}" -serial stdio > "$out" 2>&1 || true
  tr -d '\r' < "$out" | grep -vE '^\[ +[0-9]+\.[0-9]+\] ' | sed 's/^/  | /'
  grep -q "hyp: EL2" "$out" || fail "the hypervisor did not start at EL2"
  grep -q "hyp: entering the guest" "$out" || fail "the guest was not entered"
  grep -q "hyp: FATAL" "$out" && fail "the hypervisor failed"
  grep -q "^guest: Linux" "$out" || fail "the guest's init did not run"
}

# 1. Linux boots and its shell answers.
boot 'echo "sum=$((6*7))"' 'grep -c ^processor /proc/cpuinfo' 'head -4 /proc/interrupts' 'poweroff -f'
grep -q "sum=42" "$out" || fail "the guest's shell did not run a command"
grep -qE "GICv3 +27 .*arch_timer" "$out" || fail "no guest timer interrupts"
grep -q "hyp: guest stopped" "$out" && fail "the guest was stopped"
grep -q "the guest asked to power off" "$out" || fail "the guest did not power off through PSCI"
echo "ok    Linux ran as a guest at EL1 under the hypervisor at EL2 (stage 2, vGICv3, virtual timer, PSCI) and its shell answered"

# 2. Addresses the guest was not given: the first byte past its RAM (IPA
# 0x6000_0000; host memory at 0x6800_0000 would back it if it were mapped)
# and a device (the PL031 clock at 0x0901_0000).
# Each access faults at stage 2 and the hypervisor stops the guest.
for ipa in 0x60000000 0x09010000; do
  boot "devmem $ipa 32" 'echo "devmem returned"' 'poweroff -f'
  grep -q "hyp: guest stopped: it read 4 bytes at IPA $(printf '%#x' "$ipa"), which it was not given" "$out" ||
    fail "a read of $ipa was not stopped"
  grep -q "devmem returned" "$out" && fail "the guest went on after reading $ipa"
  echo "ok    the guest's read of IPA $ipa, which it was not given, stopped it"
done
