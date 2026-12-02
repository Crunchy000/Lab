#!/usr/bin/env bash
# Run a plain Rust std program (linux/hello, built for aarch64-unknown-linux-musl)
# at EL0 under the isolation core's Linux-style syscall layer, and check its
# output. No network device: this tests the process model (brk, mmap, stdio,
# time, random, futex, signals-as-no-ops) and that bad pointers passed to
# Linux syscalls are refused with EFAULT, not the network.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
(cd linux/hello && cargo build --release -q)
elf=linux/hello/target/aarch64-unknown-linux-musl/release/hello
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
timeout 120 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt -cpu cortex-a57 -m 256M -display none \
  -nodefaults -no-reboot -serial stdio -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -global virtio-mmio.force-legacy=false \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-device,rng=rng0 \
  -device "loader,file=$elf,addr=0x47000000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" | tee "$tmp/out.log"
grep -aq "hello from std: 1000 entries" "$tmp/out.log" || { echo "FAIL  no hello from the std program"; exit 1; }
grep -aq "heap ok: 100000 bytes" "$tmp/out.log" || { echo "FAIL  std heap test did not finish"; exit 1; }
grep -aq "all pointer checks held" "$tmp/out.log" || { echo "FAIL  a bad pointer was accepted"; exit 1; }
grep -aq "getrandom ok" "$tmp/out.log" || { echo "FAIL  getrandom test failed"; exit 1; }
grep -aq "entropy: virtio-rng" "$tmp/out.log" || { echo "FAIL  virtio-rng not up"; exit 1; }
grep -aq "filesystem ok" "$tmp/out.log" || { echo "FAIL  filesystem test did not finish"; exit 1; }
grep -aq "core heap ok" "$tmp/out.log" || { echo "FAIL  the app could use up the core's heap"; exit 1; }
grep -aq "app exited normally after 0 restarts" "$tmp/out.log" || { echo "FAIL  core did not see a clean exit"; exit 1; }
echo "ok    a std program ran at EL0 under the verified core"
