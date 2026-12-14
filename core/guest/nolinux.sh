#!/usr/bin/env bash
# The core without its Linux layer (the default build: no `linux`
# feature): every task is a capability task.
#
#   1. The binary holds none of the Linux layer's code: no Linux system
#      call handler, no socket or epoll call, no vDSO (llvm-nm, if there).
#   2. A task needs no `abi=cap`: without it, it is a capability task all
#      the same (the probe runs to its end; a signed bundle, which has no
#      command line, is one too: guest/bundle.sh).
#   3. A capability task runs every check of captest, its own TCP included
#      (`tcp=own`, with a network card).
#   4. A task that makes a Linux system call (the std `hello`, with
#      `abi=cap` and without it) is stopped at its first call, unread.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
(cd linux/capabi && cargo build --release -q)
(cd linux/hello && cargo build --release -q)
(cd linux/probe && cargo build --release -q)
core=target/aarch64-unknown-none/release/core
cap=linux/capabi/target/aarch64-unknown-none/release/captest
hello=linux/hello/target/aarch64-unknown-linux-musl/release/hello
probe=linux/probe/target/aarch64-unknown-none/release/probe
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .

fail() {
  echo "FAIL  $1"
  echo "--- serial log, last 60 lines"
  tail -n 60 "$tmp/serial.log" 2>/dev/null || true
  exit 1
}
has() { grep -aq -- "$1" "$tmp/serial.log"; }

nm=$(command -v llvm-nm || ls /usr/bin/llvm-nm-* 2>/dev/null | head -1 || true)
if [[ -n $nm ]]; then
  syms="$("$nm" --demangle "$core")"
  for s in "linux::Proc>::syscall" "sock::Fds>::socket" "epoll" "vdso"; do
    n=$(grep -cF -- "$s" <<<"$syms" || true)
    [[ $n -eq 0 ]] || fail "the core without the Linux layer still holds $n symbols of $s"
  done
  echo "ok    nolinux: the binary holds no Linux system call handler, socket or epoll call, or vDSO"
else
  echo "skip  nolinux: no llvm-nm to look at the binary's symbols"
fi

# boot CMDLINE...: one process per command line, from the images in
# `imgs` (captest by default; the std hello where it says so).
imgs=()
boot() {
  local k=0 loaders=()
  for c in "$@"; do
    printf '%s\0' "$c" > "$tmp/cmd$k"
    loaders+=(-device "loader,file=$tmp/cmd$k,addr=$(printf '0x%x' $((0x46ff0000 + k * 0x1000))),force-raw=on")
    k=$((k + 1))
  done
  timeout 120 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 512M -display none \
    -nodefaults -no-reboot -serial "file:$tmp/serial.log" -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-$core}" \
    "${imgs[@]}" \
    -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
    "${loaders[@]}" \
    -netdev user,id=n0 -device virtio-net-pci,romfile=,netdev=n0 \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 || true
}

imgs=(-device "loader,file=$probe,addr=0x47000000,force-raw=on")
boot "restarts=0 probe"
has "ok    abi: process 0 is a capability task (this core has no Linux layer)" || fail "a task without abi=cap was not made a capability task"
has "probe: all checks passed" || fail "the probe without abi=cap did not run to its end"
echo "ok    nolinux: a task without abi=cap is a capability task, and runs"

imgs=(-device "loader,file=$cap,addr=0x47000000,force-raw=on")
boot "net=8080 abi=cap tcp=own restarts=0 captest all own"
has "^FAIL  cap: " && fail "a captest check failed"
has "cap: all checks passed" || fail "captest did not finish"
has "ok    cap: net_open: its own TCP was granted (tcp=own)" || fail "net_open was refused with tcp=own"
echo "ok    nolinux: a capability task passes every captest check, its own TCP included"

imgs=(-device "loader,file=$hello,addr=0x47000000,force-raw=on")
for abi in "abi=cap " ""; do
  boot "${abi}restarts=0 hello"
  has "abi=cap: a system call outside the capability ABI" || fail "a Linux system call was not stopped (${abi:-no abi=})"
  has "hello from std" && fail "a Linux program ran (${abi:-no abi=})"
done
echo "ok    nolinux: a Linux program is stopped at its first system call, unread, with abi=cap or without"
echo "ok    nolinux: the core without its Linux layer runs capability tasks only"
