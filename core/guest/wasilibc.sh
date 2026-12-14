#!/usr/bin/env bash
# wasi-libc as a native C library (linux/wasilibc, ../CAPABI.md): a C
# program built against it runs under `abi=cap`, its only system calls the
# WASI preview 1 calls of the capability ABI.
#
#   linux/wasilibc/test/hello.c: constructors, argv, the heap (dlmalloc
#   over mem_map: 8 MiB, and a thousand small blocks), printf and strtod,
#   the clocks and a sleep (poll_oneoff), getentropy, an open that fails
#   (nothing preopened), EBADF, stdin at its end, atexit. The capability
#   probe (linux/probe) runs beside it.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
linux/wasilibc/build.sh >/dev/null
(cd linux/probe && cargo build --release -q --target aarch64-unknown-none)
prog=linux/wasilibc/out/hello
probe=linux/probe/target/aarch64-unknown-none/release/probe
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .

boot() {
  local k=0
  local loaders=()
  for c in "$@"; do
    printf '%s\0' "$c" > "$tmp/cmd$k"
    loaders+=(-device "loader,file=$tmp/cmd$k,addr=$(printf '0x%x' $((0x46ff0000 + k * 0x1000))),force-raw=on")
    k=$((k + 1))
  done
  timeout 120 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 512M -display none \
    -nodefaults -no-reboot -serial "file:$tmp/serial.log" -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -device "loader,file=$prog,addr=0x47000000,force-raw=on" \
    -device "loader,file=$probe,addr=0x47400000,force-raw=on" \
    -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
    "${loaders[@]}" \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 || true
}

fail() {
  echo "FAIL  $1"
  echo "--- serial log, last 60 lines"
  tail -n 60 "$tmp/serial.log"
  exit 1
}
has() { grep -aq -- "$1" "$tmp/serial.log"; }

boot "abi=cap restarts=0 dir=/etc::/etc:ro hello one two" "abi=cap restarts=0 probe"
grep -a '^ok    wasilibc: \|^FAIL  wasilibc: \|^wasilibc: ' "$tmp/serial.log" || true
has "^FAIL  wasilibc: " && fail "a wasi-libc check failed"
has "wasilibc: all checks passed" || fail "the wasi-libc program did not finish"
has "wasilibc: atexit ran" || fail "exit did not run atexit"
has "wasilibc: argc 3, argv\[0\] hello" || fail "the arguments did not arrive"
n="$(grep -ac '^ok    wasilibc: ' "$tmp/serial.log")"
[[ "$n" -ge 27 ]] || fail "only $n wasi-libc checks passed"
has "abi=cap: a system call outside" && fail "the program was stopped"
has "probe: all checks passed" || fail "the capability task beside it did not finish"
echo "ok    wasilibc: a C program on wasi-libc passed $n checks under abi=cap, beside another capability task"
# A listener ahead of the directory: descriptor 3 is the listener, /etc is
# 4, and the C library's scan for preopened directories skips the one to
# find the other.
boot "abi=cap restarts=0 listen=web dir=/etc::/etc:ro hello one two" "abi=cap restarts=0 image=0 link=web dir=/etc::/etc:ro hello"
has "^FAIL  wasilibc: " && fail "a wasi-libc check failed with a listener at descriptor 3"
has "wasilibc: all checks passed" || fail "the wasi-libc program did not finish with a listener at descriptor 3"
echo "ok    wasilibc: with a listener at descriptor 3, the preopened directory after it is found"
# Directories that must not be granted: a writable one (not yet), and one
# the task cannot see.
for bad in "dir=/etc::/etc|read-only directories only" "dir=/nope::/x:ro|is not a directory it can see"; do
  boot "abi=cap restarts=0 ${bad%%|*} hello"
  has "${bad#*|}" || fail "the boot was not refused (${bad%%|*})"
done
echo "ok    wasilibc: a writable directory, or one the task cannot see, stops the boot"
