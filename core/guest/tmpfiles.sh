#!/usr/bin/env bash
# A run's ephemeral files (tmp=KiB, ../CAPABI.md "Ephemeral files"): a C
# program on wasi-libc (linux/wasilibc/test/tmpfiles.c) under abi=cap with
# tmp=64 and dir=/etc::/etc:ro uses /tmp through the ordinary C and POSIX
# calls (fopen, open, read, write, lseek, pread, pwrite, ftruncate, fsync,
# mkdir, readdir, rename, unlink, rmdir), each a WASI preview 1 call of the
# capability ABI: what it writes reads back, a read-only descriptor stays
# read-only, a file removed while open stays readable through it, nothing
# is written beneath /etc or outside /tmp, and the 64 KiB cap and the
# store's entry limit hold (ENOSPC, nothing changed). Then the boot checks
# on tmp=.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
linux/wasilibc/build.sh >/dev/null
prog=linux/wasilibc/out/tmpfiles
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .

boot() {
  local k=0
  local loaders=()
  for c in "$@"; do
    printf '%s\0' "$c" > "$tmp/cmd$k"
    loaders+=(-device "loader,file=$tmp/cmd$k,addr=$(printf '0x%x' $((0x46ff0000 + k * 0x1000))),force-raw=on")
    loaders+=(-device "loader,file=$prog,addr=$(printf '0x%x' $((0x47000000 + k * 0x400000))),force-raw=on")
    k=$((k + 1))
  done
  timeout 120 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 512M -display none \
    -nodefaults -no-reboot -serial "file:$tmp/serial.log" -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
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

# Two tasks, each with its own /tmp: neither sees the other's files (each
# starts empty and makes the same names).
boot "abi=cap restarts=0 tmp=64 dir=/etc::/etc:ro tmpfiles" "abi=cap restarts=0 tmp=64 dir=/etc::/etc:ro tmpfiles"
grep -a '^ok    tmp\|^FAIL  tmpfiles: \|^tmpfiles: ' "$tmp/serial.log" || true
has "^FAIL  tmpfiles: " && fail "a /tmp check failed"
[[ "$(grep -ac 'tmpfiles: all checks passed' "$tmp/serial.log")" == 2 ]] || fail "the two programs did not both finish"
has "abi=cap: a system call outside" && fail "the program was stopped"
n="$(grep -ac '^ok    tmpfiles: ' "$tmp/serial.log")"
[[ "$n" -ge 100 ]] || fail "only $n /tmp checks passed"
echo "ok    tmpfiles: two tasks, each with its own 64 KiB /tmp, passed $((n / 2)) checks each under abi=cap"

# Without tmp= there is no /tmp: the program's first check fails, and it
# writes nowhere.
boot "abi=cap restarts=0 dir=/etc::/etc:ro tmpfiles"
has "FAIL  tmpfiles: /tmp is a directory" || fail "a task without tmp= had a /tmp"
has "FAIL  tmpfiles: fopen(\"w\") creates a file" || fail "a task without tmp= created a file"
echo "ok    tmpfiles: without tmp= a task has no /tmp and creates no file"

# tmp= that must not be: out of range, on a shared runtime.
for bad in "tmp=0|the KiB of each run's ephemeral /tmp" "tmp=x|the KiB of each run's ephemeral /tmp" "template=rt shared=1 tmp=64|not on a shared runtime"; do
  boot "abi=cap restarts=0 ${bad%%|*} tmpfiles"
  has "${bad#*|}" || fail "the boot was not refused (${bad%%|*})"
done
echo "ok    tmpfiles: tmp= out of range, or on a shared runtime, stops the boot"
