#!/usr/bin/env bash
# Build one test's stage image: the programs the core runs (images/mkstage.py),
# which QEMU's loader puts at 0x4600_0000 (images/run.sh).
#
#   OUT/stage.img     the programs
#   OUT/test          which test this is, and what its log must say (images/check.sh)
#
#   images/stage.sh [TEST] [OUT]  TEST: threads (default), hello, shootdown,
#                                 resources
#
#   ARCH=aarch64|x86_64           what the programs are built for (default
#                                 aarch64)
#
# Runs on any machine with the repository's Rust toolchain.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
core="$(dirname "$here")"
test="${1:-threads}"
arch="${ARCH:-aarch64}"
musl="$arch-unknown-linux-musl"
out="${2:-$here/out/stage/$test}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"   # absolute: the build runs in guest/

cd "$core/guest"
tar=()
more=()
case "$test" in
  threads|shootdown)
    (cd linux/threads && cargo build --release -q --target "$musl")
    prog=linux/threads/target/$musl/release/threads
    # shootdown's reader faults by design: restarts=0 ends the run there
    # (exit 3) instead of restarting it for ever.
    cmd="threads"; [[ $test == shootdown ]] && cmd="threads shootdown restarts=0"
    ;;
  hello)
    (cd linux/hello && cargo build --release -q --target "$musl")
    prog=linux/hello/target/$musl/release/hello
    cmd="hello"
    tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
    tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
    tar=(--tar "$tmp/base.tar")
    ;;
  resources)
    # How much of the machine the core puts to use: seven processes of
    # 896 MiB (6.1 GiB), each writing and reading back 800 MiB, timed; the
    # first also times its work on one thread against four. The boot lists
    # the cores, the RAM and the PCI devices (images/check.sh resources).
    # RES_VOL=KIB gives the first a volume of KIB KiB, which it writes,
    # syncs and reads back, timed: for a machine with a disk
    # (images/build.sh, the VM's NVMe).
    (cd linux/hello && cargo build --release -q --target "$musl")
    prog=linux/hello/target/$musl/release/hello
    cmd="hello resprobe P0 800 4 mem=896${RES_VOL:+ vol=$RES_VOL}"
    tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
    tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
    tar=(--tar "$tmp/base.tar")
    for k in 1 2 3 4 5 6; do more+=(--proc "image=0 hello resprobe P$k 800 1 mem=896" -); done
    ;;
  *) echo "unknown test $test (threads, hello, shootdown, resources)"; exit 1 ;;
esac
python3 "$here/mkstage.py" "$out/stage.img" "${tar[@]}" --proc "$cmd" "$prog" "${more[@]}"
echo "$test" > "$out/test"
echo "stage: $out/stage.img for the $test test"
