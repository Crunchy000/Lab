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
out="${2:-$here/out/stage/$test}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"   # absolute: the build runs in guest/

cd "$core/guest"
# Every test runs the capability task `probe` (linux/probe).
(cd linux/probe && cargo build --release -q --target "$arch-unknown-none")
prog=linux/probe/target/$arch-unknown-none/release/probe
tar=()
more=()
case "$test" in
  threads|shootdown)
    # shootdown's reader faults by design: restarts=0 ends the run there
    # (exit 3) instead of restarting it for ever.
    cmd="probe threads"; [[ $test == shootdown ]] && cmd="probe shootdown restarts=0"
    ;;
  hello)
    # Its heap, pointers refused, entropy, and a read-only /etc.
    cmd="dir=/etc::/etc:ro probe"
    tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
    tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
    tar=(--tar "$tmp/base.tar")
    ;;
  resources)
    # How much of the machine the core puts to use: seven processes of
    # 896 MiB (6.1 GiB), each writing and reading back 800 MiB, timed; the
    # first also times its work on one thread against four. The boot lists
    # the cores, the RAM and the PCI devices (images/check.sh resources).
    cmd="probe resprobe P0 800 4 mem=896"
    for k in 1 2 3 4 5 6; do more+=(--proc "image=0 probe resprobe P$k 800 1 mem=896" -); done
    ;;
  *) echo "unknown test $test (threads, hello, shootdown, resources)"; exit 1 ;;
esac
python3 "$here/mkstage.py" "$out/stage.img" "${tar[@]}" --proc "$cmd" "$prog" "${more[@]}"
echo "$test" > "$out/test"
echo "stage: $out/stage.img for the $test test"
