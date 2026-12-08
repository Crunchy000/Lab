#!/usr/bin/env bash
# Build the files a bare Raspberry Pi 5 boots the core from (pi5/README.md):
#
#   OUT/kernel8.img   the core, built with the feature pi5, padded to __image_end
#   OUT/stage.img     the programs it runs (pi5/mkstage.py), loaded at 0x4600_0000
#   OUT/tryboot.txt   the firmware's config.txt for that one boot
#   OUT/test          which test this is, and what its log must say (pi5/check.sh)
#
#   pi5/build.sh [TEST] [OUT]     TEST: threads (default), hello, shootdown,
#                                 resources
#
# Runs on any machine with the repository's Rust toolchain (the Pi itself
# included) and llvm-objcopy or rust-objcopy.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
core="$(dirname "$here")"
test="${1:-threads}"
out="${2:-$core/pi5/out}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"   # absolute: the build runs in guest/

objcopy=""
for c in llvm-objcopy rust-objcopy; do command -v "$c" >/dev/null && { objcopy=$c; break; }; done
[[ -n $objcopy ]] || { echo "need llvm-objcopy (apt install llvm) or rust-objcopy (cargo install cargo-binutils)"; exit 1; }

cd "$core/guest"
cargo build --release --features pi5 --bin core --target-dir target/pi5 -q
elf=target/pi5/aarch64-unknown-none/release/core
"$objcopy" -O binary "$elf" "$out/kernel8.img"
# The image's end as the relocation stub (asm/pi5.S) copies it: pad to it.
nm=""
for c in llvm-nm rust-nm nm; do command -v "$c" >/dev/null && { nm=$c; break; }; done
start=$("$nm" "$elf" | awk '$3 == "_start" {print $1}')
end=$("$nm" "$elf" | awk '$3 == "__image_end" {print $1}')
[[ $start == 0000000040100000 ]] || { echo "_start is at $start, not 0x40100000"; exit 1; }
truncate -s $(( 0x$end - 0x$start )) "$out/kernel8.img"

tar=()
more=()
case "$test" in
  threads|shootdown)
    (cd linux/threads && cargo build --release -q)
    prog=linux/threads/target/aarch64-unknown-linux-musl/release/threads
    # shootdown's reader faults by design: restarts=0 ends the run there
    # (exit 3) instead of restarting it for ever.
    cmd="threads"; [[ $test == shootdown ]] && cmd="threads shootdown restarts=0"
    ;;
  hello)
    (cd linux/hello && cargo build --release -q)
    prog=linux/hello/target/aarch64-unknown-linux-musl/release/hello
    cmd="hello"
    tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
    tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
    tar=(--tar "$tmp/base.tar")
    ;;
  resources)
    # How much of the machine the core puts to use: seven processes of
    # 896 MiB (6.1 GiB: on an 8 GB Pi 5 most of them above 4 GiB), each
    # writing and reading back 800 MiB, timed; the first also times its
    # work on one thread against four. The boot lists the cores, the RAM
    # and the PCI devices (pi5/check.sh resources). RES_VOL=KIB gives the
    # first a volume of KIB KiB, which it writes, syncs and reads back,
    # timed: for a machine with a disk (images/build.sh, the VM's NVMe).
    (cd linux/hello && cargo build --release -q)
    prog=linux/hello/target/aarch64-unknown-linux-musl/release/hello
    cmd="hello resprobe P0 800 4 mem=896${RES_VOL:+ vol=$RES_VOL}"
    tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
    tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
    tar=(--tar "$tmp/base.tar")
    for k in 1 2 3 4 5 6; do more+=(--proc "image=0 hello resprobe P$k 800 1 mem=896" -); done
    ;;
  *) echo "unknown test $test (threads, hello, shootdown, resources)"; exit 1 ;;
esac
python3 "$here/mkstage.py" "$out/stage.img" "${tar[@]}" --proc "$cmd" "$prog" "${more[@]}"
# pi5_stage copies 0x1f0_0000 bytes up to 0x4600_0000: all there is room for.
(( $(stat -c %s "$out/stage.img") <= 0x1f00000 )) || { echo "stage.img is over 0x1f00000 bytes, the most the core copies up"; exit 1; }
cp "$here/tryboot.txt" "$out/tryboot.txt"
echo "$test" > "$out/test"
echo "pi5: $out holds kernel8.img, stage.img and tryboot.txt for the $test test; on the Pi: pi5/install.sh $out"
