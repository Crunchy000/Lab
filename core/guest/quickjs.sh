#!/usr/bin/env bash
# QuickJS at EL0 under the isolation core: the static aarch64 musl build
# from linux/quickjs/build.sh runs a module (linux/quickjs/test/smoke.js)
# that uses the container's files, timers and promises. Like CPython
# (python.sh), it is an ordinary program to the core.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation,linux -q
qjs=linux/quickjs/out/qjs
[[ -x $qjs ]] || linux/quickjs/build.sh
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/root/app"
cp -r linux/rootfs/. "$tmp/root/"
cp linux/quickjs/test/smoke.js "$tmp/root/app/"
tar --format=ustar --owner=0 --group=0 -C "$tmp/root" -cf "$tmp/base.tar" .
printf '%s\0' "qjs /app/smoke.js mem=64" > "$tmp/cmd0"
timeout 120 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 256M -smp "${QEMU_SMP:-1}" -display none \
  -nodefaults -no-reboot -serial stdio -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -device "loader,file=$qjs,addr=0x47000000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" | tee "$tmp/out.log"
need() { grep -aqF -- "$1" "$tmp/out.log" || { echo "FAIL  $2"; exit 1; }; }
need "js: version function linux" "the interpreter did not start"
need "js: base file true" "a file in the base tar could not be read (its path is an argument at the top of the stack)"
need 'js: overlay 5000 ["b.txt"]' "writing and renaming in the overlay failed"
need "js: loop 2999997" "the loop gave the wrong sum"
need 'js: json {"k":[1,2],"re":"axc","big":"18446744073709551616"}' "JSON, regexps or BigInt failed"
need "js: timers micro,timer" "promises or timers failed"
need "app exited normally after 0 restarts" "the interpreter did not exit cleanly"
echo "ok    QuickJS ran a module at EL0 under the verified core ($(grep -ao 'js: done in [0-9]* ms' "$tmp/out.log" | cut -d' ' -f4) ms)"
