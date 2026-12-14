#!/usr/bin/env bash
# Unmodified WebAssembly on the core: the Wasmi interpreter (linux/wasm, a
# plain Rust std program at EL0) runs WASI preview 1 programs from the
# container's files. Here CPython 3.14 built for WASI (the same source as
# the native build, linux/python/build.sh) lists, writes and renames files
# through WASI's directory handles and exits with its own code; and
# QuickJS's engine for WASI (linux/quickjs/build.sh, jsrun) runs a module.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation,linux -q
py=linux/python/out
js=linux/quickjs/out
[[ -f $py/python.wasm && -f $py/wasm-rootfs/usr/lib/python314.zip ]] || linux/python/build.sh
[[ -f $js/jsrun.wasm ]] || linux/quickjs/build.sh
(cd linux/wasm && cargo build --release -q)
wasm=linux/wasm/target/aarch64-unknown-linux-musl/release/wasm
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/root/app" "$tmp/root/tmp"
cp -r linux/rootfs/. "$py/wasm-rootfs/." "$tmp/root/"
cp "$py/python.wasm" "$js/jsrun.wasm" linux/wasm/test/smoke.py linux/wasm/test/smoke.js "$tmp/root/app/"
tar --format=ustar --owner=0 --group=0 -C "$tmp/root" -cf "$tmp/base.tar" .
# Two processes, one program staged once (image=0): Python, then JS.
printf '%s\0' "wasm --dir / --env PYTHONHOME=/usr /app/python.wasm /app/smoke.py mem=512 slot=0+8 restarts=0" > "$tmp/cmd0"
printf '%s\0' "wasm --dir /app /app/jsrun.wasm /app/smoke.js mem=256 slot=0+8 restarts=0" > "$tmp/cmd1"
timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 1G -smp "${QEMU_SMP:-2}" -display none \
  -nodefaults -no-reboot -serial stdio -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -device "loader,file=$wasm,addr=0x47000000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" | tee "$tmp/out.log"
need() { grep -aqF -- "$1" "$tmp/out.log" || { echo "FAIL  $2"; exit 1; }; }
need "wpy: version 3.14.11 wasi wasi-0.0.0-wasm32" "CPython for WASI did not start in Wasmi"
need "wpy: listdir ['jsrun.wasm', 'python.wasm', 'smoke.js', 'smoke.py']" "listing a directory through WASI failed"
need "wpy: files 3000 ['b.txt']" "writing and renaming through WASI failed"
need "wpy: modules ba7816bf8f01cfea [1, {\"a\": 2}]" "a built-in module failed in Wasm"
need "wjs: engine function function 1,2,3 1180591620717411303424" "QuickJS for WASI did not run in Wasmi"
need "wjs: async number" "a top-level await did not finish"
echo "ok    unmodified Wasm (WASI preview 1) ran at EL0 in Wasmi under the verified core: CPython 3.14 and QuickJS"
