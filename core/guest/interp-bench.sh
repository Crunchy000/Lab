#!/usr/bin/env bash
# Python and JavaScript on the core, native and in Wasm: the same five
# workloads (linux/interp-bench/bench.py and bench.js) run by
#   py-native   CPython 3.14.11, static aarch64      (linux/python/out/python)
#   py-wasm     the same CPython for WASI, in Wasmi  (python.wasm, linux/wasm)
#   js-native   QuickJS's engine, static aarch64     (linux/quickjs/out/jsrun)
#   js-wasm     the same engine for WASI, in Wasmi   (jsrun.wasm)
# each in its own boot of the core, one core, and prints a table of
# milliseconds and the Wasm/native ratio. The results each workload returns
# must agree between native and Wasm.
#
# Under QEMU's emulation (TCG) the milliseconds are not a machine's; the
# ratios are the point. linux/interp-bench/linux.sh runs the same binaries
# on an arm64 Linux machine for real times.
#
# BENCH_OUT=FILE also writes the table there (Markdown).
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

# run NAME ELF CMDLINE ROOT...: boot the core with ELF as process 0, the
# directories ROOT... as its base tar, and keep the bench lines.
run() {
  local name=$1 elf=$2 cmd=$3; shift 3
  rm -rf "$tmp/root" && mkdir -p "$tmp/root/app" "$tmp/root/etc"
  for r in "$@"; do cp -r "$r/." "$tmp/root/"; done
  cp linux/interp-bench/bench.py linux/interp-bench/bench.js "$tmp/root/app/"
  printf 'PYTHONHOME=/usr\nPYTHONDONTWRITEBYTECODE=1\n' > "$tmp/root/etc/python.env"
  tar --format=ustar --owner=0 --group=0 -C "$tmp/root" -cf "$tmp/base.tar" .
  printf '%s\0' "$cmd slot=0+16" > "$tmp/cmd0"
  timeout "${BENCH_TIMEOUT:-900}" "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu "${QEMU_CPU:-cortex-a57}" -m 1G -smp 1 -display none \
    -nodefaults -no-reboot -serial stdio -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
    -device "loader,file=$elf,addr=0x47000000,force-raw=on" \
    -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
    -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" > "$tmp/$name.log" 2>&1 || true
  grep -aq "app exited normally after 0 restarts" "$tmp/$name.log" || { tail -30 "$tmp/$name.log"; echo "FAIL  $name did not run to a clean exit"; exit 1; }
  grep -a '^bench \|^wasm: translate' "$tmp/$name.log" | sed "s/^/$name /"
}

mkdir -p "$tmp/wroot/app" "$tmp/jroot/app"
cp "$py/python.wasm" "$tmp/wroot/app/"
cp "$js/jsrun.wasm" "$tmp/jroot/app/"
{
  run py-native "$py/python" "python /app/bench.py env=/etc/python.env mem=128" linux/rootfs "$py/rootfs"
  run py-wasm "$wasm" "wasm --time --dir / --env PYTHONHOME=/usr /app/python.wasm /app/bench.py mem=512" linux/rootfs "$py/wasm-rootfs" "$tmp/wroot"
  run js-native "$js/jsrun" "jsrun /app/bench.js mem=128" linux/rootfs
  run js-wasm "$wasm" "wasm --time --dir / /app/jsrun.wasm /app/bench.js mem=512" linux/rootfs "$tmp/jroot"
} | tee "$tmp/all.txt"
python3 linux/interp-bench/table.py "QEMU $("${QEMU_AARCH64:-qemu-system-aarch64}" --version | head -1 | grep -o 'version [0-9.]*' | cut -d' ' -f2) (TCG, ${QEMU_CPU:-cortex-a57}), the verified core, one core" < "$tmp/all.txt" | tee "${BENCH_OUT:-/dev/null}"
