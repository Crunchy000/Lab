#!/usr/bin/env bash
# CPython 3.14 at EL0 under the isolation core: the static aarch64 musl
# build from linux/python/build.sh, its stdlib zip in the container's base
# tar, and a script (linux/python/test/smoke.py) that uses the container's
# files, threads, asyncio and socket pairs. The interpreter is an ordinary
# program to the core: the same Linux-style system calls as any other.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation,linux -q
py=linux/python/out
[[ -x $py/python && -f $py/rootfs/usr/lib/python314.zip ]] || linux/python/build.sh
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/root/app"
cp -r linux/rootfs/. "$py/rootfs/." "$tmp/root/"
cp linux/python/test/smoke.py "$tmp/root/app/"
printf 'PYTHONHOME=/usr\nPYTHONDONTWRITEBYTECODE=1\n' > "$tmp/root/etc/python.env"
tar --format=ustar --owner=0 --group=0 -C "$tmp/root" -cf "$tmp/base.tar" .
# The interpreter is 8 MiB: give it the whole staged-image area.
# PYTHON_EXTRA: more of the core's words for its command line (clock_us=100 in CI).
printf '%s\0' "python /app/smoke.py env=/etc/python.env mem=128 slot=0+16${PYTHON_EXTRA:+ $PYTHON_EXTRA}" > "$tmp/cmd0"
timeout 180 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 512M -smp "${QEMU_SMP:-1}" -display none \
  -nodefaults -no-reboot -serial stdio -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -device "loader,file=$py/python,addr=0x47000000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" | tee "$tmp/out.log"
need() { grep -aqF -- "$1" "$tmp/out.log" || { echo "FAIL  $2"; exit 1; }; }
need "py: version 3.14" "the interpreter did not start"
need "py: base file True" "a file in the base tar could not be read"
need "py: overlay 5000 ['b.txt']" "writing and renaming in the overlay failed"
need "py: threads [0, 49995000, 199990000, 449985000]" "threads failed"
need "py: asyncio [0, 1, 2, 3, 4]" "asyncio failed"
need "py: socketpair b'ping'" "a socket pair did not carry data"
need "py: socketpair eof b''" "a socket pair's closed end did not read as end of stream"
need "py: modules ba7816bf8f01cfea" "a built-in module failed"
need "app exited normally after 0 restarts" "the interpreter did not exit cleanly"
echo "ok    CPython $(grep -ao 'py: version [0-9.]*' "$tmp/out.log" | cut -d' ' -f3) ran a script at EL0 under the verified core ($(grep -ao 'py: done in [0-9]* ms' "$tmp/out.log" | cut -d' ' -f4) ms)"
