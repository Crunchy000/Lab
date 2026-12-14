#!/usr/bin/env bash
# Clones of a frozen CPython (src/clones.rs, src/frames.rs), the capability
# task build (linux/python/cap: CPython on wasi-libc, abi=cap): process 0 is
# a template (template=py): it imports and builds a table, then freezes
# itself (task_freeze). Processes 1 and 2 are clone slots (clone_of=py):
# each run starts from a copy-on-write image of the template where it
# froze, writes some memory, prints a random token and exits; the run is
# discarded and the next starts from the template again. Every run must
# see the template's state as it froze (state["runs"] == 1, no mark left by
# an earlier run), fresh memory as zeros, and a token of its own.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
py=linux/python/out-cap
[[ -x $py/python && -f $py/rootfs/usr/lib/python314.zip ]] || linux/python/cap/build.sh >/dev/null
runs="${CLONE_RUNS:-10}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/root/app"
cp -r linux/rootfs/. "$py/rootfs/." "$tmp/root/"
cp linux/python/cap/test/clone.py "$tmp/root/app/"
printf 'PYTHONHOME=/usr\nPYTHONDONTWRITEBYTECODE=1\n' > "$tmp/root/etc/python.env"
tar --format=ustar --owner=0 --group=0 -C "$tmp/root" -cf "$tmp/base.tar" .
printf '%s\0' "abi=cap env=/etc/python.env dir=/usr::/usr:ro dir=/app::/app:ro mem=128 slot=0+16 tenant=0 template=py pool=64${CLONE_EXTRA:+ $CLONE_EXTRA} python /app/clone.py" > "$tmp/cmd0"
printf '%s\0' "clone abi=cap slot=0+16 tenant=0 clone_of=py runs=$runs" > "$tmp/cmd1"
printf '%s\0' "clone abi=cap slot=0+16 tenant=0 clone_of=py runs=$runs${CLONE_CORE2:+ core=$CLONE_CORE2}" > "$tmp/cmd2"
timeout "${CLONE_TIMEOUT:-300}" "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 1G -smp "${QEMU_SMP:-1}" -display none \
  -nodefaults -no-reboot -serial stdio -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -device "loader,file=$py/python,addr=0x47000000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  -device "loader,file=$tmp/cmd2,addr=0x46ff2000,force-raw=on" | tee "$tmp/out.log"
need() { grep -aqF -- "$1" "$tmp/out.log" || { echo "FAIL  $2"; exit 1; }; }
need "py: template ready, 2000 entries" "the template did not set up"
need "froze after" "the template did not freeze"
total=$((2 * runs))
good=$(grep -ac "py: run runs=1 leftover=False zero=True table=True token=" "$tmp/out.log" || true)
[[ $good -eq $total ]] || { echo "FAIL  $good of $total runs started from the template's state as it froze"; exit 1; }
bad=$(grep -a "py: run " "$tmp/out.log" | grep -vc "runs=1 leftover=False zero=True table=True" || true)
[[ $bad -eq 0 ]] || { echo "FAIL  $bad runs saw what an earlier run left"; exit 1; }
tokens=$(grep -ao "token=[0-9a-f]*" "$tmp/out.log" | sort -u | wc -l)
[[ $tokens -eq $total ]] || { echo "FAIL  $tokens distinct tokens in $total runs"; exit 1; }
need "every process is done; powering off" "the machine did not power off once the runs were made"
echo "ok    clones: $total runs of a frozen CPython, each from the template's state as it froze, none seeing another's ($(grep -ao 'clones: [0-9]* runs; per run on average: [^;]*;' "$tmp/out.log" | head -1))"
