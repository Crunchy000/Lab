#!/usr/bin/env bash
# How much a clone saves (guest/clone.sh): the same CPython request,
# (a) a fresh process each time: the core wipes and reloads it, the
#     interpreter starts and imports, the request runs, and the process
#     ends (restarts=N backoff=off; its task_freeze is EINVAL when it is no
#     template, and it exits 1, so every request is a restart);
# (b) a clone of a template that did all the setup once: each request is
#     a run of a clone slot from where the template froze.
# The CPython is the capability task build (linux/python/cap, abi=cap).
# Prints requests per second each way, from the interpreter's own clock
# (CLOCK_MONOTONIC), on one core. Under QEMU (TCG) the numbers are slow
# in absolute terms; the ratio is the point.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
py=linux/python/out-cap
[[ -x $py/python && -f $py/rootfs/usr/lib/python314.zip ]] || linux/python/cap/build.sh >/dev/null
n="${BENCH_RUNS:-20}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/root/app"
cp -r linux/rootfs/. "$py/rootfs/." "$tmp/root/"
cp linux/python/cap/test/clone.py "$tmp/root/app/"
printf 'PYTHONHOME=/usr\nPYTHONDONTWRITEBYTECODE=1\n' > "$tmp/root/etc/python.env"
tar --format=ustar --owner=0 --group=0 -C "$tmp/root" -cf "$tmp/base.tar" .
run() { # $1: log, then the command lines
  local log=$1; shift
  local dev=() i=0
  for c in "$@"; do
    printf '%s\0' "$c" > "$tmp/cmd$i"
    dev+=(-device "loader,file=$tmp/cmd$i,addr=$(printf '0x%x' $((0x46ff0000 + i * 0x1000))),force-raw=on")
    i=$((i + 1))
  done
  timeout "${BENCH_TIMEOUT:-600}" "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 1G -smp 1 -display none \
    -nodefaults -no-reboot -serial stdio -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
    -device "loader,file=$py/python,addr=0x47000000,force-raw=on" \
    -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" "${dev[@]}" > "$log" || true
}
base="abi=cap env=/etc/python.env dir=/usr::/usr:ro dir=/app::/app:ro mem=128 slot=0+16 tenant=0"
run "$tmp/fresh.log" "$base restarts=$n backoff=off python /app/clone.py"
run "$tmp/clone.log" "$base template=py pool=64 python /app/clone.py" "clone abi=cap slot=0+16 tenant=0 clone_of=py runs=$n"
rate() { # requests per second from the at= stamps of lines matching $2 in $1
  grep -a "$2" "$1" | grep -ao 'at=[0-9.]*' | cut -d= -f2 | python3 -c '
import sys
t = [float(x) for x in sys.stdin]
print(f"{(len(t) - 1) * 1000 / (t[-1] - t[0]):.1f} {len(t)}" if len(t) > 2 else "0 0")'
}
read -r fresh nf < <(rate "$tmp/fresh.log" "py: template ready")
read -r clone nc < <(rate "$tmp/clone.log" "py: run runs=1")
[[ $nf -ge $n && $nc -ge $n ]] || { echo "FAIL  bench: $nf fresh starts and $nc clone runs of $n"; tail -n 20 "$tmp/fresh.log" "$tmp/clone.log"; exit 1; }
grep -ao 'clones: [0-9]* runs; per run on average: [^;]*;' "$tmp/clone.log" || true
echo "ok    bench: a fresh CPython per request $fresh/s, a clone per request $clone/s ($(python3 -c "print(f'{$clone / $fresh:.0f}')")x), one core under QEMU"
