#!/usr/bin/env bash
# Threads under the isolation core: a plain Rust std program (linux/threads)
# spawns threads (musl's pthread_create: clone, futex, exit), takes a
# contended mutex, hands off through a condvar, meets at barriers, sleeps,
# times out, hits its container's thread-slot limit, and runs busy threads.
# A process is pinned to one core (verified, threads.rs): with QEMU_SMP=N its
# busy threads must all land on that one core, never on another.
#
# Then the unmap check: one thread reads a page in a loop while another
# unmaps it; the reader must fault at once and the core restarts the
# container. Both are on the process's one core, taking turns on the tick.
#
# With `x86_64` as the argument: the same on the x86-64 core (through
# qemu-x86_64.sh; one core, until the others are started there).
set -euo pipefail
cd "$(dirname "$0")"
arch="${1:-aarch64}"
case "$arch" in
  aarch64) qemu=("${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -semihosting-config enable=on,target=native); fault="data abort" ;;
  x86_64)  qemu=(./qemu-x86_64.sh); fault="page fault" ;;
  *) echo "usage: $0 [aarch64|x86_64]" >&2; exit 2 ;;
esac
cargo build --release --target "$arch-unknown-none" --features isolation -q
(cd linux/threads && cargo build --release -q --target "$arch-unknown-linux-musl")
elf=linux/threads/target/$arch-unknown-linux-musl/release/threads
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
run() { # cmdline, log, seconds
  printf '%s\0' "$1" > "$tmp/cmd"
  timeout "$3" "${qemu[@]}" -m 256M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
    -nodefaults -no-reboot -serial "file:$2" \
    -kernel "target/$arch-unknown-none/release/core" \
    -device "loader,file=$elf,addr=0x47000000,force-raw=on" \
    -device "loader,file=$tmp/cmd,addr=0x46ff0000,force-raw=on" || true
}
smp="${QEMU_SMP:-1}"

log="$tmp/threads.log"
run "threads" "$log" 300
cat "$log" | grep -av "^ok    \|^core: verified"
for c in spawn/join atomics mutex condvar barrier sleep timeout slots; do
  grep -aq "^$c: ok" "$log" || { echo "FAIL  threads: $c"; exit 1; }
done
grep -aq "threads: all ok" "$log" || { echo "FAIL  threads did not finish"; exit 1; }
grep -aq "app exited normally after 0 restarts" "$log" || { echo "FAIL  core did not see a clean exit"; exit 1; }
n=$(grep -a '^cores: ' "$log" | awk '{print $2}')
[ "$n" = 1 ] || { echo "FAIL  a pinned process's threads ran on $n cores with $smp started"; exit 1; }
echo "ok    threads: clone, futex, condvar, barrier, sleeps and slot limit under the verified thread table; busy threads all ran on their process's one core ($smp started)"

if [ "$smp" -gt 2 ]; then
  log="$tmp/shootdown.log"
  run "threads shootdown" "$log" 60 &
  qp=$!
  for _ in $(seq 1 300); do
    grep -aq "restarting it" "$log" 2>/dev/null && break
    sleep 0.2
  done
  pkill -f "$tmp/cmd" 2>/dev/null || true
  wait "$qp" || true
  sed -n '1,/restarting it/p' "$log"
  line=$(grep -a '^shootdown: reader on core' "$log" | head -1)
  page=$(echo "$line" | sed -n 's/.*unmapping \(0x[0-9a-f]*\) from core.*/\1/p')
  rc=$(echo "$line" | awk '{print $5}' | tr -d ,)
  mc=$(echo "$line" | awk '{print $NF}')
  [ -n "$page" ] && [ "$rc" = "$mc" ] || { echo "FAIL  shootdown: reader and unmapper not on their process's one core ($line)"; exit 1; }
  ! grep -aq "shootdown: FAIL" "$log" || { echo "FAIL  shootdown: the reader kept reading an unmapped page"; exit 1; }
  grep -aq "$fault at $page" "$log" || { echo "FAIL  shootdown: no fault at $page"; exit 1; }
  echo "ok    shootdown: unmapping stopped a thread reading on the same pinned core $rc at once ($fault at $page), container restarted"
fi
