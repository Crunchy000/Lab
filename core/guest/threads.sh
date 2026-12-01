#!/usr/bin/env bash
# Threads under the isolation core: a plain Rust std program (linux/threads)
# spawns threads (musl's pthread_create: clone, futex, exit), takes a
# contended mutex, hands off through a condvar, meets at barriers, sleeps,
# times out, hits its container's thread-slot limit, and runs busy threads on
# several cores at once (`cores=4` asks for them; with QEMU_SMP=N, N>2, they
# must actually land on more than one core).
#
# Then the cross-core unmap check: one thread reads a page in a loop while
# another, on a different core, unmaps it; the reader must fault at once
# (the unmap's TLB invalidation is broadcast to every core) and the core
# restarts the container.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
(cd linux/threads && cargo build --release -q)
elf=linux/threads/target/aarch64-unknown-linux-musl/release/threads
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
run() { # cmdline, log, seconds
  printf '%s\0' "$1" > "$tmp/cmd"
  timeout "$3" "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt -cpu cortex-a57 -m 256M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
    -nodefaults -no-reboot -serial "file:$2" -semihosting-config enable=on,target=native \
    -kernel target/aarch64-unknown-none/release/core \
    -device "loader,file=$elf,addr=0x47000000,force-raw=on" \
    -device "loader,file=$tmp/cmd,addr=0x46ff0000,force-raw=on" || true
}
smp="${QEMU_SMP:-1}"

log="$tmp/threads.log"
run "threads cores=4" "$log" 300
cat "$log" | grep -av "^ok    \|^core: verified"
for c in spawn/join atomics mutex condvar barrier sleep timeout slots; do
  grep -aq "^$c: ok" "$log" || { echo "FAIL  threads: $c"; exit 1; }
done
grep -aq "threads: all ok" "$log" || { echo "FAIL  threads did not finish"; exit 1; }
grep -aq "app exited normally after 0 restarts" "$log" || { echo "FAIL  core did not see a clean exit"; exit 1; }
n=$(grep -a '^cores: ' "$log" | awk '{print $2}')
if [ "$smp" -gt 2 ]; then
  [ "$n" -ge 2 ] || { echo "FAIL  threads ran on $n core(s) with $smp started"; exit 1; }
fi
echo "ok    threads: clone, futex, condvar, barrier, sleeps and slot limit under the verified thread table; busy threads ran on $n core(s)"

if [ "$smp" -gt 2 ]; then
  log="$tmp/shootdown.log"
  run "threads cores=2 shootdown" "$log" 60 &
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
  [ -n "$page" ] && [ "$rc" != "$mc" ] || { echo "FAIL  shootdown: reader and unmapper not on two cores ($line)"; exit 1; }
  ! grep -aq "shootdown: FAIL" "$log" || { echo "FAIL  shootdown: the reader kept reading an unmapped page"; exit 1; }
  grep -aq "data abort at $page" "$log" || { echo "FAIL  shootdown: no fault at $page"; exit 1; }
  echo "ok    shootdown: unmapping on core $mc stopped a thread reading on core $rc at once (data abort at $page), container restarted"
fi
