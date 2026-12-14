#!/usr/bin/env bash
# Threads under the isolation core: the capability probe (linux/probe, in
# `threads` mode) spawns threads (`thread_spawn`, joined through `done`),
# takes a lock over futex_wait and futex_wake under contention, hands off
# through a futex, fills its container's sixteen thread slots, and runs
# busy threads. A process is pinned to one core (verified, threads.rs), so
# with QEMU_SMP=N its threads take turns there.
#
# Then the unmap check (`shootdown` mode): one thread reads a page in a loop
# while another unmaps it; the reader must fault at once and the core
# restarts the task.
#
# With `x86_64` as the argument: the same on the x86-64 core (through
# qemu-x86_64.sh).
set -euo pipefail
cd "$(dirname "$0")"
arch="${1:-aarch64}"
case "$arch" in
  aarch64) qemu=("${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -semihosting-config enable=on,target=native); fault="data abort" ;;
  x86_64)  qemu=(./qemu-x86_64.sh); fault="page fault" ;;
  *) echo "usage: $0 [aarch64|x86_64]" >&2; exit 2 ;;
esac
cargo build --release --target "$arch-unknown-none" --features isolation -q
(cd linux/probe && cargo build --release -q --target "$arch-unknown-none")
elf=linux/probe/target/$arch-unknown-none/release/probe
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
run "abi=cap probe threads" "$log" 300
cat "$log" | grep -av "^ok    \|^core: verified"
for c in spawn/join mutex handoff slots busy; do
  grep -aq "^$c: ok" "$log" || { echo "FAIL  threads: $c"; exit 1; }
done
grep -aq "threads: all ok" "$log" || { echo "FAIL  threads did not finish"; exit 1; }
grep -aq "app exited normally after 0 restarts" "$log" || { echo "FAIL  core did not see a clean exit"; exit 1; }
echo "ok    threads: spawn and join, a contended futex lock, a hand-off, the slot limit and busy threads under the verified thread table ($smp core(s) started)"

if [ "$smp" -gt 2 ]; then
  log="$tmp/shootdown.log"
  run "abi=cap probe shootdown" "$log" 60 &
  qp=$!
  for _ in $(seq 1 300); do
    grep -aq "restarting it" "$log" 2>/dev/null && break
    sleep 0.2
  done
  pkill -f "$tmp/cmd" 2>/dev/null || true
  wait "$qp" || true
  sed -n '1,/restarting it/p' "$log"
  page=$(grep -a '^shootdown: the reader is reading, unmapping' "$log" | head -1 | awk '{print $NF}')
  [ -n "$page" ] || { echo "FAIL  shootdown: the reader never started"; exit 1; }
  ! grep -aq "shootdown: FAILED" "$log" || { echo "FAIL  shootdown: the reader kept reading an unmapped page"; exit 1; }
  grep -aq "$fault at $page" "$log" || { echo "FAIL  shootdown: no fault at $page"; exit 1; }
  echo "ok    shootdown: unmapping stopped a thread reading on the same pinned core at once ($fault at $page), task restarted"
fi
