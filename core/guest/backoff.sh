#!/usr/bin/env bash
# Crash-loop backoff. Three processes panic over and over for 25 s:
#   A panics at once: three restarts at once, then waits of 1, 2, 4, 8 s.
#   B panics at once but has backoff=off: restarted at once, every time.
#   C panics after 2.5 s each run: never a quick crash, never waits.
# Each run prints when it started (ms since boot); the gaps are checked.
# Then the restart limit: D panics at once with restarts=2, so it runs
# three times and its third panic ends the run, exit code 3, as the
# nightly shootdown run ends (images/stage.sh).
#
# On one core this is also the check that B does not take the others' turns.
# The core restarts B with interrupts masked (the wipe of its memory takes
# longer than a tick under QEMU), so the tick is due when the next thread is
# entered. When that ended the thread's turn at once, A and C ran only by
# accident beside B: A's restarts took seconds and C's sleeps ended seconds
# late, which the gaps below do not allow.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
(cd linux/probe && cargo build --release -q)
probe=linux/probe/target/aarch64-unknown-none/release/probe
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
printf 'abi=cap probe crash A 0\0' > "$tmp/cmd0"
printf 'abi=cap image=0 probe crash B 0 backoff=off\0' > "$tmp/cmd1"
printf 'abi=cap image=0 probe crash C 2500\0' > "$tmp/cmd2"
log="$tmp/serial.log"
timeout 25 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 512M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -device "loader,file=$probe,addr=0x47000000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  -device "loader,file=$tmp/cmd2,addr=0x46ff2000,force-raw=on" \
  \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 || true
python3 - "$log" <<'PY'
import sys
text = open(sys.argv[1], errors="replace").read()
def starts(p):
    return [int(l.split()[-1]) for l in text.splitlines() if l.startswith(f"crash-probe {p}: start ")]
def need(cond, what):
    if not cond:
        print(text[-4000:])
        sys.exit(f"FAIL  {what}")
    print(f"ok    {what}")
A, B, C = starts("A"), starts("B"), starts("C")
gA = [b - a for a, b in zip(A, A[1:])]
print(f"      A's gaps (ms): {gA}")
need(len(A) >= 7, f"A ran {len(A)} times")
need(all(g < 900 for g in gA[:3]), "A's first three restarts came at once")
for i, want in enumerate([1000, 2000, 4000]):
    g = gA[3 + i]
    need(want <= g < want + 900, f"A's restart {4 + i} waited {g} ms (backoff {want} ms)")
need("crash loop (4 quick crashes in a row): restart #4 in 1000 ms" in text, "the core said why it waits")
gB = [b - a for a, b in zip(B, B[1:])]
need(len(B) >= 20 and max(gB) < 900, f"B (backoff=off) restarted at once every time ({len(B)} runs, longest gap {max(gB)} ms)")
gC = [b - a for a, b in zip(C, C[1:])]
need(len(C) >= 5 and all(2500 <= g < 3400 for g in gC), f"C (crashes after 2.5 s) never waited: gaps {gC}")
print("backoff: all checks passed")
PY

printf 'abi=cap probe crash D 0 backoff=off restarts=2\0' > "$tmp/cmdD"
logD="$tmp/serialD.log"
status=0
timeout 30 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 512M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$logD" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -device "loader,file=$probe,addr=0x47000000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmdD,addr=0x46ff0000,force-raw=on" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 || status=$?
python3 - "$logD" "$status" <<'PY'
import sys
text, status = open(sys.argv[1], errors="replace").read(), int(sys.argv[2])
def need(cond, what):
    if not cond:
        print(text[-4000:])
        sys.exit(f"FAIL  {what}")
    print(f"ok    {what}")
D = [l for l in text.splitlines() if l.startswith("crash-probe D: start ")]
need("ok    restarts: process 0 may restart 2 times" in text, "the core read restarts=2")
need(len(D) == 3, f"D (restarts=2) ran 3 times ({len(D)})")
need("no restarts left (restarts=2, 2 made): ending the run with exit code 3" in text, "its third crash ended the run, and the core said why")
need(status == 3, f"the run ended with exit code 3 (QEMU's status {status})")
print("restarts: all checks passed")
PY
