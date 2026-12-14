#!/usr/bin/env bash
# One task cannot stop the machine: each case runs next to a web server (the
# probe, `probe serve`, running its own TCP) that must keep answering.
#
# Running out of the core's heap is a restart of one task, not a stop,
# unless a single call asks for more than the caller's share and its 1 MiB
# reserve segment hold (ASSURANCE.md, "The heap"). That no call does is
# measured, not proven. On the Linux layer seven calls once did, among them
# unknown system call numbers the core kept a list of, volume syncs and
# reloads, LOAD with a full share, scratch files of holes, and a scratch
# region taken away from under the core; those calls went with the layer
# (ROADMAP.md), and with them their cases here. What a capability task can
# still do (the probe):
#
#   unknown  200,000 distinct call numbers the capability ABI does not
#            have: each is ENOSYS, and the core keeps nothing for any.
#   crash    two tasks fault at every start for 12 s (backoff=off) on four
#            cores, each run leaving a marker deep in its stack that the
#            next must not find. A restart wipes the task's memory and loads
#            it again, on the core the task was running on. The cores after
#            the first once ran on stacks linked 8 bytes off the 16 that
#            AArch64 code is compiled for, and there the wipe of an
#            odd-numbered process went to the wrong address: a fault in the
#            core. Now the stacks are aligned by their type
#            (arch/aarch64.rs). This case is on four cores whatever
#            QEMU_SMP says; the other is on one.
#
# LOAD with hostile arguments, and every other call, is capfuzz.sh's.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
(cd linux/probe && cargo build --release -q)
probe=linux/probe/target/aarch64-unknown-none/release/probe
tmp="$(mktemp -d)"
qpid=
trap 'kill $qpid 2>/dev/null || true; rm -rf "$tmp"' EXIT
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
printf 'net=8080 abi=cap tcp=own probe serve 8080\0' > "$tmp/cmd0"

# run NAME "<process 1's command line>" "<process 2's, or empty>" "<line process 1 must print>" [qemu args...]
# (MEM=<size> before it: the machine's RAM, 512M unless a case needs more;
# WANT_N=<n>: wait until the line is printed n times, by n processes.)
run() {
  local name="$1" want="$4"
  printf '%s\0' "$2" > "$tmp/cmd1"
  local extra=()
  if [ -n "$3" ]; then
    printf '%s\0' "$3" > "$tmp/cmd2"
    extra+=(-device "loader,file=$probe,addr=0x47800000,force-raw=on" -device "loader,file=$tmp/cmd2,addr=0x46ff2000,force-raw=on")
  fi
  shift 4
  local port="${HTTPD_PORT:-$(./port.sh)}"
  local log="$tmp/$name.log"
  : > "$log" # there before QEMU opens it: the check below reads it at once
  timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m "${MEM:-512M}" ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
    -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -device "loader,file=$probe,addr=0x47000000,force-raw=on" \
    -device "loader,file=$probe,addr=0x47400000,force-raw=on" \
    -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
    -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
    -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
    "${extra[@]}" "$@" \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:8080" -device virtio-net-pci,romfile=,netdev=n0 &
  qpid=$!
  # The web server must answer while process 1 does its worst, and go on
  # answering after process 1 has printed its last line.
  python3 - "$port" "$log" "$want" "$qpid" "$name" <<'PY' || { cp "$log" /tmp/hostile-last.log; echo "--- serial log, last 30 lines"; tail -n 30 "$log"; echo "FAIL  $name: the machine did not survive"; exit 1; }
import http.client, os, sys, time
port, log, want, qpid, name = int(sys.argv[1]), sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5]
need = int(os.environ.get("WANT_N", "1"))
def get():
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=6)
    try:
        c.request("GET", "/")
        r = c.getresponse()
        return r.status == 200 and b"port: 8080" in r.read()
    finally:
        c.close()
def text():
    return open(log, errors="replace").read()
def running():
    try:
        os.kill(qpid, 0)
        return True
    except OSError:
        return False
ok = fail = after = 0
end = time.time() + 240
while time.time() < end and after < 10:
    if not running():
        sys.exit(f"{name}: the machine stopped")
    done = text().count(want) >= need
    try:
        good = get()
    except (OSError, http.client.HTTPException):
        good = False
    if good:
        ok += 1
        after += done
    elif ok:
        fail += 1          # only once it has answered at all: it takes a moment to come up
    else:
        time.sleep(0.2)
assert text().count(want) >= need, f"{name}: {want!r} printed fewer than {need} times"
assert after >= 10 and fail == 0, f"{name}: the web server answered {ok} requests ({after} after process 1 was done) and failed {fail}"
print(f"ok    {name}: the web server answered {ok} requests, {after} of them after the attack was over, none failed")
PY
  kill $qpid 2>/dev/null || true
  wait $qpid 2>/dev/null || true
  qpid=
  if grep -aq "FAIL\|panicked at\|allocation of" "$log"; then
    grep -a "FAIL\|panicked at\|allocation of" "$log" | head -5
    echo "FAIL  $name: the core stopped or failed"; exit 1
  fi
  # Each attack ends in an error for the caller: nothing is restarted
  # (RESTARTS=yes before the one case that is nothing but restarts).
  if [ -z "${RESTARTS:-}" ] && grep -aq "restarting it\|restart #" "$log"; then
    grep -a "restarting it\|restart #" "$log" | head -5
    echo "FAIL  $name: a container was restarted"; exit 1
  fi
  LOG="$log"
}

run unknown "abi=cap probe unknown 200000" "" "probe unknown: done, 200000 distinct numbers tried, 0 not ENOSYS"
echo "ok    unknown: 200,000 distinct call numbers the capability ABI does not have, each ENOSYS"

# Processes 1 and 2 fault at every start until the machine has been up 12 s
# and are restarted at once each time, while the web server answers. Process
# 1 is the one that counts: it has an odd number, and two units of memory.
# (A run that finds the marker of the one before says FAILED and exits 1,
# a restart the count below would show, and never prints its done line.)
RESTARTS=yes WANT_N=2 run crash "abi=cap mem=128 probe wiped 12 backoff=off" "abi=cap probe wiped 12 backoff=off" \
  "probe wiped: done, it crashed at every start until 12 s after boot, and no run found the marker of the one before" -smp 4
for k in 1 2; do
  n="$(grep -ac "^core: app\[$k\] [a-z ]* at 0x8 .*; restarting it (restart #" "$LOG" || true)"
  [ "$n" -ge 10 ] || { echo "FAIL  crash: process $k faulted and was restarted $n times in 12 s, not 10 or more"; exit 1; }
  echo "ok    crash: process $k faulted at every start for 12 s and was restarted $n times"
done
grep -aq "probe wiped: FAILED" "$LOG" && { echo "FAIL  crash: a run found the marker of the one before"; exit 1; }
[ "$(grep -ac "probe wiped: done, .* no run found the marker" "$LOG")" = 2 ] \
  || { echo "FAIL  crash: the two tasks did not both say that every run found its memory wiped"; exit 1; }
echo "ok    crash: tasks crashing on four cores are restarted there, each run in wiped memory; the core did not fault"
echo "ok    one task could not stop the machine"
