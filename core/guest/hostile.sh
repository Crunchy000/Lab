#!/usr/bin/env bash
# One container cannot stop the machine: seven ways it once could, each run
# next to a web server (running its own TCP) that must keep answering.
#
# Running out of the core's heap is a restart of one container, not a stop,
# unless a single call asks for more than the caller's share and its 1 MiB
# reserve segment hold (ASSURANCE.md, "The heap"). That no call does is
# measured, not proven, and each of these did (linux/hostile):
#
#   unknown  200,000 distinct system call numbers the core does not know.
#            The core kept every one, to report each once: the list grew
#            until one doubling was 2 MiB. It now keeps 32.
#   fsync    a process with a volume fills /data and calls fsync. The core
#            built the whole snapshot (as large as /data) before it checked
#            that the volume could hold it. Now the size is checked first
#            (ENOSPC), and the one buffer may fail (ENOMEM).
#   reload   the same buffer at the other end: a saved /data is read back
#            at every start. If the share cannot hold it, the process now
#            starts without /data and a sync says EIO (the copy is kept),
#            where the read used to be an allocation that could not fail.
#            (On the core as it was, the first boot of this case stops too:
#            an ordinary fsync of 3 MiB.) The same when the share can hold
#            it and the process's disk limit cannot (disk= made smaller):
#            the part that fitted used to be mounted, and that run's syncs
#            saved the part over the whole.
#   load     a tenant's control task fills its files, then passes LOAD a
#            3 MiB program for its own tenant's workload. The copy was one
#            allocation that could not fail. Now it can (ENOMEM).
#   sparse   a process with a 256 MiB scratch disk grows files of holes to
#            255 MiB and cuts them back. A file's table of pieces was one
#            block, 24 bytes per 4 KiB of length: 1.5 MiB here, and kept
#            when the file was cut. Now the table is in leaves of at most
#            12 KiB, made only where something is written (src/pages.rs).
#
# Before the fixes each of these ended in "memory allocation of N bytes
# failed" and the machine stopped, the web server with it. The sixth way
# was a fault in the core itself:
#
#   protect  a process with a scratch disk takes a page of its scratch
#            region away from itself (mprotect, PROT_NONE) and writes a
#            file. The core writes file bytes into that region at EL1, so
#            it faulted. Now the region is not the process's to remap
#            (ENOMEM), and the file is written.
#
# The seventh was no call at all, only a crash on the wrong core:
#
#   crash    two containers fault at every start for 12 s (backoff=off)
#            on four cores, each run leaving a marker in its memory that
#            the next must not find. A restart wipes the container's memory
#            and loads it again, on the core the container was running on. The
#            cores after the first once ran on stacks linked 8 bytes off
#            the 16 that AArch64 code is compiled for, and there the wipe
#            of an odd-numbered process went to the wrong address: a fault
#            in the core. Now the stacks are aligned by their type
#            (arch/aarch64.rs). This case is on four cores whatever
#            QEMU_SMP says; the rest of the per-PR run is on one.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation,linux -q
(cd linux/web && cargo build --release -q)
(cd linux/hostile && cargo build --release -q)
web=linux/web/target/aarch64-unknown-linux-musl/release/web
hostile=linux/hostile/target/aarch64-unknown-linux-musl/release/hostile
tmp="$(mktemp -d)"
qpid=
trap 'kill $qpid 2>/dev/null || true; rm -rf "$tmp"' EXIT
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
printf 'net=8080 tcp=own web 8080\0' > "$tmp/cmd0"

# run NAME "<process 1's command line>" "<process 2's, or empty>" "<line process 1 must print>" [qemu args...]
# (MEM=<size> before it: the machine's RAM, 512M unless a case needs more;
# WANT_N=<n>: wait until the line is printed n times, by n processes.)
run() {
  local name="$1" want="$4"
  printf '%s\0' "$2" > "$tmp/cmd1"
  local extra=()
  if [ -n "$3" ]; then
    printf '%s\0' "$3" > "$tmp/cmd2"
    extra+=(-device "loader,file=$hostile,addr=0x47800000,force-raw=on" -device "loader,file=$tmp/cmd2,addr=0x46ff2000,force-raw=on")
  fi
  shift 4
  local port="${HTTPD_PORT:-$(./port.sh)}"
  local log="$tmp/$name.log"
  : > "$log" # there before QEMU opens it: the check below reads it at once
  timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m "${MEM:-512M}" ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
    -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -device "loader,file=$web,addr=0x47000000,force-raw=on" \
    -device "loader,file=$hostile,addr=0x47400000,force-raw=on" \
    -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
    -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
    -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
    "${extra[@]}" "$@" \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:8080" -device virtio-net-pci,romfile=,netdev=n0 &
  qpid=$!
  # The web server must answer while process 1 does its worst, and go on
  # answering after process 1 has printed its last line.
  python3 - "$port" "$log" "$want" "$qpid" "$name" <<'PY' || { echo "--- serial log, last 30 lines"; grep -av "unsupported syscall" "$log" | tail -n 30; echo "FAIL  $name: the machine did not survive"; exit 1; }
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

run unknown "heap=4096 hostile unknown 200000" "" "hostile unknown: done, 200000 distinct numbers tried"
n="$(grep -ac "linux: unsupported syscall [0-9]* -> ENOSYS" "$LOG")"
[ "$n" = 32 ] || { echo "FAIL  unknown: the core reported $n unsupported numbers, not 32"; exit 1; }
echo "ok    unknown: 200,000 distinct unknown system calls; the core remembered and reported 32"

python3 -c "open('$tmp/small.img','wb').write(bytes(4 << 20))"
run fsync-small "vol=1024 hostile fsync" "" "hostile fsync: done, errno 28" \
  -drive "file=$tmp/small.img,if=none,format=raw,id=d0,cache=writethrough" -device virtio-blk-pci,drive=d0
echo "ok    fsync: a full /data that the 1 MiB volume cannot hold is refused (ENOSPC) before anything is built"

python3 -c "open('$tmp/big.img','wb').write(bytes(40 << 20))"
run fsync-big "vol=16384 hostile fsync" "" "hostile fsync: done, errno 12" \
  -drive "file=$tmp/big.img,if=none,format=raw,id=d0,cache=writethrough" -device virtio-blk-pci,drive=d0
echo "ok    fsync: a full /data that its share of the core's heap cannot snapshot is refused (ENOMEM)"

# A saved /data that the share cannot hold at the next start (here the
# share is made smaller between boots): the process runs without /data, a
# sync is an error (EIO) rather than a save over the copy that could not be
# read, and the copy is there again once the share can hold it.
python3 -c "open('$tmp/reload.img','wb').write(bytes(40 << 20))"
run reload-save "vol=8192 hostile fsync 3145728" "" "hostile fsync: done, errno 0" \
  -drive "file=$tmp/reload.img,if=none,format=raw,id=d0,cache=writethrough" -device virtio-blk-pci,drive=d0
run reload-small "heap=2048 vol=8192 hostile fsync 3145728" "" "hostile fsync: done, errno 5" \
  -drive "file=$tmp/reload.img,if=none,format=raw,id=d0,cache=writethrough" -device virtio-blk-pci,drive=d0
grep -aq "core: process 1: its volume could not be read" "$LOG" || { echo "FAIL  reload: the core did not say the volume could not be read"; exit 1; }
# The same when the share can hold it but the process's disk limit cannot
# (made smaller between boots): mounted whole or not at all. With the part
# that fitted, the syncs of that run would save the part over the whole.
run reload-disk "disk=512 vol=8192 hostile fsync 3145728" "" "hostile fsync: done, errno 5" \
  -drive "file=$tmp/reload.img,if=none,format=raw,id=d0,cache=writethrough" -device virtio-blk-pci,drive=d0
grep -aq "core: process 1: its volume's saved /data does not fit in its disk limit or is malformed; it runs without /data" "$LOG" \
  || { echo "FAIL  reload: the core did not say that the saved /data does not fit the disk limit"; exit 1; }
grep -aq "hostile fsync: /data/fill0 held None at the start" "$LOG" || { echo "FAIL  reload: part of a saved /data was mounted under a smaller disk limit"; exit 1; }
run reload-again "vol=8192 hostile fsync 3145728" "" "hostile fsync: /data/fill0 held Some(1048576) at the start" \
  -drive "file=$tmp/reload.img,if=none,format=raw,id=d0,cache=writethrough" -device virtio-blk-pci,drive=d0
grep -aq "hostile fsync: /data held 3145728 bytes at the start" "$LOG" || { echo "FAIL  reload: the saved /data did not come back whole"; exit 1; }
echo "ok    reload: a saved /data too large for the share or the disk limit at the next start is left alone (no /data, sync is EIO) and is back, whole, when it fits"

# (Tenant 5: a number no process here has by default. The web server names
# no tenant, so it is tenant 0.)
# Its share pinned (heap=): the files fill three quarters of it (the disk
# limit), so what is left plus its reserve segment cannot hold 3 MiB, however
# much heap the core itself leaves the containers.
run load "heap=11584 hostile load 2 3145728 role=control tenant=5" "hostile idle tenant=5" "hostile load: done, LOAD returned -1, errno 12"
echo "ok    load: a control task with a full heap share gets ENOMEM for a 3 MiB program"
# Process 1's window is 128 MiB from 0x48000000; its scratch region is the
# top 32 MiB, from 0x4e000000.
run protect "mem=128 scratch=32 hostile protect 4e000000" "" "hostile protect: done, wrote 1048576 bytes of files afterwards"
grep -aq "hostile protect: mprotect(0x4e000000, 4096, PROT_NONE) returned -1, errno 12" "$LOG" \
  || { grep -a "hostile protect" "$LOG"; echo "FAIL  protect: mprotect of a scratch page was not refused with ENOMEM"; exit 1; }
echo "ok    protect: a process cannot unmap its own scratch region under the core (ENOMEM); its files are written"

# Processes 1 and 2 fault at every start until the machine has been up 12 s
# and are restarted at once each time, while the web server answers. Process
# 1 is the one that counts: it has an odd number, and two units of memory.
# (A run that finds the marker of the one before says FAIL, which `run`
# looks for.)
RESTARTS=yes WANT_N=2 run crash "mem=128 hostile crash 12 backoff=off" "hostile crash 12 backoff=off" \
  "hostile crash: done, it crashed at every start until 12 s after boot, and no run found the marker of the one before" -smp 4
for k in 1 2; do
  n="$(grep -ac "^core: app\[$k\] .*; restarting it (restart #" "$LOG" || true)"
  [ "$n" -ge 10 ] || { echo "FAIL  crash: process $k was restarted $n times in 12 s, not 10 or more"; exit 1; }
  echo "ok    crash: process $k faulted at every start for 12 s and was restarted $n times"
done
[ "$(grep -ac "hostile crash: done, .* no run found the marker" "$LOG")" = 2 ] \
  || { echo "FAIL  crash: the two containers did not both say that every run found its memory wiped"; exit 1; }
echo "ok    crash: containers crashing on four cores are restarted there, each run in wiped memory; the core did not fault"

MEM=640M run sparse "mem=320 scratch=256 hostile sparse 255 12" "" "hostile sparse: done, 12 files grown to 255 MiB and cut back, 0 errors"
echo "ok    sparse: twelve files of holes grown to 255 MiB and cut back on a 256 MiB scratch disk"
echo "ok    one container could not stop the machine"
