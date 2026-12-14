#!/usr/bin/env bash
# Fuzz the capability ABI (`svc #2`, cap.rs, ../CAPABI.md) from a task
# limited to it, with another capability task beside it as a canary.
#
#   container A: `capfuzz` (linux/capabi, no std, no libc) under abi=cap,
#                with its own TCP on port 9000 (tcp=own net=9000: the
#                gateway's calls, net_*, on a real network descriptor),
#                granted one read-only directory (dir=/etc::/etc:ro); a file
#                outside it, /secret/CAPFUZZ-SECRET-NAME, holds
#                CAPFUZZ-SECRET-DATA
#   container B: the probe (linux/probe, `probe serve`: HTTP on its own
#                TCP, port 8081)
#
# The core is the fuzz build (fuzz.rs; never production): the proven
# invariants are re-checked after every call, and every process's every
# SWEEP_US; a violation stops the machine. A makes random calls with hostile
# arguments (see capfuzz.rs) and fails if the outside file's contents ever
# reach its memory. From the host, B must answer every request throughout,
# and A must finish its run and have made every kind of call succeed at
# least once where one can (an open beneath its directory, a read of it).
#
#   FUZZ_SECS=60 FUZZ_SEED=1 guest/capfuzz.sh
set -euo pipefail
cd "$(dirname "$0")"
secs="${FUZZ_SECS:-30}"
seed="${FUZZ_SEED:-$RANDOM}"
cargo build --release --features fuzz --bin core --target-dir target/fuzz -q
kernel=target/fuzz/aarch64-unknown-none/release/core
(cd linux/capabi && cargo build --release -q)
(cd linux/probe && cargo build --release -q)
fuzz=linux/capabi/target/aarch64-unknown-none/release/capfuzz
canary=linux/probe/target/aarch64-unknown-none/release/probe
tmp="$(mktemp -d)"
mkdir -p "$tmp/root/secret"
cp -r linux/rootfs/. "$tmp/root/"
printf 'CAPFUZZ-SECRET-DATA\n' > "$tmp/root/secret/CAPFUZZ-SECRET-NAME"
tar --format=ustar --owner=0 --group=0 -C "$tmp/root" -cf "$tmp/base.tar" .
# FUZZ_ROLE=control: the fuzzer is tenant 1's control task, and the canary
# tenant 1's workload, so the control calls (core_load, core_logs,
# core_stats, core_tnonce) pass the verified envelope gate and run with
# hostile arguments: a load into the canary must be refused (no image of
# random bytes passes the ELF check), or the canary stops answering.
role="${FUZZ_ROLE:-none}"
case "$role" in
  none) ctl=""; ten="" ;;
  control) ctl=" role=control tenant=1"; ten=" tenant=1" ;;
  *) echo "capfuzz.sh: FUZZ_ROLE is none or control" >&2; exit 2 ;;
esac
printf 'net=9000 abi=cap tcp=own restarts=0 dir=/etc::/etc:ro%s capfuzz secs=%s seed=%s\0' "$ctl" "$secs" "$seed" > "$tmp/cmd0"
printf 'net=8081 abi=cap tcp=own%s probe serve 8081\0' "$ten" > "$tmp/cmd1"
pb="${HTTPD_PORT_B:-$(./port.sh)}"
log="$tmp/serial.log"
echo "capfuzz.sh: seed $seed, $secs s, role $role"
timeout $((secs + 240)) "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 512M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "$kernel" \
  -device "loader,file=$fuzz,addr=0x47000000,force-raw=on" \
  -device "loader,file=$canary,addr=0x47400000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$pb-:8081" -device virtio-net-pci,romfile=,netdev=n0 &
qpid=$!
trap 'kill $qpid 2>/dev/null || true; cp "$log" /tmp/capfuzz-last.log 2>/dev/null; rm -rf "$tmp"' EXIT

status=0
python3 - "$pb" "$log" "$qpid" "$secs" "$role" <<'PY' || status=$?
import http.client, os, re, sys, time
port, log, qpid, secs, role = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]

def text():
    try:
        return open(log, "rb").read().decode(errors="replace")
    except OSError:
        return ""

def alive():
    try:
        os.kill(qpid, 0)
        return True
    except OSError:
        return False

def get(timeout=5):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    c.request("GET", "/")
    r = c.getresponse()
    r.read()
    return r.status

def fail(why):
    print(f"FAIL  {why}")
    print("--- serial log, last 40 lines")
    print("\n".join(text().splitlines()[-40:]))
    sys.exit(1)

end = time.time() + 180
while True:
    try:
        if get() == 200:
            break
    except (OSError, http.client.HTTPException):
        pass
    if time.time() > end or not alive():
        fail("the canary never came up")
    time.sleep(0.5)
print("ok    canary up; fuzzing")

served = 0
end = time.time() + secs + 120
while "capfuzz: done" not in text():
    t = text()
    if re.search(r"^FAIL  ", t, re.M) or "invariant violated" in t or "fuzz: violation" in t:
        fail("a failure or an invariant violation during the run")
    if "capfuzz" in t and re.search(r"core: app(\[0\])? .*(fault|panicked)", t):
        fail("the fuzzer itself faulted (its own arena or guard pages were hit)")
    try:
        if get() != 200:
            fail("the canary answered with an error")
        served += 1
    except (OSError, http.client.HTTPException) as e:
        time.sleep(1)
        if re.search(r"^FAIL  capfuzz", text(), re.M):
            fail("the fuzzer found a failure (and the machine stopped with it)")
        fail(f"the canary stopped answering: {e}")
    if time.time() > end or not alive():
        fail("the fuzzer did not finish its run")
    time.sleep(0.2)
t = text()
if re.search(r"^FAIL  ", t, re.M):
    fail("a failure was reported")
m = re.search(r"capfuzz: done: (\d+) calls; succeeded \(call:times\):(.*)", t)
calls = int(m.group(1))
ok = {int(a): int(b) for a, b in re.findall(r"(\d+):(\d+)", m.group(2))}
# path_open 39, fd_read 11, fd_readdir 30, poll_oneoff 9, mem_map 64,
# net_open 74: each must have worked at least once, or the run did not
# reach those paths.
# As the control task: core_logs 81, core_stats 82, core_tnonce 83 too.
want = (9, 11, 30, 39, 64, 74) + ((81, 82, 83) if role == "control" else ())
missing = [n for n in want if ok.get(n, 0) == 0]
if role != "control" and any(ok.get(n, 0) for n in range(80, 86)):
    fail("a control call succeeded for a task with no role")
if ok.get(80, 0):
    fail("core_load took an image of random bytes")
if missing:
    fail(f"no call {missing} ever succeeded: the fuzzer did not reach them")
print(f"ok    capfuzz: {calls} calls of the capability ABI with hostile arguments; the canary answered {served} requests throughout; nothing outside /etc reached the task")
print(f"ok    capfuzz: succeeded per call: {sorted(ok.items())}")
PY
exit $status
