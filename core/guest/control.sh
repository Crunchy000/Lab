#!/usr/bin/env bash
# Per-tenant control: a tenant's own control task (linux/control, at EL0)
# takes program updates signed by the *tenant's* key and hands good ones to
# the core's LOAD call; the core checks only that the caller may load into
# the target (verified src/envelope.rs) and that the image is a program that
# fits (verified src/elf.rs). The core never sees the tenant's key.
#
#   process 0  tenant 1's control task, on port 7000 (holds tenant 1's key)
#   process 1  tenant 1's workload "a" (job v1)
#   process 2  tenant 2's workload "b" (job v1)
#
# Then, from the host:
#   * job v2 signed by tenant 1's key, for process 1: loaded; "a" runs v2
#     while "b" keeps running v1
#   * an update signed by another key: refused by the control task
#   * correctly signed updates for process 2 (another tenant) and for the
#     control task itself: the control task asks, the core
#     refuses (EPERM) - the gate holds even if the control task is subverted
#   * a correctly signed image with a segment outside the window: the core
#     refuses it (ENOEXEC)
#   * an older version (rollback): refused by the control task
#
# And rollback: a correctly signed program that panics at start (job-bad)
# loads, crashes three times, and the core puts v2 back on its own; b is
# never disturbed; a's log says what happened; a later good update loads.
#
# And metrics: a signed request gets the state and counters of tenant 1's
# processes only (up, restarts, rollbacks, CPU, memory), as Prometheus text.
#
# And logs: a request signed by the tenant's key over the control task's
# nonce reads workload a's log (its v1 and v2 output and the core's line
# about the new program), then only what is new; another tenant's process
# is refused by the core (verified gate), another key and a replayed
# request by the control task.
set -euo pipefail
cd "$(dirname "$0")"
tmp="$(mktemp -d)"
(cd ../tools/bundle && cargo build --release -q)
tool=../tools/bundle/target/release/bundle
$tool keygen "$tmp/tenant.key"
$tool keygen "$tmp/other.key"
cargo build --release --features isolation --bin core -q
# CORE_ARCH=x86_64 (x86.sh): the programs for the x86-64 core.
triple="${CORE_ARCH:-aarch64}-unknown-none"
(cd linux/control && TENANT_KEY="$tmp/tenant.key.pub" cargo build --release -q --target "$triple")
bin=linux/control/target/$triple/release
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
printf 'net=7000 abi=cap control 7000 role=control tenant=1 tcp=own\0' > "$tmp/cmd0"
printf 'abi=cap job a tenant=1\0' > "$tmp/cmd1"
printf 'abi=cap job b tenant=2\0' > "$tmp/cmd2"

python3 - "$bin/job-v1" "$tmp/outside.elf" <<'PY'
import struct, sys
b = bytearray(open(sys.argv[1], "rb").read())
phoff, = struct.unpack_from("<Q", b, 0x20)
phent, phnum = struct.unpack_from("<HH", b, 0x36)
for i in range(phnum):
    p = phoff + i * phent
    if struct.unpack_from("<I", b, p)[0] == 1:
        struct.pack_into("<Q", b, p + 16, 0x1000)   # p_vaddr: below the app window
        break
open(sys.argv[2], "wb").write(b)
PY
$tool update "$tmp/tenant.key" "$bin/job-v2" "$tmp/v2.upd" --target 1 --version 2
$tool update "$tmp/other.key" "$bin/job-v2" "$tmp/otherkey.upd" --target 1 --version 3
$tool update "$tmp/tenant.key" "$bin/job-v2" "$tmp/cross.upd" --target 2 --version 5
$tool update "$tmp/tenant.key" "$bin/job-v2" "$tmp/self.upd" --target 0 --version 5
$tool update "$tmp/tenant.key" "$tmp/outside.elf" "$tmp/outside.upd" --target 1 --version 6
$tool update "$tmp/tenant.key" "$bin/job-v1" "$tmp/rollback.upd" --target 1 --version 1
$tool update "$tmp/tenant.key" "$bin/job-bad" "$tmp/bad.upd" --target 1 --version 7
$tool update "$tmp/tenant.key" "$bin/job-v1" "$tmp/v8.upd" --target 1 --version 8

port="${CONTROL_PORT:-$(./port.sh)}"
log="$tmp/serial.log"
timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 512M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -device "loader,file=$bin/control,addr=0x47000000,force-raw=on" \
  -device "loader,file=$bin/job-v1,addr=0x47400000,force-raw=on" \
  -device "loader,file=$bin/job-v1,addr=0x47800000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  -device "loader,file=$tmp/cmd2,addr=0x46ff2000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:7000" -device virtio-net-pci,romfile=,netdev=n0 &
qpid=$!
trap 'kill $qpid 2>/dev/null || true; [ -n "${SHOW_LOG:-}" ] && cat "$log"; rm -rf "$tmp"' EXIT

python3 - "$port" "$tmp" "$log" "$tool" <<'PY'
import socket, struct, subprocess, sys, time
port, d, log, tool = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]

def serial():
    try:
        return open(log, "rb").read().decode("utf-8", "replace")
    except FileNotFoundError:
        return ""

def wait_for(text, t=120):
    end = time.time() + t
    while text not in serial():
        if time.time() > end:
            print(serial()); raise SystemExit(f"FAIL  never saw: {text}")
        time.sleep(0.25)

def ticks(name):
    return serial().count(name)

def send(name, t=60):
    msg = open(f"{d}/{name}", "rb").read()
    end = time.time() + t
    while True:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=30)
            s.sendall(struct.pack("<I", len(msg)) + msg)
            # Half-close at once, before the answer: the end of the data must
            # still arrive whole ahead of the FIN (the app's TCP holds the
            # end-of-stream state until its queued bytes are read).
            s.shutdown(socket.SHUT_WR)
            out = b""
            while True:
                c = s.recv(4096)
                if not c: break
                out += c
            s.close()
            if out: return out.decode().strip()
        except OSError:
            pass
        if time.time() > end:
            print(serial()); raise SystemExit(f"FAIL  no answer for {name}")
        time.sleep(0.5)

def expect(name, want, what):
    got = send(name)
    if not got.startswith(want):
        print(serial()); raise SystemExit(f"FAIL  {what}: got {got!r}, wanted {want!r}")
    print(f"ok    {what}: {got}")

wait_for("verified gate")
wait_for("control: listening on port 7000")
wait_for("job v1 (a): tick 2")
wait_for("job v1 (b): tick 2")
print("ok    booted: tenant 1's control task, its workload a (v1), tenant 2's workload b (v1)")

expect("v2.upd", "ok: version 2 loaded into process 1", "tenant-signed v2 for its own workload")
wait_for("job v2 (a): tick 2", 30)
b0 = ticks("job v1 (b): tick")
a1 = ticks("job v1 (a): tick")
wait_for("job v2 (a): tick 4", 30)
assert ticks("job v1 (b): tick") > b0, "workload b stopped"
assert ticks("job v1 (a): tick") == a1, "workload a still runs v1"
assert "job v2 (b)" not in serial(), "the other tenant's workload got v2"
print("ok    a now runs v2, in its old envelope; b (another tenant) kept running v1 untouched")

expect("otherkey.upd", "refused: bad signature", "signed by another key")
expect("cross.upd", "refused by the core: errno 1", "signed by the tenant, for another tenant's process")
wait_for("core: process 0 may not load into process 2")
expect("self.upd", "refused by the core: errno 1", "signed by the tenant, for the control task itself")
expect("outside.upd", "refused by the core: errno 8", "signed by the tenant, a segment outside the window")
wait_for("refused: not a program this core loads (Window)")
expect("rollback.upd", "refused: version 1 is not newer than 2", "an older version (rollback)")

a2, b2 = ticks("job v2 (a): tick"), ticks("job v1 (b): tick")
time.sleep(3)
assert ticks("job v2 (a): tick") > a2 and ticks("job v1 (b): tick") > b2, "a workload stopped"
assert "job v2 (b)" not in serial() and "job v1 (a): tick" not in serial()[serial().index("loaded a "):]
assert "FAIL" not in serial(), "the core reported a failure"
print("ok    after every refusal: a still runs v2, b still runs v1, the core reported nothing wrong")

def recv_all(s):
    out = b""
    while True:
        c = s.recv(65536)
        if not c: return out
        out += c

def log_req(target, cursor, key="tenant.key", replay=None, kind=b"LOG?", sign="logreq"):
    """Ask for process target's log; returns (answer line, text, the request sent)."""
    s = socket.create_connection(("127.0.0.1", port), timeout=30)
    s.sendall(kind)
    nonce = b""
    while len(nonce) < 16:
        c = s.recv(16 - len(nonce))
        if not c: raise SystemExit("FAIL  no nonce")
        nonce += c
    if replay is None:
        args = [str(target), str(cursor)] if sign == "logreq" else []
        subprocess.run([tool, sign, f"{d}/{key}", nonce.hex(), *args, f"{d}/req"], check=True)
        req = open(f"{d}/req", "rb").read()
    else:
        req = replay
    s.sendall(struct.pack("<I", len(req)) + req)
    s.shutdown(socket.SHUT_WR)
    out = recv_all(s)
    s.close()
    head, _, text = out.partition(b"\n")
    return head.decode(), text.decode("utf-8", "replace"), req

def need(cond, what, extra=""):
    if not cond:
        print(serial()[-3000:]); print(extra[-2000:]); raise SystemExit(f"FAIL  {what}")
    print(f"ok    {what}")

head, text, req = log_req(1, 0)
need(head.startswith("ok 0 "), f"tenant-signed log request for its workload a: {head}", text)
need("job v1 (a): tick 1" in text and "job v2 (a): tick" in text, "a's log holds its v1 and v2 output", text)
need("[core] got a new program" in text, "and the core's line about its new program", text)
need("(b)" not in text, "and nothing of b's", text)
nxt = int(head.split()[2])
time.sleep(2.5)
head2, text2, _ = log_req(1, nxt)
need(head2.startswith(f"ok {nxt} ") and "job v2 (a): tick" in text2 and "job v1" not in text2,
     f"from the cursor it gave, only what is new: {head2}", text2)
head, text, _ = log_req(0, 0)
need(head.startswith("ok ") and "control: listening on port 7000" in text, "the control task's own log", text)
head, _, _ = log_req(2, 0)
need(head == "refused by the core: errno 1", f"another tenant's process: {head}")
wait_for("core: process 0 may not read process 2's log")
head, _, _ = log_req(1, 0, key="other.key")
need(head == "refused: bad signature", f"signed by another key: {head}")
head, _, _ = log_req(1, 0, replay=req)
need(head == "refused: malformed or stale", f"a replayed request: {head}")
assert "FAIL" not in serial(), "the core reported a failure"

# Deploy rollback.
need("process 1's previous program stays in its slot" in serial(), "the core kept a's v1 beside v2 when v2 was loaded")
a_v2, b_v1 = ticks("job v2 (a): tick"), ticks("job v1 (b): tick")
expect("bad.upd", "ok: version 7 loaded into process 1", "a correctly signed release that panics at start")
wait_for("rolled back to the previous program", 60)
need(ticks("job bad (a): starting") == 3, "the bad release ran three times, then the core rolled back")
wait_for("job v2 (a): tick 2", 30)
end = time.time() + 30
while ticks("job v2 (a): tick") < a_v2 + 3 and time.time() < end:
    time.sleep(0.5)
need(ticks("job v2 (a): tick") >= a_v2 + 3, "a runs v2 again, on its own")
time.sleep(1.5)
need(ticks("job bad (a): starting") == 3, "and the bad release did not come back")
need(ticks("job v1 (b): tick") > b_v1 and "restarting" not in "".join(l for l in serial().splitlines() if "process 2" in l or "app[2]" in l),
     "b (another tenant) ran on throughout")
head, text, _ = log_req(1, nxt)
need("rolled back to the previous program" in text and "job bad (a): this release is broken" in text,
     "a's log says why: the bad release's panic and the rollback", text)
expect("v8.upd", "ok: version 8 loaded into process 1", "a good release after the rollback")
end = time.time() + 30
n1 = ticks("job v1 (a): tick")
while ticks("job v1 (a): tick") < n1 + 2 and time.time() < end:
    time.sleep(0.5)
need(ticks("job v1 (a): tick") >= n1 + 2, "and it runs")

# Metrics and health.
head, text, _ = log_req(0, 0, kind=b"STAT", sign="statreq")
need(head == "ok", f"tenant-signed metrics request: {head}", text)
m = {}
for l in text.splitlines():
    if l and not l.startswith("#"):
        k, v = l.rsplit(" ", 1)
        m[k] = float(v)
procs = sorted({k.split('"')[1] for k in m})
need(procs == ["0", "1"], f"metrics for tenant 1's processes only: {procs}", text)
need(m['lab_process_up{process="0"}'] == 1 and m['lab_process_up{process="1"}'] == 1, "both are up")
need(m['lab_process_rollbacks_total{process="1"}'] == 1 and m['lab_process_rollbacks_total{process="0"}'] == 0, "a's one rollback is counted")
r1 = m['lab_process_restarts_total{process="1"}']
need(r1 >= 3, f"and its restarts: {r1:.0f}")
need(m['lab_process_memory_bytes{process="1"}'] == 128 << 20, "its memory is the default 128 MiB")
need(0 < m['lab_process_uptime_seconds{process="1"}'] < 60 and m['lab_process_uptime_seconds{process="0"}'] > m['lab_process_uptime_seconds{process="1"}'],
     "its uptime is since its last start; the control task's is longer")
need(m['lab_process_cpu_seconds_total{process="0"}'] > 0 and m['lab_process_heap_used_bytes{process="0"}'] > 0 and m['lab_process_log_bytes_total{process="1"}'] > 0,
     "CPU, heap and log counters are live")
# The control task asks for process 0's numbers, then process 1's, while
# both run: the tenant's total as of the second call covers process 0's as
# of the first and process 1's as of the second (less rounding).
t0, t1 = m['lab_tenant_cpu_seconds_total{process="0"}'], m['lab_tenant_cpu_seconds_total{process="1"}']
p0, p1 = m['lab_process_cpu_seconds_total{process="0"}'], m['lab_process_cpu_seconds_total{process="1"}']
need(t0 <= t1 and t1 >= p0 + p1 - 0.002, f"the tenant's CPU since boot covers both its processes: {t1:.3f} s, of {p0:.3f} + {p1:.3f}")
need('lab_process_core_cpu_seconds_total{process="0"}' in m and m['lab_process_cpu_cap_ratio{process="0"}'] == 0, "the time in the core and the own cap are there too")
head, _, _ = log_req(0, 0, key="other.key", kind=b"STAT", sign="statreq")
need(head == "refused: bad signature", f"metrics request signed by another key: {head}")
head, _, _ = log_req(1, 0, kind=b"STAT", sign="logreq")
need(head == "refused: malformed or stale", f"a signed log request is not a metrics request: {head}")
assert "FAIL" not in serial(), "the core reported a failure"
PY
echo "ok    per-tenant control: only the tenant's own key's updates load, and only into that tenant's own processes"
