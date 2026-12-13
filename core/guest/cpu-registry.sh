#!/usr/bin/env bash
# CPU accounting and caps for registry tenants (cpu.rs): tenants that share
# one runtime and its runners, each charged and capped as itself.
#
#   free     no cap
#   capped   tenant_cpu=10: all its requests together get 10% of a core,
#            and it holds one runner at most, so the other runner stays
#            free for everyone else
#   pertask  task_cpu=10: each of its requests gets 10% of a core
#   limited  run_cpu_ms=100: a request that uses more is ended (502)
#
# Each request to /spin/N computes until its run has used N ms of CPU and
# says how long that took. From the host: free's requests run at full
# speed; two of capped's at once share its 10% (the second waits for the
# runner); two of pertask's at once each get 10%; free is answered at once
# while capped is busy; limited's long request is ended. The core's usage
# report (cpu_report_s=1) then charges each tenant its own requests'
# CPU, not the runtime's tenant.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
linux/wasilibc/build.sh >/dev/null
(cd linux/dispatch && cargo build --release -q)
(cd linux/relay && cargo build --release -q)
disp=linux/dispatch/target/aarch64-unknown-none/release/dispatch
relay=linux/relay/target/aarch64-unknown-none/release/relay
tmp="$(mktemp -d)"
qpid=
trap 'kill $qpid 2>/dev/null || true; rm -rf "$tmp"' EXIT
mkdir -p "$tmp/extra/etc"
{
  echo "free tenant=40 dispatch free"
  echo "capped tenant=41 tenant_cpu=10 dispatch capped"
  echo "pertask tenant=42 task_cpu=10 dispatch pertask"
  echo "limited tenant=43 run_cpu_ms=100 dispatch limited"
} > "$tmp/extra/etc/tenants"
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
tar --format=ustar --owner=0 --group=0 -C "$tmp/extra" -rf "$tmp/base.tar" etc/tenants
log="$tmp/serial.log"
port="$(./port.sh)"
printf '%s\0' "abi=cap relay 8080 * lambda=8080 tenant=9 image=2 core=0 link=@rt restarts=0" > "$tmp/cmd0"
printf '%s\0' "abi=cap relay 8080 * lambda=8080 tenant=9 image=2 core=1 link=@rt restarts=0" > "$tmp/cmd1"
printf '%s\0' "abi=cap tenant=6 image=0 template=rt shared=1 pool=32 tenants=/etc/tenants cpu_report_s=1 dispatch" > "$tmp/cmd2"
printf '%s\0' "abi=cap tenant=6 image=0 builder=rt core=0" > "$tmp/cmd3"
printf '%s\0' "abi=cap tenant=6 image=0 runner=rt core=0" > "$tmp/cmd4"
printf '%s\0' "abi=cap tenant=6 image=0 runner=rt core=1" > "$tmp/cmd5"
timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 1024M -smp 2 -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -device "loader,file=$disp,addr=0x47000000,force-raw=on" \
  -device "loader,file=$relay,addr=0x47800000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  -device "loader,file=$tmp/cmd2,addr=0x46ff2000,force-raw=on" \
  -device "loader,file=$tmp/cmd3,addr=0x46ff3000,force-raw=on" \
  -device "loader,file=$tmp/cmd4,addr=0x46ff4000,force-raw=on" \
  -device "loader,file=$tmp/cmd5,addr=0x46ff5000,force-raw=on" \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:8080" -device virtio-net-pci,romfile=,netdev=n0 &
qpid=$!

fail() {
  echo "FAIL  $1"
  echo "--- serial log, last 80 lines"
  tail -n 80 "$log"
  exit 1
}

python3 - "$port" "$log" <<'PY' || fail "the HTTP checks failed"
import http.client, json, re, sys, threading, time
port, log = int(sys.argv[1]), sys.argv[2]

def req(host, path="/", timeout=60):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    c.request("GET", path, headers={"Host": host})
    r = c.getresponse()
    return r.status, r.read()

def serial():
    with open(log, "rb") as f:
        return f.read().decode("utf-8", "replace")

def spin(name, ms):
    t0 = time.time()
    s, b = req(f"{name}.example", f"/spin/{ms}")
    took = (time.time() - t0) * 1000
    assert s == 200, (name, s, b)
    j = json.loads(b)
    assert j["cpu_ms"] >= ms, j
    return j, took

def at_once(jobs):
    out = [None] * len(jobs)
    def run(i, name, ms, delay):
        time.sleep(delay)
        try:
            out[i] = spin(name, ms)
        except Exception as e:
            out[i] = e
    ts = [threading.Thread(target=run, args=(i, *job)) for i, job in enumerate(jobs)]
    for t in ts: t.start()
    for t in ts: t.join()
    for o in out:
        if isinstance(o, Exception):
            raise o
    return out

t0 = time.time()
while True:
    try:
        s, _ = req("nope.example", timeout=2)
        break
    except (OSError, http.client.HTTPException):
        if time.time() - t0 > 120:
            raise SystemExit("the gateway never answered")
        time.sleep(0.5)
out = serial()
assert "ok    cpu: registry tenant 41 (capped) may use 10% of one core (10 ms of every 100 ms), all its requests together" in out, "capped's cap was not read"
print("ok    cpu-registry: the core read capped's tenant_cpu= from the registry file")

# Load each layer first, so the timings below are of runs alone.
for name in ("free", "capped", "pertask", "limited"):
    s, b = req(f"{name}.example")
    assert s == 200 and b.startswith(f"hello from tenant {name}:".encode()), (name, s, b)

# No cap: 200 ms of CPU in about 200 ms (QEMU).
j, took = spin("free", 200)
assert j["wall_ms"] < 900, j
print(f"ok    cpu-registry: free (no cap) used 200 ms of CPU in {j['wall_ms']} ms")
free_ms = j["wall_ms"]

# tenant_cpu=10: 200 ms of CPU takes about 2 s.
j, took = spin("capped", 200)
assert j["wall_ms"] >= 1500, j
print(f"ok    cpu-registry: capped (tenant_cpu=10) used 200 ms of CPU in {j['wall_ms']} ms")

# Two of capped's at once share its 10% (300 ms of CPU: about 3 s for the
# pair; the second waits for the one runner capped may hold); free, asked
# meanwhile, is answered at once on the other runner.
(a, ta), (b, tb), (f, tf) = at_once([("capped", 150, 0), ("capped", 150, 0.05), ("free", 100, 0.5)])
assert max(ta, tb) >= 2500, (ta, tb)
assert tf < max(ta, tb) / 2 and tf < 1500, (tf, ta, tb)
print(f"ok    cpu-registry: two of capped's requests at once took {ta:.0f} and {tb:.0f} ms (one 10% between them); free's, meanwhile, {tf:.0f} ms")

# task_cpu=10: each request its own 10%, so two at once take as long as one.
(a, ta), (b, tb) = at_once([("pertask", 150, 0), ("pertask", 150, 0)])
assert 1000 <= a["wall_ms"] and 1000 <= b["wall_ms"], (a, b)
assert max(ta, tb) < 2500, (ta, tb)
print(f"ok    cpu-registry: two of pertask's (task_cpu=10) at once each got its own 10%: {a['wall_ms']} and {b['wall_ms']} ms")

# run_cpu_ms=100: a request that wants 400 ms of CPU is ended.
s, b = req("limited.example", "/spin/400")
assert s == 502, (s, b)
j, _ = spin("limited", 50)
print("ok    cpu-registry: limited (run_cpu_ms=100): a request over its limit was ended (502), a smaller one answered")
assert re.search(r"used 1\d\d ms of CPU in this run, over its run_cpu_ms= of 100 ms", serial()), "no log line for limited's run"

# The usage report: each tenant charged its own requests' CPU.
time.sleep(2.5)
usage = {}
for m in re.finditer(r"cpu: usage tenant (\d+)\S*(?: \([^)]*\))? cpu_us (\d+) user_us (\d+) core_us (\d+) runs (\d+)", serial()):
    usage[int(m[1])] = (int(m[2]) // 1000, int(m[5]))
print("      usage:", usage)
assert 40 in usage and 300 <= usage[40][0] <= 600, usage.get(40)
assert 41 in usage and 500 <= usage[41][0] <= 800, usage.get(41)
assert 42 in usage and 300 <= usage[42][0] <= 550, usage.get(42)
assert 43 in usage and 150 <= usage[43][0] <= 400, usage.get(43)
assert usage[41][1] >= 4 and usage[42][1] >= 3, usage
assert 6 not in usage or usage[6][0] < 200, ("the runtime's tenant was charged its tenants' requests", usage.get(6))
print("ok    cpu-registry: the usage report charged each registry tenant its own requests (and runs), not the runtime's tenant")
PY
kill $qpid 2>/dev/null || true
wait $qpid 2>/dev/null || true
grep -aq "^FAIL" "$log" && fail "the core reported a failure"
grep -aq "core: tenant 41 used its tenant_cpu= part" "$log" || fail "the core never said capped ran out"
grep -aq "core: process [45] (tenant 42) used its task_cpu= part" "$log" || fail "the core never said a pertask run ran out of its own cap"
echo "ok    cpu-registry: registry tenants charged and capped as themselves, per tenant and per request"
