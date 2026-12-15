#!/usr/bin/env bash
# Tenants loaded on their first request (registry.rs): six process slots
# serve 24 tenants. The gateway (two copies, one per core, link=@rt) sends
# each request to the tenant its Host names; a shared capability runtime
# (rt: the dispatch handler, frozen with no tenant) has a tenants file. A
# tenant's first request has a builder slot build its layer (a clone of
# the runtime that sets up with the tenant's arguments and env= file, then
# freezes); the layer is kept apart from the slots, and each request runs
# in either of two runner slots, bound to the tenant's layer for that run.
# A layer idle for idle_ms is dropped, its pages back to the pool, and its
# next request builds it again.
#
# From the host: the first request of a tenant, answered once its layer is
# built; a fresh clone per request (reuse=1) and three to a run (reuse=3);
# an unknown tenant (404); tenants in turn on one kept-alive connection,
# each answered by its own; 21 more tenants loaded, one request each, with
# the same six slots; requests to several tenants at once; and a layer
# dropped once idle, then loaded again.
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
  echo "# NAME tenant=T [reuse=N] [pool=MiB] [layer=MiB] [env=PATH] ARGS..."
  echo "alpha tenant=20 env=/etc/alpha.env dispatch alpha"
  echo "beta tenant=21 reuse=3 dispatch beta"
  echo "gamma tenant=22 pool=4 dispatch gamma"
  echo "boom tenant=23 dispatch boom"
  for i in $(seq 1 50); do echo "t$i tenant=$((100 + i)) dispatch t$i"; done
} > "$tmp/extra/etc/tenants"
echo "LAYER_GREETING=alpha-from-its-own-env" > "$tmp/extra/etc/alpha.env"
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
tar --format=ustar --owner=0 --group=0 -C "$tmp/extra" -rf "$tmp/base.tar" etc/tenants etc/alpha.env
log="$tmp/serial.log"
port="$(./port.sh)"
# The gateway's two copies (one tenant of their own, one port).
printf '%s\0' "abi=cap relay 8080 * lambda=8080 tenant=9 image=2 core=0 link=@rt restarts=0" > "$tmp/cmd0"
printf '%s\0' "abi=cap relay 8080 * lambda=8080 tenant=9 image=2 core=1 link=@rt restarts=0" > "$tmp/cmd1"
# The shared runtime and its registry; a builder; two runners.
printf '%s\0' "abi=cap tenant=6 image=0 template=rt shared=1 pool=32 tenants=/etc/tenants idle_ms=${IDLE_MS:-15000} dispatch" > "$tmp/cmd2"
printf '%s\0' "abi=cap tenant=6 image=0 builder=rt core=0" > "$tmp/cmd3"
printf '%s\0' "abi=cap tenant=6 image=0 runner=rt core=0" > "$tmp/cmd4"
printf '%s\0' "abi=cap tenant=6 image=0 runner=rt core=1" > "$tmp/cmd5"
timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 1024M -smp "${QEMU_SMP:-2}" -display none \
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

IDLE_MS="${IDLE_MS:-15000}" python3 - "$port" "$log" <<'PY' || fail "the HTTP checks failed"
import http.client, json, os, re, sys, threading, time
port, log = int(sys.argv[1]), sys.argv[2]
idle = int(os.environ["IDLE_MS"]) / 1000

def conn(timeout=20):
    return http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)

def req(c, host, path="/"):
    c.request("GET", path, headers={"Host": host})
    r = c.getresponse()
    return r.status, r.read()

def serial():
    with open(log, "rb") as f:
        return f.read().decode("utf-8", "replace")

# The console is buffered (#271): a line the core writes as it answers can
# reach the log after the reply reaches us. Wait for it, up to 10 s.
def settled(ok, secs=10):
    t0 = time.time()
    while True:
        out = serial()
        if ok(out) or time.time() - t0 > secs:
            return out
        time.sleep(0.1)

def loads(name, out):
    return len(re.findall(rf"registry: {name} \(tenant \d+\) loaded", out))

# Up: the gateway answers (an unknown tenant: 404).
t0 = time.time()
while True:
    try:
        s, _ = req(conn(2), "nope.example")
        break
    except (OSError, http.client.HTTPException):
        if time.time() - t0 > 120:
            raise SystemExit("the gateway never answered")
        time.sleep(0.5)
assert s == 404, s
assert "registry: nope" not in serial()
print("ok    registry: an unknown tenant is 404, and nothing is loaded for it")
assert "ok    sharing: each process starts only from its own tenant's memory" in settled(lambda o: "ok    sharing:" in o), "the verified sharing gate did not admit the machine"

# A tenant's first request: its layer is built (the gateway waits for it),
# then answered by a runner, as the tenant.
t0 = time.time()
s, b = req(conn(), "alpha.example")
first_ms = (time.time() - t0) * 1000
assert s == 200 and b.startswith(b"hello from tenant alpha"), (s, b)
out = settled(lambda o: re.search(r"registry: alpha \(tenant 20\) loaded", o) and "a layer of the shared runtime, for alpha" in o)
assert re.search(r"registry: alpha \(tenant 20\) loaded", out), "no load line for alpha"
assert "a layer of the shared runtime, for alpha (LAYER_GREETING=alpha-from-its-own-env)" in out, "alpha's layer did not set up with its own arguments and env= file"
print(f"ok    registry: alpha's first request built its layer and was answered in {first_ms:.0f} ms (QEMU), as alpha, with its own env= file")

# Fresh clones (reuse=1): every request a run's first, each its own seed.
c = conn()
seen = set()
for _ in range(5):
    s, b = req(c, "alpha.example", "/info")
    assert s == 200, s
    j = json.loads(b)
    assert j["served"] == 1 and j["connections"] == 1, j
    seen.add(j["random"])
assert len(seen) == 5, seen
# reuse=3: three to a run, then a new run from the layer.
got = []
for _ in range(7):
    s, b = req(c, "beta.example", "/info")
    assert s == 200, s
    j = json.loads(b)
    got.append((j["served"], j["connections"]))
assert got == [(1, 1), (2, 2), (3, 3), (1, 1), (2, 2), (3, 3), (1, 1)], got
print("ok    registry: alpha (reuse=1) answered each request in a fresh run of its layer; beta (reuse=3) three to a run")

# Tenants in turn on one kept-alive connection, each answered by its own,
# on the same two runners.
c = conn()
for i in range(12):
    name = ("alpha", "beta", "gamma")[i % 3]
    s, b = req(c, f"{name}.example")
    assert s == 200 and b.startswith(f"hello from tenant {name}:".encode()), (name, s, b)
print("ok    registry: alpha, beta and gamma in turn on one connection, each answered by its own layer, on two runner slots")

# 21 more tenants, one request each: 24 loaded, on the same six slots.
t0 = time.time()
for i in range(1, 22):
    s, b = req(conn(), f"t{i}.example")
    assert s == 200 and b.startswith(f"hello from tenant t{i}:".encode()), (i, s, b)
loaded = set(re.findall(r"registry: (\S+) \(tenant \d+\) loaded", settled(lambda o: loads("t21", o))))
assert len(loaded) == 24, sorted(loaded)
print(f"ok    registry: 21 more tenants loaded on their first request ({(time.time() - t0) / 21 * 1000:.0f} ms each, QEMU): 24 tenants on six process slots")

# Several tenants at once: more requests than runners, each answered by
# its own tenant (the rest wait for a runner).
errs = []
def hit(name):
    try:
        for _ in range(4):
            s, b = req(conn(), f"{name}.example")
            if s != 200 or not b.startswith(f"hello from tenant {name}:".encode()):
                errs.append((name, s, b[:60]))
    except Exception as e:
        errs.append((name, repr(e)))
ts = [threading.Thread(target=hit, args=(n,)) for n in ("alpha", "beta", "gamma", "t1", "t2", "t3")]
for t in ts: t.start()
for t in ts: t.join()
assert not errs, errs
print("ok    registry: six tenants at once, 24 requests on two runners, each answered by its own tenant")

# A tenant whose layer fails as it sets up: 503, and not built again on
# every request (refused for a while).
for _ in range(2):
    s, _ = req(conn(10), "boom.example")
    assert s == 503, s
assert settled(lambda o: "tenant boom fails its setup" in o).count("tenant boom fails its setup") == 1, "boom was built more than once"
print("ok    registry: a tenant whose layer fails to build is answered 503, and is not built again for each request")

# 24 more tenants: 48 loaded, every id; then 5 more, each loaded in place of
# the layer unused for longest.
for i in range(22, 51):
    s, b = req(conn(), f"t{i}.example")
    assert s == 200 and b.startswith(f"hello from tenant t{i}:".encode()), (i, s, b)
out = settled(lambda o: loads("t50", o) and len(re.findall(r"dropped to make room", o)) >= 5)
room = re.findall(r"registry: (\S+) dropped to make room", out)
assert len(room) == 5, room
loaded = set(re.findall(r"registry: (\S+) \(tenant \d+\) loaded", out))
assert len(loaded) == 53, sorted(loaded)
print(f"ok    registry: 53 tenants loaded on six process slots; with all 48 layer ids taken, 5 more were loaded each in place of the layer unused longest ({', '.join(room)})")

# Idle: every layer is dropped, its pages back; the next request loads it again.
time.sleep(idle + 1.5)
out = settled(lambda o: len(re.findall(r"idle for \d+ ms: its layer dropped", o)) >= 48)
idle_names = set(re.findall(r"registry: (\S+) idle for \d+ ms: its layer dropped", out))
assert len(idle_names) == 48, len(idle_names)
s, b = req(conn(), "alpha.example")
assert s == 200 and b.startswith(b"hello from tenant alpha"), (s, b)
assert loads("alpha", settled(lambda o: loads("alpha", o) >= 2)) >= 2, "alpha was not loaded again"
print(f"ok    registry: after {idle:.0f} s idle every loaded layer was dropped, its pages back to the pool; alpha's next request loaded it again")
PY
kill $qpid 2>/dev/null || true
wait $qpid 2>/dev/null || true
need() { grep -aq -- "$1" "$log" || fail "$2"; }
need "ok    registry: 54 tenants in /etc/tenants, none loaded" "the registry was not read"
need "ok    link: process 0 may open connections to the tenants of registry rt" "the gateway was not linked to the registry"
grep -aq "abi=cap: a system call outside" "$log" && fail "a sandboxed task made a call outside the capability ABI"
grep -aq "^FAIL" "$log" && fail "the core reported a failure"
need "registry tenant boom: its layer ended before it froze; not loaded" "boom's failed build was not reported"
echo "ok    registry: tenants loaded on their first request into layers apart from the process slots, run by shared runners, dropped when idle"
