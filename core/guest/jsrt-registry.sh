#!/usr/bin/env bash
# JavaScript tenants from the registry (registry.rs, ../CAPABI.md): jsrt
# frozen once as the shared runtime (rt, no tenant code), a tenants file
# with a line per JS tenant, and each tenant's layer built on its first
# request by a builder slot: a clone of the runtime that loads that
# tenant's module from its own directory (dir=) and freezes. Its requests run in
# either of two runner slots, bound to its layer for the run; a layer
# idle for idle_ms is dropped and built again on its next request.
#
# From the host: alpha (linux/jsrt/test/app.js) loaded on its first
# request, a fresh run per request; beta (tenant2.js, reuse=3) three to a
# run; twelve small tenants sharing one directory, each told apart by its
# own env= file; tenants at once; a tenant whose module throws as it loads
# (503, not built again for each request); and alpha dropped once idle,
# then loaded again. Prints each layer's own pages on top of the runtime.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
linux/jsrt/build.sh linux/jsrt/test/app.js
(cd linux/relay && cargo build --release -q)
js=linux/jsrt/target/aarch64-unknown-none/release/jsrt
relay=linux/relay/target/aarch64-unknown-none/release/relay
tmp="$(mktemp -d)"
qpid=
trap 'kill $qpid 2>/dev/null || true; rm -rf "$tmp"' EXIT
mkdir -p "$tmp/root/app" "$tmp/root/etc" "$tmp/root/srv/alpha" "$tmp/root/srv/beta/lib" "$tmp/root/srv/boom" "$tmp/root/srv/small"
cp -r linux/rootfs/. "$tmp/root/"
# Each tenant's code in a directory of its own, given to its layer as
# /app (dir=HOST::/app:ro); the twelve small tenants share one.
t=linux/jsrt/test
cp $t/app.js "$tmp/root/srv/alpha/app.js"
cp $t/tenant2.js "$tmp/root/srv/beta/app.js"
cp $t/lib/greet.js "$tmp/root/srv/beta/lib/greet.js"
cp $t/boom.js "$tmp/root/srv/boom/app.js"
cp $t/small.js "$tmp/root/srv/small/app.js"
printf 'GREETING=hello from env\nJSRT_RUN_MS=1000\nJSRT_REQUEST_MS=3000\n' > "$tmp/root/app/jsrt.env"
printf 'ALPHA_ONLY=1\n' > "$tmp/root/app/alpha.env"
printf 'GREETING=hello beta\n' > "$tmp/root/app/beta.env"
{
  echo "# NAME tenant=T [reuse=N] [pool=MiB] [layer=MiB] [env=PATH]... [dir=HOST::GUEST:ro]... ARGS..."
  echo "alpha tenant=20 env=/app/alpha.env dir=/srv/alpha::/app:ro jsrt alpha"
  echo "beta tenant=21 reuse=3 env=/app/beta.env dir=/srv/beta::/app:ro jsrt beta"
  echo "boom tenant=22 dir=/srv/boom::/app:ro jsrt boom"
  for i in $(seq 1 12); do
    echo "NAME=t$i" > "$tmp/root/app/t$i.env"
    echo "t$i tenant=$((100 + i)) env=/app/t$i.env dir=/srv/small::/app:ro jsrt t$i"
  done
} > "$tmp/root/etc/tenants"
tar --format=ustar --owner=0 --group=0 -C "$tmp/root" -cf "$tmp/base.tar" .
log="$tmp/serial.log"
port="$(./port.sh)"
idle="${IDLE_MS:-15000}"
# The gateway's two copies (one tenant of their own, one port).
printf '%s\0' "abi=cap relay 8080 * lambda=8080 tenant=9 slot=8+4 core=0 link=@rt restarts=0" > "$tmp/cmd0"
printf '%s\0' "abi=cap relay 8080 * lambda=8080 tenant=9 slot=8+4 core=1 link=@rt restarts=0" > "$tmp/cmd1"
# jsrt as the shared runtime and its registry; a builder; two runners.
printf '%s\0' "abi=cap tenant=6 slot=0+8 template=rt shared=1 pool=64 tenants=/etc/tenants idle_ms=$idle env=/app/jsrt.env jsrt" > "$tmp/cmd2"
printf '%s\0' "abi=cap tenant=6 slot=0+8 builder=rt core=0" > "$tmp/cmd3"
printf '%s\0' "abi=cap tenant=6 slot=0+8 runner=rt core=0" > "$tmp/cmd4"
printf '%s\0' "abi=cap tenant=6 slot=0+8 runner=rt core=1" > "$tmp/cmd5"
timeout 400 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 1024M -smp "${QEMU_SMP:-2}" -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -device "loader,file=$js,addr=0x47000000,force-raw=on" \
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

IDLE_MS="$idle" python3 - "$port" "$log" <<'PY' || fail "the HTTP checks failed"
import http.client, json, os, re, sys, threading, time
port, log = int(sys.argv[1]), sys.argv[2]
idle = int(os.environ["IDLE_MS"]) / 1000

def conn(timeout=30):
    return http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)

def req(c, host, path="/"):
    c.request("GET", path, headers={"Host": host})
    r = c.getresponse()
    return r.status, r.read()

def serial():
    with open(log, "rb") as f:
        return f.read().decode("utf-8", "replace")

LOADED = r"registry: (\S+) \(tenant \d+\) loaded: its layer built by \S+ in (\d+) ms, (\d+) pages of its own"

# Up: the gateway answers (an unknown tenant: 404).
t0 = time.time()
while True:
    try:
        s, _ = req(conn(2), "nope.example")
        break
    except (OSError, http.client.HTTPException):
        if time.time() - t0 > 180:
            raise SystemExit("the gateway never answered")
        time.sleep(0.5)
assert s == 404, s
print("ok    jsrt registry: an unknown tenant is 404")

# alpha's first request builds its layer: test/app.js, loaded from its
# own directory, with its own environment on top of the runtime's.
t0 = time.time()
s, b = req(conn(), "alpha.example")
first_ms = (time.time() - t0) * 1000
assert s == 200 and b == b"hello from jsrt\n", (s, b)
assert "jsrt: a layer of the shared base, for alpha" in serial(), "alpha's layer did not set up as alpha"
c = conn()
s, b = req(c, "alpha.example", "/apis")
assert s == 200, (s, b)
assert json.loads(b)["env"] == "hello from env", b
print(f"ok    jsrt registry: alpha's first request built its layer and was answered in {first_ms:.0f} ms (QEMU), the runtime's env under its own")

# reuse=1: each request a fresh run of alpha's layer, its own seed.
seen = set()
for _ in range(5):
    s, b = req(c, "alpha.example", "/rand")
    assert s == 200, s
    j = json.loads(b)
    assert j["served"] == 1, j
    seen.add(j["math"])
assert len(seen) == 5, seen
# reuse=3: three to a run, then a new run from the layer.
got = []
for _ in range(7):
    s, b = req(c, "beta.example", "/env")
    assert s == 200, (s, b)
    j = json.loads(b)
    assert j["greeting"] == "hello beta" and j["other"] is None, j
    got.append(j["served"])
assert got == [1, 2, 3, 1, 2, 3, 1], got
print("ok    jsrt registry: alpha (reuse=1) answered each request in a fresh run of its layer, each with its own Math.random; beta (reuse=3) three to a run")

# Twelve small tenants, one directory, each its own NAME; in turn on one
# connection, each answered by its own.
c = conn()
for i in range(1, 13):
    s, b = req(c, f"t{i}.example")
    assert s == 200 and b == f"hello from tenant t{i}: 1\n".encode(), (i, s, b)
for i in range(24):
    name = ("alpha", "beta", "t1", "t7")[i % 4]
    s, b = req(c, f"{name}.example")
    assert s == 200, (name, s, b)
print("ok    jsrt registry: twelve tenants sharing one directory, each with its own env=, loaded on first request; four in turn on one connection")

# Several tenants at once.
errs = []
def hit(name):
    try:
        for _ in range(4):
            s, b = req(conn(), f"{name}.example")
            if s != 200 or not (b.startswith(f"hello from tenant {name}:".encode()) or name in ("alpha", "beta")):
                errs.append((name, s, b[:60]))
    except Exception as e:
        errs.append((name, repr(e)))
ts = [threading.Thread(target=hit, args=(n,)) for n in ("alpha", "beta", "t2", "t3", "t4", "t5")]
for t in ts: t.start()
for t in ts: t.join()
assert not errs, errs
print("ok    jsrt registry: six tenants at once, 24 requests on two runners, each answered by its own tenant")
c = conn()
n, t = 50, time.time()
for i in range(n):
    s, b = req(c, f"t{1 + i % 12}.example")
    assert s == 200, (s, b)
print(f"ok    jsrt registry: {n / (time.time() - t):.0f} req/s across twelve tenants, each request in a fresh run of its tenant's layer (QEMU, two runners)")

# A module that throws as it loads: 503, and not built again each time.
for _ in range(2):
    s, _ = req(conn(15), "boom.example")
    assert s == 503, s
out = serial()
assert out.count("tenant boom fails its setup, as asked") >= 1, "boom's error was not logged"
assert out.count("registry tenant boom: its layer ended before it froze") == 1, "boom was built more than once"
print("ok    jsrt registry: a tenant whose module throws as it loads is answered 503, and is not built again for each request")

# Each layer's own pages, on top of the runtime.
loads = re.findall(LOADED, serial())
assert len({n for n, _, _ in loads}) == 14, loads
for name in ("alpha", "beta", "t1"):
    ms, own = next((int(a), int(b)) for n, a, b in loads if n == name)
    print(f"      layer: {name} built in {ms} ms, {own} pages of its own ({own * 4} KiB)")

# Idle: every layer dropped; alpha's next request loads it again.
time.sleep(idle + 2)
out = serial()
dropped = set(re.findall(r"registry: (\S+) idle for \d+ ms: its layer dropped", out))
assert len(dropped) == 14, sorted(dropped)
s, b = req(conn(), "alpha.example")
assert s == 200 and b == b"hello from jsrt\n", (s, b)
assert len(re.findall(r"registry: alpha \(tenant 20\) loaded", serial())) >= 2, "alpha was not loaded again"
print(f"ok    jsrt registry: after {idle:.0f} s idle every layer was dropped; alpha's next request loaded it again")
PY
kill $qpid 2>/dev/null || true
wait $qpid 2>/dev/null || true
need() { grep -aq -- "$1" "$log" || fail "$2"; }
need "ok    registry: 15 tenants in /etc/tenants, none loaded" "the registry was not read"
need "ok    template: app\[2\] froze" "jsrt did not freeze as the shared runtime"
grep -aq "abi=cap: a system call outside" "$log" && fail "a sandboxed task made a call outside the capability ABI"
grep -aq "^FAIL" "$log" && fail "the core reported a failure"
grep -a "ok    template: app\[2\] froze" "$log" | sed 's/^/      /'
echo "ok    jsrt registry: JS tenants loaded on their first request into layers of one frozen jsrt, run by shared runners, dropped when idle"
