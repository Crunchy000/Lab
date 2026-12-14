#!/usr/bin/env bash
# HTTP into sandboxes through the shared gateway (../CAPABI.md): the
# gateway (linux/relay, a capability task with its own TCP) reads each request's
# head with the verified ../src/h1.rs (strict HTTP/1.1: where the request
# ends, which tenant its Host names), sends exactly that request to the
# tenant's handler (linux/dispatch, abi=cap, WASI preview 1 calls only: one
# for acme, one for beta), and writes the handler's response with its own
# framing (chunked; the handler's framing headers dropped). A balancer's
# connection is kept alive across requests for different tenants.
#
# From the host: each tenant by its Host on one kept-alive connection; a
# 256 KiB POST and a 64 KiB reply; pipelined requests split exactly at
# Content-Length, to two tenants; a handler that forges a second response
# and framing of its own (it arrives as body, and the next request on the
# connection is answered by its own tenant); a handler's HTTP/1.0 status
# line (502); an unknown tenant (404); what the gateway refuses; /crash in
# one tenant (the core restarts it, the other answers throughout); then a
# rate with keep-alive and with a connection per request.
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
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
# The layered tenant's own environment file, read when its layer starts.
mkdir -p "$tmp/extra/etc"
echo "LAYER_GREETING=hello-from-the-layer-env" > "$tmp/extra/etc/layered.env"
tar --format=ustar --owner=0 --group=0 -C "$tmp/extra" -rf "$tmp/base.tar" etc/layered.env
log="$tmp/serial.log"
port="$(./port.sh)"
printf '%s\0' "abi=cap listen=acme restarts=3 dispatch acme" > "$tmp/cmd0"
printf '%s\0' "abi=cap listen=beta restarts=3 dispatch beta" > "$tmp/cmd1"
# Two copies of the gateway, one per core (a port group: lambda=8080, one
# tenant of their own): the core spreads the balancer's connections over
# them, and both may link to each tenant.
printf '%s\0' "abi=cap relay 8080 acme beta fresh warm layered lambda=8080 tenant=9 core=0 link=acme link=beta link=fresh link=warm link=layered restarts=0" > "$tmp/cmd2"
printf '%s\0' "abi=cap relay 8080 acme beta fresh warm layered lambda=8080 tenant=9 image=2 core=1 link=acme link=beta link=fresh link=warm link=layered restarts=0" > "$tmp/cmd3"
# A third tenant, fresh, answers each request in a fresh clone: its
# handler is a template (it freezes once listening, task_freeze) with two
# clone slots, one per core, all from image slot 0 (the same program).
printf '%s\0' "abi=cap listen=fresh tenant=4 image=0 template=fresh pool=8 dispatch fresh" > "$tmp/cmd4"
printf '%s\0' "clone abi=cap tenant=4 image=0 clone_of=fresh core=0" > "$tmp/cmd5"
printf '%s\0' "clone abi=cap tenant=4 image=0 clone_of=fresh core=1" > "$tmp/cmd6"
# A fourth, warm, reuses a clone for up to 3 requests (reuse=3), with one
# clone slot: a run serves three, then the next request gets a new run.
printf '%s\0' "abi=cap listen=warm tenant=5 image=0 template=warm pool=8 reuse=3 dispatch warm" > "$tmp/cmd7"
printf '%s\0' "clone abi=cap tenant=5 image=0 clone_of=warm core=1" > "$tmp/cmd8"
# A fifth, layered, is a layer on a shared runtime: the runtime (rt,
# shared=1, its own tenant, no listener) freezes set up for no tenant; the
# layer (tenant 7) starts from it with its own arguments and listener,
# freezes again, and its clone slot serves each request from there.
printf '%s\0' "abi=cap tenant=6 image=0 template=rt shared=1 pool=8 dispatch" > "$tmp/cmd9"
printf '%s\0' "abi=cap tenant=7 image=0 clone_of=rt template=layered pool=2 listen=layered env=/etc/layered.env dispatch layered" > "$tmp/cmd10"
printf '%s\0' "clone abi=cap tenant=7 image=0 clone_of=layered core=0" > "$tmp/cmd11"
timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 1280M -smp "${QEMU_SMP:-1}" -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -device "loader,file=$disp,addr=0x47000000,force-raw=on" \
  -device "loader,file=$disp,addr=0x47400000,force-raw=on" \
  -device "loader,file=$relay,addr=0x47800000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  -device "loader,file=$tmp/cmd2,addr=0x46ff2000,force-raw=on" \
  -device "loader,file=$tmp/cmd3,addr=0x46ff3000,force-raw=on" \
  -device "loader,file=$tmp/cmd4,addr=0x46ff4000,force-raw=on" \
  -device "loader,file=$tmp/cmd5,addr=0x46ff5000,force-raw=on" \
  -device "loader,file=$tmp/cmd6,addr=0x46ff6000,force-raw=on" \
  -device "loader,file=$tmp/cmd7,addr=0x46ff7000,force-raw=on" \
  -device "loader,file=$tmp/cmd8,addr=0x46ff8000,force-raw=on" \
  -device "loader,file=$tmp/cmd9,addr=0x46ff9000,force-raw=on" \
  -device "loader,file=$tmp/cmd10,addr=0x46ffa000,force-raw=on" \
  -device "loader,file=$tmp/cmd11,addr=0x46ffb000,force-raw=on" \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:8080" -device virtio-net-pci,romfile=,netdev=n0 &
qpid=$!

fail() {
  echo "FAIL  $1"
  echo "--- serial log, last 80 lines"
  tail -n 80 "$log"
  exit 1
}

python3 - "$port" <<'PY' || fail "the HTTP checks failed"
import http.client, json, os, socket, sys, time
port = int(sys.argv[1])

def conn(timeout=20):
    return http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)

def req(c, host, method="GET", path="/", body=None):
    c.request(method, path, body=body, headers={"Host": host})
    r = c.getresponse()
    return r.status, r.read(), r

def raw(data, timeout=10):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.sendall(data)
    out = b""
    while True:
        try:
            k = s.recv(65536)
        except socket.timeout:
            break
        if not k:
            break
        out += k
    s.close()
    return out

end = time.time() + 180
while True:
    try:
        c = conn(5)
        s, b, r = req(c, "acme.example")
        if s == 200:
            break
    except (OSError, http.client.HTTPException):
        pass
    if time.time() > end:
        raise SystemExit("FAIL  no answer at boot")
    time.sleep(0.5)

c = conn()
for i in range(6):
    t = ("acme", "beta")[i % 2]
    s, b, r = req(c, f"{t}.example:8080")
    assert s == 200 and f"hello from tenant {t}".encode() in b, (t, s, b)
    assert r.getheader("Transfer-Encoding") == "chunked" and r.getheader("Content-Length") is None, r.getheaders()
    assert not r.will_close, r.getheaders()
print("ok    gateway: one kept-alive connection, requests for acme and beta in turn, each answered by its own tenant, framed by the gateway")

body = bytes((i * 7 + 3) % 251 for i in range(256 * 1024))
s, b, _ = req(c, "beta.example", "POST", "/echo", body)
assert s == 200 and b == body, (s, len(b))
s, b, _ = req(c, "acme.example", "GET", "/big")
assert s == 200 and len(b) == 65536, (s, len(b))
print("ok    gateway: a 256 KiB POST came back intact, a 64 KiB reply arrived intact, on the same connection")

out = raw(b"POST /echo HTTP/1.1\r\nHost: acme\r\nContent-Length: 5\r\n\r\nhelloGET / HTTP/1.1\r\nHost: beta\r\nConnection: close\r\n\r\n")
parts = out.split(b"HTTP/1.1 200 OK\r\n")
assert len(parts) == 3, out
assert b"\r\n\r\n5\r\nhello\r\n0\r\n\r\n" in parts[1], parts[1]
assert b"hello from tenant beta" in parts[2], parts[2]
print("ok    gateway: pipelined requests split exactly at Content-Length: acme got its 5 bytes, beta the next request")

c = conn()
s, b, r = req(c, "acme.example", path="/inject")
assert s == 200 and b"forged" in b and b.startswith(b"HTTP/1.1 200 OK"), b
assert r.getheader("X-Kept") == "yes" and r.getheader("Content-Length") is None and r.getheader("Transfer-Encoding") == "chunked", r.getheaders()
s, b, _ = req(c, "beta.example")
assert s == 200 and b"hello from tenant beta" in b, b
print("ok    gateway: a handler's own framing headers dropped, its forged second response delivered as body; the next request on the connection answered by its own tenant")

s, b, _ = req(conn(), "acme.example", path="/badstatus")
assert s == 502, (s, b)
s, b, _ = req(conn(), "gamma.example")
assert s == 404, (s, b)
print("ok    gateway: a handler's HTTP/1.0 status line is refused (502); an unknown tenant is 404")

def code(data):
    out = raw(data)
    return int(out.split(b" ", 2)[1]) if out.startswith(b"HTTP/1.1 ") else out
cases = [
    (b"GET / HTTP/1.1\r\n\r\n", 400, "no Host"),
    (b"GET / HTTP/1.1\r\nHost: acme\r\nHost: beta\r\n\r\n", 400, "two Hosts"),
    (b"POST /echo HTTP/1.1\r\nHost: acme\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello", 400, "two Content-Lengths"),
    (b"POST /echo HTTP/1.1\r\nHost: acme\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", 501, "Content-Length with Transfer-Encoding"),
    (b"POST /echo HTTP/1.1\r\nHost: acme\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", 501, "a chunked body"),
    (b"POST /echo HTTP/1.1\r\nHost: acme\r\nContent-Length: +5\r\n\r\nhello", 400, "a signed length"),
    (b"POST /echo HTTP/1.1\r\nHost: acme\r\nContent-Length: 5, 5\r\n\r\nhello", 400, "a length list"),
    (b"POST /echo HTTP/1.1\r\nHost: acme\r\nContent-Length: 999999999999\r\n\r\n", 413, "a body over 64 MiB"),
    (b"GET / HTTP/1.0\r\nHost: acme\r\n\r\n", 400, "HTTP/1.0"),
    (b"GET / HTTP/1.1\r\nHost: acme\nX: y\r\n\r\n", 400, "a bare LF"),
    (b"GET / HTTP/1.1\r\nHost: acme\r\nX: y\r\n z\r\n\r\n", 400, "a folded line"),
    (b"GET / HTTP/1.1\r\nHost: acme\r\nX_Y: z\r\n\r\n", 400, "an underscore in a name"),
    (b"GET / HTTP/1.1\r\nHost: acme\r\nX: \xff\r\n\r\n", 400, "obs-text"),
    (b"GET / HTTP/1.1\r\nHost: acme\r\nExpect: 100-continue\r\n\r\n", 417, "Expect"),
    (b"GET / HTTP/1.1\r\nHost: acme\r\nUpgrade: websocket\r\n\r\n", 400, "Upgrade"),
    (b"GET http://acme/ HTTP/1.1\r\nHost: acme\r\n\r\n", 400, "an absolute target"),
    (b"GET / HTTP/1.1\r\nHost: acme\r\nX: " + b"a" * 17000 + b"\r\n\r\n", 431, "a head over 16 KiB"),
]
for data, want, what in cases:
    got = code(data)
    assert got == want, (what, want, got)
print(f"ok    gateway: {len(cases)} kinds of request refused before any handler sees them (no or two Hosts, two lengths, CL with TE, chunked, signed or listed lengths, over 64 MiB, HTTP/1.0, bare LF, folding, bad names, obs-text, Expect, Upgrade, absolute targets, a head over 16 KiB)")

try:
    s, _, _ = req(conn(10), "acme.example", path="/crash")
    assert s == 502, s
except (OSError, http.client.HTTPException):
    pass
c = conn()
for _ in range(20):
    s, b, _ = req(c, "beta.example", path="/health")
    assert s == 200, s
end = time.time() + 60
while True:
    try:
        s, b, _ = req(conn(5), "acme.example")
        if s == 200:
            break
    except (OSError, http.client.HTTPException):
        pass
    assert time.time() < end, "acme did not come back"
    time.sleep(0.3)
print("ok    gateway: /crash restarted acme alone; beta answered throughout on a kept-alive connection, and acme answers again")

# Each request to fresh runs in a fresh clone of its frozen template: on
# one kept-alive connection, every /info is a handler's first request on
# its first connection, and each has its own random seed.
c = conn()
seen = set()
for _ in range(6):
    s, b, _ = req(c, "fresh.example", path="/info")
    assert s == 200, s
    j = json.loads(b)
    assert j["served"] == 1 and j["connections"] == 1, j
    seen.add(j["random"])
assert len(seen) == 6, seen
# A clone that crashes loses only its own request: the next is answered at
# once by another fresh clone, with no restart.
try:
    s, _, _ = req(conn(10), "fresh.example", path="/crash")
    assert s == 502, s
except (OSError, http.client.HTTPException):
    pass
t0 = time.time()
s, b, _ = req(conn(), "fresh.example")
assert s == 200 and b.startswith(b"hello from tenant fresh"), (s, b)
print(f"ok    gateway: tenant fresh answered each request in a fresh clone (6 on one connection, each its handler's first, each its own seed); a crashed clone lost only its request, the next answered in {(time.time() - t0) * 1000:.0f} ms")

# warm (reuse=3): one clone run serves three requests (its count goes on),
# then it is spent and ends, and a new run, from the template's state again,
# serves the next.
c = conn()
got = []
for _ in range(7):
    s, b, _ = req(c, "warm.example", path="/info")
    assert s == 200, s
    j = json.loads(b)
    got.append((j["served"], j["connections"]))
assert got == [(1, 1), (2, 2), (3, 3), (1, 1), (2, 2), (3, 3), (1, 1)], got
print("ok    gateway: tenant warm (reuse=3) served 7 requests in 3 clone runs, three to a run, each run starting from the frozen template's state")

# layered: each request in a fresh clone of the layer, which answers as
# its own tenant (its own arguments, not the shared runtime's).
c = conn()
seen = set()
for _ in range(4):
    s, b, _ = req(c, "layered.example", path="/info")
    assert s == 200, s
    j = json.loads(b)
    assert j["served"] == 1 and j["connections"] == 1, j
    seen.add(j["random"])
assert len(seen) == 4, seen
s, b, _ = req(c, "layered.example")
assert s == 200 and b.startswith(b"hello from tenant layered"), (s, b)
print("ok    gateway: tenant layered (a layer on a shared runtime, listening on its own) answered as itself, each request in a fresh clone of the layer")

for mode in ("keep-alive", "a connection each"):
    n, t0, c = 0, time.time(), conn()
    while n < 300:
        if mode != "keep-alive":
            c = conn()
        s, b, _ = req(c, ("acme.example", "beta.example")[n % 2], path="/health")
        assert s == 200
        n += 1
    print(f"ok    gateway: {n / (time.time() - t0):.0f} requests a second with {mode} (QEMU, {os.environ.get('QEMU_SMP', '1')} core(s), two gateway copies, acme and beta each one long-lived handler)")
n, t0 = 0, time.time()
while n < 100:
    s, b, _ = req(conn(), "fresh.example", path="/health")
    assert s == 200
    n += 1
print(f"ok    gateway: {n / (time.time() - t0):.0f} requests a second, each in a fresh clone, a connection each (QEMU, {os.environ.get('QEMU_SMP', '1')} core(s))")
PY
kill $qpid 2>/dev/null || true
wait $qpid 2>/dev/null || true
need() { grep -aq -- "$1" "$log" || fail "$2"; }
for t in "0 acme 2" "1 beta 2" "4 fresh 2" "7 warm 2" "10 layered 2" "0 acme 3" "1 beta 3" "4 fresh 3" "7 warm 3" "10 layered 3"; do
  set -- $t
  need "ok    link: process $3 may open connections to listener $2 of process $1" "gateway copy $3 was not allowed $2"
done
[[ "$(grep -ac '^relay: 1 connections' "$log")" == 2 ]] || fail "the connections did not reach both gateway copies"
need "dispatch: panic: asked to crash by /crash" "the tenant did not report its panic"
need "restarting it (restart #1)" "the core did not restart the tenant"
need "ok    template: app\[4\] froze" "the template of tenant fresh did not freeze"
need "(a clone) .*its run is discarded" "the crashed clone was not discarded"
need "dispatch: a layer of the shared runtime, for layered (LAYER_GREETING=hello-from-the-layer-env)" "the layer did not set up as its own tenant, with its own environment file"
need "ok    template: app\[10\] froze.*a layer" "the layer did not freeze on top of the shared runtime"
grep -aq "abi=cap: a system call outside" "$log" && fail "a sandboxed task made a call outside the capability ABI"
echo "ok    gateway: requests read by the verified strict parser, sent to their tenant's sandbox only, every response framed by the gateway"
