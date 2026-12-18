#!/usr/bin/env bash
# JavaScript handlers in a sandbox (linux/jsrt, ../CAPABI.md): quickjs-ng
# without Rust's std, over wasi-libc built native, `abi=cap` (WASI preview 1
# calls only), one thread with its own event loop.
#
# 1. Script mode (no listener): linux/jsrt/test/script.js runs, with its
#    timers, intervals, microtasks and top-level await, the Web APIs
#    (TextEncoder/Decoder, Headers, Request, Response, crypto), LLRT's native
#    Buffer, URL and crypto (globals, and `node:buffer`, `node:url` and
#    `node:crypto`), `node:zlib`, and the task
#    exits when nothing is left.
# 2. Serve mode, behind the shared gateway (linux/relay): the Workers-style
#    handler linux/jsrt/test/app.js (`export default { fetch }`) answers the
#    requests the gateway sends tenant "js": text, JSON, a 256 KiB POST
#    echoed, UTF-8, ten overlapping requests that each await a timer, the
#    Web APIs, headers (two Set-Cookie), a custom status, a redirect; a
#    handler that throws, rejects, returns no Response, spins (interrupted)
#    or never answers (504) is answered 500 or 504 and the next request is
#    served; a WebSocket (WebSocketPair, wsclient.py js); then a rate with
#    keep-alive.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
linux/jsrt/build.sh linux/jsrt/test/script.js
tmp="$(mktemp -d)"
qpid=
trap 'kill $qpid 2>/dev/null || true; rm -rf "$tmp"' EXIT
cp linux/jsrt/target/aarch64-unknown-none/release/jsrt "$tmp/script"
linux/jsrt/build.sh linux/jsrt/test/app.js
cp linux/jsrt/target/aarch64-unknown-none/release/jsrt "$tmp/app"
(cd linux/relay && cargo build --release -q)
relay=linux/relay/target/aarch64-unknown-none/release/relay
mkdir -p "$tmp/root/app"
cp -r linux/rootfs/. "$tmp/root/"
printf 'GREETING=hello from env\nJSRT_RUN_MS=1000\nJSRT_REQUEST_MS=3000\n' > "$tmp/root/app/jsrt.env"
# Two tenants' layers on a shared base (boot 4): each its own directory
# (dir=/srv/TENANT::/app:ro), its module at /app/app.js, and its own env=.
mkdir -p "$tmp/root/srv/alpha" "$tmp/root/srv/beta/lib"
cp linux/jsrt/test/app.js "$tmp/root/srv/alpha/app.js"
cp linux/jsrt/test/tenant2.js "$tmp/root/srv/beta/app.js"
cp linux/jsrt/test/lib/greet.js "$tmp/root/srv/beta/lib/greet.js"
printf 'ALPHA_ONLY=1\n' > "$tmp/root/app/alpha.env"
printf 'GREETING=hello beta\n' > "$tmp/root/app/beta.env"
tar --format=ustar --owner=0 --group=0 -C "$tmp/root" -cf "$tmp/base.tar" .
log="$tmp/serial.log"

fail() {
  echo "FAIL  $1"
  echo "--- serial log, last 80 lines"
  tail -n 80 "$log"
  exit 1
}
need() { grep -aqF -- "$1" "$log" || fail "$2"; }

# 1. Script mode.
printf '%s\0' "abi=cap restarts=0 slot=0+8 jsrt" > "$tmp/cmd0"
timeout 120 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 256M -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -device "loader,file=$tmp/script,addr=0x47000000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" || true
grep -a '^js: ' "$log" || true
need "js: engine undefined 499999500000 18446744073709551616 a-c" "the engine did not run the module"
need 'js: format n=42 {"a":[1,"b"]} Map(1) { 1 => 2 }' "console's formatting is off"
need "js: order sync,micro,then,t0,t20 ticks 3" "timers, intervals or microtasks ran out of order"
need "js: text 12 € and 😀 TypeError" "TextEncoder or TextDecoder failed"
need "js: url https://host.example:8443/q?a=1&b=two+words&c=3+4#h two words xy" "URL or URLSearchParams failed"
need "js: response 201 true z text/plain;charset=UTF-8 true" "Response failed"
need "js: request POST http://a.example/x hi" "Request failed"
need "js: random 4 36" "crypto failed"
need "js: node:url true https://user:pw@example.com/a/c?z=1&a=2#frag example.com español.com file:///tmp/a%20b.txt /tmp/a b.txt a=1&a=3&b=2 3 false http://h/p?q=1" "LLRT's URL (node:url) failed"
need 'js: buffer true true 14 aMOpbGxvIHfDtnJsZCE= 68c3a96c6c hello deadbeef -2 2 true 3 -1 7 false true {"type":"Buffer","data":[1,2]} true' "LLRT's Buffer (node:buffer) failed"
need 'js: crypto ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad true 1B2M2Y8AsgTpgAmY7PhCfg== a9993e364706816aba3e25717850c26c9cd0d89d abc true NotSupportedError 16 true true' "LLRT's crypto (node:crypto, crypto.subtle) failed"
need 'js: zlib true true true true true true true abcd incorrect header check RangeError 10003' "LLRT's zlib (node:zlib: deflate, gzip, brotli, zstd) failed"
need 'js: node 1,once1,2,ping 1 /a/c/d.txt /x/z ../../d .gz q {"root":"/","dir":"/home/u","base":"f.txt","ext":".txt","name":"f"} n=7 true 5 true |€ ERR_JSRT_UNSUPPORTED false linux true noenv function true' "node:events, path, util, string_decoder, os or the fs stub failed"
need "jsrt: unhandled rejection: Error: nobody catches this" "an unhandled rejection was not reported"
need "js: done in" "the module did not finish"
need "app exited normally after 0 restarts" "the runtime did not exit when nothing was left"
grep -aq "abi=cap: a system call outside" "$log" && fail "the runtime made a call outside the capability ABI"
echo "ok    jsrt: a module ran to completion under abi=cap: timers, microtasks, top-level await, the Web APIs ($(grep -ao 'js: done in [0-9]* ms' "$log" | cut -d' ' -f4) ms)"

# 2. Serve mode, behind the gateway.
port="$(./port.sh)"
printf '%s\0' "abi=cap listen=js restarts=3 env=/app/jsrt.env slot=0+8 jsrt" > "$tmp/cmd0"
printf '%s\0' "abi=cap relay 8080 js link=js tcp=own restarts=0 slot=12+4" > "$tmp/cmd1"
timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 512M -smp "${QEMU_SMP:-1}" -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -device "loader,file=$tmp/app,addr=0x47000000,force-raw=on" \
  -device "loader,file=$relay,addr=0x47C00000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:8080" -device virtio-net-pci,romfile=,netdev=n0 &
qpid=$!

python3 - "$port" "$log" <<'PY' || fail "the HTTP checks failed"
import http.client, json, sys, threading, time
port = int(sys.argv[1])
H = "js.example"

def conn(timeout=20):
    return http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)

def req(c, method="GET", path="/", body=None, headers=None):
    h = {"Host": H}
    h.update(headers or {})
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    return r.status, r.read(), r

end = time.time() + 180
while True:
    try:
        c = conn(5)
        s, b, r = req(c)
        if s == 200:
            break
    except (OSError, http.client.HTTPException):
        pass
    if time.time() > end:
        raise SystemExit("FAIL  no answer at boot")
    time.sleep(0.5)
assert b == b"hello from jsrt\n", b
print("ok    jsrt: GET / through the gateway, answered by the JavaScript handler")

c = conn()
s, b, r = req(c, "GET", "/json?q=a%20b", headers={"User-Agent": "jsrt-test"})
j = json.loads(b)
assert s == 200 and r.getheader("Content-Type") == "application/json", (s, r.getheaders())
assert j["method"] == "GET" and j["path"] == "/json" and j["q"] == "a b" and j["ua"] == "jsrt-test", j
body = bytes((i * 7 + 3) % 251 for i in range(256 * 1024))
s, b, r = req(c, "POST", "/echo", body, {"Content-Type": "application/x-test"})
assert s == 200 and b == body and r.getheader("X-Length") == str(len(body)) and r.getheader("Content-Type") == "application/x-test", (s, len(b), r.getheaders())
s, b, _ = req(c, "POST", "/text", "héllo €".encode())
assert s == 200 and b.decode() == "7:€ olléh", b
print("ok    jsrt: JSON with the query and headers, a 256 KiB POST echoed intact, a UTF-8 body, on one kept-alive connection")

res, errs = [], []
def sleeper():
    try:
        k = conn()
        s, b, _ = req(k, "GET", "/sleep?ms=400")
        assert s == 200, (s, b)
        res.append(json.loads(b)["slept"])
    except Exception as e:
        errs.append(repr(e))
t0 = time.time()
ts = [threading.Thread(target=sleeper) for _ in range(10)]
for t in ts: t.start()
for t in ts: t.join()
took = time.time() - t0
assert not errs and len(res) == 10 and all(x >= 395 for x in res), (res, errs)
assert took < 3.0, took
print(f"ok    jsrt: ten requests each awaiting a 400 ms timer overlapped: all answered in {took:.2f} s")

s, b, _ = req(c, "GET", "/apis")
a = json.loads(b)
want = {"enc": 10, "dec": "héllo €", "rnd": True, "uuid": True, "order": "micro,timer", "headers": "set-cookie=a=1;set-cookie=b=2;x-a=1, 2",
        "url": "https://example.com/b/c?x=1%202#f", "origin": "https://example.com", "b64": "aGkh", "unb64": "hi!",
        "env": "hello from env", "big": "1180591620717411303424", "clone": 1,
        "math": [1.4142135623730951, 5, -3, 3, True]}
assert s == 200 and a == want, (a, want)
print("ok    jsrt: TextEncoder/Decoder, crypto, microtask order, Headers, URL, atob/btoa, BigInt, structuredClone, Math (sqrt, hypot, floor, cbrt) and the env= file")
s, b, _ = req(c, "POST", "/b64", body[:3000])
import base64
assert s == 200 and b == base64.b64encode(body[:3000]), (s, b[:40])
print("ok    jsrt: a body to base64 with LLRT's native Buffer, imported as node:buffer")
import hashlib, hmac
s, b, _ = req(c, "POST", "/sha", body)
d = json.loads(b)
want = {"sha256": hashlib.sha256(body).hexdigest(), "subtle": hashlib.sha256(body).hexdigest(),
        "hmac": base64.b64encode(hmac.new(b"hello from env", body, hashlib.sha512).digest()).decode()}
assert s == 200 and d == want, (s, d)
print("ok    jsrt: SHA-256 and HMAC-SHA512 of a 256 KiB body with LLRT's native crypto (node:crypto and crypto.subtle)")
import gzip
s, b, r = req(c, "POST", "/gzip", gzip.compress(body), {"Content-Encoding": "gzip"})
assert s == 200 and r.getheader("content-encoding") == "gzip" and r.getheader("x-plain-length") == str(len(body)), (s, r.getheaders())
assert gzip.decompress(b) == body
print("ok    jsrt: a 256 KiB body gunzipped and gzipped again with LLRT's node:zlib")

s, b, r = req(c, "GET", "/headers")
assert s == 204 and b == b"" and r.getheader("X-One") == "1", (s, b, r.getheaders())
assert [v for k, v in r.getheaders() if k.lower() == "set-cookie"] == ["s=1", "t=2"], r.getheaders()
s, b, r = req(c, "GET", "/status")
assert s == 418 and r.reason == "I'm a teapot" and b == b"teapot\n", (s, r.reason, b)
s, b, r = req(c, "GET", "/redirect")
assert s == 307 and r.getheader("Location") == "https://example.com/elsewhere", (s, r.getheaders())
s, b, _ = req(c, "GET", "/nowhere")
assert s == 404, s
s, b, _ = req(c, "HEAD", "/")
assert s == 200 and b == b"", (s, b)
print("ok    jsrt: 204 with two Set-Cookie lines, 418 with its reason, a 307 redirect, 404, HEAD")

# WebSockets: a WebSocketPair, Workers-style (wsclient.py).
sys.path.insert(0, ".")
import wsclient
wsclient.js(port, sys.argv[2])

for path, code in [("/throw", 500), ("/reject", 500), ("/notresponse", 500), ("/spin", 500), ("/hang", 504)]:
    k = conn(30)
    t = time.time()
    s, b, _ = req(k, "GET", path)
    assert s == code, (path, s, b)
    s2, b2, _ = req(conn(), "GET", "/")
    assert s2 == 200, (path, s2, b2)
    print(f"ok    jsrt: {path} was answered {code} in {time.time() - t:.1f} s, and the next request was served")
s, b, _ = req(c, "GET", "/wait")
assert s == 200, s

n = 200
t = time.time()
for _ in range(n):
    s, b, _ = req(c, "GET", "/")
    assert s == 200 and b == b"hello from jsrt\n", (s, b)
rate = n / (time.time() - t)
s, b, _ = req(c, "GET", "/info")
info = json.loads(b)
assert info["served"] >= n + 20, info
print(f"ok    jsrt: {n} requests on one kept-alive connection through the gateway, {rate:.0f} req/s under QEMU; /info {b.decode()}")
PY
need "jsrt: serving fetch() on the connections of fd 3" "the runtime did not say it was serving"
need "jsrt: the handler failed: Error: thrown on purpose" "a thrown error was not logged"
need "fetch() must return a Response" "a handler that returned no Response was not logged"
need "interrupted" "the spinning handler was not interrupted"
grep -aq "abi=cap: a system call outside" "$log" && fail "the runtime made a call outside the capability ABI"
grep -aq "jsrt: panic" "$log" && fail "the runtime panicked"
echo "ok    jsrt: JavaScript handlers under abi=cap behind the gateway"
kill $qpid 2>/dev/null || true
wait $qpid 2>/dev/null || true

# 3. A fresh clone for each request: the handler as a template, which
# freezes once its module has run and it is listening (task_freeze), and
# two clone slots that resume from it, one request each.
port="$(./port.sh)"
printf '%s\0' "abi=cap listen=js tenant=4 template=js pool=16 env=/app/jsrt.env slot=0+8 jsrt" > "$tmp/cmd0"
printf '%s\0' "clone abi=cap tenant=4 slot=0+8 clone_of=js core=0" > "$tmp/cmd1"
printf '%s\0' "clone abi=cap tenant=4 slot=0+8 clone_of=js core=0" > "$tmp/cmd2"
printf '%s\0' "abi=cap relay 8080 js link=js tcp=own restarts=0 slot=8+4" > "$tmp/cmd3"
timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 768M -smp "${QEMU_SMP:-1}" -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -device "loader,file=$tmp/app,addr=0x47000000,force-raw=on" \
  -device "loader,file=$relay,addr=0x47800000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  -device "loader,file=$tmp/cmd2,addr=0x46ff2000,force-raw=on" \
  -device "loader,file=$tmp/cmd3,addr=0x46ff3000,force-raw=on" \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:8080" -device virtio-net-pci,romfile=,netdev=n0 &
qpid=$!

python3 - "$port" "$log" <<'PY' || fail "the HTTP checks of the cloned handler failed"
import http.client, json, sys, time
port = int(sys.argv[1])

def req(c, path):
    c.request("GET", path, headers={"Host": "js.example"})
    r = c.getresponse()
    return r.status, r.read()

end = time.time() + 180
while True:
    try:
        s, b = req(http.client.HTTPConnection("127.0.0.1", port, timeout=5), "/")
        if s == 200:
            break
    except (OSError, http.client.HTTPException):
        pass
    if time.time() > end:
        raise SystemExit("FAIL  no answer at boot")
    time.sleep(0.5)

# On one kept-alive connection, each request is its handler's first, and
# each clone draws its own random numbers.
c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
seen, uuids = set(), set()
for _ in range(6):
    s, b = req(c, "/rand")
    assert s == 200, (s, b)
    j = json.loads(b)
    assert j["served"] == 1, j
    seen.add(j["math"])
    uuids.add(j["uuid"])
assert len(seen) == 6 and len(uuids) == 6, (seen, uuids)
# A handler that throws costs only its own clone.
s, _ = req(c, "/throw")
assert s == 500, s
s, b = req(c, "/")
assert s == 200 and b == b"hello from jsrt\n", (s, b)
n, t = 50, time.time()
for _ in range(n):
    s, b = req(c, "/")
    assert s == 200
rate = n / (time.time() - t)
print(f"ok    jsrt: each request in a fresh clone of the frozen handler (6 on one connection, each its handler's first, each with its own Math.random and randomUUID); {rate:.0f} req/s under QEMU")
sys.path.insert(0, ".")
import wsclient
wsclient.js(port, sys.argv[2], clone=True)
PY
need "ok    template: app[0] froze" "the handler did not freeze as a template"
grep -aq "abi=cap: a system call outside" "$log" && fail "a clone made a call outside the capability ABI"
grep -aq "jsrt: panic" "$log" && fail "the runtime panicked in a clone"
echo "ok    jsrt: the handler frozen after start-up, one fresh clone per request"
kill $qpid 2>/dev/null || true
wait $qpid 2>/dev/null || true

# 4. One shared base for every tenant: jsrt frozen with no tenant code
# (template=jsbase shared=1, no listener), then a layer per tenant
# (clone_of=jsbase template=TENANT listen=TENANT) that resumes from it,
# loads its tenant's module from its own directory (dir=) and freezes again;
# each tenant's clone slot serves from its layer.
port="$(./port.sh)"
printf '%s\0' "abi=cap tenant=6 template=jsbase shared=1 pool=8 env=/app/jsrt.env slot=0+8 jsrt" > "$tmp/cmd0"
printf '%s\0' "abi=cap tenant=7 clone_of=jsbase template=alpha pool=16 listen=alpha env=/app/alpha.env dir=/srv/alpha::/app:ro slot=0+8 jsrt alpha" > "$tmp/cmd1"
printf '%s\0' "clone abi=cap tenant=7 slot=0+8 clone_of=alpha core=0" > "$tmp/cmd2"
printf '%s\0' "abi=cap tenant=8 clone_of=jsbase template=beta pool=8 listen=beta env=/app/beta.env dir=/srv/beta::/app:ro slot=0+8 jsrt beta" > "$tmp/cmd3"
printf '%s\0' "clone abi=cap tenant=8 slot=0+8 clone_of=beta core=0" > "$tmp/cmd4"
printf '%s\0' "abi=cap relay 8080 alpha beta link=alpha link=beta tcp=own restarts=0 slot=8+4" > "$tmp/cmd5"
timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 1024M -smp "${QEMU_SMP:-1}" -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -device "loader,file=$tmp/app,addr=0x47000000,force-raw=on" \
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

python3 - "$port" <<'PY' || fail "the HTTP checks of the tenants on the shared base failed"
import http.client, json, sys, time
port = int(sys.argv[1])

def req(c, host, path):
    c.request("GET", path, headers={"Host": host})
    r = c.getresponse()
    return r.status, r.read()

end = time.time() + 180
for host in ("alpha.example", "beta.example"):
    while True:
        try:
            s, b = req(http.client.HTTPConnection("127.0.0.1", port, timeout=5), host, "/")
            if s == 200:
                break
        except (OSError, http.client.HTTPException):
            pass
        if time.time() > end:
            raise SystemExit(f"FAIL  no answer from {host} at boot")
        time.sleep(0.5)

c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
s, b = req(c, "alpha.example", "/")
assert s == 200 and b == b"hello from jsrt\n", (s, b)
s, b = req(c, "alpha.example", "/rand")
assert s == 200 and json.loads(b)["served"] == 1, (s, b)
s, b = req(c, "beta.example", "/")
assert s == 200 and b == b"hello from tenant beta, hello beta\n", (s, b)
s, b = req(c, "beta.example", "/env")
j = json.loads(b)
assert s == 200 and j == {"served": 1, "greeting": "hello beta", "other": None}, j
s, b = req(c, "beta.example", "/dyn")
assert s == 200 and b == b"hello from tenant beta, again\n", (s, b)
s, b = req(c, "beta.example", "/outside")
assert s == 200 and b.startswith(b"refused: "), (s, b)
n, t = 40, time.time()
for i in range(n):
    s, b = req(c, ("alpha.example", "beta.example")[i % 2], "/")
    assert s == 200
rate = n / (time.time() - t)
print(f"ok    jsrt: two tenants' layers on one shared base, each its own module (read from its own directory, imports and import() too, none from outside it) and environment, each request in a fresh clone of its layer; {rate:.0f} req/s under QEMU")
PY
need "jsrt: a layer of the shared base, for alpha" "alpha's layer did not start on the shared base"
need "jsrt: a layer of the shared base, for beta" "beta's layer did not start on the shared base"
for k in 1 3; do
  grep -aq "ok    template: app\[$k\] froze.*a layer" "$log" || fail "a tenant's layer did not freeze on the shared base"
done
grep -ao 'ok    template: app\[[0-9]\] froze.*' "$log" | sed 's/^ok    /      /'
grep -aq "abi=cap: a system call outside" "$log" && fail "a layer made a call outside the capability ABI"
grep -aq "jsrt: panic" "$log" && fail "the runtime panicked on the shared base"
echo "ok    jsrt: one shared base for every tenant, each tenant's module loaded on top"
