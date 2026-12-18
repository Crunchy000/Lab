#!/usr/bin/env bash
# Python handlers behind the gateway, under the capability ABI: CPython
# 3.14 built against the native wasi-libc (linux/python/cap), its only
# system calls WASI preview 1 calls and task_freeze, running
# linux/python/cap/lib/serve.py, which calls an app's handle(request)
# (wasi_http.py: wasi:http-shaped, returning str, bytes, a dict, None or a
# Response). Its stdlib comes from a read-only /usr, its app from a
# read-only /app (dir=), and it can write nowhere.
#
# Two ways in, one boot:
#   hello  a template (template=hello, listen=hello): the interpreter set up
#          and the app's top-level code run once, then a fresh clone per
#          request on two clone slots (one per core);
#   alpha, beta
#          registry tenants (tenants=/etc/tenants) on a shared CPython
#          runtime (shared=1, frozen warm with no app): each one's layer
#          loads its app on its first request, and runners answer from it.
#          alpha's handler is async and has its own env= file; beta keeps
#          a run for three requests (reuse=3). Each run has its own /tmp
#          (tmp=), empty in a fresh clone. The runtime has a layer
#          store on an NVMe disk (store=): alpha's layer is saved after its
#          build, and once dropped for being idle its next request loads it
#          from the disk; with the disk zeroed behind the core's back, the
#          load is refused (its digests do not match) and it is built again.
#
# Checks: answers and their framing, a 256 KiB echo, a handler that fails
# (500, then the next request is fine), writes and a path above /app
# refused, a forged header refused (500), every clone its own random seed
# and a fresh COUNT, a WebSocket handler (wsclient.py python), the
# registry's loads, reuse, and an unknown tenant.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
py=linux/python/out-cap
[[ -x $py/python && -f $py/rootfs/usr/lib/python314.zip ]] || linux/python/cap/build.sh >/dev/null
(cd linux/relay && cargo build --release -q)
relay=linux/relay/target/aarch64-unknown-none/release/relay
tmp="$(mktemp -d)"
qpid=
trap 'kill $qpid 2>/dev/null || true; rm -rf "$tmp"' EXIT
root="$tmp/root"
mkdir -p "$root/srv/hello" "$root/srv/alpha" "$root/srv/beta"
cp -r linux/rootfs/. "$py/rootfs/." "$root/"
# The runtime's own files as they are now (the build copies them once).
cp linux/python/cap/lib/*.py "$root/usr/lib/lab/"
cp linux/python/cap/test/hello.py "$root/srv/hello/app.py"
cp linux/python/cap/test/alpha.py "$root/srv/alpha/app.py"
# PYHTTP_HEAVY=1: alpha imports much of the standard library and builds a
# large table at its top level (a layer of about 29 MiB), to time the
# store against a build that is not trivial.
if [[ -n ${PYHTTP_HEAVY:-} ]]; then
  cat >> "$root/srv/alpha/app.py" <<'APP'
import json, email.parser, http.client, decimal, fractions, statistics, urllib.parse, xml.etree.ElementTree, html.parser, difflib, textwrap, dataclasses, typing, enum, datetime, calendar, zlib, base64, hashlib, csv, string, re, collections, functools, itertools, pathlib, uuid, logging, argparse, pprint, inspect, ast, tokenize, unittest
TABLE = {i: str(i) * 8 for i in range(100000)}
APP
fi
cp linux/python/cap/test/beta.py "$root/srv/beta/app.py"
printf 'PYTHONHOME=/usr\nPYTHONDONTWRITEBYTECODE=1\n' > "$root/etc/python.env"
echo "GREETING=alpha-from-its-own-env" > "$root/etc/alpha.env"
{
  echo "# NAME tenant=T [reuse=N] [pool=MiB] [layer=MiB] [tmp=KiB] [env=PATH] [dir=HOST::GUEST:ro] ARGS..."
  echo "alpha tenant=20 tmp=64 env=/etc/alpha.env dir=/srv/alpha::/app:ro python /app/app.py"
  echo "beta tenant=21 reuse=3 tmp=64 dir=/srv/beta::/app:ro python /app/app.py"
} > "$root/etc/tenants"
tar --format=ustar --owner=0 --group=0 -C "$root" -cf "$tmp/base.tar" .
disk="$tmp/disk.img"
truncate -s 96M "$disk"
case "${PYHTTP_DISK:-NVMe}" in
  virtio-blk) diskdev=virtio-blk-pci ;;
  NVMe) diskdev=nvme,serial=lab-store0 ;;
  *) echo "PYHTTP_DISK must be virtio-blk or NVMe"; exit 2 ;;
esac
log="$tmp/serial.log"
port="$(./port.sh)"
pyw="abi=cap slot=0+8 env=/etc/python.env dir=/usr::/usr:ro"
# The gateway's two copies: hello by its listener, the rest by the registry.
printf '%s\0' "abi=cap relay 8080 hello * lambda=8080 tenant=9 image=2 core=0 link=hello link=@rt restarts=0" > "$tmp/cmd0"
printf '%s\0' "abi=cap relay 8080 hello * lambda=8080 tenant=9 image=2 core=1 link=hello link=@rt restarts=0" > "$tmp/cmd1"
# hello: a template, and a clone slot on each core.
printf '%s\0' "$pyw mem=128 tenant=1 template=hello pool=64 tmp=256 listen=hello dir=/srv/hello::/app:ro python /usr/lib/lab/serve.py /app/app.py" > "$tmp/cmd2"
printf '%s\0' "clone abi=cap slot=0+8 tenant=1 clone_of=hello core=0" > "$tmp/cmd3"
printf '%s\0' "clone abi=cap slot=0+8 tenant=1 clone_of=hello core=1" > "$tmp/cmd4"
# The shared runtime with the registry; a builder; two runners.
printf '%s\0' "$pyw mem=128 tenant=6 template=rt shared=1 pool=64 tenants=/etc/tenants idle_ms=8000 store=64 python /usr/lib/lab/serve.py" > "$tmp/cmd5"
printf '%s\0' "abi=cap slot=0+8 tenant=6 builder=rt core=0" > "$tmp/cmd6"
printf '%s\0' "abi=cap slot=0+8 tenant=6 runner=rt core=0" > "$tmp/cmd7"
printf '%s\0' "abi=cap slot=0+8 tenant=6 runner=rt core=1" > "$tmp/cmd8"
loaders=()
for k in 0 1 2 3 4 5 6 7 8; do
  loaders+=(-device "loader,file=$tmp/cmd$k,addr=$(printf '0x%x' $((0x46ff0000 + k * 0x1000))),force-raw=on")
done
timeout "${PYHTTP_TIMEOUT:-400}" "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 1024M -smp "${QEMU_SMP:-2}" -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -drive "file=$disk,if=none,format=raw,id=d0" -device "$diskdev,drive=d0" \
  -device "loader,file=$py/python,addr=0x47000000,force-raw=on" \
  -device "loader,file=$relay,addr=0x47800000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  "${loaders[@]}" \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:8080" -device virtio-net-pci,romfile=,netdev=n0 &
qpid=$!

fail() {
  echo "FAIL  $1"
  echo "--- serial log, last 80 lines"
  tail -n 80 "$log"
  exit 1
}

python3 - "$port" "$log" "$disk" <<'PY' || fail "the HTTP checks failed"
import http.client, json, re, sys, time
port, log, disk = int(sys.argv[1]), sys.argv[2], sys.argv[3]

def serial():
    return open(log, "rb").read().decode("utf-8", "replace")

def conn(timeout=60):
    return http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)

def req(c, host, path="/", method="GET", body=None):
    c.request(method, path, body=body, headers={"Host": host})
    r = c.getresponse()
    return r.status, r.read(), r

end = time.time() + 300
while True:
    try:
        s, b, r = req(conn(10), "hello.example")
        if s == 200:
            break
    except (OSError, http.client.HTTPException):
        pass
    if time.time() > end:
        raise SystemExit("FAIL  hello never answered")
    time.sleep(0.5)
out = serial()
assert out.count("hello app: top-level code ran once") == 1, "the app's top-level code did not run exactly once"
m = re.search(r"pyserve: serving /app/app.py on fd (\d+) .*set up in (\d+) ms", out)
assert m, "no serving line"
print(f"ok    pyhttp: hello's template set up (its app's top-level code once, {m.group(2)} ms in QEMU) and froze; clones answer")

c = conn()
s, b, r = req(c, "hello.example", "/?name=lab")
assert s == 200 and b == b"hello from python, lab\n" and r.getheader("Content-Type") == "text/plain; charset=utf-8", (s, b, r.getheaders())
seeds = set()
t0 = time.time()
for _ in range(6):
    s, b, r = req(c, "hello.example", "/json")
    assert s == 200 and r.getheader("Content-Type") == "application/json", (s, b)
    j = json.loads(b)
    assert j["count"] == 1 and j["setup"] == "ran once, before the freeze" and j["method"] == "GET", j
    seeds.add(j["random"])
per = (time.time() - t0) * 1000 / 6
assert len(seeds) == 6, seeds
print(f"ok    pyhttp: str and dict answers; every request a fresh clone (its count 1), each with its own random seed ({per:.0f} ms a request in QEMU)")

big = bytes(range(256)) * 1024
s, b, r = req(c, "hello.example", "/echo", "POST", big)
assert s == 200 and b == big and r.getheader("Content-Type") == "application/octet-stream", (s, len(b))
s, b, r = req(c, "hello.example", "/sha", "POST", b"abc")
assert b == b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", b
s, b, r = req(c, "hello.example", "/teapot")
assert s == 418 and b == b"short and stout\n" and r.getheader("X-Kind") == "teapot", (s, b, r.getheaders())
s, b, r = req(c, "hello.example", "/none")
assert s == 204 and b == b"", (s, b)
s, b, r = req(c, "hello.example", "/nope")
assert s == 404, s
print("ok    pyhttp: a 256 KiB echo, a hash, (body, status, headers), None as 204, a Response's 404")

s, b, r = req(c, "hello.example", "/crash")
assert s == 500 and b == b"internal server error\n", (s, b)
# The core's console drains a little at a time: under KVM the 500 can
# arrive before the traceback reaches the log.
def logged(text, secs=5):
    end = time.time() + secs
    while text not in serial():
        if time.time() > end:
            return False
        time.sleep(0.1)
    return True

assert logged("RuntimeError: asked to fail"), "no traceback in the log"

def settled(pattern, n=1, secs=5):
    """The log once `pattern` is in it `n` times (or after `secs`)."""
    end = time.time() + secs
    while len(re.findall(pattern, serial())) < n and time.time() < end:
        time.sleep(0.1)
    return serial()
s, b, r = req(c, "hello.example", "/")
assert s == 200, s
s, b, r = req(c, "hello.example", "/split")
assert s == 500 and b"forged" not in b, (s, b)
print("ok    pyhttp: a handler's exception is a 500 (its traceback logged), a header with CR LF is a 500, and the next request is answered")

s, b, r = req(c, "hello.example", "/write")
assert s == 200 and b.startswith(b"refused"), b
s, b, r = req(c, "hello.example", "/escape")
assert s == 200 and b.startswith(b"refused"), b
print("ok    pyhttp: writing beneath /app is refused, and so is a path above it")

for _ in range(3):
    s, b, r = req(c, "hello.example", "/tmp")
    assert s == 200 and json.loads(b) == {"count": 1, "files": ["count", "d", "log"], "log": 1000}, (s, b)
print("ok    pyhttp: each fresh clone has its own empty /tmp (tmp=): a file written, a directory made, a rename and an append, gone by the next request")

# WebSockets: the SDK's WebSocket class, in a template's clone (wsclient.py).
sys.path.insert(0, ".")
import wsclient
wsclient.python(port, log)

# The registry: an unknown tenant, then alpha's first request loads it.
s, b, r = req(conn(), "nope.example")
assert s == 404, s
t0 = time.time()
s, b, r = req(conn(), "alpha.example", "/first")
first_ms = (time.time() - t0) * 1000
assert s == 200, (s, b)
j = json.loads(b)
assert j == {"tenant": "alpha", "async": True, "greeting": "alpha-from-its-own-env", "path": "/first"}, j
out = settled(r"registry: alpha \(tenant 20\) loaded")
m = re.search(r"registry: alpha \(tenant 20\) loaded: its layer built by app\[\d+\] in (\d+) ms, (\d+) pages", out)
assert m, "no load line for alpha"
print(f"ok    pyhttp: registry: alpha's first request built its layer ({m.group(1)} ms, {m.group(2)} pages of its own) and was answered in {first_ms:.0f} ms (QEMU); its handler is async and has its own env= file")
c = conn()
t0 = time.time()
for _ in range(5):
    s, b, r = req(c, "alpha.example", "/again")
    assert s == 200 and json.loads(b)["tenant"] == "alpha", (s, b)
per = (time.time() - t0) * 1000 / 5
got = []
for _ in range(7):
    s, b, r = req(c, "beta.example")
    assert s == 200, (s, b)
    j = json.loads(b)
    assert j["kept"] == j["count"], j
    got.append(j["count"])
assert got == [1, 2, 3, 1, 2, 3, 1], got
for _ in range(2):
    s, b, r = req(c, "alpha.example", "/tmp")
    assert s == 200 and json.loads(b) == {"tenant": "alpha", "tmp": 1}, (s, b)
print(f"ok    pyhttp: registry: alpha's next requests on its layer ({per:.0f} ms each in QEMU); beta (reuse=3) three to a run, then a fresh one, its /tmp kept for the run's three and empty in the next")

# What a request costs, by kind, one at a time; then two at once.
import threading
def timed(host, path, n=20, c=None):
    c = c or conn()
    t0 = time.time()
    for _ in range(n):
        s, b, r = req(c, host, path)
        assert s == 200, (host, path, s, b)
    return (time.time() - t0) * 1000 / n
hello_ms = timed("hello.example", "/json")
alpha_ms = timed("alpha.example", "/nosleep")
beta_ms = timed("beta.example", "/", 21)
def at_once(host, path, clients, n=20):
    errs = []
    def run(c):
        try:
            timed(host, path, n, c)
        except BaseException as e:
            errs.append(e)
    # Connected one at a time first: QEMU's port forward listens with a
    # backlog of 1, and a burst of connects loses a SYN to the host's
    # listen queue (resent after Linux's 1 s timeout), which is the test's
    # network, not the gateway's.
    cs = [conn() for _ in range(clients)]
    for c in cs:
        s, _, _ = req(c, host, path)
        assert s == 200, (host, path, s)
    ts = [threading.Thread(target=run, args=(c,)) for c in cs]
    t0 = time.time()
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert not errs, errs
    return clients * n / (time.time() - t0)
rates = {h: [at_once(h + ".example", p, c) for c in (1, 2, 4, 8)] for h, p in (("hello", "/json"), ("alpha", "/nosleep"))}
print(f"ok    pyhttp: per request, one at a time: hello (a fresh clone of a template) {hello_ms:.1f} ms, alpha (a fresh clone of a registry layer, async, no sleep) {alpha_ms:.1f} ms, beta (a layer's run kept for 3) {beta_ms:.1f} ms")
print("ok    pyhttp: requests a second with 1, 2, 4 and 8 clients at once: " + "; ".join(f"{h} " + ", ".join(f"{r:.0f}" for r in rs) for h, rs in rates.items()) + " (QEMU)")

# The layer store: alpha's layer was saved after its build.
out = settled(r"registry: alpha's layer saved")
# The CPU's SHA-256 instructions, where it has them, agree with the
# verified code at boot (their padding is verified, src/shapad.rs).
d = re.search(r"registry: layer store digests: ([^\n]*)", out)
assert d and "disagreed" not in d.group(1), d and d.group(1)
print(f"ok    pyhttp: store digests: {d.group(1)}")
m = re.search(r"registry: alpha's layer saved to the store: (\d+) pages of its own and a (\d+) KiB header in (\d+) us", out)
assert m, "alpha's layer was not saved"
saved_pages, save_us = int(m.group(1)), int(m.group(3))
print(f"ok    pyhttp: store: alpha's layer saved after its build ({saved_pages} pages, {save_us / 1000:.0f} ms in QEMU)")

def dropped(n):
    end = time.time() + 60
    while len(re.findall(r"registry: alpha idle [^\n]*its layer dropped", serial())) < n:
        if time.time() > end:
            raise SystemExit(f"FAIL  alpha's layer was not dropped when idle ({n})")
        time.sleep(0.5)

def alpha_again(path):
    t0 = time.time()
    s, b, r = req(conn(), "alpha.example", path)
    ms = (time.time() - t0) * 1000
    assert s == 200, (s, b)
    j = json.loads(b)
    assert j == {"tenant": "alpha", "async": True, "greeting": "alpha-from-its-own-env", "path": path}, j
    return ms

dropped(1)
back_ms = alpha_again("/back")
out = settled(r"registry: alpha \(tenant 20\) loaded: its layer read from the store")
m = re.search(r"registry: alpha loaded from the store: (\d+) pages of its own in (\d+) us \((\d+) us reading the disk, (\d+) us checking digests\)", out)
assert m, "alpha was not loaded from the store"
assert int(m.group(1)) == saved_pages, (m.group(1), saved_pages)
load_us, read_us, hash_us = int(m.group(2)), int(m.group(3)), int(m.group(4))
assert "registry: alpha (tenant 20) loaded: its layer read from the store" in out, "no store load line"
assert len(re.findall(r"registry: alpha's layer saved to the store", out)) == 1, "a loaded layer was saved again"
# And it keeps answering, a fresh clone each.
for _ in range(3):
    alpha_again("/after")
s, b, r = req(conn(), "alpha.example", "/tmp")
assert s == 200 and json.loads(b) == {"tenant": "alpha", "tmp": 1}, (s, b)
print(f"ok    pyhttp: store: dropped when idle, alpha's next request loaded its layer from the disk ({load_us / 1000:.0f} ms for {saved_pages} pages: {read_us / 1000:.0f} ms reading, {hash_us / 1000:.0f} ms checking digests) and was answered in {back_ms:.0f} ms, against {first_ms:.0f} ms when it was built (QEMU)")

# The disk is not trusted: zeroed behind the core's back, the next load is
# refused and the layer built again.
dropped(2)
with open(disk, "r+b") as f:
    f.write(bytes(96 << 20))
rebuilt_ms = alpha_again("/rebuilt")
out = settled(r"registry: alpha \(tenant 20\) loaded: its layer built", 2)
assert re.search(r"registry: alpha not loaded from the store \(what the disk gave back is not what was saved", out), "a changed layer was not refused"
assert out.count("registry: alpha (tenant 20) loaded: its layer built") == 2, "alpha was not built again"
print(f"ok    pyhttp: store: with the disk zeroed, the load was refused (its digest did not match) and alpha was built again ({rebuilt_ms:.0f} ms)")
PY
grep -aq "abi=cap: a system call outside" "$log" && fail "a Python task made a call outside the capability ABI"
echo "ok    pyhttp: Python handlers behind the gateway under the capability ABI: a template's fresh clones, and registry tenants on a shared CPython"
