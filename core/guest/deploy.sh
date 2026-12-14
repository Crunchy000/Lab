#!/usr/bin/env bash
# The deploy service (linux/deploy): a tenant's code, as a zip signed by
# the tenant's key, stored in external S3-compatible object storage (moto,
# an S3 emulator, on the host) with a manifest naming the current version.
#
#   process 0  the deploy service (tenant 8), port 8090, the store's keys in
#              /secrets/8/deploy.env, the tenants' keys from /etc/tenants
#
# From the host, with `bundle deploy` and `bundle rollback`:
#   * alpha's first zip is stored as tenant/alpha/HASH.zip, byte for byte,
#     and its manifest names it;
#   * the same message again is refused (its version is not above the
#     manifest's: no replay); a second zip becomes current; a rollback
#     points back at the first under a new version, and one to a zip never
#     stored is refused;
#   * a message signed by another key, a head changed after signing, a
#     tenant with no key, a zip whose bytes are not the hash signed, and
#     zips signed by the tenant that name ../, have no app.py or app.js, or
#     are not zips, and one over the limit, are refused; none of them
#     changes the store;
#   * each version's signed head and signature are stored beside the zip
#     (tenant/NAME/V.sig), for the nodes' loaders to check;
#   * the client is checked before it holds anything: a message whose
#     signature is bad, or whose version was taken, is answered before its
#     zip is sent; an unsigned client sending slowly does not hold the
#     deploy lock (a signed deploy meanwhile is served, not told "busy"),
#     and 24 idle connections (more than the service's 16 slots) do not
#     keep a signed deploy out.
set -euo pipefail
cd "$(dirname "$0")"
tmp="$(mktemp -d)"
qpid=
mpid=
trap 'kill $qpid $mpid 2>/dev/null || true; [ -n "${SHOW_LOG:-}" ] && cat "$tmp/serial.log"; rm -rf "$tmp"' EXIT
moto="${DEPLOY_MOTO:-$(command -v moto_server || echo /tmp/moto/bin/moto_server)}"
[ -x "$moto" ] || { echo "FAIL  no moto_server (pip install 'moto[server]', or set DEPLOY_MOTO)"; exit 1; }
cargo build --release --features isolation --bin core -q
(cd ../tools/bundle && cargo build --release -q)
(cd linux/deploy && cargo build --release -q)
tool=../tools/bundle/target/release/bundle
dep=linux/deploy/target/aarch64-unknown-none/release/deploy

s3port="$(./port.sh)"
"$moto" -H 127.0.0.1 -p "$s3port" > "$tmp/moto.log" 2>&1 &
mpid=$!

$tool keygen "$tmp/alpha.key"
$tool keygen "$tmp/other.key"
hexkey() { od -An -tx1 -v "$1" | tr -d ' \n'; }
mkdir -p "$tmp/extra/etc" "$tmp/extra/secrets/8"
{
  echo "alpha tenant=40 key=$(hexkey "$tmp/alpha.key.pub") dispatch alpha"
  echo "beta tenant=41 dispatch beta"
} > "$tmp/extra/etc/tenants"
printf 'AWS_ACCESS_KEY_ID=codekey\nAWS_SECRET_ACCESS_KEY=codesecret0123456789\n' > "$tmp/extra/secrets/8/deploy.env"
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
tar --format=ustar --owner=0 --group=0 -C "$tmp/extra" -rf "$tmp/base.tar" etc/tenants secrets
log="$tmp/serial.log"
port="$(./port.sh)"
printf '%s\0' "net=8090 abi=cap deploy 8090 s3://code/fn?endpoint=10.0.2.2:$s3port max_mib=1 keys=tenants tenant=8 image=0 tcp=own out=10.0.2.2:$s3port dir=/etc::/etc:ro env=/secrets/8/deploy.env" > "$tmp/cmd0"
timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 512M -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -device "loader,file=$dep,addr=0x47000000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:8090" -device virtio-net-pci,romfile=,netdev=n0 &
qpid=$!

fail() {
  echo "FAIL  $1"
  echo "--- serial log, last 80 lines"
  tail -n 80 "$log"
  exit 1
}

python3 - "$port" "$s3port" "$log" "$tool" "$tmp" <<'PY' || fail "the checks failed"
import hashlib, http.client, io, os, re, socket, subprocess, sys, time, zipfile
port, s3port, log, tool, tmp = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]

def serial():
    with open(log, "rb") as f:
        return f.read().decode("utf-8", "replace")

def need(cond, what, extra=""):
    if not cond:
        print(str(extra)[-3000:])
        raise SystemExit(f"FAIL  {what}")
    print(f"ok    deploy: {what}")

def s3(method, path, body=None):
    # moto takes any signature; the deploy service's are checked by the
    # log shipper's test against a store that checks them.
    c = http.client.HTTPConnection("127.0.0.1", s3port, timeout=30)
    c.request(method, path, body=body, headers={"Authorization": "AWS4-HMAC-SHA256 Credential=codekey/20260101/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=0"})
    r = c.getresponse()
    return r.status, r.read()

def keys():
    s, b = s3("GET", "/code?list-type=2&prefix=fn/")
    assert s == 200, (s, b)
    return sorted(re.findall(r"<Key>([^<]+)</Key>", b.decode()))

def mkzip(files):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return out.getvalue()

def sign(kind, key, arg, name, version=None):
    out = os.path.join(tmp, "msg")
    cmd = [tool, kind, os.path.join(tmp, key), arg, name, out] + (["--version", str(version)] if version else [])
    subprocess.run(cmd, check=True, capture_output=True)
    with open(out, "rb") as f:
        return f.read()

def post(body, path="/deploy", method="POST"):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
    c.request(method, path, body=body)
    r = c.getresponse()
    return r.status, r.read().decode(errors="replace").strip()

def manifest(name):
    s, b = s3("GET", f"/code/fn/tenant/{name}/manifest")
    return b.decode() if s == 200 else None

for _ in range(100):
    try:
        if s3("PUT", "/code")[0] == 200:
            break
    except OSError:
        time.sleep(0.2)
else:
    raise SystemExit("FAIL  moto never answered")

t0 = time.time()
while True:
    try:
        if post(None, "/health", "GET")[0] == 200:
            break
    except (OSError, http.client.HTTPException):
        pass
    if time.time() - t0 > 120:
        raise SystemExit("FAIL  the deploy service never answered\n" + serial()[-3000:])
    time.sleep(0.5)
need("deploy: listening on port 8090" in serial(), "the service is up, its keys file read")

def zpath(z):
    p = os.path.join(tmp, "app.zip")
    with open(p, "wb") as f:
        f.write(z)
    return p

v1 = mkzip({"app.py": "def handle(req):\n    return 'v1'\n", "lib/util.py": "X = 1\n"})
h1 = hashlib.sha256(v1).hexdigest()
m1 = sign("deploy", "alpha.key", zpath(v1), "alpha", 100)
s, b = post(m1)
need(s == 200 and b == f"ok alpha version 100 sha256 {h1}", f"alpha's first zip deployed ({s} {b})", serial())
s, stored = s3("GET", f"/code/fn/tenant/alpha/{h1}.zip")
need(s == 200 and stored == v1, "stored as tenant/alpha/HASH.zip, byte for byte")
need(manifest("alpha") == f"LABMAN01\nversion 100\nsha256 {h1}\nsize {len(v1)}\n", "its manifest names version 100 and that hash", manifest("alpha"))
s, rec = s3("GET", "/code/fn/tenant/alpha/100.sig")
need(s == 200 and rec == m1[:len(m1) - len(v1)], "its signed head and signature stored as tenant/alpha/100.sig, for the loaders")

s, b = post(m1)
need(s == 409 and "not above" in b, f"the same message again is refused: no replay ({s} {b})")

v2 = mkzip({"app.py": "def handle(req):\n    return 'v2'\n"})
h2 = hashlib.sha256(v2).hexdigest()
s, b = post(sign("deploy", "alpha.key", zpath(v2), "alpha", 200))
need(s == 200 and h2 in b, f"a second zip deployed ({s} {b})")
need(f"sha256 {h2}" in manifest("alpha"), "the manifest names the second")

s, b = post(sign("rollback", "alpha.key", h1, "alpha", 300))
need(s == 200 and b == f"ok alpha version 300 sha256 {h1}", f"rolled back to the first under version 300 ({s} {b})")
need(manifest("alpha") == f"LABMAN01\nversion 300\nsha256 {h1}\nsize {len(v1)}\n", "the manifest names the first again", manifest("alpha"))
s, b = post(sign("rollback", "alpha.key", "ab" * 32, "alpha", 400))
need(s == 404, f"a rollback to a zip never stored is refused ({s} {b})")

before = (keys(), manifest("alpha"))
v3 = mkzip({"app.py": "def handle(req):\n    return 'v3'\n"})
s, b = post(sign("deploy", "other.key", zpath(v3), "alpha", 500))
need(s == 403 and "bad signature" in b, f"signed by another key: refused ({s} {b})")
m = bytearray(sign("deploy", "alpha.key", zpath(v3), "alpha", 500))
m[8] ^= 1  # the version, after signing
s, b = post(bytes(m))
need(s == 403, f"a head changed after signing: refused ({s} {b})")
m = bytearray(sign("deploy", "alpha.key", zpath(v3), "alpha", 500))
m[-40] ^= 1  # a byte of the zip (the zip is last)
s, b = post(bytes(m))
need(s == 400 and "not the one signed" in b, f"a zip changed after signing: refused ({s} {b})")
s, b = post(sign("deploy", "other.key", zpath(v3), "beta", 500))
need(s == 403 and "no key" in b, f"a tenant with no key: refused ({s} {b})")
s, b = post(sign("deploy", "alpha.key", zpath(v3), "gamma", 500))
need(s == 403, f"a tenant not in the registry: refused ({s} {b})")

# Zips the service must refuse even when properly signed: `--unchecked`
# lets the tool sign them (it refuses them otherwise, as checked below).
def unchecked(z, version):
    out = os.path.join(tmp, "msg")
    subprocess.run([tool, "deploy", os.path.join(tmp, "alpha.key"), zpath(z), "alpha", out, "--version", str(version), "--unchecked", "1"], check=True, capture_output=True)
    with open(out, "rb") as f:
        return f.read()

for files, what in [({"app.py": "x", "../../etc/passwd": "x"}, "a zip naming ../"),
                    ({"main.py": "x"}, "a zip with no app.py or app.js"),
                    ({"app.py": "x", "a": "x", "a/b": "y"}, "a zip with a name both a file and a directory")]:
    s, b = post(unchecked(mkzip(files), 600))
    need(s == 400, f"{what}, signed, is refused ({s} {b})")
s, b = post(unchecked(b"PK" + os.urandom(300), 600))
need(s == 400 and "zip" in b, f"bytes that are not a zip, signed, are refused ({s} {b})")
p = zpath(mkzip({"main.py": "x"}))
r = subprocess.run([tool, "deploy", os.path.join(tmp, "alpha.key"), p, "alpha", os.path.join(tmp, "x")], capture_output=True, text=True)
need(r.returncode != 0 and "app.py" in r.stderr, "bundle refuses a zip with no app.py or app.js before signing")
big = mkzip({"app.py": "x", "blob.bin": os.urandom(1200 * 1024)})
s, b = post(sign("deploy", "alpha.key", zpath(big), "alpha", 700))
need(s == 413 or (s == 400 and "size limit" in b), f"a zip over max_mib=1 is refused ({s} {b})")
need((keys(), manifest("alpha")) == before, "none of the refused deploys changed the store", (keys(), before))

# Who the client is, before it holds anything. `start` sends the request's
# head and the first `k` bytes of `body`, which claims to be whole.
def start(body, k):
    c = socket.create_connection(("127.0.0.1", port), timeout=60)
    c.sendall(f"POST /deploy HTTP/1.1\r\nHost: x\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body[:k])
    return c

def answer(c):
    out = b""
    while True:
        try:
            d = c.recv(65536)
        except socket.timeout:
            break
        if not d:
            break
        out += d
    c.close()
    head = out.split(b"\r\n", 1)[0].decode(errors="replace")
    return int(head.split()[1]) if head.startswith("HTTP/1.1 ") else None, out.decode(errors="replace")

v4 = mkzip({"app.py": "def handle(req):\n    return 'v4'\n", "blob.bin": os.urandom(200 * 1024)})
m4 = sign("deploy", "alpha.key", zpath(v4), "alpha", 800)
zat = len(m4) - len(v4)
# A bad signature is answered before the zip is sent: the head and the
# signature alone, the zip held back.
bad = bytearray(m4)
bad[130] ^= 1
c = start(bytes(bad), zat)
t0 = time.time()
st, out = answer(c)
need(st == 403 and "bad signature" in out and time.time() - t0 < 10, f"a bad signature is refused before the zip is sent ({st}, {time.time() - t0:.1f} s)", out)
# So is a version already taken (a replay), signed though it is.
c = start(m1, len(m1) - len(v1))
st, out = answer(c)
need(st == 409 and "not above" in out, f"a replayed message is refused before its zip is sent ({st})", out)

# An unsigned client that sends its head and then nothing (as slowly as it
# likes): before, it held the one deploy lock for up to 120 s. A signed
# deploy meanwhile is served.
junk = bytearray(m4)
junk[56:61] = b"alpha"
junk[130:200] = os.urandom(70)
slow = start(bytes(junk), 100)
time.sleep(1)
t0 = time.time()
s, b = post(m4)
need(s == 200 and "version 800" in b, f"an unsigned slow client holds nothing: a signed deploy meanwhile is served ({s} {b}, {time.time() - t0:.1f} s)", serial())
# It is let go without an answer once its time to sign in is up.
slow.settimeout(30)
t0 = time.time()
st, out = answer(slow)
need(st is None and time.time() - t0 < 25, f"the slow client is closed within the time it has to sign in ({time.time() - t0:.1f} s)", out)

# More idle connections than the service has slots: the oldest give their
# slots to new ones, so a signed deploy still gets in.
idle = [socket.create_connection(("127.0.0.1", port), timeout=30) for _ in range(24)]
time.sleep(1)
v5 = mkzip({"app.py": "def handle(req):\n    return 'v5'\n"})
t0 = time.time()
s, b = post(sign("deploy", "alpha.key", zpath(v5), "alpha", 900))
need(s == 200 and "version 900" in b, f"24 idle connections do not keep a signed deploy out ({s} {b}, {time.time() - t0:.1f} s)", serial())
for c in idle:
    c.close()
s, b = post(None, "/health", "GET")
need(s == 200, f"the service answers after them ({s})")

need("panic" not in serial(), "the service never panicked")
PY
echo "ok    deploy: a tenant's signed zip stored in external object storage, with its manifest; replays, other keys, edits and bad zips refused"
