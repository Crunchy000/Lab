#!/usr/bin/env bash
# Tenant code from object storage, end to end: deployed through the deploy
# service (linux/deploy) into external S3-compatible storage (moto, an S3
# emulator, on the host), fetched by the machine's code loader
# (linux/loader, role=loader) on a tenant's first request, and served by
# the tenant's layer on jsrt, the shared JavaScript runtime.
#
#   process 0  the gateway (relay, link=@rt)
#   process 1  jsrt as the shared runtime (tenant 6); its tenants file names
#              alpha, beta and gamma with code=/app and each one's key
#   process 2  a builder, processes 3 and 4 runners (tenant 6)
#   process 5  the deploy service (tenant 8), port 8090
#   process 6  the code loader (tenant 8, role=loader), manifests read
#              again every second; tenant 8 has tenant_heap=4096, so the
#              deploy service and the loader each get 2 MiB of the core's
#              heap, which for the loader is every tenant's code together
#
# From the host:
#   * alpha before any deploy: 503, and the loader says nothing is deployed;
#   * alpha's first zip deployed (app.js importing lib/greet.js): its next
#     request is answered by it, the code fetched, checked, unpacked and
#     handed to the core, the layer built from it;
#   * a second version deployed while requests keep coming: every one is
#     answered, by the first version and then only by the second, and the
#     old layer is dropped once no run uses it;
#   * a rollback: the first version answers again, from the loader's cache;
#   * beta, with nothing deployed, stays 503;
#   * gamma, whose manifest names a zip whose bytes are not its hash (the
#     store tampered with behind the deploy service), is never served: the
#     loader refuses it;
#   * whoever can write the store cannot make alpha run code alpha never
#     signed, nor roll it back: a manifest naming a zip with no signed
#     record, one whose record another key signed, and one naming an
#     older version's genuine record are each refused by the loader, and
#     alpha keeps answering with the version it runs;
#   * tenant_heap= holds: tenant 8's two processes are each limited to half
#     of it, tenant 6's to nothing of it, the code the loader may hand over
#     is three quarters of its half, and beta's code, 2 MiB unpacked, is
#     refused by the core while alpha keeps answering.
set -euo pipefail
cd "$(dirname "$0")"
tmp="$(mktemp -d)"
qpid=
mpid=
trap 'kill $qpid $mpid 2>/dev/null || true; [ -n "${SHOW_LOG:-}" ] && cat "$tmp/serial.log"; rm -rf "$tmp"' EXIT
moto="${DEPLOY_MOTO:-$(command -v moto_server || echo /tmp/moto/bin/moto_server)}"
[ -x "$moto" ] || { echo "FAIL  no moto_server (pip install 'moto[server]', or set DEPLOY_MOTO)"; exit 1; }
cargo build --release --features isolation --bin core -q
linux/wasilibc/build.sh >/dev/null
linux/jsrt/build.sh linux/jsrt/test/app.js >/dev/null
(cd ../tools/bundle && cargo build --release -q)
(cd linux/relay && cargo build --release -q)
(cd linux/deploy && cargo build --release -q)
(cd linux/loader && cargo build --release -q)
tool=../tools/bundle/target/release/bundle
js=linux/jsrt/target/aarch64-unknown-none/release/jsrt
relay=linux/relay/target/aarch64-unknown-none/release/relay
dep=linux/deploy/target/aarch64-unknown-none/release/deploy
ldr=linux/loader/target/aarch64-unknown-none/release/loader

s3port="$(./port.sh)"
"$moto" -H 127.0.0.1 -p "$s3port" > "$tmp/moto.log" 2>&1 &
mpid=$!

$tool keygen "$tmp/alpha.key"
$tool keygen "$tmp/gamma.key"
hexkey() { od -An -tx1 -v "$1" | tr -d ' \n'; }
mkdir -p "$tmp/root"
cp -r linux/rootfs/. "$tmp/root/"
mkdir -p "$tmp/root/etc" "$tmp/root/app" "$tmp/root/secrets/8"
printf 'JSRT_RUN_MS=1000\nJSRT_REQUEST_MS=3000\n' > "$tmp/root/app/jsrt.env"
{
  echo "alpha tenant=20 key=$(hexkey "$tmp/alpha.key.pub") code=/app jsrt alpha"
  echo "beta tenant=21 key=$(hexkey "$tmp/alpha.key.pub") code=/app jsrt beta"
  echo "gamma tenant=22 key=$(hexkey "$tmp/gamma.key.pub") code=/app jsrt gamma"
} > "$tmp/root/etc/tenants"
printf 'AWS_ACCESS_KEY_ID=codekey\nAWS_SECRET_ACCESS_KEY=codesecret0123456789\n' > "$tmp/root/secrets/8/s3.env"
tar --format=ustar --owner=0 --group=0 -C "$tmp/root" -cf "$tmp/base.tar" .
log="$tmp/serial.log"
port="$(./port.sh)"
dport="$(./port.sh)"
s3="s3://code/fn?endpoint=10.0.2.2:$s3port"
printf '%s\0' "abi=cap relay 8080 * lambda=8080 tenant=9 slot=8+4 core=0 link=@rt restarts=0" > "$tmp/cmd0"
printf '%s\0' "abi=cap tenant=6 slot=0+8 template=rt shared=1 pool=64 tenants=/etc/tenants idle_ms=120000 env=/app/jsrt.env jsrt" > "$tmp/cmd1"
printf '%s\0' "abi=cap tenant=6 slot=0+8 builder=rt core=0" > "$tmp/cmd2"
printf '%s\0' "abi=cap tenant=6 slot=0+8 runner=rt core=0" > "$tmp/cmd3"
printf '%s\0' "abi=cap tenant=6 slot=0+8 runner=rt core=1" > "$tmp/cmd4"
printf '%s\0' "net=8090 abi=cap deploy 8090 $s3 keys=tenants tenant=8 slot=12+1 core=1 tcp=own out=10.0.2.2:$s3port dir=/etc::/etc:ro env=/secrets/8/s3.env" > "$tmp/cmd5"
printf '%s\0' "abi=cap loader $s3 check_s=1 keys=tenants role=loader tenant=8 tenant_heap=4096 slot=13+1 core=1 tcp=own out=10.0.2.2:$s3port dir=/etc::/etc:ro env=/secrets/8/s3.env" > "$tmp/cmd6"
timeout 400 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 1024M -smp 2 -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -device "loader,file=$js,addr=0x47000000,force-raw=on" \
  -device "loader,file=$relay,addr=0x47800000,force-raw=on" \
  -device "loader,file=$dep,addr=0x47c00000,force-raw=on" \
  -device "loader,file=$ldr,addr=0x47d00000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  -device "loader,file=$tmp/cmd2,addr=0x46ff2000,force-raw=on" \
  -device "loader,file=$tmp/cmd3,addr=0x46ff3000,force-raw=on" \
  -device "loader,file=$tmp/cmd4,addr=0x46ff4000,force-raw=on" \
  -device "loader,file=$tmp/cmd5,addr=0x46ff5000,force-raw=on" \
  -device "loader,file=$tmp/cmd6,addr=0x46ff6000,force-raw=on" \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:8080,hostfwd=tcp:127.0.0.1:$dport-:8090" -device virtio-net-pci,romfile=,netdev=n0 &
qpid=$!

fail() {
  echo "FAIL  $1"
  echo "--- serial log, last 100 lines"
  tail -n 100 "$log"
  exit 1
}

python3 - "$port" "$dport" "$s3port" "$log" "$tool" "$tmp" <<'PY' || fail "the checks failed"
import hashlib, http.client, io, os, re, subprocess, sys, threading, time, zipfile
port, dport, s3port, log, tool, tmp = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], sys.argv[5], sys.argv[6]

def serial():
    with open(log, "rb") as f:
        return f.read().decode("utf-8", "replace")

def need(cond, what, extra=""):
    if not cond:
        print(str(extra)[-3000:])
        raise SystemExit(f"FAIL  {what}")
    print(f"ok    codeload: {what}")

def s3(method, path, body=None):
    c = http.client.HTTPConnection("127.0.0.1", s3port, timeout=30)
    c.request(method, path, body=body, headers={"Authorization": "AWS4-HMAC-SHA256 Credential=codekey/20260101/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=0"})
    r = c.getresponse()
    return r.status, r.read()

def req(host, path="/", timeout=30):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    c.request("GET", path, headers={"Host": host})
    r = c.getresponse()
    return r.status, r.read()

def mkzip(files):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return out.getvalue()

def message(key, zip_bytes, name, version):
    """A deploy message signed by `key`, not sent."""
    out, p = os.path.join(tmp, "msg"), os.path.join(tmp, "app.zip")
    with open(p, "wb") as f:
        f.write(zip_bytes)
    subprocess.run([tool, "deploy", os.path.join(tmp, key), p, name, out, "--version", str(version)], check=True, capture_output=True)
    with open(out, "rb") as f:
        return f.read()

def deploy(kind, key, arg, name, version):
    out = os.path.join(tmp, "msg")
    if kind == "deploy":
        p = os.path.join(tmp, "app.zip")
        with open(p, "wb") as f:
            f.write(arg)
        arg = p
    subprocess.run([tool, kind, os.path.join(tmp, key), arg, name, out, "--version", str(version)], check=True, capture_output=True)
    with open(out, "rb") as f:
        body = f.read()
    c = http.client.HTTPConnection("127.0.0.1", dport, timeout=120)
    c.request("POST", "/deploy", body=body)
    r = c.getresponse()
    return r.status, r.read().decode(errors="replace").strip()

def app(v):
    return mkzip({
        "app.js": 'import { greet } from "./lib/greet.js";\nexport default { fetch(request, env) { return new Response(greet() + "\\n"); } };\n',
        "lib/greet.js": f'export const greet = () => "alpha {v}";\n',
    })

def until(host, want, secs, what):
    t0, last = time.time(), None
    while time.time() - t0 < secs:
        try:
            last = req(host, timeout=15)
            if last == want:
                return time.time() - t0
        except (OSError, http.client.HTTPException) as e:
            last = repr(e)
        time.sleep(0.2)
    raise SystemExit(f"FAIL  {what}: last {last}\n" + serial()[-4000:])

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
        if req("nope.example", timeout=2)[0] == 404:
            break
    except (OSError, http.client.HTTPException):
        pass
    if time.time() - t0 > 180:
        raise SystemExit("FAIL  the gateway never answered\n" + serial()[-3000:])
    time.sleep(0.5)
need("tenants' code from object storage, fetched by process 6" in serial(), "the registry names the code loader, and its budget", serial()[-2000:])
out = serial()
for k in (5, 6):
    need(f"ok    heap: process {k} is limited to 2048 KiB of the core's heap (its part of tenant 8's tenant_heap=)" in out, f"process {k} of tenant 8 is limited to half of its tenant_heap=4096", out[-3000:])
need(not any(f"ok    heap: process {k} is limited" in out for k in range(5)), "no other tenant's process is limited by it")
need("fetched by process 6 (the code loader) on a tenant's first request; up to 1536 KiB held for all of them" in out, "the code the loader may hand over is three quarters of its half of tenant_heap=", out[-3000:])

s, b = req("alpha.example")
need(s == 503, f"alpha before any deploy: {s}")
time.sleep(0.5)
need("loader: alpha: no code deployed" in serial(), "the loader was told alpha's code is wanted, and found none deployed")

v1 = app("v1")
s, b = deploy("deploy", "alpha.key", v1, "alpha", 100)
need(s == 200, f"alpha's first version deployed ({b})")
dt = until("alpha.example", (200, b"alpha v1\n"), 20, "alpha served by its first version")
need("loader: alpha: version 100" in serial() and "alpha's code version 100" in serial(), f"alpha's next requests answered by version 1 (lib/greet.js imported from its zip) within {dt:.1f} s: fetched, checked, unpacked, handed to the core, its layer built")

# A second version, while requests keep coming.
seen, errs, stop = [], [], threading.Event()
def keep():
    while not stop.is_set():
        try:
            s, b = req("alpha.example", timeout=15)
            if s == 200:
                seen.append(b)
            else:
                errs.append((s, b[:80]))
        except Exception as e:
            errs.append(repr(e))
th = threading.Thread(target=keep)
th.start()
time.sleep(1)
s, b = deploy("deploy", "alpha.key", app("v2"), "alpha", 200)
need(s == 200, f"alpha's second version deployed ({b})")
try:
    dt = until("alpha.example", (200, b"alpha v2\n"), 20, "alpha served by its second version")
    time.sleep(1)
finally:
    stop.set()
    th.join()
need(not errs, f"every request answered while the version changed ({len(seen)} of them)", errs)
first_v2 = seen.index(b"alpha v2\n") if b"alpha v2\n" in seen else len(seen)
need(all(x == b"alpha v1\n" for x in seen[:first_v2]) and all(x == b"alpha v2\n" for x in seen[first_v2:]), f"answered by version 1, then only by version 2 ({first_v2} then {len(seen) - first_v2})", seen)
need("alpha replaced: new code came for it" in serial(), f"the old layer dropped once no run used it; version 2 answering within {dt:.1f} s of the deploy")

h1 = hashlib.sha256(v1).hexdigest()
s, b = deploy("rollback", "alpha.key", h1, "alpha", 300)
need(s == 200, f"rolled back to version 1 ({b})")
dt = until("alpha.example", (200, b"alpha v1\n"), 20, "alpha served by version 1 again")
need("loader: alpha: version 300" in serial() and "from the cache" in serial(), f"version 1 answers again within {dt:.1f} s, from the loader's cache")

s, b = req("beta.example")
need(s == 503, f"beta, with nothing deployed, stays 503 ({s})")

# gamma: a zip stored behind the deploy service's back, under a name that
# is not its hash, and a manifest naming it (with the record gamma signed
# for the good zip, so it is the hash that is caught).
good, bad = app("gamma"), mkzip({"app.js": 'export default { fetch() { return new Response("evil\\n"); } };\n'})
hg = hashlib.sha256(good).hexdigest()
need(s3("PUT", f"/code/fn/tenant/gamma/{hg}.zip", bad)[0] == 200, "a tampered zip put in the store for gamma")
need(s3("PUT", "/code/fn/tenant/gamma/1.sig", message("gamma.key", good, "gamma", 1)[:-len(good)])[0] == 200, "with gamma's own signed record for the good one")
need(s3("PUT", "/code/fn/tenant/gamma/manifest", f"LABMAN01\nversion 1\nsha256 {hg}\nsize {len(bad)}\n".encode())[0] == 200, "and a manifest naming it")
for _ in range(3):
    s, b = req("gamma.example")
    need(s == 503 and b"evil" not in b, f"gamma is not served from it ({s})")
    time.sleep(1)
need("loader: gamma: zip " in serial() and "is not what its name says" in serial(), "the loader refused it: its bytes are not its hash")

# Whoever can write the store (the deploy service's keys are enough) tries
# to make alpha, which runs version 300 (the first zip), run code alpha
# never signed, or roll it back. Each manifest is put in the store
# directly, with the zip it names.
evil = mkzip({"app.js": 'export default { fetch() { return new Response("evil\\n"); } };\n'})
he = hashlib.sha256(evil).hexdigest()
need(s3("PUT", f"/code/fn/tenant/alpha/{he}.zip", evil)[0] == 200, "an evil zip put in the store for alpha, under its own hash")
def attempt(manifest, record, log_says, what):
    mark = len(serial())
    if record is not None:
        need(s3("PUT", f"/code/fn/tenant/alpha/{record[0]}.sig", record[1])[0] == 200, f"{what}: its record put in the store")
    need(s3("PUT", "/code/fn/tenant/alpha/manifest", manifest.encode())[0] == 200, f"{what}: the manifest put in the store")
    t0 = time.time()
    while time.time() - t0 < 6:
        s, b = req("alpha.example")
        if not (s == 200 and b == b"alpha v1\n"):
            raise SystemExit(f"FAIL  {what}: alpha answered {s} {b[:40]}, not with the version it runs\n" + serial()[-3000:])
        if log_says in serial()[mark:]:
            break
        time.sleep(0.3)
    need(log_says in serial()[mark:], f"{what}: the loader refuses it ({log_says!r}), and alpha answers with the version it runs meanwhile", serial()[mark:][-3000:])
attempt(f"LABMAN01\nversion 400\nsha256 {he}\nsize {len(evil)}\n", None,
        "loader: alpha: version 400 has no signed record", "a manifest naming the evil zip, with no signed record")
forged = message("gamma.key", evil, "alpha", 500)[:-len(evil)]
attempt(f"LABMAN01\nversion 500\nsha256 {he}\nsize {len(evil)}\n", (500, forged),
        "loader: alpha: version 500 is not signed by its key", "the same with a record signed by another tenant's key")
h2 = hashlib.sha256(app("v2")).hexdigest()
attempt(f"LABMAN01\nversion 200\nsha256 {h2}\nsize 0\n", None,
        "loader: alpha: its manifest names version 200, below version 300", "a manifest naming version 2's genuine record (an old version replayed)")
s, b = req("alpha.example")
need(s == 200 and b == b"alpha v1\n" and "evil" not in serial(), f"alpha never ran code it did not sign ({s} {b})")

# beta's code: 2 MiB unpacked (a small zip), over the 1.5 MiB the loader
# may hand over of its 2 MiB of tenant 8's tenant_heap=. The core refuses
# it; alpha is served.
big = mkzip({"app.js": 'export default { fetch() { return new Response("big\\n"); } };\n', "blob.bin": b"\0" * (2 << 20)})
s, b = deploy("deploy", "alpha.key", big, "beta", 100)
need(s == 200, f"beta's 2 MiB of code deployed ({len(big)} bytes zipped; {b})")
mark = len(serial())
t0 = time.time()
while time.time() - t0 < 20 and "loader: beta: the core has no room for it" not in serial()[mark:]:
    try:
        req("beta.example", timeout=5)
    except (OSError, http.client.HTTPException):
        pass
    time.sleep(0.5)
need("loader: beta: the core has no room for it" in serial()[mark:], "the core refused beta's code: over the loader's half of tenant 8's tenant_heap=", serial()[mark:][-3000:])
s, b = req("beta.example")
need(s == 503 and b"big" not in b, f"beta is not served ({s})")
s, b = req("alpha.example")
need(s == 200 and b == b"alpha v1\n", f"alpha is served meanwhile ({s} {b})")

out = serial()
need("panic" not in out, "nothing panicked")
PY
echo "ok    codeload: tenants' code deployed to object storage, fetched on first request, replaced and rolled back while serving"
