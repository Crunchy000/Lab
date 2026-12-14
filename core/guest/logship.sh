#!/usr/bin/env bash
# Shipping registry tenants' logs to object storage (linux/logship, TSHIP):
# the operator's log shipper reads each registry tenant's log from the
# core and stores it in pieces in our own S3-compatible object store
# (linux/objstore, run on the host for this test, signed requests on).
#
#   process 0  the gateway (relay, link=@rt)
#   process 1  the shared runtime (dispatch, tenant 6): alpha (tenant 40)
#              and beta (tenant 41)
#   process 2  a builder, processes 3 and 4 runners (tenant 6)
#   process 5  the log shipper (role=logship, tenant 8), pieces of 1 KiB
#              or after 2 s, its keys in /secrets/8/logship.env
#
# From the host: alpha writes 40 lines and beta 3. Then the store holds
# alpha's log in pieces named by boot and byte range, in a row from byte 0,
# each at most 1 KiB and cut after a whole line, together every line alpha
# wrote, in order, stamped with time and run, and nothing of beta's; and
# beta's log, flushed after 2 s, with nothing of alpha's.
set -euo pipefail
cd "$(dirname "$0")"
tmp="$(mktemp -d)"
qpid=
spid=
trap 'kill $qpid $spid 2>/dev/null || true; [ -n "${SHOW_LOG:-}" ] && cat "$tmp/serial.log"; rm -rf "$tmp"' EXIT
cargo build --release --features isolation --bin core -q
linux/wasilibc/build.sh >/dev/null
(cd linux/dispatch && cargo build --release -q)
(cd linux/relay && cargo build --release -q)
(cd linux/logship && cargo build --release -q)
(cd linux/objstore && cargo build --release -q --target x86_64-unknown-linux-gnu)
disp=linux/dispatch/target/aarch64-unknown-none/release/dispatch
relay=linux/relay/target/aarch64-unknown-none/release/relay
ship=linux/logship/target/aarch64-unknown-none/release/logship
objstore=linux/objstore/target/x86_64-unknown-linux-gnu/release/objstore

s3port="$(./port.sh)"
"$objstore" file="$tmp/store.img" size=$((256 << 20)) extent=8 port="$s3port" key=objkey secret=objsecret0123456789 > "$tmp/objstore.log" 2>&1 &
spid=$!
for _ in $(seq 100); do grep -q listening "$tmp/objstore.log" 2>/dev/null && break; sleep 0.1; done

mkdir -p "$tmp/extra/etc" "$tmp/extra/secrets/8"
{
  echo "alpha tenant=40 dispatch alpha"
  echo "beta tenant=41 dispatch beta"
} > "$tmp/extra/etc/tenants"
printf 'AWS_ACCESS_KEY_ID=objkey\nAWS_SECRET_ACCESS_KEY=objsecret0123456789\n' > "$tmp/extra/secrets/8/logship.env"
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
tar --format=ustar --owner=0 --group=0 -C "$tmp/extra" -rf "$tmp/base.tar" etc/tenants secrets
log="$tmp/serial.log"
port="$(./port.sh)"
printf '%s\0' "abi=cap relay 8080 * lambda=8080 tenant=9 image=2 core=0 link=@rt restarts=0" > "$tmp/cmd0"
printf '%s\0' "abi=cap tenant=6 image=0 template=rt shared=1 pool=32 tenants=/etc/tenants dispatch" > "$tmp/cmd1"
printf '%s\0' "abi=cap tenant=6 image=0 builder=rt core=0" > "$tmp/cmd2"
printf '%s\0' "abi=cap tenant=6 image=0 runner=rt core=0" > "$tmp/cmd3"
printf '%s\0' "abi=cap tenant=6 image=0 runner=rt core=1" > "$tmp/cmd4"
printf '%s\0' "abi=cap logship s3://logs/m1?endpoint=10.0.2.2:$s3port piece_kib=1 flush_s=2 poll_ms=200 role=logship tenant=8 image=1 core=1 tcp=own out=10.0.2.2:$s3port env=/secrets/8/logship.env" > "$tmp/cmd5"
timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 1024M -smp 2 -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -device "loader,file=$disp,addr=0x47000000,force-raw=on" \
  -device "loader,file=$ship,addr=0x47400000,force-raw=on" \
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

python3 - "$port" "$s3port" "$log" <<'PY' || fail "the checks failed"
import datetime, hashlib, hmac, http.client, re, sys, time, urllib.parse
port, s3port, log = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
KEY, SECRET = "objkey", "objsecret0123456789"

def serial():
    with open(log, "rb") as f:
        return f.read().decode("utf-8", "replace")

def need(cond, what, extra=""):
    if not cond:
        print(extra[-3000:])
        raise SystemExit(f"FAIL  {what}")
    print(f"ok    logship: {what}")

def s3(method, path, query=None, body=b""):
    """One request to the store, signed (AWS Signature Version 4)."""
    query = sorted((query or {}).items())
    qs = "&".join(f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}" for k, v in query)
    now = datetime.datetime.now(datetime.timezone.utc)
    amz, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    ph = hashlib.sha256(body).hexdigest()
    host = f"127.0.0.1:{s3port}"
    canon = f"{method}\n{urllib.parse.quote(path, safe='/-_.~')}\n{qs}\nhost:{host}\nx-amz-content-sha256:{ph}\nx-amz-date:{amz}\n\nhost;x-amz-content-sha256;x-amz-date\n{ph}"
    scope = f"{day}/us-east-1/s3/aws4_request"
    sts = f"AWS4-HMAC-SHA256\n{amz}\n{scope}\n{hashlib.sha256(canon.encode()).hexdigest()}"
    k = ("AWS4" + SECRET).encode()
    for part in (day, "us-east-1", "s3", "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    c = http.client.HTTPConnection("127.0.0.1", s3port, timeout=30)
    c.request(method, path + (f"?{qs}" if qs else ""), body=body, headers={
        "x-amz-date": amz, "x-amz-content-sha256": ph,
        "Authorization": f"AWS4-HMAC-SHA256 Credential={KEY}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}"})
    r = c.getresponse()
    return r.status, r.read()

def listing(prefix):
    s, b = s3("GET", "/logs", {"list-type": "2", "prefix": prefix})
    assert s == 200, (s, b)
    return re.findall(r"<Key>([^<]+)</Key>", b.decode())

def req(host, path="/", timeout=60):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    c.request("GET", path, headers={"Host": host})
    r = c.getresponse()
    return r.status, r.read()

s, b = s3("PUT", "/logs")
need(s == 200, f"the bucket made in the store on the host ({s})", b.decode(errors="replace"))

t0 = time.time()
while True:
    try:
        req("nope.example", timeout=2)
        break
    except (OSError, http.client.HTTPException):
        if time.time() - t0 > 120:
            raise SystemExit("FAIL  the gateway never answered")
        time.sleep(0.5)
need("ok    logship: process 5 ships the registry tenants' logs; it may read no process's log and load nothing" in serial(), "the core named process 5 the log shipper")

for i in range(1, 41):
    s, b = req("alpha.example", f"/log/apple-{i}")
    assert s == 200 and b == b"logged\n", (i, s, b)
for i in range(1, 4):
    s, b = req("beta.example", f"/log/banana-{i}")
    assert s == 200, (i, s, b)
print("ok    logship: alpha wrote 40 lines, beta 3")

stamp = r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z (?:run \d+|build): "
def pieces(name):
    keys = listing(f"m1/{name}/")
    out = []
    for k in keys:
        m = re.fullmatch(rf"m1/{name}/(\d{{8}}T\d{{6}}Z)/(\d{{16}})-(\d{{16}})\.log", k)
        assert m, k
        s, b = s3("GET", f"/logs/{k}")
        assert s == 200, (k, s)
        out.append((m[1], int(m[2]), int(m[3]), b))
    return out

end = time.time() + 30
while time.time() < end:
    a = pieces("alpha")
    text = b"".join(p[3] for p in a).decode()
    if "alpha says apple-40\n" in text and any("banana-3" in p[3].decode() for p in pieces("beta")):
        break
    time.sleep(1)
a = pieces("alpha")
text = b"".join(p[3] for p in a).decode()
need(len(a) >= 3, f"alpha's log stored in {len(a)} pieces", "\n".join(f"{p[0]} {p[1]}-{p[2]}" for p in a))
need(len({p[0] for p in a}) == 1, f"all of this boot's ({a[0][0]})")
need(a[0][1] == 0 and all(x[2] == y[1] for x, y in zip(a, a[1:])) and all(p[2] - p[1] == len(p[3]) for p in a),
     "named by byte range, in a row from byte 0", "\n".join(f"{p[1]}-{p[2]} ({len(p[3])} bytes)" for p in a))
need(all(len(p[3]) <= 1024 and p[3].endswith(b"\n") for p in a), "each at most 1 KiB, cut after a whole line")
lines = text.splitlines()
need(all(re.match(stamp, l) for l in lines), "every line stamped with its time and run", text)
said = [int(m) for m in re.findall(r"alpha says apple-(\d+)$", text, re.M)]
need(said == list(range(1, 41)), "every line alpha wrote, in order", text)
need("banana" not in text and "beta" not in text, "nothing of beta's", text)
b = pieces("beta")
btext = b"".join(p[3] for p in b).decode()
need(all(f"beta says banana-{i}" in btext for i in (1, 2, 3)) and "apple" not in btext,
     f"beta's 3 lines, flushed after 2 s in {len(b)} piece(s), and nothing of alpha's", btext)
need("FAIL" not in serial(), "the core reported nothing wrong")
PY
kill $qpid 2>/dev/null || true
wait $qpid 2>/dev/null || true
grep -aq "^FAIL" "$log" && fail "the core reported a failure"
echo "ok    logship: each registry tenant's log stored in object storage, in pieces, apart from the others"
