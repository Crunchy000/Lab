#!/usr/bin/env bash
# Object storage for functions (obj_open, CAPABI.md "Object storage"):
# registry tenants reading and writing their own tenant's space in
# external S3-compatible object storage (moto, on the host), each call
# through the node's objects task (linux/objects, role=objects), at most
# their tenant's obj= a request. Two boots: JS tenants (jsrt, env.OBJECTS,
# test/objects.js), then Python ones (CPython, lab_objects,
# test/objects.py), each under its own key prefix (js/, py/).
#
#   alpha  tenant=20 obj=8     alpha2 tenant=20 obj=8 (the same tenant)
#   beta   tenant=21 obj=8     gamma  tenant=22 (no obj=: none)
#   the objects task: tenant 7, s3://lab/fn, max_mib=2, its keys in
#   /secrets/7/objects.env
#
# Checks, in each: a put, get and head (body, ETag, size, content type);
# the object stored at fn/20/KEY in the bucket, and nowhere else; alpha2,
# the same tenant, sees it, and beta, another tenant, does not, nor in a
# listing, and its own object of the same key is apart; conditional puts
# (If-None-Match: *, If-Match) refused or stored as they should be; a
# listing with a delimiter, and one paged through with a cursor; a delete;
# 1.5 MiB written and read back, 3 MiB refused (413); keys that would leave
# the tenant's prefix (.., empty parts) refused (400), with nothing written
# outside fn/20/ and fn/21/; alpha's ninth call in a request refused (obj=8)
# and eight again in the next; gamma refused. The objects task logs each
# call with its tenant and method, never its key.
set -euo pipefail
cd "$(dirname "$0")"
moto="${OBJECTS_MOTO:-${DEPLOY_MOTO:-$(command -v moto_server || echo /tmp/moto/bin/moto_server)}}"
[ -x "$moto" ] || { echo "FAIL  no moto_server (pip install 'moto[server]', or set OBJECTS_MOTO)"; exit 1; }
cargo build --release --features isolation -q
linux/jsrt/build.sh linux/jsrt/test/app.js
py=linux/python/out-cap
if [[ " ${OBJECTS_LANGS:-js py} " == *" py "* ]]; then
  [[ -x $py/python && -f $py/rootfs/usr/lib/python314.zip ]] || linux/python/cap/build.sh >/dev/null
fi
(cd linux/relay && cargo build --release -q)
(cd linux/objects && cargo build --release -q)
js=linux/jsrt/target/aarch64-unknown-none/release/jsrt
relay=linux/relay/target/aarch64-unknown-none/release/relay
objects=linux/objects/target/aarch64-unknown-none/release/objects
tmp="$(mktemp -d)"
qpid=
mpid=
log=
trap 'kill $qpid $mpid 2>/dev/null || true; [ -n "${SHOW_LOG:-}" ] && [ -n "$log" ] && cat "$log"; rm -rf "$tmp"' EXIT

s3port="$(./port.sh)"
"$moto" -H 127.0.0.1 -p "$s3port" > "$tmp/moto.log" 2>&1 &
mpid=$!
for _ in $(seq 100); do
  python3 -c "import socket,sys; socket.create_connection(('127.0.0.1', $s3port), 0.5)" 2>/dev/null && break
  sleep 0.2
done
# The bucket (moto takes any signature).
python3 - "$s3port" <<'PY'
import http.client, sys
c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=30)
c.request("PUT", "/lab", headers={"Authorization": "AWS4-HMAC-SHA256 Credential=objkey/20260101/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=0"})
r = c.getresponse()
assert r.status == 200, (r.status, r.read())
PY

fail() {
  echo "FAIL  $1"
  echo "--- serial log, last 80 lines"
  tail -n 80 "$log"
  exit 1
}

# One boot: the gateway, LANG's runtime from the registry (a builder, two
# runners) and the objects task; then the checks.
boot() {
  local lang=$1 root="$tmp/$1" rt ttail rtcmd
  log="$tmp/$lang.log"
  mkdir -p "$root/etc" "$root/srv/app" "$root/secrets/7"
  cp -r linux/rootfs/. "$root/"
  if [[ $lang == js ]]; then
    rt=$js
    cp linux/jsrt/test/objects.js "$root/srv/app/app.js"
    rtcmd="abi=cap tenant=6 slot=0+8 template=rt shared=1 pool=64 tenants=/etc/tenants jsrt"
  else
    rt=$py/python
    cp -r "$py/rootfs/." "$root/"
    cp linux/python/cap/lib/*.py "$root/usr/lib/lab/"
    cp linux/python/cap/test/objects.py "$root/srv/app/app.py"
    printf 'PYTHONHOME=/usr\nPYTHONDONTWRITEBYTECODE=1\n' > "$root/etc/python.env"
    rtcmd="abi=cap slot=0+8 env=/etc/python.env dir=/usr::/usr:ro mem=128 tenant=6 template=rt shared=1 pool=64 tenants=/etc/tenants python /usr/lib/lab/serve.py"
  fi
  ttail=$([[ $lang == js ]] && echo "jsrt" || echo "python /app/app.py")
  {
    echo "# NAME tenant=T [obj=N] ... ARGS..."
    echo "alpha tenant=20 obj=8 dir=/srv/app::/app:ro $ttail"
    echo "alpha2 tenant=20 obj=8 dir=/srv/app::/app:ro $ttail"
    echo "beta tenant=21 obj=8 dir=/srv/app::/app:ro $ttail"
    echo "gamma tenant=22 dir=/srv/app::/app:ro $ttail"
  } > "$root/etc/tenants"
  printf 'AWS_ACCESS_KEY_ID=objkey\nAWS_SECRET_ACCESS_KEY=objsecret0123456789\n' > "$root/secrets/7/objects.env"
  tar --format=ustar --owner=0 --group=0 -C "$root" -cf "$tmp/$lang.tar" .
  port="$(./port.sh)"
  printf '%s\0' "abi=cap relay 8080 * lambda=8080 tenant=9 slot=8+4 core=0 link=@rt restarts=0" > "$tmp/cmd0"
  printf '%s\0' "abi=cap relay 8080 * lambda=8080 tenant=9 slot=8+4 core=1 link=@rt restarts=0" > "$tmp/cmd1"
  printf '%s\0' "$rtcmd" > "$tmp/cmd2"
  printf '%s\0' "abi=cap tenant=6 slot=0+8 builder=rt core=0" > "$tmp/cmd3"
  printf '%s\0' "abi=cap tenant=6 slot=0+8 runner=rt core=0" > "$tmp/cmd4"
  printf '%s\0' "abi=cap tenant=6 slot=0+8 runner=rt core=1" > "$tmp/cmd5"
  # The objects task: its own TCP, to the store's one address (out=, which
  # the core checks), and the store's keys in its own tenant's secrets.
  printf '%s\0' "abi=cap objects s3://lab/fn?endpoint=10.0.2.2:$s3port max_mib=2 role=objects tenant=7 slot=12+4 core=1 tcp=own listen=objects out=10.0.2.2:$s3port env=/secrets/7/objects.env" > "$tmp/cmd6"
  local loaders=()
  for k in 0 1 2 3 4 5 6; do
    loaders+=(-device "loader,file=$tmp/cmd$k,addr=$(printf '0x%x' $((0x46ff0000 + k * 0x1000))),force-raw=on")
  done
  timeout 400 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 1024M -smp 2 -display none \
    -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
    -device "loader,file=$rt,addr=0x47000000,force-raw=on" \
    -device "loader,file=$relay,addr=0x47800000,force-raw=on" \
    -device "loader,file=$objects,addr=0x47c00000,force-raw=on" \
    -device "loader,file=$tmp/$lang.tar,addr=0x46000000,force-raw=on" \
    "${loaders[@]}" \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:8080" -device virtio-net-pci,romfile=,netdev=n0 &
  qpid=$!
  python3 - "$lang" "$port" "$log" "$s3port" < "$tmp/check.py" || fail "the $lang object storage checks failed"
  kill $qpid 2>/dev/null || true
  wait $qpid 2>/dev/null || true
  qpid=
  grep -aq -- "ok    objects: process 6 takes the object calls of tenants with obj=" "$log" || fail "the objects task was not set up"
  grep -aq "abi=cap: a system call outside" "$log" && fail "a sandboxed task made a call outside the capability ABI"
  grep -aq "^FAIL" "$log" && fail "the core reported a failure"
  return 0
}

cat > "$tmp/check.py" <<'PY'
import http.client, json, re, sys, time, urllib.parse
lang, port, log, s3port = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
L = {"js": "JS", "py": "Python"}[lang]
P = f"{lang}/"

def call(tenant, route, timeout=120, **q):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    c.request("GET", f"{route}?{urllib.parse.urlencode(q)}", headers={"Host": f"{tenant}.example"})
    r = c.getresponse()
    b = r.read()
    assert r.status == 200, (tenant, route, q, r.status, b)
    return json.loads(b)

def serial():
    with open(log, "rb") as f:
        return f.read().decode("utf-8", "replace")

def need(cond, what, extra=""):
    if not cond:
        print(str(extra)[-3000:])
        raise SystemExit(f"FAIL  {what}")
    print(f"ok    objects ({L}): {what}")

def store(method, path):
    # moto takes any signature; the objects task's own are checked by the
    # store when it is S3 or our objstore.
    c = http.client.HTTPConnection("127.0.0.1", s3port, timeout=30)
    c.request(method, path, headers={"Authorization": "AWS4-HMAC-SHA256 Credential=objkey/20260101/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=0"})
    r = c.getresponse()
    return r.status, r.read()

def stored():
    s, b = store("GET", "/lab?list-type=2")
    assert s == 200, (s, b)
    return sorted(re.findall(r"<Key>([^<]+)</Key>", b.decode()))

t0 = time.time()
while True:
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        c.request("GET", "/", headers={"Host": "nope.example"})
        c.getresponse().read()
        break
    except (OSError, http.client.HTTPException):
        if time.time() - t0 > 180:
            raise SystemExit("the gateway never answered")
        time.sleep(0.5)

# A put, a get and a head.
k = P + "hello.txt"
r = call("alpha", "/put", k=k, v="hello from alpha", ct="text/plain")
need(r["ok"] and r["stored"] and r["size"] == 16 and r["etag"], "a put: stored, its ETag and size", r)
etag = r["etag"]
g = call("alpha", "/get", k=k)
need(g["found"] and g["body"] == "hello from alpha" and g["etag"] == etag and g["size"] == 16 and g["type"] == "text/plain", "a get: its body, ETag, size and content type", g)
h = call("alpha", "/head", k=k)
need(h["found"] and h["etag"] == etag and h["size"] == 16 and "body" not in h, "a head: the same fields, no body", h)
need(call("alpha", "/get", k=P + "nope")["found"] is False and call("alpha", "/head", k=P + "nope")["found"] is False, "a key that is not there: none")
s, b = store("GET", f"/lab/fn/20/{k}")
need(s == 200 and b == b"hello from alpha", "stored in the bucket beneath the tenant's own prefix, fn/20/", (s, b))

# The same tenant shares it; another tenant does not see it.
need(call("alpha2", "/get", k=k).get("body") == "hello from alpha", "alpha2, another function of tenant 20, reads it")
need(call("beta", "/get", k=k)["found"] is False, "beta, tenant 21, does not")
r = call("beta", "/put", k=k, v="beta's own")
need(r["stored"] and call("beta", "/get", k=k)["body"] == "beta's own" and call("alpha", "/get", k=k)["body"] == "hello from alpha",
     "beta's object of the same key is its own, apart from alpha's")

# Conditional puts.
r = call("alpha", "/put", k=k, v="again", absent=1)
need(r["ok"] and r["stored"] is False, "If-None-Match: * on an object that is there: not stored", r)
r = call("alpha", "/put", k=k, v="changed", match="0123456789abcdef0123456789abcdef")
need(r["ok"] and r["stored"] is False, "If-Match with another ETag: not stored", r)
r = call("alpha", "/put", k=k, v="changed", match=etag)
need(r["stored"] and r["etag"] != etag and call("alpha", "/get", k=k)["body"] == "changed", "If-Match with its ETag: stored, with a new ETag", r)
r = call("alpha", "/put", k=P + "fresh", v="1", absent=1)
need(r["stored"], "If-None-Match: * on a new key: stored", r)

# Listings.
for name in ["dir/a", "dir/b", "dir/sub/c", "dir/sub/d", "dirt"]:
    assert call("alpha", "/put", k=P + name, v=name)["stored"]
r = call("alpha", "/list", prefix=P + "dir/", delim="/")
need(r["keys"] == [P + "dir/a", P + "dir/b"] and r["prefixes"] == [P + "dir/sub/"] and not r["truncated"], "a listing with a delimiter: its keys and its prefixes", r)
r = call("alpha", "/list", prefix=P + "dir", delim="/")
need(r["keys"] == [P + "dirt"] and r["prefixes"] == [P + "dir/"], "and one that rolls up a whole directory", r)
r = call("alpha", "/all", prefix=P, limit=2)
want = sorted(P + x for x in ["dir/a", "dir/b", "dir/sub/c", "dir/sub/d", "dirt", "fresh", "hello.txt"])
need(r["keys"] == want and r["pages"] == 4, f"a listing paged through two at a time with its cursor ({r['pages']} pages)", r)
r = call("beta", "/list", prefix=P)
need(r["keys"] == [k], "beta's listing holds only its own", r)

# A delete.
need(call("alpha", "/del", k=P + "dirt")["ok"] and call("alpha", "/get", k=P + "dirt")["found"] is False, "a delete")
need(call("alpha", "/del", k=P + "never-was")["ok"], "a delete of a key that is not there: no error")

# Size.
r = call("alpha", "/putbig", k=P + "big", n=1536 * 1024)
g = call("alpha", "/get", k=P + "big", sum=1)
need(r.get("stored") and g.get("len") == 1536 * 1024 and g.get("pattern"), "1.5 MiB written and read back", [r, g])
r = call("alpha", "/putbig", k=P + "huge", n=3 << 20)
need(not r["ok"] and r["status"] == 413, "3 MiB refused (the objects task's max_mib=2): 413", r)

# Keys that would leave the tenant's prefix.
before = stored()
for bad in ["../21/" + k, P + "a/../../21/x", P + "a//b", "/" + k, P + "./x", ".."]:
    r = call("alpha", "/put", k=bad, v="escape")
    need(not r["ok"] and r["status"] == 400, f"the key {bad!r} refused: 400", r)
after = stored()
need(after == before, "nothing written for them")
need(all(x.startswith(("fn/20/", "fn/21/")) for x in after), "every object in the store beneath fn/20/ or fn/21/", after)

# The count: eight calls a request for alpha, eight again in the next.
for _ in range(2):
    r = call("alpha", "/many", n=10, k=k)
    need(r["ok"] == 8 and r["failed"] == 2 and "obj=" in (r["error"] or ""), "alpha (obj=8) refused its ninth call in a request, eight again in the next", r)
r = call("gamma", "/get", k=k)
need(not r["ok"] and "obj=" in r["error"], "gamma (no obj=) refused", r)

out = serial()
need(re.search(r"objects: tenant 20 alpha: PUT -> 200, \d+ bytes", out) and re.search(r"objects: tenant 21 beta: GET -> 200", out), "the objects task logs each call by tenant and method", out[-2000:])
logged = "".join(re.findall(r"objects: tenant .*", out))
need("hello.txt" not in logged and "dir/" not in logged, "and never a key")
need("objects: tenant 22" not in out, "gamma never reached it")
PY

# OBJECTS_LANGS="js" for one boot only.
for lang in ${OBJECTS_LANGS:-js py}; do
  boot "$lang"
done
echo "ok    objects: JS and Python tenants' own object storage through the objects task, each tenant beneath its own prefix, counted against obj= by the core"
