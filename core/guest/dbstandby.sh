#!/usr/bin/env bash
# A warm standby in another zone (SQLSHARD.md, "A warm standby in another
# zone"), for databases on S3 Standard: nodes A and C in zone za, B in zone
# zb, each with zone= and standby=on, on one bucket (moto on the host).
#
#   alpha tenant=20 db        db tasks: lease_ms=3000, snap_every=5
#
# Checks: every node puts itself in the node directory (nodes/RUN). A takes
# alpha and asks a node in another zone to stand by: B, never C (A's zone).
# B holds alpha's standby lease (db/NAME/standby) and its warm-up claim,
# and follows A's records within a second or two of A's writes. A stops:
# B takes alpha with no request (the owner stopped renewing it), restored
# from what it followed, with nothing or almost nothing left to read; every
# row is there. B, now the owner in zone zb, gets C (za) to stand by. A
# standby on S3 Express One Zone is refused at start.
set -euo pipefail
cd "$(dirname "$0")"
moto="${DB_MOTO:-${OBJECTS_MOTO:-$(command -v moto_server || echo /tmp/moto/bin/moto_server)}}"
[ -x "$moto" ] || { echo "FAIL  no moto_server (pip install 'moto[server]', or set DB_MOTO)"; exit 1; }
cargo build --release --features isolation -q
linux/jsrt/build.sh linux/jsrt/test/app.js
(cd linux/relay && cargo build --release -q)
linux/db/build.sh >/dev/null
js=linux/jsrt/target/aarch64-unknown-none/release/jsrt
relay=linux/relay/target/aarch64-unknown-none/release/relay
dbt=linux/db/target/aarch64-unknown-none/release/db
tmp="$(mktemp -d)"
declare -A qpid gport hport
mpid=
trap 'kill ${qpid[@]:-} $mpid 2>/dev/null || true; [ -n "${SHOW_LOG:-}" ] && tail -n 60 "$tmp"/node*.log; rm -rf "$tmp"' EXIT

s3port="$(./port.sh)"
"$moto" -H 127.0.0.1 -p "$s3port" > "$tmp/moto.log" 2>&1 &
mpid=$!
for _ in $(seq 100); do
  python3 -c "import socket,sys; socket.create_connection(('127.0.0.1', $s3port), 0.5)" 2>/dev/null && break
  sleep 0.2
done
python3 - "$s3port" <<'PY'
import http.client, sys
c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=30)
c.request("PUT", "/lab", headers={"Authorization": "AWS4-HMAC-SHA256 Credential=dbkey/20260101/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=0"})
r = c.getresponse()
assert r.status == 200, (r.status, r.read())
PY

declare -A zone=([a]=za [b]=zb [c]=za)
for n in a b c; do
  gport[$n]="$(./port.sh)"
  hport[$n]="$(./port.sh)"
done
# Every node may open connections to the store and to each node's
# forwarded health port; subnet:8091 is how a real cluster's nodes reach
# each other (any other address on their subnet, at the health port).
outs="10.0.2.2:$s3port,10.0.2.2:${hport[a]},10.0.2.2:${hport[b]},10.0.2.2:${hport[c]},subnet:8091"

root="$tmp/root"
mkdir -p "$root/etc" "$root/srv/app" "$root/secrets/7"
cp -r linux/rootfs/. "$root/"
cp linux/jsrt/test/db.js "$root/srv/app/app.js"
{
  echo "# NAME tenant=T [db] ... ARGS..."
  echo "alpha tenant=20 db dir=/srv/app::/app:ro jsrt"
  } > "$root/etc/tenants"
printf 'AWS_ACCESS_KEY_ID=dbkey\nAWS_SECRET_ACCESS_KEY=dbsecret0123456789\n' > "$root/secrets/7/db.env"
tar --format=ustar --owner=0 --group=0 -C "$root" -cf "$tmp/root.tar" .

fail() {
  echo "FAIL  $1"
  for n in a b c; do
    [ -f "$tmp/node$n.log" ] || continue
    echo "--- node $n's serial log, last 60 lines"
    tail -n 60 "$tmp/node$n.log"
  done
  exit 1
}

# Node N: the gateway, the JS runtime from the registry and the db task.
start() {
  local n=$1
  local d="$tmp/cmd$n"
  mkdir -p "$d"
  printf '%s\0' "abi=cap relay 8080 * lambda=8080 tenant=9 slot=8+4 core=0 link=@rt restarts=0" > "$d/0"
  printf '%s\0' "abi=cap relay 8080 * lambda=8080 tenant=9 slot=8+4 core=1 link=@rt restarts=0" > "$d/1"
  printf '%s\0' "abi=cap tenant=6 slot=0+8 template=rt shared=1 pool=64 tenants=/etc/tenants jsrt" > "$d/2"
  printf '%s\0' "abi=cap tenant=6 slot=0+8 builder=rt core=0" > "$d/3"
  printf '%s\0' "abi=cap tenant=6 slot=0+8 runner=rt core=0" > "$d/4"
  printf '%s\0' "abi=cap tenant=6 slot=0+8 runner=rt core=1" > "$d/5"
  printf '%s\0' "net=8091 abi=cap db s3://${bucket:-lab}/sql?endpoint=10.0.2.2:$s3port node=node$n lease_ms=3000 snap_every=5 max_mib=8 addr=10.0.2.2:${hport[$n]} zone=${zone[$n]} standby=on role=db tenant=7 slot=12+4 core=1 tcp=own listen=db out=$outs env=/secrets/7/db.env" > "$d/6"
  local loaders=()
  for k in 0 1 2 3 4 5 6; do
    loaders+=(-device "loader,file=$d/$k,addr=$(printf '0x%x' $((0x46ff0000 + k * 0x1000))),force-raw=on")
  done
  timeout 900 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 1024M -smp 2 -display none \
    -nodefaults -no-reboot -serial "file:$tmp/node$n.log" -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
    -device "loader,file=$js,addr=0x47000000,force-raw=on" \
    -device "loader,file=$relay,addr=0x47800000,force-raw=on" \
    -device "loader,file=$dbt,addr=0x47c00000,force-raw=on" \
    -device "loader,file=$tmp/root.tar,addr=0x46000000,force-raw=on" \
    "${loaders[@]}" \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:${gport[$n]}-:8080,hostfwd=tcp:127.0.0.1:${hport[$n]}-:8091" -device virtio-net-pci,romfile=,netdev=n0 &
  qpid[$n]=$!
}

stop() {
  kill "${qpid[$1]}" 2>/dev/null || true
  wait "${qpid[$1]}" 2>/dev/null || true
  unset "qpid[$1]"
}

check() {
  python3 - "$1" "$tmp" "$s3port" "${gport[a]}" "${hport[a]}" "${gport[b]}" "${hport[b]}" "${gport[c]}" "${hport[c]}" < "$tmp/check.py" || fail "the checks of phase $1 failed"
}

cat > "$tmp/check.py" <<'PY'
import http.client, json, os, re, sys, time, urllib.parse
phase, tmp, s3port = sys.argv[1], sys.argv[2], int(sys.argv[3])
gw = {"a": int(sys.argv[4]), "b": int(sys.argv[6]), "c": int(sys.argv[8])}
hp = {"a": int(sys.argv[5]), "b": int(sys.argv[7]), "c": int(sys.argv[9])}
AUTH = {"Authorization": "AWS4-HMAC-SHA256 Credential=dbkey/20260101/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=0"}

def call(node, fn, route, timeout=120, **q):
    t0 = time.time()
    while True:
        c = http.client.HTTPConnection("127.0.0.1", gw[node], timeout=timeout)
        c.request("GET", f"{route}?{urllib.parse.urlencode(q)}", headers={"Host": f"{fn}.example"})
        r = c.getresponse()
        b = r.read()
        assert r.status == 200, (node, fn, route, q, r.status, b)
        j = json.loads(b)
        if j.get("retryable") and time.time() - t0 < 60:
            time.sleep(0.5)
            continue
        return j

def health(node, path):
    c = http.client.HTTPConnection("127.0.0.1", hp[node], timeout=10)
    c.request("GET", path)
    r = c.getresponse()
    return r.status, r.read().decode()

def serial(node):
    with open(f"{tmp}/node{node}.log", "rb") as f:
        return f.read().decode("utf-8", "replace")

def need(cond, what, extra=""):
    if not cond:
        print(str(extra)[-3000:])
        raise SystemExit(f"FAIL  {what}")
    print(f"ok    dbstandby ({phase}): {what}")

def up(node):
    t0 = time.time()
    while True:
        try:
            c = http.client.HTTPConnection("127.0.0.1", gw[node], timeout=2)
            c.request("GET", "/", headers={"Host": "nope.example"})
            c.getresponse().read()
            break
        except (OSError, http.client.HTTPException):
            if time.time() - t0 > 240:
                raise SystemExit(f"node {node}'s gateway never answered")
            time.sleep(0.5)
    t0 = time.time()
    while "in the node directory as" not in serial(node) or "the key for links between nodes" not in serial(node):
        if time.time() - t0 > 60:
            raise SystemExit(f"node {node}'s db task never joined the directory")
        time.sleep(0.2)

def stored(prefix=""):
    c = http.client.HTTPConnection("127.0.0.1", s3port, timeout=30)
    c.request("GET", f"/lab?list-type=2&max-keys=1000&prefix={prefix}", headers=AUTH)
    r = c.getresponse()
    b = r.read()
    assert r.status == 200, (r.status, b)
    return sorted(re.findall(r"<Key>([^<]+)</Key>", b.decode()))

def last_record():
    return max(int(k.rsplit("/", 1)[1]) for k in stored("sql/db/alpha/log/"))

def wait(cond, s):
    t0 = time.time()
    while not cond() and time.time() - t0 < s:
        time.sleep(0.2)
    return time.time() - t0

def stands_by(node):
    return re.search(r"^lease db alpha: .*; this node stands by for it", health(node, "/status")[1], re.M) is not None

def followed(node):
    m = re.search(r"^db alpha: warmed up ahead of its lease, to record (\d+)", health(node, "/status")[1], re.M)
    return int(m[1]) if m else None

if phase == "abc":
    for n in "abc":
        up(n)
    nodes = stored("sql/nodes/")
    need(len(nodes) == 3 and all(re.fullmatch(r"sql/nodes/node[abc]-[0-9a-f]{8}", k) for k in nodes), f"the node directory: {len(nodes)} runs", nodes)
    need(call("a", "alpha", "/setup")["ok"], "A: alpha's table made (A takes its lease)")
    call("a", "alpha", "/put", k="a", v="written on A")
    t = wait(lambda: stands_by("b"), 40)
    need(stands_by("b") and t < 8, f"B (zone zb) stands by for alpha, {t:.1f} s after A took it", serial("a")[-2000:] + serial("b")[-2000:])
    need(not stands_by("c"), "C, in A's zone, does not")
    need(re.search(r"db: alpha: asked nodeb-[0-9a-f]{8} in zone zb to stand by", serial("a")), "A asked B")
    st, s = health("a", "/status")
    t = wait(lambda: re.search(r"^lease db alpha: this node.*; its standby nodeb-\S+ in zone zb", health("a", "/status")[1], re.M), 15)
    need(re.search(r"^lease db alpha: this node.*; its standby nodeb-\S+ in zone zb", health("a", "/status")[1], re.M), "A's status page names its standby", health("a", "/status")[1])
    lease = stored("sql/db/alpha/")
    need("sql/db/alpha/standby" in lease and "sql/db/alpha/next" in lease, "alpha's standby lease and B's warm-up claim in the store", lease)
    # B follows A's writes within a second or two.
    for i in range(20):
        call("a", "alpha", "/put", k=f"k{i}", v=f"v{i}")
    want = last_record()
    t = wait(lambda: (followed("b") or 0) >= want, 10)
    need((followed("b") or 0) >= want and t < 3, f"B follows A's log: at record {followed('b')} of {want}, {t:.1f} s after A's last write", health("b", "/status")[1])

elif phase == "b":
    # A is gone, with no request for alpha anywhere: B takes it.
    t = wait(lambda: health("b", "/db/alpha/health")[0] == 200, 20)
    need(health("b", "/db/alpha/health")[0] == 200 and t < 6, f"B took alpha over by itself, {t:.1f} s after A stopped (a 3 s lease)", serial("b")[-2000:])
    r = call("b", "alpha", "/count")
    need(r["ok"] and r["n"] == 21, f"B: every row ({r.get('n')})", r)
    m = re.search(r"db: alpha: restored under epoch \d+: warmed up \d+ ms before \(in \d+ ms\), (\d+) records since", serial("b"))
    need(m and int(m[1]) <= 2, f"restored from what it followed: {m and m[1]} records left to read", serial("b")[-2000:])
    need(re.search(r"db: alpha: this node, which stood by, holds it now", serial("b")), "and it no longer stands by")
    t = wait(lambda: stands_by("c"), 40)
    need(stands_by("c"), f"C (zone za) stands by for B now ({t:.1f} s)", serial("b")[-2000:] + serial("c")[-2000:])
PY

start a
start b
start c
check abc
stop a
check b
for n in b c; do stop $n; done
for n in a b c; do
  grep -aq "abi=cap: a system call outside" "$tmp/node$n.log" && fail "node $n: a sandboxed task made a call outside the capability ABI"
  grep -aq "^FAIL" "$tmp/node$n.log" && fail "node $n: the core reported a failure"
done
# A standby on S3 Express One Zone (a directory bucket): refused at start.
bucket=lab--use1-az4--x-s3 start a
for _ in $(seq 120); do grep -aq "standby=on: this bucket is S3 Express One Zone" "$tmp/nodea.log" && break; sleep 0.5; done
grep -aq "standby=on: this bucket is S3 Express One Zone, which keeps a database in one zone" "$tmp/nodea.log" || fail "a standby on S3 Express One Zone was not refused"
stop a
echo "ok    dbstandby: S3 Express One Zone refused for a standby"
echo "ok    dbstandby: a database's standby in another zone follows its owner's log and takes it over, warm, when the owner stops"
