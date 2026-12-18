#!/usr/bin/env bash
# Batches from any node (SQLSHARD.md, "Batches from any node"): a
# function's run on a node that does not hold its database's shard gets
# its database calls answered all the same, by the node that does, as a
# Worker's D1 calls are. Nodes A, B and C on one bucket (moto on the
# host), each a QEMU guest with the gateway, the JS runtime and the db
# task; each db task's health port forwarded from the host, and named in
# its lease as where it takes other nodes' batches (addr=), since every
# guest is 10.0.2.15 to itself.
#
#   alpha tenant=20 db=0      beta tenant=21 db=1
#   db tasks: s3://lab/sql, shards=2, lease_ms=3000, snap_every=5
#
# Checks: B takes both shards and writes rows (and no node reads a lease
# it does not need: none while the owner answers). A, booted next, answers
# alpha's and beta's requests: reads of B's rows, writes, a batch that
# fails keeping none of it, twenty writes at once, every one run on B (A
# holds no database in memory; A tells where it sent them, B's status page
# has them, A's counts them), and B's rows after A's writes are A's. The
# store holds the cluster's key (peer/key), made by the first node. A
# forged link to B's port (the right hello, a frame under another key) is
# dropped, and B goes on answering A. Then B stops: A takes the shards
# once B's leases run out, restores each database, and has every row,
# those written through it included. C, booted last, sends its batches to
# A, the new owner, which it finds in the new leases.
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
  echo "# NAME tenant=T [db=SHARD] ... ARGS..."
  echo "alpha tenant=20 db=0 dir=/srv/app::/app:ro jsrt"
  echo "beta tenant=21 db=1 dir=/srv/app::/app:ro jsrt"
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
  printf '%s\0' "net=8091 abi=cap db s3://lab/sql?endpoint=10.0.2.2:$s3port shards=2 node=node$n lease_ms=3000 snap_every=5 max_mib=8 addr=10.0.2.2:${hport[$n]} role=db tenant=7 slot=12+4 core=1 tcp=own listen=db out=$outs env=/secrets/7/db.env" > "$d/6"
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
import http.client, json, os, re, socket, sys, time, urllib.parse
phase, tmp, s3port = sys.argv[1], sys.argv[2], int(sys.argv[3])
gw = {"a": int(sys.argv[4]), "b": int(sys.argv[6]), "c": int(sys.argv[8])}
hp = {"a": int(sys.argv[5]), "b": int(sys.argv[7]), "c": int(sys.argv[9])}

def call(node, fn, route, shard, timeout=120, **q):
    t0 = time.time()
    while True:
        c = http.client.HTTPConnection("127.0.0.1", gw[node], timeout=timeout)
        c.request("GET", f"{route}?{urllib.parse.urlencode(q)}", headers={"Host": f"{fn}.s{shard}.example"})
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
    print(f"ok    dbpeer ({phase}): {what}")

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
    # Its db task has the cluster's key (and so takes and sends batches).
    t0 = time.time()
    while "the key for links between nodes" not in serial(node):
        if time.time() - t0 > 60:
            raise SystemExit(f"node {node}'s db task never had the key")
        time.sleep(0.2)

def stored():
    c = http.client.HTTPConnection("127.0.0.1", s3port, timeout=30)
    c.request("GET", "/lab?list-type=2&max-keys=1000", headers={"Authorization": "AWS4-HMAC-SHA256 Credential=dbkey/20260101/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=0"})
    r = c.getresponse()
    b = r.read()
    assert r.status == 200, (r.status, b)
    return sorted(re.findall(r"<Key>([^<]+)</Key>", b.decode()))

def lease_reads():
    # Reads of any lease, from moto's request log.
    with open(f"{tmp}/moto.log", "rb") as f:
        return len(re.findall(rb'"(?:\x1b\[[0-9;]*m)?GET /lab/sql/shard/\d{4}/lease', f.read()))

def in_memory(node, db):
    return re.search(rf"^db {db}: shard \d+, in memory", health(node, "/status")[1], re.M) is not None

if phase == "b":
    up("b")
    need(call("b", "alpha", "/setup", 0)["ok"], "B: alpha's table made (B takes shard 0)")
    call("b", "alpha", "/put", 0, k="a", v="written on B")
    need(call("b", "beta", "/setup", 1)["ok"], "B: beta's table made (B takes shard 1)")
    call("b", "beta", "/put", 1, k="b", v="beta on B")
    for s in (0, 1):
        st, b = health("b", f"/shard/{s}/health")
        need(st == 200, f"B serves shard {s}", b)
    need("sql/peer/key" in stored(), "the cluster's key in the store, made by the first node that looked", stored())
    need(re.search(r"db: the key for links between nodes: peer/key in the store", serial("b")), "B took the key from the store")

elif phase == "ab":
    up("a")
    t1 = time.time()
    r = call("a", "alpha", "/get", 0, k="a")
    need(r["row"] == {"k": "a", "v": "written on B"}, f"A: B's row, read through A ({time.time() - t1:.2f} s)", r)
    r = call("a", "alpha", "/put", 0, k="w", v="written through A")
    need(r["ok"] and r["meta"]["changes"] == 1, "A: a write, its changes", r)
    need(call("b", "alpha", "/get", 0, k="w")["v"] == "written through A", "and B has it: run there")
    r = call("a", "alpha", "/batch", 0, ok=0, tag="x")
    need(not r["ok"] and r["kind"] == "sql" and "UNIQUE" in r["error"], "A: a batch whose third statement fails: B's error, as it is", r)
    need(call("b", "alpha", "/get", 0, k="x1")["row"] is None, "and none of it kept")
    r = call("a", "alpha", "/batch", 0, ok=1, tag="y")
    need(r["ok"] and r["changes"] == [1, 1, 1], "A: a batch that runs", r)
    r = call("a", "alpha", "/together", 0, n=20)
    need(r["ok"] and r["answered"] == 20 and r["changes"] == 20, "A: twenty writes at once, each answered", r)
    r = call("a", "beta", "/get", 1, k="b")
    need(r["v"] == "beta on B", "A: beta's row, in shard 1", r)
    r = call("a", "alpha", "/types", 0)
    need(r["b"] == [0, 1, 2, 254, 255] and r["bIsBytes"] and r["s"] == "héllo ✓", "A: every kind of value, through A and back", r)
    need(not in_memory("a", "alpha") and not in_memory("a", "beta"), "A holds no database in memory", health("a", "/status")[1])
    need(in_memory("b", "alpha") and in_memory("b", "beta"), "B holds both", health("b", "/status")[1])
    out = serial("a")
    need(re.search(r"db: shard 0: batches go to nodeb-[0-9a-f]{8} at 10\.0\.2\.2:\d+, which holds it", out) and re.search(r"db: shard 1: batches go to nodeb-", out), "A tells where it sent each shard's batches", out[-2000:])
    st, s = health("a", "/status")
    m = re.search(r"^shard 0: owner nodeb-\S+ .*, at 10\.0\.2\.2:\d+; (\d+) batches sent to its owner", s, re.M)
    need(m and int(m[1]) >= 25, f"A's status page: shard 0's owner, its address, {m and m[1]} batches sent there", s)
    st, b = health("a", "/shard/0/health")
    need(st == 503, "A's health check for shard 0: 503 (the balancer's view is B's alone)", b)
    # A forged link: the hello, then a frame under another key.
    s = socket.create_connection(("127.0.0.1", hp["b"]), 10)
    s.sendall(b"LAB-PEER/1 " + os.urandom(32).hex().encode() + b"\n")
    line = b""
    while not line.endswith(b"\n"):
        k = s.recv(100)
        if not k:
            break
        line += k
    need(re.fullmatch(rb"[0-9a-f]{64}\n", line), "B answers a hello with its nonce", line)
    body = os.urandom(200)
    s.sendall(len(body).to_bytes(4, "big") + body)
    s.settimeout(10)
    try:
        closed = s.recv(100) == b""
    except ConnectionResetError:
        closed = True
    need(closed, "a frame under another key: B drops the link, answering nothing")
    s.close()
    t0 = time.time()
    said = "a link from another node whose batch did not open (another key?): dropped"
    while said not in serial("b") and time.time() - t0 < 30:
        time.sleep(0.2)
    need(said in serial("b"), f"and says so ({time.time() - t0:.1f} s)", serial("b")[-1500:])
    need(call("a", "alpha", "/get", 0, k="y3")["v"] == "z", "A's batches still run on B")
    # Leases are read only when asked: while B answers, A sends it
    # batches with no read of the store, and B, which holds both, reads
    # neither.
    def counts(node):
        s = health(node, "/status")[1]
        return [tuple(int(x) for x in m) for m in re.findall(r"; (\d+) reads of its lease while not held, (\d+) batches turned away, (\d+) not sent", s)]
    r0, a0, b0 = lease_reads(), counts("a"), counts("b")
    for i in range(10):
        call("a", "alpha", "/get", 0, k="a")
        call("a", "beta", "/get", 1, k="b")
    time.sleep(4)
    r1, a1, b1 = lease_reads(), counts("a"), counts("b")
    need(r0 > 0 and r1 == r0, f"forty batches through A and four seconds idle: no lease read ({r0} reads before, {r1 - r0} since; A's per shard {a0} then {a1}, B's {b0} then {b1})", (r0, r1, a0, a1, b0, b1, health("a", "/status")[1], health("b", "/status")[1]))
    n = call("a", "alpha", "/count", 0)
    need(n["ok"] and n["n"] == 25, "alpha's rows: 25", n)

elif phase == "a":
    # B is gone. A takes the shards once B's leases run out.
    t1 = time.time()
    r = call("a", "alpha", "/count", 0)
    need(r["ok"] and r["n"] == 25, f"A took shard 0 over and restored alpha: every row, those written through A too ({time.time() - t1:.1f} s)", r)
    need(call("a", "alpha", "/get", 0, k="w")["v"] == "written through A" and call("a", "beta", "/get", 1, k="b")["v"] == "beta on B", "the rows as written")
    need(in_memory("a", "alpha"), "A holds alpha now")
    st, b = health("a", "/shard/0/health")
    need(st == 200, "A's health check for shard 0: 200", b)
    call("a", "alpha", "/put", 0, k="after", v="written on A, the new owner")

elif phase == "ac":
    up("c")
    r = call("c", "alpha", "/get", 0, k="after")
    need(r["v"] == "written on A, the new owner", "C: A's row, through C", r)
    call("c", "alpha", "/put", 0, k="c", v="written through C")
    need(call("a", "alpha", "/get", 0, k="c")["v"] == "written through C", "and run on A")
    need(re.search(r"db: shard 0: batches go to nodea-[0-9a-f]{8} at 10\.0\.2\.2:\d+, which holds it", serial("c")), "C sent them to A, from A's lease")
    need(not in_memory("c", "alpha"), "C holds no database")
PY

start b
check b
start a
check ab
stop b
check a
start c
check ac
for n in a c; do stop $n; done
for n in a b c; do
  grep -aq "abi=cap: a system call outside" "$tmp/node$n.log" && fail "node $n: a sandboxed task made a call outside the capability ABI"
  grep -aq "^FAIL" "$tmp/node$n.log" && fail "node $n: the core reported a failure"
done
echo "ok    dbpeer: a function's database calls from any node, run on the node that holds its shard over an authenticated link, and on the new owner after a takeover"
