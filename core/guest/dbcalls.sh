#!/usr/bin/env bash
# Calls to a function whose database another node holds (SQLSHARD.md,
# "Calls between functions"): two nodes, A and B, on one bucket in moto,
# each db task's health port forwarded from the host and named in its
# lease (addr=), as in dbpeer.sh.
#
#   caller tenant=20 call=alpha,beta,plain    alpha tenant=20 db
#   beta   tenant=20 db                       plain tenant=20 (no database)
#
# Each node: the gateway, the JS runtime from the registry, the egress
# task (db_where=, call_url=http://example, call_map= each node's db
# address to its gateway, as the host forwards them) and the db task with
# a second listener for the egress task's questions.
#
# Checks: alpha's first request, on B, makes B its database's owner. caller
# on A calls alpha: A has not read alpha's lease, so the call runs on A and
# A's db task sends alpha's batch to B. caller on A calls alpha again: now
# A's egress task asks A's db task, which says B holds it, and sends the
# call to B's gateway; the write is on B, and A never opened alpha's
# database. caller on A calls plain (no database): it runs on A. caller on
# A calls beta, whose database no one holds: it runs on A, which takes it.
set -euo pipefail
cd "$(dirname "$0")"
moto="${DB_MOTO:-${OBJECTS_MOTO:-$(command -v moto_server || echo /tmp/moto/bin/moto_server)}}"
[ -x "$moto" ] || { echo "FAIL  no moto_server (pip install 'moto[server]', or set DB_MOTO)"; exit 1; }
cargo build --release --features isolation -q
linux/jsrt/build.sh linux/jsrt/test/app.js
(cd linux/relay && cargo build --release -q)
linux/egress/build.sh >/dev/null
linux/db/build.sh >/dev/null
js=linux/jsrt/target/aarch64-unknown-none/release/jsrt
relay=linux/relay/target/aarch64-unknown-none/release/relay
egress=linux/egress/target/aarch64-unknown-none/release/egress
dbt=linux/db/target/aarch64-unknown-none/release/db
tmp="$(mktemp -d)"
pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true; [ -n "${SHOW_LOG:-}" ] && cat "$tmp"/*.log; rm -rf "$tmp"' EXIT

s3port="$(./port.sh)"
"$moto" -H 127.0.0.1 -p "$s3port" > "$tmp/moto.out" 2>&1 &
pids+=($!)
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

fail() {
  echo "FAIL  $1"
  for n in a b; do
    echo "--- node $n's serial log, last 60 lines"
    tail -n 60 "$tmp/$n.log" 2>/dev/null || true
  done
  exit 1
}

# Each node's ports on the host: its gateway (8080) and its db task's
# health port (8091), which its lease names.
pa="$(./port.sh)"; ha="$(./port.sh)"; pb="$(./port.sh)"; hb="$(./port.sh)"

root="$tmp/root"
mkdir -p "$root/etc" "$root/srv/app" "$root/secrets/7"
cp -r linux/rootfs/. "$root/"
cp linux/jsrt/test/db.js "$root/srv/app/app.js"
{
  echo "caller tenant=20 call=alpha,beta,plain dir=/srv/app::/app:ro jsrt"
  echo "alpha tenant=20 db dir=/srv/app::/app:ro jsrt"
  echo "beta tenant=20 db dir=/srv/app::/app:ro jsrt"
  echo "plain tenant=20 dir=/srv/app::/app:ro jsrt"
} > "$root/etc/tenants"
printf 'AWS_ACCESS_KEY_ID=dbkey\nAWS_SECRET_ACCESS_KEY=dbsecret0123456789\n' > "$root/secrets/7/db.env"
tar --format=ustar --owner=0 --group=0 -C "$root" -cf "$tmp/root.tar" .

# Node NAME, its gateway on host port P and its health port on H.
node() {
  local n=$1 p=$2 h=$3 d="$tmp/$1"
  mkdir -p "$d"
  printf '%s\0' "abi=cap relay 8080 * lambda=8080 tenant=9 slot=7+1 core=0 link=@rt restarts=0" > "$d/cmd0"
  printf '%s\0' "abi=cap relay 8080 * lambda=8080 tenant=9 slot=7+1 core=1 link=@rt restarts=0" > "$d/cmd1"
  printf '%s\0' "abi=cap tenant=6 slot=0+7 template=rt shared=1 pool=64 tenants=/etc/tenants jsrt" > "$d/cmd2"
  printf '%s\0' "abi=cap tenant=6 slot=0+7 builder=rt core=0" > "$d/cmd3"
  printf '%s\0' "abi=cap tenant=6 slot=0+7 runner=rt core=0" > "$d/cmd4"
  printf '%s\0' "abi=cap tenant=6 slot=0+7 runner=rt core=1" > "$d/cmd5"
  # The egress task: calls to the registry's functions (link=@rt), where
  # a database is (link=dbwhere, the db task's second listener), and the
  # nodes' gateways, which allow= and out= name.
  printf '%s\0' "abi=cap egress allow=10.0.2.2:$pa,10.0.2.2:$pb db_where=dbwhere call_url=http://example call_map=10.0.2.2:$ha>10.0.2.2:$pa,10.0.2.2:$hb>10.0.2.2:$pb role=egress tenant=8 slot=8+2 core=1 tcp=own listen=egress out=10.0.2.2:$pa,10.0.2.2:$pb link=@rt link=dbwhere" > "$d/cmd6"
  printf '%s\0' "net=8091 abi=cap db s3://lab/sql?endpoint=10.0.2.2:$s3port node=node$n lease_ms=3000 addr=10.0.2.2:$h role=db tenant=7 slot=10+3 core=1 tcp=own listen=db listen=dbwhere out=10.0.2.2:$s3port,10.0.2.2:$ha,10.0.2.2:$hb env=/secrets/7/db.env" > "$d/cmd7"
  local loaders=()
  for k in 0 1 2 3 4 5 6 7; do
    loaders+=(-device "loader,file=$d/cmd$k,addr=$(printf '0x%x' $((0x46ff0000 + k * 0x1000))),force-raw=on")
  done
  timeout 500 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 1024M -smp 2 -display none \
    -nodefaults -no-reboot -serial "file:$tmp/$n.log" -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
    -device "loader,file=$js,addr=0x47000000,force-raw=on" \
    -device "loader,file=$relay,addr=0x47700000,force-raw=on" \
    -device "loader,file=$egress,addr=0x47800000,force-raw=on" \
    -device "loader,file=$dbt,addr=0x47a00000,force-raw=on" \
    -device "loader,file=$tmp/root.tar,addr=0x46000000,force-raw=on" \
    "${loaders[@]}" \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$p-:8080,hostfwd=tcp:127.0.0.1:$h-:8091" -device virtio-net-pci,romfile=,netdev=n0 &
  pids+=($!)
}
node a "$pa" "$ha"
node b "$pb" "$hb"

python3 - "$pa" "$ha" "$pb" "$hb" "$tmp" <<'PY' || fail "the checks failed"
import http.client, json, re, sys, time, urllib.parse
pa, ha, pb, hb, tmp = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]

def call(port, who, route, timeout=120, method="GET", **q):
    t0 = time.time()
    while True:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        c.request(method, f"{route}?{urllib.parse.urlencode(q)}", headers={"Host": f"{who}.example"})
        r = c.getresponse()
        b = r.read()
        assert r.status == 200, (who, route, q, r.status, b)
        j = json.loads(b)
        if j.get("retryable") and time.time() - t0 < 60:
            time.sleep(0.5)
            continue
        return j

def health(h, name):
    c = http.client.HTTPConnection("127.0.0.1", h, timeout=10)
    c.request("GET", f"/db/{name}/health")
    r = c.getresponse()
    r.read()
    return r.status

def log(n):
    with open(f"{tmp}/{n}.log", "rb") as f:
        return f.read().decode("utf-8", "replace")

def need(cond, what, extra=""):
    if not cond:
        print(str(extra)[-3000:])
        raise SystemExit(f"FAIL  {what}")
    print(f"ok    dbcalls: {what}")

for port in (pa, pb):
    t0 = time.time()
    while True:
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            c.request("GET", "/", headers={"Host": "nope.example"})
            c.getresponse().read()
            break
        except (OSError, http.client.HTTPException):
            if time.time() - t0 > 240:
                raise SystemExit("a gateway never answered")
            time.sleep(0.5)

# B takes alpha's database.
need(call(pb, "alpha", "/setup")["ok"], "alpha's first request, on node B: its table made")
need(health(hb, "alpha") == 200 and health(ha, "alpha") == 503, "B holds alpha's database (its health check 200, A's 503)")

# caller on A calls alpha: A has not read alpha's lease, so it runs on A,
# whose db task sends the batch to B.
r = call(pa, "caller", "/call", fn="alpha", path="/put?k=near&v=run+on+A")
need(r["ok"] and r["status"] == 200 and r["body"]["ok"] and r["body"]["meta"]["changes"] == 1, "caller on A called alpha, its write answered", r)
need(re.search(r"egress: tenant 20 caller: call alpha: GET -> 200, \d+ bytes in \d+ ms\n", log("a")), "A had not read alpha's lease: the call ran on A", log("a")[-2000:])

# Again: now A knows B holds it, and the call goes to B.
r = call(pa, "caller", "/call", fn="alpha", path="/put?k=far&v=sent+to+B")
need(r["ok"] and r["status"] == 200 and r["body"]["ok"] and r["body"]["meta"]["changes"] == 1, "caller on A called alpha again, its write answered", r)
a = log("a")
need(re.search(r"egress: tenant 20 caller: call alpha: GET -> 200, \d+ bytes in \d+ ms \(alpha's database on nodeb-[0-9a-f]+, sent there\)", a), "A's egress task sent it to B, the node holding alpha's database", a[-2000:])
r = call(pb, "alpha", "/get", k="far")
need(r["v"] == "sent to B", "the row is on B", r)
need("db: alpha: restored" not in log("a"), "A's db task never opened alpha's database")

# caller on A calls plain (no database): runs on A.
r = call(pa, "caller", "/call", fn="plain", path="/hello")
need(r["status"] == 200 and r["body"]["ok"], "caller on A called plain (no database)", r)
need(re.search(r"egress: tenant 20 caller: call plain: GET -> 200, \d+ bytes in \d+ ms\n", log("a")), "it ran on A")

# caller on A calls beta, whose database no one holds: runs on A, which takes it.
r = call(pa, "caller", "/call", fn="beta", path="/setup")
need(r["status"] == 200 and r["body"]["ok"], "caller on A called beta (held by no one)", r)
need(re.search(r"egress: tenant 20 caller: call beta: GET -> 200, \d+ bytes in \d+ ms\n", log("a")) and "db: beta: restored under epoch" in log("a"), "it ran on A", log("a")[-2000:])
need(health(ha, "beta") == 200 and health(hb, "beta") == 503, "and A took beta's database")
PY
for n in a b; do
  grep -aq "abi=cap: a system call outside" "$tmp/$n.log" && fail "node $n: a sandboxed task made a call outside the capability ABI"
  grep -aq "^FAIL" "$tmp/$n.log" && fail "node $n: the core reported a failure"
  grep -aq -- "ok    db: process 7 answers where a database is on listener dbwhere" "$tmp/$n.log" || fail "node $n: the db task's second listener was not set up"
done
echo "ok    dbcalls: a call to a function whose database another node holds went to that node; calls to functions without a database, or whose database no one holds, ran where they were made"
