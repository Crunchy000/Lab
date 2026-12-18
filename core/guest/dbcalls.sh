#!/usr/bin/env bash
# Calls to a function whose database another node holds (SQLSHARD.md,
# "Calls between functions"): two nodes, A and B, on one bucket in moto,
# and a balancer on the host in the shape of the AWS one (one rule per
# shard, its target the node whose health check on port 8091 passes for
# that shard, every node if none does).
#
#   caller tenant=20 call=alpha,beta,plain    alpha tenant=20 db=0
#   beta   tenant=20 db=1                     plain tenant=20 (no database)
#
# Each node: the gateway, the JS runtime from the registry, the egress
# task (db_where=, shard_url=http://example, shard_addr= the balancer) and
# the db task with a second listener for the egress task's questions.
#
# Checks: alpha's first request, on B, makes B shard 0's owner; then
# caller on A calls alpha: A's egress task asks A's db task, which says B
# holds shard 0, and sends the call through the balancer to
# alpha.s0.example, which reaches B; the write is there, read on B, and A's
# db task never opened alpha. caller on A calls plain (no database): it
# runs on A. caller on A calls beta, whose shard 1 no one holds: it runs on
# A, which takes shard 1.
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
  echo "--- the balancer"
  cat "$tmp/balancer.out" 2>/dev/null || true
  exit 1
}

# Each node's ports on the host: its gateway (8080) and its health port
# (8091).
pa="$(./port.sh)"; ha="$(./port.sh)"; pb="$(./port.sh)"; hb="$(./port.sh)"; bport="$(./port.sh)"

# The balancer: a shard's host name to the node whose health check passes.
cat > "$tmp/balancer.py" <<'PY'
import http.client, http.server, re, socketserver, sys
port, nodes = int(sys.argv[1]), [tuple(map(int, n.split(":"))) for n in sys.argv[2:]]
names = "ab"

def healthy(shard):
    out = []
    for i, (_, h) in enumerate(nodes):
        try:
            c = http.client.HTTPConnection("127.0.0.1", h, timeout=2)
            c.request("GET", f"/shard/{shard}/health")
            if c.getresponse().status == 200:
                out.append(i)
        except OSError:
            pass
    return out or list(range(len(nodes)))  # no healthy target: fail open

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def go(self):
        host = self.headers.get("Host", "")
        m = re.match(r"^[a-z0-9-]+\.s(\d+)\.example(:\d+)?$", host)
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if not m:
            self.send_response(404); self.send_header("Content-Length", "0"); self.end_headers(); return
        i = healthy(int(m.group(1)))[0]
        print(f"balancer: {self.command} {host}{self.path} -> node {names[i]}", flush=True)
        c = http.client.HTTPConnection("127.0.0.1", nodes[i][0], timeout=60)
        hs = {k: v for k, v in self.headers.items() if k.lower() not in ("connection", "content-length", "transfer-encoding")}
        c.request(self.command, self.path, body=body or None, headers=hs)
        r = c.getresponse()
        b = r.read()
        self.send_response(r.status)
        for k, v in r.getheaders():
            if k.lower() not in ("connection", "content-length", "transfer-encoding"):
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = go
    def log_message(self, *a):
        pass

class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

S(("127.0.0.1", port), H).serve_forever()
PY
python3 "$tmp/balancer.py" "$bport" "$pa:$ha" "$pb:$hb" > "$tmp/balancer.out" 2>&1 &
pids+=($!)

root="$tmp/root"
mkdir -p "$root/etc" "$root/srv/app" "$root/secrets/7"
cp -r linux/rootfs/. "$root/"
cp linux/jsrt/test/db.js "$root/srv/app/app.js"
{
  echo "caller tenant=20 call=alpha,beta,plain dir=/srv/app::/app:ro jsrt"
  echo "alpha tenant=20 db=0 dir=/srv/app::/app:ro jsrt"
  echo "beta tenant=20 db=1 dir=/srv/app::/app:ro jsrt"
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
  # a shard is (link=dbwhere, the db task's second listener), and the
  # balancer, which allow= and out= name.
  printf '%s\0' "abi=cap egress allow=10.0.2.2:$bport db_where=dbwhere shard_url=http://example shard_addr=10.0.2.2:$bport role=egress tenant=8 slot=8+2 core=1 tcp=own listen=egress out=10.0.2.2:$bport link=@rt link=dbwhere" > "$d/cmd6"
  printf '%s\0' "net=8091 abi=cap db s3://lab/sql?endpoint=10.0.2.2:$s3port shards=2 node=node$n lease_ms=3000 role=db tenant=7 slot=10+3 core=1 tcp=own listen=db listen=dbwhere out=10.0.2.2:$s3port env=/secrets/7/db.env" > "$d/cmd7"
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

def health(h, s):
    c = http.client.HTTPConnection("127.0.0.1", h, timeout=10)
    c.request("GET", f"/shard/{s}/health")
    r = c.getresponse()
    r.read()
    return r.status

def log(n):
    with open(f"{tmp}/{n}.log", "rb") as f:
        return f.read().decode("utf-8", "replace")

def balancer():
    with open(f"{tmp}/balancer.out") as f:
        return f.read()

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

# B takes shard 0.
need(call(pb, "alpha", "/setup")["ok"], "alpha's first request, on node B: its table made")
need(health(hb, 0) == 200 and health(ha, 0) == 503, "B holds shard 0 (its health check 200, A's 503)")
time.sleep(1.5)  # A's db task reads shard 0's lease (every third of a lease)

# caller on A calls alpha: through the balancer to B.
r = call(pa, "caller", "/call", fn="alpha", path="/put?k=far&v=written+through+the+balancer")
need(r["ok"] and r["status"] == 200 and r["body"]["ok"] and r["body"]["meta"]["changes"] == 1, "caller on A called alpha, its write answered", r)
a = log("a")
need(re.search(r"egress: tenant 20 caller: call alpha: GET -> 200, \d+ bytes in \d+ ms \(shard 0 on nodeb-[0-9a-f]+, through the balancer\)", a), "A's egress task sent it through the balancer, to the node holding shard 0", a[-2000:])
need("balancer: GET alpha.s0.example/put?k=far" in balancer() and "-> node b" in balancer(), "the balancer sent alpha.s0.example to node B", balancer())
r = call(pb, "alpha", "/get", k="far")
need(r["v"] == "written through the balancer", "the row is on B", r)
need("db: alpha:" not in log("a"), "A's db task never opened alpha's database")

# caller on A calls plain (no database): runs on A.
r = call(pa, "caller", "/call", fn="plain", path="/hello")
need(r["status"] == 200 and r["body"]["ok"], "caller on A called plain (no database)", r)
need(re.search(r"egress: tenant 20 caller: call plain: GET -> 200, \d+ bytes in \d+ ms\n", log("a")), "it ran on A, not through the balancer")

# caller on A calls beta, whose shard 1 no one holds: runs on A, which takes it.
r = call(pa, "caller", "/call", fn="beta", path="/setup")
need(r["status"] == 200 and r["body"]["ok"], "caller on A called beta (shard 1, held by no one)", r)
need(re.search(r"egress: tenant 20 caller: call beta: GET -> 200, \d+ bytes in \d+ ms\n", log("a")) and "db: beta: restored under epoch" in log("a"), "it ran on A", log("a")[-2000:])
need(health(ha, 1) == 200 and health(hb, 1) == 503, "and A took shard 1")

# Another call to alpha: through the balancer once.
before = balancer().count("-> node b")
r = call(pa, "caller", "/call", fn="alpha", path="/count")
need(r["body"]["n"] == 1 and balancer().count("-> node b") == before + 1, "another call to alpha, through the balancer once", r)
PY
for n in a b; do
  grep -aq "abi=cap: a system call outside" "$tmp/$n.log" && fail "node $n: a sandboxed task made a call outside the capability ABI"
  grep -aq "^FAIL" "$tmp/$n.log" && fail "node $n: the core reported a failure"
  grep -aq -- "ok    db: process 7 answers where a shard is on listener dbwhere" "$tmp/$n.log" || fail "node $n: the db task's second listener was not set up"
done
echo "ok    dbcalls: a call to a function whose shard another node holds went through the balancer to that node; calls to functions without a database, or in a shard no one holds, ran where they were made"
