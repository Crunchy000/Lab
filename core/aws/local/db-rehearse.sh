#!/usr/bin/env bash
# The lab's database cluster (lab-aws boot-db) rehearsed on one machine:
# three QEMU VMs, each the core with the db stage (images/db-stage.sh, the
# stage the Graviton `db` image holds) at the addresses the AWS nodes have
# (10.42.1.51, 10.42.2.51, 10.42.3.51); moto on the host as S3; and a
# balancer on the host in the ALB's shape: one target group of every node,
# its health check each node's /health on 8091, requests sent to the
# healthy ones in turn. Then aws/driver/dbcheck.py, as boot-db runs it on
# AWS: `up`, the node holding d0 stopped (its VM killed), `failover`.
#
# Each VM has QEMU's user network as 10.42.0.0/16 with its address fixed;
# the other two nodes' 8080 and 8091 are guest forwards at their addresses
# (to the other VMs' host forwards, as guest/nodes.sh does), and the host
# (moto) is 10.42.0.1.
#
#   local/db-rehearse.sh        needs moto_server (DB_MOTO=...) and nc
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
core="$(dirname "$here")"
moto="${DB_MOTO:-$(command -v moto_server || echo /tmp/moto/bin/moto_server)}"
[ -x "$moto" ] || { echo "FAIL  no moto_server (pip install 'moto[server]', or set DB_MOTO)"; exit 1; }
command -v nc > /dev/null || { echo "FAIL  db-rehearse.sh needs nc (netcat)"; exit 1; }
cd "$core/guest"
cargo build --release --features isolation -q
port() { ./port.sh; }
tmp="$(mktemp -d)"
pids=()
cleanup() {
  kill "${pids[@]}" 2>/dev/null || true
  pkill -KILL -f "file:$tmp/vm" 2>/dev/null || true
  [[ -n ${DB_LOGS:-} ]] && mkdir -p "$DB_LOGS" && cp "$tmp"/*.log "$tmp"/*.out "$DB_LOGS"/ 2>/dev/null
  rm -rf "$tmp"
}
trap cleanup EXIT
fail() {
  echo "FAIL  $1"
  for i in 0 1 2; do echo "--- VM $i (10.42.$((i + 1)).51), last 40 lines"; tail -n 40 "$tmp/vm$i.log" 2>/dev/null || true; done
  echo "--- the balancer"; tail -n 20 "$tmp/balancer.out" 2>/dev/null || true
  exit 1
}

s3port="$(port)"
"$moto" -H 127.0.0.1 -p "$s3port" > "$tmp/moto.out" 2>&1 &
pids+=($!)
for _ in $(seq 100); do
  python3 -c "import socket; socket.create_connection(('127.0.0.1', $s3port), 0.5)" 2>/dev/null && break
  sleep 0.2
done
python3 - "$s3port" <<'PY'
import http.client, sys
c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=30)
c.request("PUT", "/lab", headers={"Authorization": "AWS4-HMAC-SHA256 Credential=dbkey/20260101/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=0"})
r = c.getresponse()
assert r.status == 200, (r.status, r.read())
PY
printf 'AWS_ACCESS_KEY_ID=dbkey\nAWS_SECRET_ACCESS_KEY=dbsecret0123456789\n' > "$tmp/db.env"

declare -A P
for i in 0 1 2; do
  for p in 8080 8091; do P[$i,$p]=$(port); done
  DB_STORE="s3://lab/db?endpoint=10.42.0.1:$s3port" DB_ENV="$tmp/db.env" DEADLINE=1200 \
    "$core/images/db-stage.sh" "$tmp/stage$i.img" "10.42.$((i + 1)).51/16" > /dev/null
done
for i in 0 1 2; do
  me="10.42.$((i + 1)).51"
  net="user,id=n0,net=10.42.0.0/16,host=10.42.0.1,dhcpstart=10.42.0.100"
  for p in 8080 8091; do net+=",hostfwd=tcp:127.0.0.1:${P[$i,$p]}-$me:$p"; done
  for j in 0 1 2; do
    [[ $j == "$i" ]] && continue
    for p in 8080 8091; do net+=",guestfwd=tcp:10.42.$((j + 1)).51:$p-cmd:nc 127.0.0.1 ${P[$j,$p]}"; done
  done
  "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 1G -smp 2 -display none \
    -nodefaults -no-reboot -serial "file:$tmp/vm$i.log" -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
    -device "loader,file=$tmp/stage$i.img,addr=0x46000000,force-raw=on" \
    -netdev "$net" -device virtio-net-pci,romfile=,netdev=n0 > "$tmp/qemu$i.out" 2>&1 &
  pids+=($!)
  vm[$i]=$!
done

# The balancer: the ALB's shape (one target group, every node in it, the
# health check /health on 8091 every second, unhealthy after two misses).
bport="$(port)"
cat > "$tmp/balancer.py" <<'PY'
import http.client, http.server, socketserver, sys, threading, time
port, nodes = int(sys.argv[1]), [tuple(map(int, n.split(":"))) for n in sys.argv[2:]]
healthy, misses, turn, lock = set(), [0] * len(nodes), [0], threading.Lock()

def check():
    while True:
        for i, (_, h) in enumerate(nodes):
            try:
                c = http.client.HTTPConnection("127.0.0.1", h, timeout=2)
                c.request("GET", "/health")
                good = c.getresponse().status == 200
            except (OSError, http.client.HTTPException):
                good = False
            with lock:
                misses[i] = 0 if good else misses[i] + 1
                was = i in healthy
                if good:
                    healthy.add(i)
                elif misses[i] >= 2:
                    healthy.discard(i)
                if was != (i in healthy):
                    print(f"balancer: node {i} {'healthy' if i in healthy else 'unhealthy'}", flush=True)
        time.sleep(1)

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def go(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        with lock:
            up = sorted(healthy)
            turn[0] += 1
        if not up:
            self.send_response(503); self.send_header("Content-Length", "0"); self.end_headers(); return
        i = up[turn[0] % len(up)]
        try:
            c = http.client.HTTPConnection("127.0.0.1", nodes[i][0], timeout=60)
            hs = {k: v for k, v in self.headers.items() if k.lower() not in ("connection", "content-length", "transfer-encoding")}
            c.request(self.command, self.path, body=body or None, headers=hs)
            r = c.getresponse()
            b, status, headers = r.read(), r.status, r.getheaders()
        except (OSError, http.client.HTTPException):
            b, status, headers = b"", 502, []
        self.send_response(status)
        for k, v in headers:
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

threading.Thread(target=check, daemon=True).start()
S(("127.0.0.1", port), H).serve_forever()
PY
python3 "$tmp/balancer.py" "$bport" "${P[0,8080]}:${P[0,8091]}" "${P[1,8080]}:${P[1,8091]}" "${P[2,8080]}:${P[2,8091]}" > "$tmp/balancer.out" 2>&1 &
pids+=($!)

nodes=()
for i in 0 1 2; do nodes+=("node$i=127.0.0.1:${P[$i,8091]}"); done
python3 "$here/driver/dbcheck.py" up "http://127.0.0.1:$bport" "${nodes[@]}" state="$tmp/state.json" wait=300 load="${DB_LOAD_S:-20}" | tee "$tmp/up.out" \
  || fail "dbcheck up"
gone="$(sed -n 's/^owner d0 node//p' "$tmp/up.out")"
[[ $gone =~ ^[012]$ ]] || fail "dbcheck up named no owner of d0"
kill -KILL "${vm[$gone]}"
python3 - "$tmp/state.json" <<'PY'
import json, sys, time
s = json.load(open(sys.argv[1])); s["stopped"] = time.time(); json.dump(s, open(sys.argv[1], "w"))
PY
echo "ok    db-rehearse: node $gone (10.42.$((gone + 1)).51, d0's owner) stopped: its VM killed"
python3 "$here/driver/dbcheck.py" failover "http://127.0.0.1:$bport" "${nodes[@]}" gone="node$gone" state="$tmp/state.json" within=60 \
  || fail "dbcheck failover"
for i in 0 1 2; do
  [[ $i == "$gone" ]] && continue
  grep -aq "abi=cap: a system call outside" "$tmp/vm$i.log" && fail "VM $i: a sandboxed task made a call outside the capability ABI"
  grep -aq "^FAIL" "$tmp/vm$i.log" && fail "VM $i: the core reported a failure"
done
echo "ok    db-rehearse: three db nodes behind a balancer of the ALB's shape: databases spread and checked, d0's owner stopped and its databases taken over"
