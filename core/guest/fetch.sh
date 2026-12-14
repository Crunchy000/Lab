#!/usr/bin/env bash
# Outgoing requests (fetch, CAPABI.md "Outgoing requests"): registry
# tenants calling fetch() from their requests, each through the node's
# egress task (linux/egress, role=egress), at most their tenant's fetch= a
# request. Two boots: JS tenants (jsrt, test/fetch.js), then Python ones
# (CPython, wasi_http.fetch, test/fetch.py).
#
# On the host: an origin over plain HTTP and over TLS (a certificate for
# origin.test from a CA made for the test, which the egress task is given
# with ca=), and a DNS server over TCP that names origin.test (the host,
# 10.0.2.2, which the egress task may reach only because allow= and out=
# name its ports), local.test (127.0.0.1) and own.test (the guest's own
# address).
#
# Tenants: alpha (fetch=5), beta (no fetch=: none), gamma (fetch=20).
#
# Checks, in each: a fetch by name over HTTP and over TLS, a POST with a body, a
# chunked answer and a 100 KB one, a redirect followed (and counted); a
# request's sixth fetch refused (HTTP-request-denied) and the count new for
# the next request; a redirect loop stopped by the cap; beta refused;
# (JS) twelve at once from gamma, never more than six open at the origin;
# and refused before any connection: a reserved address, the host on a
# port allow= does not name, a name that resolves to loopback or to the guest
# itself, an address deny= names, and a name that does not resolve. The
# egress task logs each request with its tenant's number and name, and its
# origin, never its path.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
linux/jsrt/build.sh linux/jsrt/test/app.js
py=linux/python/out-cap
[[ -x $py/python && -f $py/rootfs/usr/lib/python314.zip ]] || linux/python/cap/build.sh >/dev/null
(cd linux/relay && cargo build --release -q)
linux/egress/build.sh
js=linux/jsrt/target/aarch64-unknown-none/release/jsrt
relay=linux/relay/target/aarch64-unknown-none/release/relay
egress=linux/egress/target/aarch64-unknown-none/release/egress
tmp="$(mktemp -d)"
qpid=
hpid=
log=
trap 'kill $qpid $hpid 2>/dev/null || true; [ -n "${SHOW_LOG:-}" ] && [ -n "$log" ] && cat "$log"; rm -rf "$tmp"' EXIT

# A CA for the test, and origin.test's certificate from it.
pki="$tmp/pki"
mkdir -p "$pki"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=Lab fetch test CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \
  -keyout "$pki/ca.key" -out "$pki/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=origin.test" \
  -keyout "$pki/origin.key" -out "$pki/origin.csr" 2>/dev/null
printf 'subjectAltName=DNS:origin.test\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\n' > "$pki/ext"
openssl x509 -req -in "$pki/origin.csr" -CA "$pki/ca.pem" -CAkey "$pki/ca.key" -CAcreateserial -days 2 \
  -extfile "$pki/ext" -out "$pki/origin.pem" 2>/dev/null

# The host's side: the origin (HTTP and TLS) and DNS over TCP.
cat > "$tmp/host.py" <<'PY'
import http.server, os, socket, socketserver, ssl, struct, sys, threading, time
pki, out = sys.argv[1], sys.argv[2]
NAMES = {"origin.test": "10.0.2.2", "local.test": "127.0.0.1", "own.test": "10.0.2.15"}
lock = threading.Lock()
state = {"open": 0, "peak": 0, "seen": 0}

class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a):
        pass
    def send(self, status, body, ctype="text/plain", extra=()):
        self.send_response(status)
        self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        with lock:
            state["seen"] += 1
        p = self.path
        if p == "/hello":
            self.send(200, f"hello from origin, host={self.headers.get('host')}".encode())
        elif p == "/to-hello":
            self.send(302, b"", extra=[("location", "/hello")])
        elif p == "/loop":
            self.send(302, b"", extra=[("location", "/loop")])
        elif p == "/big":
            self.send(200, b"x" * 100000)
        elif p == "/chunked":
            self.send_response(200)
            self.send_header("transfer-encoding", "chunked")
            self.end_headers()
            for part in (b"one ", b"two ", b"three"):
                self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
            self.wfile.write(b"0\r\n\r\n")
        elif p == "/slow":
            with lock:
                state["open"] += 1
                state["peak"] = max(state["peak"], state["open"])
            time.sleep(0.5)
            with lock:
                state["open"] -= 1
            self.send(200, b"slow")
        elif p == "/stats":
            with lock:
                body = f"{state['peak']} {state['seen']}".encode()
                state["peak"] = 0
            self.send(200, body)
        else:
            self.send(404, b"no such page")
    def do_POST(self):
        n = int(self.headers.get("content-length", "0"))
        body = self.rfile.read(n)
        self.send(200, b"%s %s %s" % (self.command.encode(), self.headers.get("content-type", "").encode(), body), "application/json")

class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

def serve(srv):
    threading.Thread(target=srv.serve_forever, daemon=True).start()

plain = Server(("127.0.0.1", 0), Origin)
tls = Server(("127.0.0.1", 0), Origin)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(os.path.join(pki, "origin.pem"), os.path.join(pki, "origin.key"))
tls.socket = ctx.wrap_socket(tls.socket, server_side=True)
serve(plain)
serve(tls)

def answer(q):
    qid, flags, qd = struct.unpack(">HHH", q[:6])
    i, labels = 12, []
    while q[i]:
        labels.append(q[i + 1:i + 1 + q[i]].decode())
        i += 1 + q[i]
    qtype = struct.unpack(">H", q[i + 1:i + 3])[0]
    question = q[12:i + 5]
    name = ".".join(labels).lower()
    ip = NAMES.get(name)
    if ip is None:
        return struct.pack(">HHHHHH", qid, 0x8183, 1, 0, 0, 0) + question
    if qtype != 1:
        return struct.pack(">HHHHHH", qid, 0x8180, 1, 0, 0, 0) + question
    rr = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
    return struct.pack(">HHHHHH", qid, 0x8180, 1, 1, 0, 0) + question + rr

class Dns(socketserver.BaseRequestHandler):
    def handle(self):
        f = self.request.makefile("rb")
        while True:
            n = f.read(2)
            if len(n) < 2:
                return
            q = f.read(struct.unpack(">H", n)[0])
            a = answer(q)
            self.request.sendall(struct.pack(">H", len(a)) + a)

class DnsServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

dns = DnsServer(("127.0.0.1", 0), Dns)
serve(dns)
with open(out + ".part", "w") as f:
    f.write(f"{plain.server_address[1]} {tls.server_address[1]} {dns.server_address[1]}\n")
os.rename(out + ".part", out)
while True:
    time.sleep(3600)
PY
python3 "$tmp/host.py" "$pki" "$tmp/ports" > "$tmp/host.log" 2>&1 &
hpid=$!
for _ in $(seq 100); do [ -f "$tmp/ports" ] && break; sleep 0.1; done
read -r hport tport dport < "$tmp/ports"

host="10.0.2.2"
fail() {
  echo "FAIL  $1"
  echo "--- serial log, last 80 lines"
  tail -n 80 "$log"
  exit 1
}

# One boot: the gateway, LANG's runtime from the registry (a builder, two
# runners) and the egress task; then the checks.
boot() {
  local lang=$1 root="$tmp/$1" rt ttail rtcmd
  log="$tmp/$lang.log"
  mkdir -p "$root/etc" "$root/srv/app" "$root/egress"
  cp -r linux/rootfs/. "$root/"
  if [[ $lang == js ]]; then
    rt=$js
    cp linux/jsrt/test/fetch.js "$root/srv/app/app.js"
    rtcmd="abi=cap tenant=6 slot=0+8 template=rt shared=1 pool=64 tenants=/etc/tenants jsrt"
  else
    rt=$py/python
    cp -r "$py/rootfs/." "$root/"
    cp linux/python/cap/lib/*.py "$root/usr/lib/lab/"
    cp linux/python/cap/test/fetch.py "$root/srv/app/app.py"
    printf 'PYTHONHOME=/usr\nPYTHONDONTWRITEBYTECODE=1\n' > "$root/etc/python.env"
    rtcmd="abi=cap slot=0+8 env=/etc/python.env dir=/usr::/usr:ro mem=128 tenant=6 template=rt shared=1 pool=64 tenants=/etc/tenants python /usr/lib/lab/serve.py"
  fi
  openssl x509 -in "$pki/ca.pem" -outform der -out "$root/egress/ca.der"
  ttail=$([[ $lang == js ]] && echo "jsrt" || echo "python /app/app.py")
  {
    echo "# NAME tenant=T [fetch=N] ... ARGS..."
    echo "alpha tenant=20 fetch=5 dir=/srv/app::/app:ro $ttail"
    echo "beta tenant=21 dir=/srv/app::/app:ro $ttail"
    echo "gamma tenant=22 fetch=20 dir=/srv/app::/app:ro $ttail"
  } > "$root/etc/tenants"
  tar --format=ustar --owner=0 --group=0 -C "$root" -cf "$tmp/$lang.tar" .
  port="$(./port.sh)"
  printf '%s\0' "abi=cap relay 8080 * lambda=8080 tenant=9 slot=8+4 core=0 link=@rt restarts=0" > "$tmp/cmd0"
  printf '%s\0' "abi=cap relay 8080 * lambda=8080 tenant=9 slot=8+4 core=1 link=@rt restarts=0" > "$tmp/cmd1"
  printf '%s\0' "$rtcmd" > "$tmp/cmd2"
  printf '%s\0' "abi=cap tenant=6 slot=0+8 builder=rt core=0" > "$tmp/cmd3"
  printf '%s\0' "abi=cap tenant=6 slot=0+8 runner=rt core=0" > "$tmp/cmd4"
  printf '%s\0' "abi=cap tenant=6 slot=0+8 runner=rt core=1" > "$tmp/cmd5"
  # The egress task: its own TCP; the host's three ports named twice, to
  # it (allow=, which it checks) and to the core (out=, which the core
  # checks).
  printf '%s\0' "abi=cap egress dns=$host:$dport allow=$host:$hport,$host:$tport deny=8.8.8.0/24 ca=ca.der role=egress tenant=7 slot=12+4 core=1 tcp=own listen=egress out=$host:$dport,$host:$hport,$host:$tport dir=/egress::/egress:ro" > "$tmp/cmd6"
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
    -device "loader,file=$egress,addr=0x47c00000,force-raw=on" \
    -device "loader,file=$tmp/$lang.tar,addr=0x46000000,force-raw=on" \
    "${loaders[@]}" \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:8080" -device virtio-net-pci,romfile=,netdev=n0 &
  qpid=$!
  python3 - "$lang" "$port" "$log" "$hport" "$tport" < "$tmp/check.py" || fail "the $lang fetch checks failed"
  kill $qpid 2>/dev/null || true
  wait $qpid 2>/dev/null || true
  qpid=
  grep -aq -- "ok    egress: process 6 takes the outgoing requests" "$log" || fail "the egress task was not set up"
  grep -aq "abi=cap: a system call outside" "$log" && fail "a sandboxed task made a call outside the capability ABI"
  grep -aq "^FAIL" "$log" && fail "the core reported a failure"
  return 0
}

cat > "$tmp/check.py" <<'PY'
import http.client, json, re, sys, time, urllib.parse
lang, port, log, hport, tport = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
L = {"js": "JS", "py": "Python"}[lang]
H = f"http://origin.test:{hport}"
S = f"https://origin.test:{tport}"

def call(tenant, route, u, n=None, timeout=90):
    q = {"u": u}
    if n is not None:
        q["n"] = str(n)
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    c.request("GET", f"{route}?{urllib.parse.urlencode(q)}", headers={"Host": f"{tenant}.example"})
    r = c.getresponse()
    b = r.read()
    assert r.status == 200, (tenant, route, u, r.status, b)
    return json.loads(b)

def serial():
    with open(log, "rb") as f:
        return f.read().decode("utf-8", "replace")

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

# By name, over HTTP and over TLS.
r = call("alpha", "/one", f"{H}/hello")
assert r["ok"] and r["status"] == 200 and r["body"] == f"hello from origin, host=origin.test:{hport}", r
r = call("alpha", "/one", f"{S}/hello#frag")
assert r["ok"] and r["status"] == 200 and r["body"] == f"hello from origin, host=origin.test:{tport}", r
assert r["url"] == f"{S}/hello" and not r["redirected"], r
print(f"ok    fetch ({L}): a tenant's fetch() by name, over HTTP and over TLS (rustls, the test's CA given to the egress task)")
r = call("alpha", "/post", f"{S}/echo")
assert r["ok"] and r["body"] == 'POST application/json {"k":1}' and r["type"] == "application/json", r
r = call("alpha", "/one", f"{H}/chunked")
assert r["ok"] and r["body"] == "one two three", r
r = call("alpha", "/one", f"{S}/big")
assert r["ok"] and r["len"] == 100000, {k: v for k, v in r.items() if k != "body"}
r = call("alpha", "/one", f"{H}/to-hello")
assert r["ok"] and r["redirected"] and r["url"] == f"{H}/hello" and r["body"].startswith("hello from origin"), r
print(f"ok    fetch ({L}): a POST with a body, a chunked answer, 100 KB over TLS, a redirect followed")

# The cap: five a request for alpha; the next request has its own five.
for _ in range(2):
    r = call("alpha", "/many", f"{H}/hello", 7)
    assert r["ok"] == 5 and r["failed"] == 2 and r["code"] == "HTTP-request-denied", r
r = call("alpha", "/one", f"{H}/loop")
assert not r["ok"] and r["code"] == "HTTP-request-denied", r
r = call("beta", "/one", f"{H}/hello")
assert not r["ok"] and r["code"] == "HTTP-request-denied", r
print(f"ok    fetch ({L}): alpha (fetch=5) refused its sixth fetch in a request, five again in the next; a redirect loop stopped by the cap; beta (no fetch=) refused")

# Twelve at once (JS: fetch() is async): at most six open, the rest wait.
if lang == "js":
    call("gamma", "/one", f"{H}/stats")
    r = call("gamma", "/par", f"{H}/slow", 12)
    assert r["ok"] == 12, r
    peak = int(call("gamma", "/one", f"{H}/stats")["body"].split()[0])
    assert 1 <= peak <= 6, peak
    print(f"ok    fetch ({L}): gamma's twelve fetches at once all answered, at most {peak} open at the origin (six a run)")

# Refused before any connection.
for u, code in [
    ("http://192.0.2.1/", "destination-IP-prohibited"),
    ("http://10.0.2.2/", "destination-IP-prohibited"),
    ("http://origin.test:22/", "destination-IP-prohibited"),
    (f"http://local.test:{hport}/hello", "destination-IP-prohibited"),
    (f"http://own.test:{hport}/hello", "destination-IP-prohibited"),
    ("http://8.8.8.8/", "destination-IP-prohibited"),
    ("http://nowhere.test/", "destination-not-found"),
]:
    r = call("gamma", "/one", u)
    assert not r["ok"] and r["code"] == code, (u, r)
print(f"ok    fetch ({L}): refused: a reserved address, the host on ports not allowed, names for loopback and the guest itself, an address deny= names, a name that does not resolve")

out = serial()
# Logged by tenant, method and origin (not the path or query, which may
# carry a tenant's secrets).
assert re.search(rf"egress: tenant 20 alpha: GET http://origin.test:{hport} -> 200, \d+ bytes", out), "the egress task did not log alpha's request"
assert re.search(r"egress: tenant 22 gamma: GET http://192.0.2.1 -> destination-IP-prohibited", out), "the egress task did not log the refusal"
assert "/hello" not in "".join(re.findall(r"egress: tenant .*", out)), "the egress task logged a path"
assert "egress: tenant 21" not in out, "beta reached the egress task"
for line in re.findall(r"egress: tenant 20 alpha: (?:GET|POST) https://\S+ -> .*", out)[:2]:
    print("      " + line.strip())
PY

boot js
boot py
echo "ok    fetch: JS and Python tenants' outgoing requests through the egress task, counted against fetch= by the core, to public addresses only"
