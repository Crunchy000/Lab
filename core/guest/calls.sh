#!/usr/bin/env bash
# Calls between functions (CAPABI.md "Calls between functions"): registry
# tenants calling their own tenant's other functions with call(), each
# call through the node's egress task (linux/egress, role=egress, with
# link=@rt), which routes it to the function's layer and retries what
# cannot have reached it yet. Two boots: JS tenants (jsrt, test/calls.js),
# then Python ones (CPython, wasi_http.call, test/calls.py); then two
# tenants files the boot refuses.
#
# Tenants, all of tenant 20 but beta: alpha (call=svc,flaky), svc
# (call=leaf), leaf, flaky (fetch=2, run_cpu_ms=1500), and beta (tenant
# 21, no call=). On the host: a switch flaky asks over HTTP whether to end
# its run without answering ("crash" the first time for each key, then
# "ok"), which the egress task may reach because allow= and out= name it.
#
# Checks, in each: a call answered with the callee's own status, fields
# and body, as the callee saw it (its method, Host: its name, path and
# query, body), the first while its layer was still being built (the
# egress task waits for it); a POST with a body; a chain of two calls
# (alpha -> svc -> leaf); a call to a function not on the caller's call=,
# and any call from beta, refused; a request's 33rd call refused and the
# count new for the next request; a GET whose run ended before answering
# sent again, and answered, and a POST that did the same not sent again
# (connection-terminated); (JS) five at once with call_max=3, three
# answered and two refused (connection-limit-reached). The egress task
# logs each call with its tenant, caller and callee, never its path. Then
# call= naming another tenant's function, and a name no line has, each
# stop the boot.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
linux/jsrt/build.sh linux/jsrt/test/app.js
py=linux/python/out-cap
langs="${CALLS_LANGS:-js py}"  # the runtimes to boot (both, unless told)
if [[ $langs == *py* ]]; then
  [[ -x $py/python && -f $py/rootfs/usr/lib/python314.zip ]] || linux/python/cap/build.sh >/dev/null
fi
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

# The host's switch: GET /flip?k=KEY says "crash" the first time for KEY,
# then "ok".
cat > "$tmp/host.py" <<'PY'
import http.server, os, sys, threading, time, urllib.parse
out = sys.argv[1]
seen = set()
lock = threading.Lock()

class Switch(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a):
        pass
    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        k = urllib.parse.parse_qs(u.query).get("k", [""])[0]
        with lock:
            body = b"ok" if k in seen else b"crash"
            seen.add(k)
        self.send_response(200)
        self.send_header("content-type", "text/plain")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

srv = Server(("127.0.0.1", 0), Switch)
threading.Thread(target=srv.serve_forever, daemon=True).start()
with open(out + ".part", "w") as f:
    f.write(f"{srv.server_address[1]}\n")
os.rename(out + ".part", out)
while True:
    time.sleep(3600)
PY
python3 "$tmp/host.py" "$tmp/ports" > "$tmp/host.log" 2>&1 &
hpid=$!
for _ in $(seq 100); do [ -f "$tmp/ports" ] && break; sleep 0.1; done
read -r hport < "$tmp/ports"

host="10.0.2.2"
fail() {
  echo "FAIL  $1"
  if [ -n "$log" ]; then
    echo "--- serial log, last 80 lines"
    tail -n 80 "$log"
  fi
  exit 1
}

# Stage a boot of LANG's runtime with tenants file TENANTS (its lines'
# ARGS... added): the gateway (two copies), the runtime with a builder and
# four runners (a chain of two calls holds three runs at once), and the
# egress task, which may link to the registry's tenants.
stage() {
  local lang=$1 tenants=$2 root="$tmp/$1" rt ttail rtcmd
  rm -rf "$root"
  mkdir -p "$root/etc" "$root/srv/app"
  cp -r linux/rootfs/. "$root/"
  if [[ $lang == js ]]; then
    rt=$js
    cp linux/jsrt/test/calls.js "$root/srv/app/app.js"
    rtcmd="abi=cap tenant=6 slot=0+8 template=rt shared=1 pool=64 tenants=/etc/tenants jsrt"
    ttail="dir=/srv/app::/app:ro jsrt"
  else
    rt=$py/python
    cp -r "$py/rootfs/." "$root/"
    cp linux/python/cap/lib/*.py "$root/usr/lib/lab/"
    cp linux/python/cap/test/calls.py "$root/srv/app/app.py"
    printf 'PYTHONHOME=/usr\nPYTHONDONTWRITEBYTECODE=1\n' > "$root/etc/python.env"
    rtcmd="abi=cap slot=0+8 env=/etc/python.env dir=/usr::/usr:ro mem=128 tenant=6 template=rt shared=1 pool=64 tenants=/etc/tenants python /usr/lib/lab/serve.py"
    ttail="dir=/srv/app::/app:ro python /app/app.py"
  fi
  sed "s|\$| $ttail|" "$tenants" > "$root/etc/tenants"
  tar --format=ustar --owner=0 --group=0 -C "$root" -cf "$tmp/$lang.tar" .
  printf '%s\0' "abi=cap relay 8080 * lambda=8080 tenant=9 slot=8+4 core=0 link=@rt restarts=0" > "$tmp/cmd0"
  printf '%s\0' "abi=cap relay 8080 * lambda=8080 tenant=9 slot=8+4 core=1 link=@rt restarts=0" > "$tmp/cmd1"
  printf '%s\0' "$rtcmd" > "$tmp/cmd2"
  printf '%s\0' "abi=cap tenant=6 slot=0+8 builder=rt core=0" > "$tmp/cmd3"
  printf '%s\0' "abi=cap tenant=6 slot=0+8 runner=rt core=0" > "$tmp/cmd4"
  printf '%s\0' "abi=cap tenant=6 slot=0+8 runner=rt core=1" > "$tmp/cmd5"
  printf '%s\0' "abi=cap tenant=6 slot=0+8 runner=rt core=0" > "$tmp/cmd6"
  printf '%s\0' "abi=cap tenant=6 slot=0+8 runner=rt core=1" > "$tmp/cmd7"
  # The egress task: its own TCP (the host's switch named twice, to it,
  # allow=, and to the core, out=), and the registry's tenants (link=@rt),
  # to route calls to.
  printf '%s\0' "abi=cap egress allow=$host:$hport call_max=3 role=egress tenant=7 slot=12+4 core=1 tcp=own listen=egress out=$host:$hport link=@rt" > "$tmp/cmd8"
  loaders=(-device "loader,file=$rt,addr=0x47000000,force-raw=on"
    -device "loader,file=$relay,addr=0x47800000,force-raw=on"
    -device "loader,file=$egress,addr=0x47c00000,force-raw=on"
    -device "loader,file=$tmp/$lang.tar,addr=0x46000000,force-raw=on")
  for k in 0 1 2 3 4 5 6 7 8; do
    loaders+=(-device "loader,file=$tmp/cmd$k,addr=$(printf '0x%x' $((0x46ff0000 + k * 0x1000))),force-raw=on")
  done
}

qemu() {
  local secs=$1
  shift
  timeout "$secs" "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 1024M -smp 2 -display none \
    -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
    "${loaders[@]}" "$@"
}

cat > "$tmp/tenants" <<'T'
alpha tenant=20 call=svc,flaky
svc tenant=20 call=leaf
leaf tenant=20
flaky tenant=20 fetch=2 run_cpu_ms=1500
beta tenant=21
T

boot() {
  local lang=$1
  log="$tmp/$lang.log"
  stage "$lang" "$tmp/tenants"
  port="$(./port.sh)"
  qemu 500 -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:8080" -device virtio-net-pci,romfile=,netdev=n0 &
  qpid=$!
  python3 - "$lang" "$port" "$log" "$hport" < "$tmp/check.py" || fail "the $lang call checks failed"
  kill $qpid 2>/dev/null || true
  wait $qpid 2>/dev/null || true
  qpid=
  grep -aq -- "ok    link: process 8 (the egress task) may open connections to the tenants of registry rt" "$log" || fail "the egress task was not let link to the registry"
  grep -aq "abi=cap: a system call outside" "$log" && fail "a sandboxed task made a call outside the capability ABI"
  grep -aq "^FAIL" "$log" && fail "the core reported a failure"
  return 0
}

cat > "$tmp/check.py" <<'PY'
import http.client, json, re, sys, time, urllib.parse
lang, port, log, hport = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
L = {"js": "JS", "py": "Python"}[lang]

def get(tenant, route, timeout=120, **q):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    c.request("GET", f"{route}?{urllib.parse.urlencode(q)}", headers={"Host": f"{tenant}.example"})
    r = c.getresponse()
    b = r.read()
    assert r.status == 200, (tenant, route, q, r.status, b)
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

# The first call to svc: its layer is built meanwhile (the egress task
# waits for it), then it answers as it saw the call.
r = get("alpha", "/call", to="svc", p="/whoami?x=1")
assert r["ok"] and r["status"] == 201 and r["x"] == "yes", r
assert r["body"] == "GET host=svc path=/whoami?x=1 body=", r
r = get("alpha", "/call", to="svc", p="/whoami", m="POST", b="hi there")
assert r["ok"] and r["status"] == 201 and r["body"] == "POST host=svc path=/whoami body=hi there", r
print(f"ok    calls ({L}): alpha called svc, its first call waiting for svc's layer to be built; svc answered with its own status, fields and body, as it saw the call (Host: svc, the path and query, a POST's body)")

r = get("alpha", "/call", to="svc", p="/chain")
assert r["ok"] and r["status"] == 200, r
chain = json.loads(r["body"])
assert chain["via"] == "svc" and chain["leaf"]["ok"] and chain["leaf"]["body"].startswith("GET host=leaf path=/whoami"), chain
print(f"ok    calls ({L}): a chain, alpha -> svc -> leaf, answered end to end")

r = get("alpha", "/call", to="leaf", p="/whoami")
assert not r["ok"] and r["code"] == "HTTP-request-denied", r
r = get("beta", "/call", to="svc", p="/whoami")
assert not r["ok"] and r["code"] == "HTTP-request-denied", r
print(f"ok    calls ({L}): refused by the core: alpha's call to leaf (not on its call=), and any call from beta (no call=)")

for _ in range(2):
    r = get("alpha", "/many", to="svc", n=33, timeout=300)
    assert r["ok"] == 32 and r["failed"] == 1 and r["code"] == "HTTP-request-denied", r
print(f"ok    calls ({L}): alpha's 33rd call in a request refused (32 a request), 32 again in the next")

flip = f"http://10.0.2.2:{hport}/flip"
r = get("alpha", "/call", to="flaky", p="/flaky?" + urllib.parse.urlencode({"u": f"{flip}?k={lang}-get"}))
assert r["ok"] and r["status"] == 200 and r["body"] == "survived", r
r = get("alpha", "/call", to="flaky", p="/flaky?" + urllib.parse.urlencode({"u": f"{flip}?k={lang}-post"}), m="POST")
assert not r["ok"] and r["code"] == "connection-terminated", r
print(f"ok    calls ({L}): a GET whose run ended before it answered was sent again and answered; a POST that did the same was not sent again (connection-terminated)")

if lang == "js":
    r = get("alpha", "/par", to="svc", p="/slow", n=5)
    assert r["ok"] == 3 and r["failed"] == 2 and r["code"] == "connection-limit-reached", r
    print(f"ok    calls ({L}): five calls at once with call_max=3: three answered, two refused (connection-limit-reached)")

out = serial()
assert re.search(r"egress: tenant 20 alpha: call svc: GET -> 201, \d+ bytes", out), "the egress task did not log alpha's call"
assert re.search(r"egress: tenant 20 svc: call leaf: GET -> 201", out), "the egress task did not log svc's call to leaf"
assert re.search(r"egress: tenant 20 alpha: call flaky: GET -> 200, \d+ bytes in \d+ ms, sent 2 times", out), "the egress task did not log the GET sent again"
assert re.search(r"egress: tenant 20 alpha: call flaky: POST -> connection-terminated", out), "the egress task did not log the POST's end"
calls = re.findall(r"egress: tenant \d+ \S+: call .*", out)
assert calls and not any("/whoami" in c or "/flaky" in c for c in calls), "the egress task logged a path"
assert "egress: tenant 21" not in out, "beta reached the egress task"
for line in calls[:2]:
    print("      " + line.strip())
PY

for lang in $langs; do
  boot "$lang"
done

# call= naming another tenant's function, or a name no line has: the boot
# stops, naming it.
refused() {
  local why=$1
  log="$tmp/refused.log"
  stage js "$tmp/tenants"
  qemu 60 -nic none || true
  grep -aq -- "FAIL  core: process 2: tenants=/etc/tenants: $why" "$log" || fail "the boot was not refused ($why)"
}
printf 'alpha tenant=20 call=beta\nbeta tenant=21\n' > "$tmp/tenants"
refused "alpha: call=beta: beta is tenant 21's, not tenant 20's"
printf 'alpha tenant=20 call=svc,nobody\nsvc tenant=20\n' > "$tmp/tenants"
refused "alpha: call=nobody: no line names nobody"
echo "ok    calls: call= naming another tenant's function, or a name no line has, stops the boot"
echo "ok    calls: JS and Python tenants called their own tenant's functions through the egress task, routed to each function's layer and retried while it could not take them"
