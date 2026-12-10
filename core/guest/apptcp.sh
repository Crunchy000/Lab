#!/usr/bin/env bash
# The interpreters running their own TCP (tcp=own), no netd: QuickJS
# (linux/quickjs/test/http.js, through its "net" module) and CPython
# (linux/python/test/serve.py: asyncio and http.client), each linked with
# linux/apptcp, smoltcp behind the libc socket calls. Each first makes a
# request out to a server on the host (10.0.2.2, the one destination its
# out= allows), then serves HTTP/1.1 with keep-alive to the host: many
# requests on a few connections, a 64 KiB body, and /quit.
#   guest/apptcp.sh          both
#   guest/apptcp.sh qjs      one (qjs or python)
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
which=("$@")
[[ ${#which[@]} == 0 ]] && which=(qjs python)
tmp="$(mktemp -d)"
upid=
trap 'kill $upid 2>/dev/null || true; rm -rf "$tmp"' EXIT

# The host's server the apps call: one line naming the path asked for.
up="$(./port.sh)"
python3 - "$up" <<'PY' &
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = f"host saw {self.path}\n".encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
upid=$!

run() { # name elf base.tar cmdline memory tag what
  local name=$1 elf=$2 base=$3 cmd=$4 mem=$5 tag=$6 what=$7
  local port log="$tmp/$name.log"
  port="$(./port.sh)"
  printf '%s\0' "$cmd" > "$tmp/cmd0"
  timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m "$mem" -smp "${QEMU_SMP:-1}" -display none \
    -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
    -device "loader,file=$elf,addr=0x47000000,force-raw=on" \
    -device "loader,file=$base,addr=0x46000000,force-raw=on" \
    -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:8080" -device virtio-net-pci,romfile=,netdev=n0 &
  local qpid=$!
  if ! python3 - "$port" "$tag" "$what" <<'PY'
import http.client, sys, threading, time
port, tag, what = int(sys.argv[1]), sys.argv[2], sys.argv[3]

def conn(timeout=20):
    return http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)

def get(c, path):
    c.request("GET", path)
    r = c.getresponse()
    body = r.read()
    assert r.status == 200, f"{path}: HTTP {r.status}"
    return body

end = time.time() + 180
while True:
    try:
        c = conn(5)
        first = get(c, "/").decode()
        break
    except (OSError, http.client.HTTPException):
        if time.time() > end: raise
        time.sleep(0.5)
assert f"hello from {what} at EL0, its own TCP" in first, first
print(f"ok    {what} serves HTTP with its own TCP: {first.strip()}")

# Keep-alive: 4 connections, 50 requests each, at once.
errs, n = [], [0]
def worker():
    try:
        k = conn()
        for _ in range(50):
            assert b"its own TCP" in get(k, "/")
            n[0] += 1
        k.close()
    except Exception as e:
        errs.append(repr(e))
t0 = time.time()
ts = [threading.Thread(target=worker) for _ in range(4)]
for t in ts: t.start()
for t in ts: t.join()
assert not errs and n[0] == 200, (n[0], errs)
print(f"ok    200 requests on 4 kept-alive connections ({200 / (time.time() - t0):.0f} req/s under QEMU)")

big = get(c, "/big")
assert big == b"".join(bytes([97 + i % 26]) * 16 for i in range(4096)), "64 KiB body corrupted"
print("ok    a 64 KiB body arrived intact")
try:
    get(c, "/quit")
except (OSError, http.client.HTTPException):
    pass
PY
  then kill $qpid 2>/dev/null || true; cp "$log" /tmp/apptcp-$name.log; cat "$log"; echo "FAIL  $what over its own TCP"; exit 1; fi
  wait $qpid || true
  [[ -n ${APPTCP_LOG:-} ]] && cp "$log" "$APPTCP_LOG.$name"
  need() { grep -aqF -- "$1" "$log" || { cat "$log"; echo "FAIL  $what: $2"; exit 1; }; }
  need "$tag: client 200 host saw /from-$name" "its request out to the host did not come back"
  echo "ok    $what made a request out with its own TCP: $(grep -ao "$tag: client .*" "$log" | head -1 | cut -d' ' -f3-)"
  need "ok    own tcp: process 0 runs its own TCP" "the core did not start it with its own TCP"
  # 203 requests: the first, 200, /big and /quit (more if a first try at
  # the first timed out while it started).
  local served
  served=$(grep -ao "$tag: served [0-9]*" "$log" | head -1 | cut -d' ' -f3)
  [[ ${served:-0} -ge 203 ]] || { cat "$log"; echo "FAIL  $what: it counted ${served:-no} requests, not 203"; exit 1; }
  need "app exited normally after 0 restarts" "it did not exit cleanly"
  if grep -a "netd" "$log" | grep -vq "netd egress"; then echo "FAIL  $what: a netd ran"; exit 1; fi
  echo "ok    $what: no netd; it exited cleanly"
}

for w in "${which[@]}"; do
  case $w in
    qjs)
      qjs=linux/quickjs/out/qjs
      [[ -x $qjs ]] || linux/quickjs/build.sh
      rm -rf "$tmp/root" && mkdir -p "$tmp/root/app"
      cp -r linux/rootfs/. "$tmp/root/"
      cp linux/quickjs/test/http.js "$tmp/root/app/"
      tar --format=ustar --owner=0 --group=0 -C "$tmp/root" -cf "$tmp/js.tar" .
      run js "$qjs" "$tmp/js.tar" "qjs /app/http.js $up tcp=own out=10.0.2.2:$up mem=64" 256M js QuickJS
      ;;
    python)
      py=linux/python/out
      [[ -x $py/python && -f $py/rootfs/usr/lib/python314.zip ]] || linux/python/build.sh
      rm -rf "$tmp/root" && mkdir -p "$tmp/root/app"
      cp -r linux/rootfs/. "$py/rootfs/." "$tmp/root/"
      cp linux/python/test/serve.py "$tmp/root/app/"
      printf 'PYTHONHOME=/usr\nPYTHONDONTWRITEBYTECODE=1\n' > "$tmp/root/etc/python.env"
      tar --format=ustar --owner=0 --group=0 -C "$tmp/root" -cf "$tmp/py.tar" .
      run python "$py/python" "$tmp/py.tar" "python /app/serve.py $up tcp=own out=10.0.2.2:$up env=/etc/python.env mem=128 slot=0+16" 512M py CPython
      ;;
    *) echo "apptcp.sh: qjs or python, not $w" >&2; exit 2 ;;
  esac
done
