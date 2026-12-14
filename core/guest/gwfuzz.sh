#!/usr/bin/env bash
# Hostile network input to the functions path: the shared gateway (relay,
# the verified h1.rs heads) and a registry of tenants behind it, on the
# fuzz build of the core (fuzz.rs: the proven invariants re-checked after
# every call, a violation stops the machine).
#
#   process 0, 1  the gateway, two copies (lambda=8080, one per core)
#   process 2     the shared runtime (GW_RT: dispatch, Rust on wasi-libc;
#                 jsrt, JavaScript; or python, CPython 3.14), with a
#                 tenants file: alpha, zulu and canary
#   process 3     the builder, 4 and 5 runners
#
# From the host, for FUZZ_SECS, several clients at once, each connection
# for one tenant (alpha or zulu) only:
#
#   * random bytes;
#   * requests built from the input and then broken: any method and
#     target, extra and repeated headers, Content-Length right, wrong,
#     negative, huge or twice, chunked bodies whole or broken, Expect,
#     Upgrade, obs-fold, HTTP/1.0, several pipelined, a byte or three
#     changed anywhere, sent in pieces, the client's side shut after it,
#     or the connection reset part way;
#   * slow clients (a head a byte at a time), idle connections, bursts of
#     connections that send half a head and wait, bodies cut off midway;
#   * bodies of random bytes to the handlers (/echo), each with a token
#     made for that connection.
#
# Meanwhile tenant canary is asked for every 250 ms on a connection of its
# own, and must answer each time within 10 s. No response on any
# connection may hold a token sent on another connection, or another
# tenant's greeting: a response is never given to the wrong client. The
# core must stop for no violation, and neither copy of the gateway may
# fault.
#
#   FUZZ_SECS=60 FUZZ_SEED=1 GW_RT=jsrt guest/gwfuzz.sh
set -euo pipefail
cd "$(dirname "$0")"
secs="${FUZZ_SECS:-60}"
seed="${FUZZ_SEED:-$RANDOM}"
rt="${GW_RT:-dispatch}"
cargo build --release --features fuzz --bin core --target-dir target/fuzz -q
kernel=target/fuzz/aarch64-unknown-none/release/core
linux/wasilibc/build.sh >/dev/null
(cd linux/relay && cargo build --release -q)
relay=linux/relay/target/aarch64-unknown-none/release/relay
tmp="$(mktemp -d)"
mkdir -p "$tmp/root/etc" "$tmp/root/srv/app"
cp -r linux/rootfs/. "$tmp/root/"
# Per runtime: its image, where its tenants' code is, what the template
# runs, and what a tenant's GET / answers (%s: the tenant).
targs=""; tcmd="$rt"
case "$rt" in
  dispatch)
    (cd linux/dispatch && cargo build --release -q)
    prog=linux/dispatch/target/aarch64-unknown-none/release/dispatch
    pimg=" image=0"; rimg=" image=2"; code=""; envf=""
    greet='hello from tenant %s' ;;
  jsrt)
    linux/jsrt/build.sh linux/jsrt/test/app.js >/dev/null
    prog=linux/jsrt/target/aarch64-unknown-none/release/jsrt
    cp linux/jsrt/test/app.js "$tmp/root/srv/app/app.js"
    printf 'GREETING=hello from env\nJSRT_RUN_MS=1000\nJSRT_REQUEST_MS=3000\n' > "$tmp/root/srv/app/jsrt.env"
    # jsrt takes eight 1 MiB image slots, the gateway four after them.
    pimg=" slot=0+8"; rimg=" slot=8+4"; code=" dir=/srv/app::/app:ro"; envf=" env=/srv/app/jsrt.env"
    greet='hello from jsrt' ;;
  python)
    py=linux/python/out-cap
    [[ -x $py/python && -f $py/rootfs/usr/lib/python314.zip ]] || linux/python/cap/build.sh >/dev/null
    prog=$py/python
    cp -r "$py/rootfs/." "$tmp/root/"
    cp linux/python/cap/lib/*.py "$tmp/root/usr/lib/lab/"
    printf 'PYTHONHOME=/usr\nPYTHONDONTWRITEBYTECODE=1\n' > "$tmp/root/etc/python.env"
    # Each tenant's app in its own directory, naming itself.
    for t in alpha zulu canary; do
      mkdir -p "$tmp/root/srv/$t"
      cat > "$tmp/root/srv/$t/app.py" <<APP
NAME = "$t"


def handle(request):
    if request.path == "/echo":
        return request.body
    return f"hello from tenant {NAME}\n"
APP
    done
    pimg=" slot=0+8"; rimg=" image=2"; code=" dir=/srv/%s::/app:ro"; envf=""
    targs=" mem=128 env=/etc/python.env dir=/usr::/usr:ro"; tcmd="python /usr/lib/lab/serve.py"
    greet='hello from tenant %s' ;;
  *) echo "gwfuzz.sh: GW_RT is dispatch, jsrt or python" >&2; exit 2 ;;
esac
{
  for t in alpha:20 zulu:21 canary:22; do
    n="${t%%:*}"
    if [[ $rt == python ]]; then
      echo "$n tenant=${t##*:}${code//%s/$n} python /app/app.py"
    else
      echo "$n tenant=${t##*:}$code $rt $n"
    fi
  done
} > "$tmp/root/etc/tenants"
tar --format=ustar --owner=0 --group=0 -C "$tmp/root" -cf "$tmp/base.tar" .
printf '%s\0' "abi=cap relay 8080 * lambda=8080 tenant=9$rimg core=0 link=@rt restarts=0" > "$tmp/cmd0"
printf '%s\0' "abi=cap relay 8080 * lambda=8080 tenant=9$rimg core=1 link=@rt restarts=0" > "$tmp/cmd1"
printf '%s\0' "abi=cap tenant=6$pimg$targs template=rt shared=1 pool=64 tenants=/etc/tenants$envf $tcmd" > "$tmp/cmd2"
printf '%s\0' "abi=cap tenant=6$pimg builder=rt core=0" > "$tmp/cmd3"
printf '%s\0' "abi=cap tenant=6$pimg runner=rt core=0" > "$tmp/cmd4"
printf '%s\0' "abi=cap tenant=6$pimg runner=rt core=1" > "$tmp/cmd5"
log="$tmp/serial.log"
port="$(./port.sh)"
echo "gwfuzz.sh: seed $seed, $secs s, runtime $rt"
timeout $((secs + 300)) "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 1280M -smp 2 -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "$kernel" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -device "loader,file=$prog,addr=0x47000000,force-raw=on" \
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
trap 'kill $qpid 2>/dev/null || true; cp "$log" /tmp/gwfuzz-last.log 2>/dev/null; rm -rf "$tmp"' EXIT

python3 -I - "$port" "$log" "$qpid" "$secs" "$seed" "$greet" <<'PY'
import http.client, os, random, re, socket, struct, sys, threading, time
port, log, qpid, secs, seed, greet = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]), sys.argv[6]
TENANTS = ["alpha", "zulu"]

def text():
    try:
        return open(log, "rb").read().decode(errors="replace")
    except OSError:
        return ""

def alive():
    try:
        os.kill(qpid, 0)
        return True
    except OSError:
        return False

def fail(why):
    print(f"FAIL  {why}")
    print("--- serial log, last 60 lines")
    print("\n".join(text().splitlines()[-60:]))
    sys.stdout.flush()
    os._exit(1)

def get(host, timeout=10):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    c.request("GET", "/", headers={"Host": host})
    r = c.getresponse()
    return r.status, r.read()

# Up: each tenant's first request builds its layer.
end = time.time() + 240
for t in TENANTS + ["canary"]:
    while True:
        try:
            s, b = get(f"{t}.example", timeout=30)
            if s == 200:
                break
        except (OSError, http.client.HTTPException):
            pass
        if time.time() > end or not alive():
            fail(f"tenant {t} never answered")
        time.sleep(0.5)
print("ok    gateway and tenants up; fuzzing")
sys.stdout.flush()

lock = threading.Lock()
tokens = {}           # token -> connection id
stats = {"conns": 0, "bytes": 0, "status": {}, "kinds": {}}
problems = []
stop = time.time() + secs

def note(kind, data):
    with lock:
        stats["conns"] += 1
        stats["bytes"] += len(data)
        stats["kinds"][kind] = stats["kinds"].get(kind, 0) + 1
        for m in re.finditer(rb"HTTP/1\.[01] (\d{3})", data):
            st = int(m.group(1))
            stats["status"][st // 100 * 100] = stats["status"].get(st // 100 * 100, 0) + 1

def token(cid, r):
    t = b"TOK%016x" % r.getrandbits(64)
    with lock:
        tokens[t] = cid
    return t

def check(cid, tenant, out):
    """No other connection's token, no other tenant's greeting."""
    for m in re.finditer(rb"TOK[0-9a-f]{16}", out):
        owner = tokens.get(m.group(0))
        if owner is not None and owner != cid:
            with lock:
                problems.append(f"connection {cid} ({tenant}) got connection {owner}'s token {m.group(0).decode()}")
    for other in TENANTS + ["canary"]:
        if other != tenant and f"hello from tenant {other}".encode() in out:
            with lock:
                problems.append(f"connection {cid} ({tenant}) got tenant {other}'s greeting")

def connect(timeout):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return s

def drain(s, until):
    out = b""
    while time.time() < until:
        try:
            s.settimeout(max(0.05, until - time.time()))
            k = s.recv(65536)
        except (socket.timeout, OSError):
            break
        if not k:
            break
        out += k
    return out

def reset(s):
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    s.close()

def request(r, tenant, tok):
    method = r.choice([b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"BREW", b"G\x00T", b"get", b""])
    target = r.choice([b"/", b"/echo", b"/json?q=1", b"/nope", b"/%00", b"/" + b"a" * r.choice([10, 300, 9000]), b"*",
                       b"http://%s.example/echo" % tenant.encode(), b"/echo#frag", b"//echo", b"/../../etc/passwd", b""])
    version = r.choice([b"HTTP/1.1"] * 6 + [b"HTTP/1.0", b"HTTP/2.0", b"HTTP/1.1 ", b"http/1.1", b""])
    body = tok + bytes(r.getrandbits(8) for _ in range(r.choice([0, 1, 10, 100, 2000])))
    hdrs = [b"Host: %s.example%s" % (tenant.encode(), r.choice([b"", b":8080", b":0", b".", b" "]))]
    for _ in range(r.choice([0, 0, 1, 3, 40])):
        hdrs.append(r.choice([b"X-A: b", b"X-A:", b": nothing", b"X-Long: " + b"x" * r.choice([100, 9000]), b"Accept: */*",
                              b"Connection: close", b"Connection: keep-alive", b"Expect: 100-continue", b"Upgrade: websocket",
                              b"X-Fold: a\r\n b", b"X-Tok: " + tok, b"Host: %s.example" % tenant.encode(), b"Te: trailers",
                              b"Content-Type: text/plain", b"X-Bin: \x01\x7f\xff"]))
    framing = r.choice(["cl", "cl", "none", "badcl", "twocl", "chunked", "badchunked", "te+cl"])
    if framing == "cl":
        hdrs.append(b"Content-Length: %d" % len(body))
    elif framing == "badcl":
        hdrs.append(b"Content-Length: " + r.choice([b"-1", b"99999999999999999999", b"0x10", b" 5", b"5 5", b"+5", b"", b"%d" % (len(body) + r.choice([-3, 3, 70000]))]))
    elif framing == "twocl":
        hdrs += [b"Content-Length: %d" % len(body), b"Content-Length: %d" % (len(body) + 1)]
    elif framing in ("chunked", "badchunked", "te+cl"):
        hdrs.append(b"Transfer-Encoding: " + r.choice([b"chunked", b"chunked, gzip", b"gzip, chunked", b"Chunked", b"chunked "]))
        if framing == "te+cl":
            hdrs.append(b"Content-Length: %d" % len(body))
        pieces, at = [], 0
        while at < len(body):
            n = r.randint(1, 500)
            pieces.append(b"%x\r\n%s\r\n" % (len(body[at:at + n]), body[at:at + n]))
            at += n
        body = b"".join(pieces) + b"0\r\n\r\n"
        if framing == "badchunked":
            body = body.replace(b"\r\n", r.choice([b"\n", b"\r\n\r\n", b"\r"]), 1) if r.random() < 0.5 else body[: r.randint(0, len(body))] + b"zz\r\n"
    r.shuffle(hdrs) if r.random() < 0.2 else None
    head = method + b" " + target + b" " + version + b"\r\n" + b"\r\n".join(hdrs) + b"\r\n\r\n"
    return head + body

def mutate(r, b):
    b = bytearray(b)
    for _ in range(r.choice([0, 0, 1, 1, 2, 3])):
        if not b:
            break
        i = r.randrange(len(b))
        op = r.randrange(4)
        if op == 0:
            b[i] = r.getrandbits(8)
        elif op == 1:
            b[i:i] = r.choice([b"\r", b"\n", b"\0", b" ", b"\t", b":", b"\r\n", b"\xff"])
        elif op == 2:
            del b[i : i + r.randint(1, 8)]
        else:
            b[i:i] = b[i : i + r.randint(1, 64)]
    return bytes(b)

def client(n):
    r = random.Random(seed * 1000 + n)
    cid = 0
    while time.time() < stop:
        cid += 1
        me = n * 1_000_000 + cid
        tenant = r.choice(TENANTS)
        kind = r.choice(["garbage", "garbage", "mutated", "mutated", "mutated", "mutated", "pipelined", "pipelined", "slow", "idle", "midbody", "echo", "echo"])
        try:
            s = connect(10)
        except OSError as e:
            with lock:
                problems.append(f"could not connect: {e}")
            time.sleep(1)
            continue
        out = b""
        try:
            if kind == "garbage":
                s.sendall(bytes(r.getrandbits(8) for _ in range(r.choice([1, 16, 300, 5000]))))
                out = drain(s, time.time() + 1.5)
            elif kind in ("mutated", "pipelined"):
                k = 1 if kind == "mutated" else r.randint(2, 5)
                data = b"".join(request(r, tenant, token(me, r)) for _ in range(k))
                data = mutate(r, data)
                if r.random() < 0.3:
                    at = 0
                    while at < len(data):
                        step = r.randint(1, 200)
                        s.sendall(data[at : at + step])
                        at += step
                        time.sleep(r.choice([0, 0, 0.01, 0.1]))
                else:
                    s.sendall(data)
                end = r.random()
                if end < 0.15:
                    s.shutdown(socket.SHUT_WR)
                elif end < 0.25:
                    reset(s)
                    s = None
                if s is not None:
                    out = drain(s, time.time() + 2)
            elif kind == "slow":
                data = request(r, tenant, token(me, r))
                for i in range(min(len(data), r.randint(1, 30))):
                    s.sendall(data[i : i + 1])
                    time.sleep(r.choice([0.05, 0.2, 0.5]))
                out = drain(s, time.time() + 1)
            elif kind == "idle":
                time.sleep(r.choice([1, 3, 8]))
                out = drain(s, time.time() + 0.5)
            elif kind == "midbody":
                tok = token(me, r)
                s.sendall(b"POST /echo HTTP/1.1\r\nHost: %s.example\r\nContent-Length: 200000\r\n\r\n%s" % (tenant.encode(), tok + b"x" * r.randint(0, 5000)))
                time.sleep(r.choice([0, 0.5, 2]))
                if r.random() < 0.5:
                    reset(s)
                    s = None
            else:
                # A body of random bytes to the handler, kept alive for a few.
                for _ in range(r.randint(1, 4)):
                    tok = token(me, r)
                    body = tok + bytes(r.getrandbits(8) for _ in range(r.choice([0, 10, 1000, 60000])))
                    s.sendall(b"POST /echo HTTP/1.1\r\nHost: %s.example\r\nContent-Length: %d\r\n\r\n" % (tenant.encode(), len(body)) + body)
                    got = drain(s, time.time() + 10)
                    out += got
                    if tok not in got:
                        break
        except OSError:
            pass
        finally:
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
        note(kind, out)
        check(me, tenant, out)

def burst():
    r = random.Random(seed + 7)
    while time.time() < stop:
        socks = []
        for _ in range(r.choice([20, 60, 120])):
            try:
                s = connect(5)
                s.sendall(b"GET / HTTP/1.1\r\nHo")
                socks.append(s)
            except OSError:
                break
        time.sleep(r.choice([1, 3]))
        for s in socks:
            try:
                s.close()
            except OSError:
                pass
        time.sleep(r.choice([2, 5]))

canary = {"ok": 0, "slowest": 0.0}
def watch():
    while time.time() < stop:
        t0 = time.time()
        try:
            s, b = get("canary.example", timeout=10)
        except (OSError, http.client.HTTPException) as e:
            with lock:
                problems.append(f"canary: no answer ({e!r}) after {canary['ok']} answers")
            return
        if s != 200 or greet.replace("%s", "canary").encode() not in b:
            with lock:
                problems.append(f"canary: {s} {b[:80]!r}")
            return
        canary["ok"] += 1
        canary["slowest"] = max(canary["slowest"], time.time() - t0)
        time.sleep(0.25)

threads = [threading.Thread(target=client, args=(n,), daemon=True) for n in range(int(os.environ.get("GW_CLIENTS", "12")))]
threads += [threading.Thread(target=burst, daemon=True), threading.Thread(target=watch, daemon=True)]
for t in threads:
    t.start()
while time.time() < stop:
    t = text()
    if "FUZZ VIOLATION" in t or "guest panicked" in t or re.search(r"^FAIL  ", t, re.M):
        time.sleep(1)
        fail("the core stopped: a violation of the proven invariants, or a panic")
    if re.search(r"core: app\[?[01]\]? .*(fault|panicked)", t):
        fail("the gateway faulted")
    if not alive():
        fail("the machine stopped")
    with lock:
        if problems:
            fail("; ".join(problems[:5]))
    time.sleep(1)
for t in threads:
    t.join(timeout=30)
with lock:
    if problems:
        fail("; ".join(problems[:5]))
# Afterwards, every tenant still answers.
for t in TENANTS + ["canary"]:
    try:
        s, b = get(f"{t}.example", timeout=30)
    except (OSError, http.client.HTTPException) as e:
        fail(f"tenant {t}: no answer after the run ({e!r})")
    if s != 200:
        fail(f"tenant {t}: {s} after the run")
t = text()
if "FUZZ VIOLATION" in t or "guest panicked" in t:
    fail("the core stopped")
print(f"ok    gwfuzz: {stats['conns']} hostile connections ({', '.join(f'{k} {v}' for k, v in sorted(stats['kinds'].items()))}); responses by class {dict(sorted(stats['status'].items()))}")
print(f"ok    gwfuzz: no response reached the wrong connection or tenant; the canary answered {canary['ok']} requests throughout (slowest {canary['slowest']:.2f} s); every tenant answers after; no invariant violated")
PY
