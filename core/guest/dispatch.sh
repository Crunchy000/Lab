#!/usr/bin/env bash
# HTTP into a sandbox (../CAPABI.md): the TCP relay (linux/relay, a Linux
# task with its own TCP) hands each connection from the host to the HTTP
# dispatcher (linux/dispatch: Rust over wasi-libc, `abi=cap`, WASI preview 1
# calls only) through the dispatcher's listener (`listen=api`, `link=api`).
# The relay reads none of the bytes; HTTP is parsed in the sandbox.
#
# From the host: GET /, 200 requests on 4 kept-alive connections, a 256 KiB
# POST echoed, a 64 KiB reply, three pipelined requests on one write, 404,
# 405, a malformed request (400), a body over 1 MiB (413), a chunked one
# (501), /info; then /crash (the dispatcher panics, the core restarts it,
# requests are answered again), and /quit.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
linux/wasilibc/build.sh >/dev/null
(cd linux/dispatch && cargo build --release -q)
(cd linux/relay && cargo build --release -q)
disp=linux/dispatch/target/aarch64-unknown-none/release/dispatch
relay=linux/relay/target/aarch64-unknown-linux-musl/release/relay
tmp="$(mktemp -d)"
qpid=
trap 'kill $qpid 2>/dev/null || true; rm -rf "$tmp"' EXIT
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
log="$tmp/serial.log"
port="$(./port.sh)"
printf '%s\0' "abi=cap listen=api restarts=3 dispatch" > "$tmp/cmd0"
printf '%s\0' "relay api 8080 link=api tcp=own restarts=0" > "$tmp/cmd1"
timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 512M -smp "${QEMU_SMP:-1}" -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -device "loader,file=$disp,addr=0x47000000,force-raw=on" \
  -device "loader,file=$relay,addr=0x47400000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:8080" -device virtio-net-pci,romfile=,netdev=n0 &
qpid=$!

fail() {
  echo "FAIL  $1"
  echo "--- serial log, last 80 lines"
  tail -n 80 "$log"
  exit 1
}

python3 - "$port" <<'PY' || fail "the HTTP checks failed"
import http.client, json, socket, sys, threading, time
port = int(sys.argv[1])

def conn(timeout=20):
    return http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)

def req(c, method, path, body=None, headers={}):
    c.request(method, path, body=body, headers=headers)
    r = c.getresponse()
    return r.status, r.read(), r

def wait_up(what):
    end = time.time() + 180
    while True:
        try:
            c = conn(5)
            s, b, _ = req(c, "GET", "/")
            if s == 200:
                return c, b
        except (OSError, http.client.HTTPException):
            pass
        if time.time() > end:
            raise SystemExit(f"FAIL  no answer {what}")
        time.sleep(0.5)

def raw(data, timeout=20):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.sendall(data)
    out = b""
    while True:
        try:
            k = s.recv(65536)
        except socket.timeout:
            break
        if not k:
            break
        out += k
    s.close()
    return out

c, first = wait_up("at boot")
assert b"Rust on wasi-libc, WASI preview 1 calls only" in first, first
print(f"ok    dispatch: GET / through the relay: {first.decode().strip()}")

errs, n = [], [0]
def worker():
    try:
        k = conn()
        for _ in range(50):
            s, b, _ = req(k, "GET", "/health")
            assert s == 200 and b == b"ok\n", (s, b)
            n[0] += 1
        k.close()
    except Exception as e:
        errs.append(repr(e))
t0 = time.time()
ts = [threading.Thread(target=worker) for _ in range(4)]
for t in ts: t.start()
for t in ts: t.join()
assert not errs and n[0] == 200, (n[0], errs)
print(f"ok    dispatch: 200 requests on 4 kept-alive connections ({200 / (time.time() - t0):.0f} req/s under QEMU)")

body = bytes((i * 7 + 3) % 251 for i in range(256 * 1024))
s, b, _ = req(c, "POST", "/echo", body=body, headers={"Content-Type": "application/octet-stream"})
assert s == 200 and b == body, (s, len(b))
print("ok    dispatch: a 256 KiB POST came back intact")

s, b, _ = req(c, "GET", "/big")
assert s == 200 and b == b"".join(bytes([97 + i % 26]) * 16 for i in range(4096)), (s, len(b))
print("ok    dispatch: a 64 KiB reply arrived intact")

out = raw(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\nPOST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhelloGET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
assert out.count(b"HTTP/1.1 200 OK") == 3 and b"\r\n\r\nhello" in out, out
print("ok    dispatch: three pipelined requests in one write, three answers in order")

for method, path, code in [("GET", "/nowhere", 404), ("DELETE", "/echo", 405)]:
    s, _, _ = req(c, method, path)
    assert s == code, (method, path, s)
out = raw(b"\x01\x02 not http\r\n\r\n")
assert out.startswith(b"HTTP/1.1 400 "), out
out = raw(b"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 2000000\r\n\r\n")
assert out.startswith(b"HTTP/1.1 413 "), out
out = raw(b"POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
assert out.startswith(b"HTTP/1.1 501 "), out
print("ok    dispatch: 404, 405, a malformed request 400, a body over 1 MiB 413, a chunked one 501")

s, b, _ = req(c, "GET", "/info")
info = json.loads(b)
assert s == 200 and info["served"] >= 205 and len(info["random"]) == 16, info
print(f"ok    dispatch: /info {b.decode().strip()}")

try:
    s, b, _ = req(conn(10), "GET", "/crash")
    raise SystemExit(f"FAIL  /crash answered {s}")
except (OSError, http.client.HTTPException):
    pass
c, _ = wait_up("after /crash")
print("ok    dispatch: /crash ended its connection unanswered, and the restarted dispatcher answers again")

s, b, _ = req(c, "GET", "/quit")
assert s == 200, s
PY
for _ in $(seq 60); do grep -aq "dispatch: served" "$log" && break; sleep 0.5; done
kill $qpid 2>/dev/null || true
wait $qpid 2>/dev/null || true
need() { grep -aq -- "$1" "$log" || fail "$2"; }
need "ok    abi: process 0 may use only the capability ABI" "the dispatcher was not started with abi=cap"
need "ok    link: process 1 may open connections to listener api of process 0" "the relay was not allowed the listener"
need "dispatch: panic: asked to crash by /crash" "the dispatcher did not report its panic"
need "restarting it (restart #1)" "the core did not restart the dispatcher"
need "dispatch: served" "the dispatcher did not quit cleanly"
grep -aq "abi=cap: a system call outside" "$log" && fail "the dispatcher made a call outside the capability ABI"
grep -a "dispatch: served\|relay: [0-9]* connections" "$log" | tail -2
echo "ok    dispatch: HTTP parsed and answered in a capability-only sandbox, behind a relay that reads none of it"
