#!/usr/bin/env bash
# The edge proxy: TLS passthrough on one port, routed by server name and by
# the ECH config_id, without decrypting. `edge` (linux/edge) is an ordinary
# tenant process with its own netd; the ClientHello parse and the routing
# decision are the verified ../src/edge.rs. Its backends are real TLS servers
# on the host (edgetest/, Go's crypto/tls), two of them holding different ECH
# keys under the same public name. The core lets edge open connections only
# to the backends on its `out=` list.
#
# From the host, through the proxy:
#   * ECH with config 7 reaches backend A, ECH with config 9 reaches backend
#     B, both under the outer name public.example; each backend decrypts the
#     inner ClientHello and the client checks the certificate for the inner
#     (secret) name;
#   * a plain SNI name reaches its own backend;
#   * a name with no rule, plain text, and a ClientHello with an inner-type
#     ECH extension are refused;
#   * a pool member that is down is marked so by the health check and its
#     connections go to the other member; a backend that stops is marked
#     down, and up again when it is back;
#   * a pool member not on the `out=` list is never connected to (the core
#     refuses, and the host listener sees nothing);
#   * 24 ECH connections at once all reach the right backend;
#   * a client that trickles its ClientHello is closed at the `hello`
#     deadline, a spliced connection quiet both ways is closed after `idle`,
#     and clients past `maxconn` are closed at once.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
(cd linux/edge && cargo build --release -q)
(cd linux/netd && cargo build --release -q)
(cd edgetest && go build -o "${EDGETEST:-/tmp/edgetest}" .)
et="${EDGETEST:-/tmp/edgetest}"
edge=linux/edge/target/aarch64-unknown-linux-musl/release/edge
netd=linux/netd/target/aarch64-unknown-linux-musl/release/netd
tmp="$(mktemp -d)"
"$et" gen "$tmp/keys"
port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
pa=$(port); pb=$(port); pc=$(port); pdead=$(port); pstray=$(port); front=$(port)
mkdir -p "$tmp/root"
cp -r linux/rootfs/. "$tmp/root/"
cat > "$tmp/root/etc/edge.conf" <<EOF
listen 8443
check 500
pool a 10.0.2.2:$pdead 10.0.2.2:$pa
pool b 10.0.2.2:$pb
pool c 10.0.2.2:$pc
pool stray 10.0.2.2:$pstray
ech public.example 7 a
ech public.example 9 b
name public.example a
name plain.example c
name stray.example stray
hello 8000
idle 4
maxconn 24
EOF
tar --format=ustar --owner=0 --group=0 -C "$tmp/root" -cf "$tmp/base.tar" .
# $pstray is deliberately not on the out= list.
printf 'net=8443 conns=64 out=10.0.2.2:%s,10.0.2.2:%s,10.0.2.2:%s,10.0.2.2:%s edge\0' "$pa" "$pb" "$pc" "$pdead" > "$tmp/cmd0"
printf 'netd\0' > "$tmp/cmdn"
log="$tmp/serial.log"
"$et" serve "$tmp/keys" "A:$pa:7" "B:$pb:9" "C:$pc" > "$tmp/backends.log" 2>&1 &
bpid=$!
# A listener on the stray port that records whether anyone ever connects.
python3 - "$pstray" "$tmp/stray.log" <<'PY' &
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(8)
while True:
    c, _ = s.accept(); open(sys.argv[2], "a").write("connected\n"); c.close()
PY
spid=$!
timeout 400 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt -cpu cortex-a57 -m 256M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -device "loader,file=$edge,addr=0x47000000,force-raw=on" \
  -device "loader,file=$netd,addr=0x47400000,force-raw=on" \
  -device "loader,file=$tmp/cmdn,addr=0x46ff1000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -global virtio-mmio.force-legacy=false \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-device,rng=rng0 \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$front-:8443" -device virtio-net-device,netdev=n0 &
qpid=$!
trap 'kill $qpid $bpid $spid 2>/dev/null || true; cat "$log" 2>/dev/null; rm -rf "$tmp"' EXIT

python3 - "$et" "$tmp/keys" "$front" "$log" "$tmp/stray.log" "$pb" "$tmp" "$pdead" <<'PY'
import concurrent.futures, os, socket, subprocess, sys, time
et, keys, front, log, stray, pb, tmp, pdead = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5], sys.argv[6], sys.argv[7], sys.argv[8]
addr = f"127.0.0.1:{front}"

def dial(name, cid=None):
    args = [et, "dial", keys, addr, name] + ([str(cid)] if cid is not None else [])
    r = subprocess.run(args, capture_output=True, text=True, timeout=60)
    return r.stdout.strip()

def serial():
    if not os.path.exists(log):
        return ""  # QEMU has not opened it yet
    return open(log, "rb").read().decode("utf-8", "replace")

def wait_log(text, secs=60):
    end = time.time() + secs
    while text not in serial():
        if time.time() > end:
            raise SystemExit(f"FAIL  never saw {text!r} in the serial log")
        time.sleep(0.3)

end = time.time() + 200
while "edge: listening" not in serial():
    if time.time() > end: raise SystemExit("FAIL  edge never started")
    time.sleep(0.5)
print("ok    edge is up")

r = dial("secret-a.example", 7)
assert r == "backend A inner=secret-a.example ech=true client-ech=true", r
print("ok    ECH config 7 under public.example -> backend A, which decrypted the inner hello (inner name secret-a.example, certificate checked)")
r = dial("secret-b.example", 9)
assert r == "backend B inner=secret-b.example ech=true client-ech=true", r
print("ok    ECH config 9 under the same public name -> backend B (routed by config_id alone)")
r = dial("plain.example")
assert r == "backend C inner=plain.example ech=false client-ech=false", r
print("ok    plain SNI plain.example -> backend C")
r = dial("public.example")
assert r.startswith("backend A inner=public.example ech=false"), r
print("ok    the public name without ECH -> its name rule (backend A)")
r = dial("unrouted.example")
assert r.startswith("error:"), r
wait_log("name=unrouted.example no-ech -> refused")
print("ok    a name with no rule and no default is refused")

def raw(hexs):
    return subprocess.run([et, "raw", addr, hexs], capture_output=True, text=True, timeout=60).stdout.strip()
assert raw(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".hex()) == "closed"
print("ok    plain text on the TLS port is closed")

def hello(exts):
    body = bytes([3, 3]) + bytes(32) + bytes([0]) + bytes([0, 2, 0x13, 0x01]) + bytes([1, 0])
    e = b"".join(t.to_bytes(2, "big") + len(d).to_bytes(2, "big") + d for t, d in exts)
    body += len(e).to_bytes(2, "big") + e
    hs = bytes([1]) + len(body).to_bytes(3, "big") + body
    return bytes([22, 3, 1]) + len(hs).to_bytes(2, "big") + hs
sni = lambda n: (len(n) + 3).to_bytes(2, "big") + bytes([0]) + len(n).to_bytes(2, "big") + n
assert raw(hello([(0, sni(b"public.example")), (0xfe0d, bytes([1]))]).hex()) == "closed"
wait_log("name=public.example ech-inner -> refused")
print("ok    a ClientHello carrying an inner-type ECH extension on the wire is refused")
assert raw(hello([(0, sni(b"plain.example")), (0, sni(b"public.example"))]).hex()) == "closed"
print("ok    a ClientHello with two server_name extensions is refused")

wait_log(f"backend 10.0.2.2:{pdead} down")
print("ok    the health check marked pool a's dead member down; pool a still answers:")
for _ in range(4):
    r = dial("secret-a.example", 7)
    assert r.startswith("backend A inner=secret-a.example ech=true"), r
print("        4 of 4 ECH connections reached backend A")

r = dial("stray.example")
assert r.startswith("error:"), r
time.sleep(1)
assert not os.path.exists(stray), "edge reached a backend that is not on its out= list"
print("ok    a pool member not on the out= list is never connected to (the core refused; host listener saw nothing)")

with concurrent.futures.ThreadPoolExecutor(24) as ex:
    jobs = [ex.submit(dial, *(("secret-a.example", 7) if i % 2 else ("secret-b.example", 9))) for i in range(24)]
    res = [j.result() for j in jobs]
bad = [r for i, r in enumerate(res) if not r.startswith(f"backend {'A' if i % 2 else 'B'} inner=secret-{'a' if i % 2 else 'b'}.example ech=true")]
assert not bad, bad
print("ok    24 ECH connections at once, each at the backend holding its key")

# A client trickling its ClientHello a byte at a time is closed at the
# `hello` deadline (8 s), however steadily it sends.
import socket, ssl
s = socket.create_connection(("127.0.0.1", front), timeout=10)
t0 = time.time()
closed = None
for b in hello([(0, sni(b"plain.example"))]):
    try:
        s.sendall(bytes([b]))
        s.settimeout(0.3)
        if s.recv(1) == b"":
            closed = time.time() - t0
            break
    except socket.timeout:
        pass
    except OSError:
        closed = time.time() - t0
        break
    if time.time() - t0 > 20:
        break
s.close()
assert closed is not None and 7 <= closed <= 12, f"trickling client not closed at the 8 s deadline ({closed})"
print(f"ok    a client trickling its ClientHello was closed after {closed:.1f} s (hello 8000)")

# A spliced connection with nothing moving either way is closed after `idle` (4 s).
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
t = ctx.wrap_socket(socket.create_connection(("127.0.0.1", front), timeout=15), server_hostname="plain.example")
# The backend answers at once, then says nothing more; read until the end.
t0 = time.time()
got = b"x"
while got:
    try:
        got = t.recv(4096)
    except (ssl.SSLError, OSError):
        got = b""
    if got:
        t0 = time.time()
quiet = time.time() - t0
t.close()
assert 3 <= quiet <= 10, f"idle connection not closed after 4 s ({quiet:.1f} s)"
wait_log("closed a connection idle for 4 s")
print(f"ok    a spliced connection quiet both ways was closed after {quiet:.1f} s (idle 4)")

# Past `maxconn` (24), a client is closed at once (the edge logs why); the
# ones before it wait for their ClientHello as usual.
held = [socket.create_connection(("127.0.0.1", front), timeout=10) for _ in range(32)]
end = time.time() + 20
while time.time() < end and open(log, errors="replace").read().count("(maxconn)") < 1:
    time.sleep(0.2)
n = open(log, errors="replace").read().count("(maxconn)")
for h in held:
    h.close()
assert 1 <= n <= 8, f"{n} of 32 clients refused for maxconn 24"
print(f"ok    32 clients at once against maxconn 24: {n} refused at once")
time.sleep(2.5)

# Backend B goes away: the health check marks it down; back, and it is up again.
subprocess.run(["pkill", "-f", f"edgetest serve {tmp}/keys"], check=False)
wait_log(f"backend 10.0.2.2:{pb} down")
r = dial("secret-b.example", 9)
assert r.startswith("error:"), r
print("ok    backend B stopped: marked down by the health check, its connections refused")
p = subprocess.Popen([et, "serve", keys, f"B:{pb}:9"], stdout=subprocess.DEVNULL)
wait_log(f"backend 10.0.2.2:{pb} up")
r = dial("secret-b.example", 9)
assert r.startswith("backend B inner=secret-b.example ech=true"), r
p.kill()
print("ok    backend B back: marked up, ECH connections reach it again")
PY
echo "ok    edge: TLS passthrough by name and ECH config_id; the proxy never decrypted"
