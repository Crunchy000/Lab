#!/usr/bin/env bash
# Many connections at once. One tokio + hyper server with conns=400 and its
# own netd; from the host, 300 keep-alive connections are opened, 5 ms
# apart, and held open together; each sends a request, and every one must
# be answered, then each sends a second request on the same connection. The
# core's limits used to be 64 descriptors and 96 connections per process and
# 160 sockets on the machine.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
(cd linux/web && cargo build --release -q)
(cd linux/netd && cargo build --release -q)
elf=linux/web/target/aarch64-unknown-linux-musl/release/web
netd=linux/netd/target/aarch64-unknown-linux-musl/release/netd
tmp="$(mktemp -d)"
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
printf 'net=8080 conns=400 web 8080\0' > "$tmp/cmd0"
printf 'netd for=0\0' > "$tmp/cmd1"
port="${HTTPD_PORT:-$(./port.sh)}"
log="$tmp/serial.log"
timeout 600 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt -cpu cortex-a57 -m 512M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -device "loader,file=$elf,addr=0x47000000,force-raw=on" \
  -device "loader,file=$netd,addr=0x47400000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  -global virtio-mmio.force-legacy=false \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-device,rng=rng0 \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:8080" -device virtio-net-device,netdev=n0 &
qpid=$!
trap 'kill $qpid 2>/dev/null || true; rm -rf "$tmp"' EXIT

python3 - "$port" "$log" <<'PY'
import socket, sys, time
port, log = int(sys.argv[1]), sys.argv[2]
N = int(__import__("os").environ.get("N", "300"))
end = time.time() + 180
while True:
    try:
        socket.create_connection(("127.0.0.1", port), timeout=5).close(); break
    except OSError:
        if time.time() > end: raise
        time.sleep(0.5)
time.sleep(2)
def ask(s):
    s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
def answer(s):
    buf = b""
    while b"\r\n\r\n" not in buf:
        c = s.recv(4096)
        if not c: return None
        buf += c
    head, _, body = buf.partition(b"\r\n\r\n")
    n = next(int(l.split(b":")[1]) for l in head.split(b"\r\n") if l.lower().startswith(b"content-length"))
    while len(body) < n:
        c = s.recv(4096)
        if not c: return None
        body += c
    return head.split(b"\r\n")[0]
socks = []
t0 = time.time()
for i in range(N):
    socks.append(socket.create_connection(("127.0.0.1", port), timeout=30))
    # QEMU's user network takes the host's connections from a listening
    # socket with a backlog of 1: the host holds at most two that QEMU has
    # not accepted yet and drops the next SYN, which is sent again only after
    # a second. Back to back, about one connection in three waited that
    # second (80 to 110 s for the 300, set by how soon the host wakes QEMU,
    # not by the core). 5 ms apart, none waits and the 300 open in 1.6 s.
    time.sleep(0.005)
for s in socks: ask(s)
ok = sum(1 for s in socks if (answer(s) or b"").endswith(b"200 OK"))
t1 = time.time()
print(f"ok    {ok} of {N} connections open at once answered ({t1 - t0:.1f} s)")
assert ok == N, (ok, N)
for s in socks: ask(s)
def answer_or_none(s):
    try:
        return answer(s)
    except OSError as e:
        return None
res = [answer_or_none(s) for s in socks]
ok2 = sum(1 for r in res if (r or b"").endswith(b"200 OK"))
if ok2 != N:
    bad = [i for i, r in enumerate(res) if not (r or b"").endswith(b"200 OK")]
    print("second round failures at", bad[:20], "...")
    for i in bad[:3]:
        try:
            ask(socks[i]); print("  nudge", i, answer(socks[i]), answer(socks[i]))
        except OSError as e:
            print("  nudge", i, "failed:", e)
print(f"ok    {ok2} of {N} answered again on the same connections ({time.time() - t1:.1f} s)")
assert ok2 == N
for s in socks: s.close()
PY
grep -a "restarting it\|panicked at" "$log" && { echo "FAIL  a process was restarted"; tail -30 "$log"; exit 1; }
echo "ok    300 connections at once on one process"
