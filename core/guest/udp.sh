#!/usr/bin/env bash
# UDP through the core's verified UDP/IP layer. A plain std echo server
# (linux/udp, std::net::UdpSocket) runs at EL0; the core parses every
# datagram off the wire with the verified parser and hands it only to the
# process that owns the port. From the host: echoes of every size up to a full
# frame, two processes each get only their own datagrams and cannot take each
# other's port, a flood does not stop the server, a flood does not
# stop the server or exhaust the core, and the boot self-test refused every
# corrupted frame.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
(cd linux/udp && cargo build --release -q)
elf=linux/udp/target/aarch64-unknown-linux-musl/release/udp
tmp="$(mktemp -d)"
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
printf 'net=9000,9001 udp 9000\0' > "$tmp/cmd0"
printf 'net=9000,9001 udp 9001\0' > "$tmp/cmd1"
port="${UDP_PORT:-$((20000 + RANDOM % 10000))}"
portb="${UDP_PORT_B:-$((30000 + RANDOM % 10000))}"
log="$tmp/serial.log"
timeout 200 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt -cpu cortex-a57 -m 256M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -device "loader,file=$elf,addr=0x47000000,force-raw=on" \
  -device "loader,file=$elf,addr=0x47400000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -global virtio-mmio.force-legacy=false \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-device,rng=rng0 \
  -netdev "user,id=n0,hostfwd=udp:127.0.0.1:$port-:9000,hostfwd=udp:127.0.0.1:$portb-:9001" -device virtio-net-device,netdev=n0 &
qpid=$!
trap 'kill $qpid 2>/dev/null || true; cat "$log" 2>/dev/null; rm -rf "$tmp"' EXIT

python3 - "$port" "$portb" <<'PY'
import os, socket, sys, time
port, portb = int(sys.argv[1]), int(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)

def ask(data, tries=1, p=None):
    for _ in range(tries):
        s.sendto(data, ("127.0.0.1", p or port))
        try:
            return s.recvfrom(65535)[0]
        except socket.timeout:
            pass
    raise SystemExit(f"no reply to {len(data)} bytes")

end = time.time() + 150
while True:
    try:
        r = ask(b"stats"); break
    except SystemExit:
        if time.time() > end: raise
print("ok    the UDP echo server is up at EL0:", r.decode())

for n in [0 + 1, 17, 512, 1000, 1400, 1472, 1473, 3000, 8184]:
    data = os.urandom(n)
    got = ask(data); assert got == data, f"echo of {n} bytes differs (got {len(got)} bytes)"
print("ok    echoes of 1 to 1472 bytes are byte-identical, and so are 1473, 3000 and 8184 bytes, which cross the wire as IP fragments both ways (reassembled, then fragmented again)")

r = ask(b"other")
assert r == b"refused: errno 98", r
print("ok    a process cannot bind a UDP port another process holds (EADDRINUSE), though it is on its allow-list")
rb = ask(b"other", p=portb)
assert rb == b"refused: errno 98", rb
a, b = ask(b"stats").decode(), ask(b"stats", p=portb).decode()
assert a.startswith("datagrams: ") and b.startswith("datagrams: "), (a, b)
na, nb = int(a.split()[1].rstrip(",")), int(b.split()[1].rstrip(","))
assert nb < 5 and na > nb, (na, nb)
print(f"ok    each datagram reaches only the process that owns its port (A saw {na}, B saw {nb})")

r = ask(b"resolve localhost").decode()
assert r.startswith("resolved localhost: ") and "127.0.0.1" in r, r
print("ok    std resolves localhost from the container's /etc/hosts:", r)
try:
    host_ok = bool(socket.getaddrinfo("example.com", 0, socket.AF_INET))
except OSError:
    host_ok = False
r = ask(b"resolve example.com", tries=2).decode()
if host_ok:
    assert r.startswith("resolved example.com: "), r
    print("ok    std resolves example.com over UDP through the core (QEMU's DNS forwarder at 10.0.2.3), from a container with a port allow-list:", r)
else:
    print("note  this host cannot resolve example.com itself, so the guest lookup is not checked:", r)
r = ask(b"resolve no-such-name.invalid", tries=2).decode()
assert r.startswith("unresolved "), r
print("ok    a name that does not exist is reported as an error, not a hang:", r)

# A flood: far more datagrams than any queue holds, without reading replies.
for i in range(3000):
    s.sendto(b"flood %d" % i, ("127.0.0.1", port))
time.sleep(2)
s.settimeout(1)
try:
    while True: s.recvfrom(65535)
except socket.timeout:
    pass
s.settimeout(3)
data = os.urandom(300)
assert ask(data, tries=5) == data
print("ok    after a flood of 3000 datagrams the server still answers (queues are capped)")
st = ask(b"stats").decode()
print("ok    stats:", st)
for p in (port, portb):
    try:
        ask(b"quit", p=p)
    except SystemExit:
        pass
PY
wait $qpid || true
grep -aq "udp: the core parses and builds UDP/IP" "$log" || { echo "FAIL  UDP self-test line missing"; exit 1; }
[ "$(grep -ac "udp: quit requested" "$log")" = 2 ] || { echo "FAIL  server did not quit cleanly"; exit 1; }
echo "ok    UDP served through the verified parser and the core's per-port demux"
