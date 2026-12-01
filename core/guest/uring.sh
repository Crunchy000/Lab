#!/usr/bin/env bash
# UDP over the core's rings: the std echo server (linux/udp) in ring mode
# posts receive buffers and replies through a submission ring in its own
# memory and reads results from a completion ring, one syscall per batch.
# The ring indices and entries the core reads are checked by verified code
# (src/uring.rs); this checks it end to end: the core refuses broken rings
# and bad entries (from inside the app), every size up to 8184 bytes echoes
# byte for byte (fragments included), a flood does not stop it, and the same
# load is run against the plain sendto/recvfrom server for comparison.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
(cd linux/udp && cargo build --release -q)
elf=linux/udp/target/aarch64-unknown-linux-musl/release/udp
tmp="$(mktemp -d)"
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$tmp"' EXIT
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .

boot() { # mode, host port, log
  printf 'net=9000 udp 9000 %s\0' "$1" > "$tmp/cmd-$1"
  timeout 200 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt -cpu cortex-a57 -m 256M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
    -nodefaults -no-reboot -serial "file:$3" -semihosting-config enable=on,target=native \
    -kernel target/aarch64-unknown-none/release/core \
    -device "loader,file=$elf,addr=0x47000000,force-raw=on" \
    -device "loader,file=$tmp/cmd-$1,addr=0x46ff0000,force-raw=on" \
    -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
    -global virtio-mmio.force-legacy=false \
    -netdev "user,id=n0,hostfwd=udp:127.0.0.1:$2-:9000" -device virtio-net-device,netdev=n0 &
}

client() { # port, what (full | rate)
python3 - "$1" "$2" <<'PY'
import os, socket, sys, time
port, what = int(sys.argv[1]), sys.argv[2]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
def ask(data, tries=1):
    for _ in range(tries):
        s.sendto(data, ("127.0.0.1", port))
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
if what == "full":
    print("ok    the ring echo server is up:", r.decode())
    for n in [1, 17, 512, 1000, 1472, 1473, 3000, 8184]:
        data = os.urandom(n)
        assert ask(data) == data, f"echo of {n} bytes differs"
    print("ok    echoes of 1 to 8184 bytes over the rings are byte-identical (1473 and up cross the wire as IP fragments)")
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
    print("ok    after a flood of 3000 datagrams the ring server still answers")
# Throughput: 16 datagrams of 64 bytes in flight for 3 seconds.
s.settimeout(0.5)
win, got, sent = 16, 0, 0
for _ in range(win):
    s.sendto(os.urandom(64), ("127.0.0.1", port)); sent += 1
t0 = time.time()
while time.time() - t0 < 3:
    try:
        s.recvfrom(65535); got += 1
    except socket.timeout:
        for _ in range(win):
            s.sendto(os.urandom(64), ("127.0.0.1", port)); sent += 1
        continue
    s.sendto(os.urandom(64), ("127.0.0.1", port)); sent += 1
rate = got / (time.time() - t0)
try:
    while True: s.recvfrom(65535)  # the echoes still in flight
except socket.timeout:
    pass
s.settimeout(3)
st = ask(b"stats").decode()
print(f"rate {rate:.0f} {st}")
try:
    ask(b"quit")
except SystemExit:
    pass
PY
}

pr="${UDP_PORT:-$((20000 + RANDOM % 10000))}"
boot ring "$pr" "$tmp/ring.log"
qr=$!
out=$(client "$pr" full) || { cat "$tmp/ring.log"; echo "$out"; exit 1; }
echo "$out" | grep '^ok'
wait $qr || true
grep -a '^udp: ' "$tmp/ring.log"
grep -aq "udp: ring checks: 6 of 6 held" "$tmp/ring.log" || { echo "FAIL  the core accepted a broken ring or a bad entry"; exit 1; }
grep -aq "udp: quit requested" "$tmp/ring.log" || { echo "FAIL  ring server did not quit cleanly"; exit 1; }
rr=$(echo "$out" | sed -n 's/^rate \([0-9]*\) .*/\1/p')
calls=$(echo "$out" | grep '^rate' | sed -n 's/.*ring calls: \([0-9]*\),.*/\1/p')
dg=$(echo "$out" | sed -n 's/^rate [0-9]* datagrams: \([0-9]*\),.*/\1/p')
echo "ok    ring server: $rr echoes/s, $dg datagrams in $calls ring calls"

pp="${UDP_PORT_B:-$((30000 + RANDOM % 10000))}"
boot plain "$pp" "$tmp/plain.log"
qp=$!
out=$(client "$pp" rate) || { cat "$tmp/plain.log"; exit 1; }
wait $qp || true
rp=$(echo "$out" | sed -n 's/^rate \([0-9]*\) .*/\1/p')
echo "ok    plain sendto/recvfrom server: $rp echoes/s (two syscalls per datagram)"
echo "ok    UDP over the core's rings: refused bad rings and entries, echoed every size, survived a flood"
