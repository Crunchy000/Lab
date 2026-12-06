#!/usr/bin/env bash
# A burst of connections larger than the listener's backlog. One tokio +
# hyper server with conns=400 (a backlog of 128 listening sockets) and its
# own netd, on a network that is a UDP socket to this script (QEMU's dgram
# netdev, no host TCP stack in between): 300 SYNs from 300 ports are sent
# at once, as many clients arriving together would, and each client sends
# its SYN again after a second without an answer, as a client's TCP does.
#
# Every one must be answered in full with 200, and none refused. The 128
# listening sockets take the first 128; the others must wait for the next
# try, as a full accept queue makes them wait on Linux. Until December 2026
# netd answered them with a reset (no listening socket free), which a
# client takes as the connection refused: 172 of these 300 were refused.
# (conns.sh opens 300 through QEMU's user network, which spaces them out:
# it saw this only on GitHub's runners, never locally.)
#
# On four cores (QEMU_SMP=4) more than 256 messages wait for netd at once.
# Until December 2026 netd lost one each time that happened; here it cost
# one or two answers in every run their header (the body came alone).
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
# The VM's end and ours of the dgram network.
vm="$(./port.sh udp)"
us="$(./port.sh udp)"
log="$tmp/serial.log"
timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt -cpu cortex-a57 -m 512M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -device "loader,file=$elf,addr=0x47000000,force-raw=on" \
  -device "loader,file=$netd,addr=0x47400000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  -global virtio-mmio.force-legacy=false \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-device,rng=rng0 \
  -netdev "dgram,id=n0,local.type=inet,local.host=127.0.0.1,local.port=$vm,remote.type=inet,remote.host=127.0.0.1,remote.port=$us" \
  -device virtio-net-device,netdev=n0 &
qpid=$!
trap 'kill $qpid 2>/dev/null || true; rm -rf "$tmp"' EXIT

python3 - "$us" "$vm" "${N:-300}" <<'PY'
import collections, socket, struct, sys, time

us, vm, N = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
PORT = 8080
OUR_MAC, OUR_IP, VM_IP = bytes.fromhex("525400123502"), bytes([10, 0, 2, 2]), bytes([10, 0, 2, 15])
REQ = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"

def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff

def eth(dst, kind, payload):
    f = dst + OUR_MAC + struct.pack("!H", kind) + payload
    return f + b"\0" * max(0, 60 - len(f))

def arp(op, dst_mac, dst_ip):
    return eth(dst_mac if op == 2 else b"\xff" * 6, 0x0806,
               struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + OUR_MAC + OUR_IP + (dst_mac if op == 2 else b"\0" * 6) + dst_ip)

def tcp(mac, sport, seq, ack, flags, data=b""):
    opts = struct.pack("!BBH", 2, 4, 1460) if flags & 2 else b""
    th = struct.pack("!HHIIBBHHH", sport, PORT, seq, ack, (20 + len(opts)) // 4 << 4, flags, 65535, 0, 0) + opts
    c = csum(OUR_IP + VM_IP + struct.pack("!BBH", 0, 6, len(th) + len(data)) + th + data)
    th = th[:16] + struct.pack("!H", c) + th[18:]
    ih = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(th) + len(data), sport, 0x4000, 64, 6, 0) + OUR_IP + VM_IP
    ih = ih[:10] + struct.pack("!H", csum(ih)) + ih[12:]
    return eth(mac, 0x0800, ih + th + data)

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
s.bind(("127.0.0.1", us))
s.settimeout(0.1)
send = lambda f: s.sendto(f, ("127.0.0.1", vm))

def frames():
    """Frames from the VM until the timeout: ('tcp', ...) for TCP from the
    server's port; its ARP requests for us are answered on the way."""
    try:
        while True:
            f = s.recv(65536)
            if len(f) < 34:
                continue
            kind = struct.unpack("!H", f[12:14])[0]
            if kind == 0x0806 and f[20:22] == b"\0\2" and f[28:32] == VM_IP:
                yield ("arp", f[22:28])
            elif kind == 0x0806 and f[20:22] == b"\0\1" and f[38:42] == OUR_IP:
                send(arp(2, f[22:28], f[28:32]))
            elif kind == 0x0800 and f[23] == 6:
                ip = f[14:]
                ihl = (ip[0] & 15) * 4
                t = ip[ihl:struct.unpack("!H", ip[2:4])[0]]
                sp, dp, seq, ack, off, fl = struct.unpack("!HHIIBB", t[:14])
                if sp == PORT:
                    yield ("tcp", dp, seq, fl, t[(off >> 4) * 4:])
    except socket.timeout:
        return

# The VM's MAC, then a listener: a probe SYN must be answered (then reset).
mac, end, probe = None, time.time() + 180, 1000
while time.time() < end and mac is None:
    send(arp(1, None, VM_IP))
    for k, *rest in frames():
        if k == "arp":
            mac = rest[0]
            break
assert mac, "FAIL  the VM never answered ARP"
up = False
while time.time() < end and not up:
    probe += 1
    send(tcp(mac, probe, 100, 0, 2))
    for k, *rest in frames():
        if k == "tcp" and rest[0] == probe and rest[2] & 0x12 == 0x12:
            send(tcp(mac, probe, 101, 0, 4))
            up = True
            break
    time.sleep(0.5)
assert up, "FAIL  nothing listens on port 8080"
time.sleep(2)
for _ in frames():
    pass

# The burst: one connection per source port, each a small client's TCP.
c = {20000 + i: {"st": "syn", "syns": 1, "irs": 0, "body": b"", "sent": 0.0} for i in range(N)}
t0 = time.time()
for sp in c:
    send(tcp(mac, sp, 5000, 0, 2))
resets, deadline = 0, t0 + 60
while time.time() < deadline and any(x["st"] in ("syn", "open") for x in c.values()):
    now = time.time()
    for sp, x in c.items():
        # A SYN or a request with no answer for a second is sent again.
        if x["st"] == "syn" and now - t0 >= x["syns"]:
            send(tcp(mac, sp, 5000, 0, 2))
            x["syns"] += 1
        elif x["st"] == "open" and not x["body"] and now - x["sent"] > 1:
            send(tcp(mac, sp, 5001, x["irs"] + 1 & 0xffffffff, 0x18, REQ))
            x["sent"] = now
    for k, *rest in frames():
        if k != "tcp" or rest[0] not in c:
            continue
        sp, seq, fl, data = rest
        x = c[sp]
        if fl & 4:
            if x["st"] in ("syn", "open"):
                x["st"] = "reset"
                resets += 1
        elif fl & 0x12 == 0x12:
            if x["st"] == "syn":
                x["st"], x["irs"] = "open", seq
            send(tcp(mac, sp, 5001, x["irs"] + 1 & 0xffffffff, 0x18, REQ))
            x["sent"] = time.time()
        elif x["st"] == "open" and data:
            if seq == x["irs"] + 1 + len(x["body"]) & 0xffffffff:
                x["body"] += data
            send(tcp(mac, sp, 5001 + len(REQ), x["irs"] + 1 + len(x["body"]) & 0xffffffff, 0x10))
            head, _, body = x["body"].partition(b"\r\n\r\n")
            n = [int(l.split(b":")[1]) for l in head.split(b"\r\n") if l.lower().startswith(b"content-length")]
            if n and len(body) >= n[0]:
                x["st"] = "200" if head.startswith(b"HTTP/1.1 200") else "other"
took = time.time() - t0
for sp, x in c.items():
    if x["st"] in ("open", "200", "other"):
        send(tcp(mac, sp, 5001 + len(REQ), 0, 4))
got = collections.Counter(x["st"] for x in c.values())
tries = collections.Counter(x["syns"] for x in c.values() if x["st"] == "200")
print(f"burst: {N} SYNs at once: {got['200']} answered with 200, {resets} refused (reset), "
      f"{got['syn'] + got['open']} unanswered, in {took:.1f} s; SYNs each needed: {dict(sorted(tries.items()))}")
for sp, x in c.items():
    if x["st"] in ("syn", "open", "other"):
        print(f"      port {sp}: {x['st']}, {x['syns']} SYNs sent, {len(x['body'])} bytes of answer: {x['body'][:60]!r}")
assert resets == 0, f"FAIL  {resets} connections were refused (reset) instead of waiting for the backlog"
assert got["200"] == N, f"FAIL  {N - got['200']} of {N} connections were not answered"
print(f"ok    {N} connections arriving at once on a backlog of 128: none refused, every one answered in full")
PY
grep -a "restarting it\|panicked at" "$log" && { echo "FAIL  a process was restarted"; tail -30 "$log"; exit 1; }
echo "ok    a burst of connections larger than the backlog waits for it, as on Linux"
