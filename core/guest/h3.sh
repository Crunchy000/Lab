#!/usr/bin/env bash
# HTTP/3 at EL0: quinn + h3 with rustls (ring provider) inside the isolated
# process, its QUIC datagrams moved through the core's UDP rings by a thread
# of its own. The core knows nothing about QUIC or TLS. A throwaway
# certificate is generated per run and staged in the base image. From the
# host, an HTTP/3 client (aioquic) checks: the handshake (TLS 1.3, ALPN h3),
# a GET, a 256 KiB body byte for byte, 8 requests on parallel streams of one
# connection, several connections, and that a client which will not speak h3
# is refused.
set -euo pipefail
cd "$(dirname "$0")"
python3 -c "import aioquic" 2>/dev/null || pip install -q aioquic
cargo build --release --features isolation -q
(cd linux/h3 && cargo build --release -q)
elf=linux/h3/target/aarch64-unknown-linux-musl/release/h3srv
tmp="$(mktemp -d)"
mkdir -p "$tmp/root"
cp -r linux/rootfs/. "$tmp/root/"
mkdir -p "$tmp/root/etc/tls"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -keyout "$tmp/key.pem" -out "$tmp/cert.pem" 2>/dev/null
openssl x509 -in "$tmp/cert.pem" -outform DER -out "$tmp/root/etc/tls/cert.der"
openssl pkcs8 -topk8 -nocrypt -in "$tmp/key.pem" -outform DER -out "$tmp/root/etc/tls/key.der"
tar --format=ustar --owner=0 --group=0 -C "$tmp/root" -cf "$tmp/base.tar" .
printf 'net=4433 h3srv 4433 cores=2\0' > "$tmp/cmd0"
port="${H3_PORT:-$((20000 + RANDOM % 10000))}"
log="$tmp/serial.log"
timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt -cpu cortex-a57 -m 256M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel target/aarch64-unknown-none/release/core \
  -device "loader,file=$elf,addr=0x47000000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -global virtio-mmio.force-legacy=false \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-device,rng=rng0 \
  -netdev "user,id=n0,hostfwd=udp:127.0.0.1:$port-:4433" -device virtio-net-device,netdev=n0 &
qpid=$!
trap 'kill $qpid 2>/dev/null || true; rm -rf "$tmp"' EXIT

python3 - "$port" "$tmp/cert.pem" <<'PY'
import asyncio, ssl, sys, time
from aioquic.asyncio import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import ConnectionTerminated

port, cafile = int(sys.argv[1]), sys.argv[2]

class Client(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.h3 = H3Connection(self._quic)
        self.waiting = {}
    def quic_event_received(self, ev):
        for e in self.h3.handle_event(ev):
            st = self.waiting.get(e.stream_id)
            if st is None:
                continue
            if isinstance(e, HeadersReceived):
                st["status"] = dict(e.headers)[b":status"].decode()
            elif isinstance(e, DataReceived):
                st["body"] += e.data
            if getattr(e, "stream_ended", False):
                st["done"].set_result(None)
    async def get(self, path):
        sid = self._quic.get_next_available_stream_id()
        st = {"status": None, "body": b"", "done": asyncio.get_running_loop().create_future()}
        self.waiting[sid] = st
        self.h3.send_headers(sid, [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"), (b":path", path.encode())], end_stream=True)
        self.transmit()
        await asyncio.wait_for(st["done"], 30)
        return st["status"], st["body"]

def config(alpn=H3_ALPN):
    c = QuicConfiguration(is_client=True, alpn_protocols=alpn, server_name="localhost")
    c.load_verify_locations(cafile)
    return c

async def session(fn, alpn=H3_ALPN):
    # aioquic's connect() wants IPv6 sockets; this host may have none.
    loop = asyncio.get_running_loop()
    tr, c = await loop.create_datagram_endpoint(lambda: Client(QuicConnection(configuration=config(alpn))), local_addr=("127.0.0.1", 0))
    try:
        c.connect(("127.0.0.1", port))
        await c.wait_connected()
        return await fn(c)
    finally:
        c.close()
        tr.close()

async def main():
    end = time.time() + 150
    while True:
        try:
            s, b = await asyncio.wait_for(session(lambda c: c.get("/")), 10)
            break
        except Exception as e:
            if time.time() > end: raise SystemExit(f"no HTTP/3 answer: {e!r}")
            await asyncio.sleep(1)
    assert s == "200" and b.startswith(b"hello over HTTP/3"), (s, b)
    print("ok    HTTP/3 GET / over QUIC (TLS 1.3, ALPN h3, certificate checked):", b.decode().strip())
    want = bytes((i * 7 + i // 251) & 0xff for i in range(256 * 1024))
    t = time.time()
    s, b = await session(lambda c: c.get("/big"))
    dt = time.time() - t
    assert s == "200" and b == want, (s, len(b))
    print(f"ok    a 256 KiB body arrives byte for byte ({dt:.2f} s, {len(b) / dt / 1024:.0f} KiB/s)")
    async def many(c):
        return await asyncio.gather(*[c.get("/") for _ in range(8)])
    rs = await session(many)
    assert all(s == "200" and b.startswith(b"hello") for s, b in rs), rs
    print("ok    8 requests on parallel streams of one connection all answered")
    rs = await asyncio.gather(*[session(lambda c: c.get("/")) for _ in range(4)])
    assert all(s == "200" for s, _ in rs)
    print("ok    4 connections at once all answered")
    s, b = await session(lambda c: c.get("/nope"))
    assert s == "404", s
    try:
        await asyncio.wait_for(session(lambda c: c.get("/"), alpn=["h2"]), 10)
        raise SystemExit("FAIL  a client offering only h2 was served")
    except (ConnectionError, asyncio.TimeoutError) as e:
        print("ok    a QUIC client that does not offer h3 is refused:", type(e).__name__)
    s, b = await session(lambda c: c.get("/stats"))
    print("ok    stats:", b.decode().strip())
    try:
        await asyncio.wait_for(session(lambda c: c.get("/quit")), 10)
    except Exception:
        pass

asyncio.run(main())
PY
wait $qpid || true
grep -a '^h3:\|panicked\|restarting' "$log" || true
grep -aq "h3: quit requested" "$log" || { echo "FAIL  the HTTP/3 server did not quit cleanly"; cat "$log"; exit 1; }
! grep -aq "restarting" "$log" || { echo "FAIL  the HTTP/3 server was restarted"; exit 1; }
echo "ok    HTTP/3 served at EL0 over the core's UDP rings"
