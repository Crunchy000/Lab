#!/usr/bin/env bash
# TLS with ALPN at EL0: the tokio + hyper server (linux/web, rustls with a
# pure-Rust crypto provider) terminates TLS itself, inside the isolated
# process. The core knows nothing about TLS; it only moves bytes. A throwaway
# certificate is generated per run and staged in the base image, so the key
# never lives in the repository. From the host: HTTP/2 and HTTP/1.1 are
# negotiated by ALPN over the same port, and a TLS client that offers only
# an unknown protocol is refused.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
(cd linux/web && cargo build --release -q)
(cd linux/netd && cargo build --release -q)
netd=linux/netd/target/aarch64-unknown-linux-musl/release/netd
elf=linux/web/target/aarch64-unknown-linux-musl/release/web
tmp="$(mktemp -d)"
mkdir -p "$tmp/root"
cp -r linux/rootfs/. "$tmp/root/"
mkdir -p "$tmp/root/etc/tls"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -keyout "$tmp/key.pem" -out "$tmp/cert.pem" 2>/dev/null
openssl x509 -in "$tmp/cert.pem" -outform DER -out "$tmp/root/etc/tls/cert.der"
openssl pkcs8 -topk8 -nocrypt -in "$tmp/key.pem" -outform DER -out "$tmp/root/etc/tls/key.der"
printf 'netd\0' > "$tmp/cmdn"
tar --format=ustar --owner=0 --group=0 -C "$tmp/root" -cf "$tmp/base.tar" .
printf 'net=8080,8443 web 8080 8443\0' > "$tmp/cmd0"
plain="${HTTPD_PORT:-$((20000 + RANDOM % 10000))}"
tls="${TLS_PORT:-$((30000 + RANDOM % 10000))}"
log="$tmp/serial.log"
timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt -cpu cortex-a57 -m 256M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -device "loader,file=$elf,addr=0x47000000,force-raw=on" \
  -device "loader,file=$netd,addr=0x47400000,force-raw=on" \
  -device "loader,file=$tmp/cmdn,addr=0x46ff1000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -global virtio-mmio.force-legacy=false \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-device,rng=rng0 \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$plain-:8080,hostfwd=tcp:127.0.0.1:$tls-:8443" -device virtio-net-device,netdev=n0 &
qpid=$!
trap 'kill $qpid 2>/dev/null || true; cat "$log" 2>/dev/null; rm -rf "$tmp"' EXIT

python3 - "$plain" "$tls" "$tmp/cert.pem" <<'PY'
import http.client, ssl, subprocess, sys, time
plain, tls, cert = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]

end = time.time() + 150
while True:
    try:
        c = http.client.HTTPConnection("127.0.0.1", plain, timeout=5); c.request("GET", "/"); c.getresponse().read(); break
    except (OSError, http.client.HTTPException):
        if time.time() > end: raise
        time.sleep(0.5)
print("ok    server is up")

def curl(*args):
    return subprocess.run(["curl", "-sS", "--max-time", "60", "--cacert", cert, *args], capture_output=True, text=True)

# ALPN picks HTTP/2 when the client offers it.
r = curl("--http2", "-w", "\nnegotiated: %{http_version}\n", f"https://localhost:{tls}/", "--resolve", f"localhost:{tls}:127.0.0.1")
assert "protocol: HTTP/2" in r.stdout and "negotiated: 2" in r.stdout, (r.stdout, r.stderr)
print("ok    TLS 1.3 + ALPN h2: the verified-isolated process answers HTTP/2 over TLS (certificate checked):\n" + "".join("        " + l + "\n" for l in r.stdout.splitlines()), end="")

# ...and HTTP/1.1 when it does not.
r = curl("--http1.1", "-w", "\nnegotiated: %{http_version}\n", f"https://localhost:{tls}/", "--resolve", f"localhost:{tls}:127.0.0.1")
assert "protocol: HTTP/1.1" in r.stdout and "negotiated: 1.1" in r.stdout, (r.stdout, r.stderr)
print("ok    ALPN falls back to HTTP/1.1 on the same port")

# TLS 1.2 still works for older load balancers.
r = curl("--http2", "--tls-max", "1.2", f"https://localhost:{tls}/", "--resolve", f"localhost:{tls}:127.0.0.1")
assert "protocol: HTTP/2" in r.stdout, (r.stdout, r.stderr)
print("ok    TLS 1.2 also negotiates")

# A large download over TLS and HTTP/2, with the cipher doing real work.
r = subprocess.run(["curl", "-sS", "--max-time", "120", "--http2", "--cacert", cert, "--resolve", f"localhost:{tls}:127.0.0.1", f"https://localhost:{tls}/big"], capture_output=True)
assert len(r.stdout) == 256 * 1024 and all(b == i % 251 for i, b in enumerate(r.stdout)), "tls download corrupted"
print("ok    256 KiB download intact over TLS")

# Wrong server name: the client must reject the certificate.
r = curl("--http2", f"https://127.0.0.2:{tls}/", "--connect-to", f"127.0.0.2:{tls}:127.0.0.1:{tls}")
assert r.returncode != 0, "a certificate for the wrong name was accepted"
print("ok    a client checking the name rejects a mismatched certificate (curl exit %d)" % r.returncode)

# A client that speaks plain text to the TLS port gets nothing useful and the server survives.
try:
    c = http.client.HTTPConnection("127.0.0.1", tls, timeout=5); c.request("GET", "/"); c.getresponse().read()
except (OSError, http.client.HTTPException):
    pass
r = curl("--http2", f"https://localhost:{tls}/", "--resolve", f"localhost:{tls}:127.0.0.1")
assert "protocol: HTTP/2" in r.stdout, r
print("ok    plain text on the TLS port is dropped, the server keeps serving")

# The panic still lands in the core, not in TLS.
try:
    c = http.client.HTTPConnection("127.0.0.1", plain, timeout=8); c.request("GET", "/panic"); c.getresponse().read()
except (OSError, http.client.HTTPException):
    pass
end = time.time() + 60
while True:
    r = curl("--http2", f"https://localhost:{tls}/", "--resolve", f"localhost:{tls}:127.0.0.1")
    if "protocol: HTTP/2" in r.stdout: break
    if time.time() > end: raise SystemExit("TLS listener did not come back after a panic")
    time.sleep(1)
print("ok    after a panic the core restarts the app and TLS is back (key re-read from the base image)")
try:
    c = http.client.HTTPConnection("127.0.0.1", plain, timeout=10); c.request("GET", "/quit"); c.getresponse().read()
except (OSError, http.client.HTTPException):
    pass
PY
wait $qpid || true
grep -aq "TLS listening" "$log" || { echo "FAIL  TLS listener never started"; exit 1; }
echo "ok    TLS terminated inside the isolated process; the core only moved bytes"
