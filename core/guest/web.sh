#!/usr/bin/env bash
# A tokio + hyper server (HTTP/1.1 and HTTP/2 cleartext) (linux/web, plain std + sockets + epoll) at EL0
# under the isolation core, on the verified virtio-net driver. From the host:
# serve pages, refuse bad pointers, survive and restart after a panic, an
# out-of-bounds read and a hang, and serve a 256 KiB download intact.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
(cd linux/web && cargo build --release -q)
(cd linux/netd && cargo build --release -q)
netd=linux/netd/target/aarch64-unknown-linux-musl/release/netd
elf=linux/web/target/aarch64-unknown-linux-musl/release/web
tmp="$(mktemp -d)"
printf 'netd\0' > "$tmp/cmdn"
# The app asks for core 2 (modulo the cores there are): its netd and the
# network card's interrupt follow it there.
printf 'core=2\0' > "$tmp/cmd0"
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
port="${HTTPD_PORT:-$(./port.sh)}"
log="$tmp/serial.log"
timeout 240 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 256M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -device "loader,file=$elf,addr=0x47000000,force-raw=on" \
  -device "loader,file=$netd,addr=0x47400000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmdn,addr=0x46ff1000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:8080" -device virtio-net-pci,romfile=,netdev=n0 &
qpid=$!
trap 'kill $qpid 2>/dev/null || true; cat "$log" 2>/dev/null; rm -rf "$tmp"' EXIT

python3 - "$port" <<'PY'
import http.client, sys, time
port = int(sys.argv[1])

def get(path, timeout=20, raw=False):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    c.request("GET", path)
    r = c.getresponse()
    body = r.read()
    assert r.status == 200, f"{path}: HTTP {r.status}"
    return body if raw else body.decode()

def up(deadline=90):
    end = time.time() + deadline
    while True:
        try:
            return get("/", timeout=5)
        except (OSError, http.client.HTTPException):
            if time.time() > end: raise
            time.sleep(0.5)

page = up(120)
assert "tokio and hyper at EL0" in page, page
assert "protocol: HTTP/1.1" in page, page
print("ok    tokio+hyper server is up at EL0 (HTTP/1.1):\n" + "".join("        " + l + "\n" for l in page.splitlines()), end="")

out = get("/attack-syscalls")
assert "ALLOWED" not in out and out.count("refused") == 4, out
print("ok    bad pointers passed to the core were refused:\n" + "".join("        " + l + "\n" for l in out.splitlines()), end="")

import subprocess
h2 = subprocess.run(["curl", "-sS", "--http2-prior-knowledge", "--max-time", "20", f"http://127.0.0.1:{port}/"],
                    capture_output=True, text=True)
assert "protocol: HTTP/2" in h2.stdout, (h2.stdout, h2.stderr)
print("ok    the same port answers HTTP/2 (h2c, prior knowledge):\n" + "".join("        " + l + "\n" for l in h2.stdout.splitlines()), end="")
h2big = subprocess.run(["curl", "-sS", "--http2-prior-knowledge", "--max-time", "30", f"http://127.0.0.1:{port}/big"], capture_output=True)
assert len(h2big.stdout) == 256 * 1024 and all(b == i % 251 for i, b in enumerate(h2big.stdout)), "h2 download corrupted"
print("ok    256 KiB download intact over HTTP/2")

big = get("/big", raw=True)
assert len(big) == 256 * 1024 and all(b == i % 251 for i, b in enumerate(big)), "download corrupted"
print("ok    256 KiB download intact")

a, b = get("/scratch"), get("/scratch")
assert "scratch count: 1" in a and "scratch count: 2" in b and "container base image v1" in b, (a, b)
print("ok    /scratch: the overlay keeps state within a run, and the base image is readable")

out = get("/pagemap")
assert "BAD" not in out and out.count(": ok") == 12, out
print("ok    page map from inside the app:\n" + "".join("        " + l + "\n" for l in out.splitlines()), end="")

get("/plant")
assert "residue: found" in get("/residue")
print("ok    /plant left a marker in the app's own memory, and the app reads it back")

for path in ["/panic", "/attack", "/read-unmapped", "/write-ro", "/exec-data", "/hang"]:
    try:
        get(path, timeout=8)
    except (OSError, http.client.HTTPException):
        pass
    page = up(60)
    assert "tokio and hyper at EL0" in page, page
    print(f"ok    {path}: contained, app restarted, server is back")

big = get("/big", raw=True)
assert len(big) == 256 * 1024
print("ok    download intact after the attacks")
r = get("/residue")
assert "residue: none" in r, r
print("ok    after the restarts the app's memory was wiped: the marker is gone (zero on transfer)")
c = get("/scratch")
assert "scratch count: 1" in c, c
print("ok    after the restarts the overlay is empty again (ephemeral): " + c.splitlines()[0])
try:
    get("/quit", timeout=10)
except (OSError, http.client.HTTPException):
    pass
PY
wait $qpid || true
grep -aq "core: app panicked" "$log" || { echo "FAIL  panic not reported"; exit 1; }
grep -aq "data abort at 0x40080000" "$log" || { echo "FAIL  core read not caught"; exit 1; }
grep -aq "hung: no syscall" "$log" || { echo "FAIL  hang not caught"; exit 1; }
grep -aq "data abort at 0x4be80000" "$log" || { echo "FAIL  read of an unmapped page not caught"; exit 1; }
grep -aq "instruction abort at 0x4a" "$log" || { echo "FAIL  executing a writable page not caught (W^X)"; exit 1; }
echo "ok    the core reported and restarted every fault"
grep -aq "^core: idle: the network card's interrupt (GIC [0-9]*) woke a sleeping core [1-9][0-9]* times" "$log" || { echo "FAIL  the network card's interrupt never woke a sleeping core"; exit 1; }
echo "ok    $(grep -a "^core: idle: " "$log" | sed 's/^core: idle: //')"
if [ -n "${QEMU_SMP:-}" ] && [ "$QEMU_SMP" -gt 1 ]; then
  want=$(( QEMU_SMP - 1 < 2 ? QEMU_SMP - 1 : 2 ))
  got=$(grep -ac "^ok    smp: core [1-9][0-9]* runs " "$log" || true)
  [ "$got" -ge "$want" ] || { echo "FAIL  expected processes on $want secondary cores, saw $got"; exit 1; }
  grep -a "^ok    smp: core [1-9][0-9]* runs " "$log" | sort -u | sed 's/^ok    /ok    /'
  # Home cores: the app on the core it asked for, netd with it, and the
  # network card (its interrupt) with netd.
  h=$(( 2 % QEMU_SMP ))
  grep -aq "^ok    home: app (process 0) on core $h (core=" "$log" || { echo "FAIL  the app asked for core=2 and is not at home on core $h"; exit 1; }
  grep -aq "^ok    home: netd (process 1) on core $h, with the process it serves" "$log" || { echo "FAIL  netd is not at home with the app it serves"; exit 1; }
  grep -aq "^ok    home: the network card on core $h, with the TCP server" "$log" || { echo "FAIL  the network card's home is not netd's"; exit 1; }
  if [ "$h" -ne 0 ]; then
    for p in "app (process 0)" "netd (process 1)"; do
      grep -aqF "ok    smp: core $h runs $p" "$log" || { echo "FAIL  $p never ran on its home core $h"; exit 1; }
    done
  fi
  echo "ok    home: the app on core $h (core=2), with its netd and the network card's interrupt"
fi
