#!/usr/bin/env bash
# A tokio + hyper server (HTTP/1.1 and HTTP/2 cleartext) (linux/web, plain std + sockets + epoll) at EL0
# under the isolation core, on the verified virtio-net driver, running its
# own TCP (tcp=own): smoltcp inside the app, linked behind the libc socket
# calls (linux/apptcp). The core hands the app the frames for its ports and
# checks every frame it sends (verified: our address, a port it holds, a
# connection opened only to a destination it may reach). From the host:
# serve pages, refuse bad pointers, survive and restart after a panic, an
# out-of-bounds read and a hang, and serve a 256 KiB download intact.
#
# With `x86_64` as the argument: the same server built for
# x86_64-unknown-linux-musl, in ring 3 under the x86-64 core (through
# qemu-x86_64.sh: under KVM where the host has it), the network card's
# MSI-X vector sent to its home core's local APIC.
set -euo pipefail
cd "$(dirname "$0")"
arch="${1:-aarch64}"
case "$arch" in
  aarch64) qemu=("${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -semihosting-config enable=on,target=native)
           level="EL0"; fault="data abort"; fetch="instruction abort" ;;
  x86_64)  qemu=(./qemu-x86_64.sh); level="ring 3"; fault="page fault"; fetch="instruction fetch fault" ;;
  *) echo "usage: $0 [aarch64|x86_64]" >&2; exit 2 ;;
esac
cargo build --release --target "$arch-unknown-none" --features isolation,linux -q
(cd linux/web && cargo build --release -q --target "$arch-unknown-linux-musl")
elf=linux/web/target/$arch-unknown-linux-musl/release/web
tmp="$(mktemp -d)"
# The app asks for core 2 (modulo the cores there are): the network card's
# interrupt follows it there.
# ip=dhcp: the core asks QEMU's DHCP server for its address, as on an AWS
# instance (where it is the default), and must be given 10.0.2.15.
# mem=64: the app's attacks and page-map checks use a one-unit window's
# addresses (the guard gap under the stack, 0x4c00_0000 just past the end).
printf 'tcp=own core=2 ip=dhcp mem=64\0' > "$tmp/cmd0"
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
port="${HTTPD_PORT:-$(./port.sh)}"
log="$tmp/serial.log"
timeout 240 "${qemu[@]}" -m 256M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" \
  -kernel "${CORE_KERNEL:-target/$arch-unknown-none/release/core}" \
  -device "loader,file=$elf,addr=0x47000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:8080" -device virtio-net-pci,romfile=,netdev=n0 &
qpid=$!
trap 'kill $qpid 2>/dev/null || true; cat "$log" 2>/dev/null; rm -rf "$tmp"' EXIT

python3 - "$port" "$level" <<'PY'
import http.client, sys, time
port, level = int(sys.argv[1]), sys.argv[2]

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
assert f"tokio and hyper at {level}" in page, page
assert "protocol: HTTP/1.1" in page, page
print(f"ok    tokio+hyper server is up at {level} (HTTP/1.1):\n" + "".join("        " + l + "\n" for l in page.splitlines()), end="")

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
    assert f"tokio and hyper at {level}" in page, page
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
grep -aq "ok    address: 10.0.2.15/24, gateway 10.0.2.2, from DHCP" "$log" || { echo "FAIL  no address from DHCP"; exit 1; }
echo "ok    the core took its address from DHCP (10.0.2.15/24 via 10.0.2.2)"
grep -aq "core: app panicked" "$log" || { echo "FAIL  panic not reported"; exit 1; }
grep -aq "$fault at 0x40080000" "$log" || { echo "FAIL  core read not caught"; exit 1; }
grep -aq "hung: no syscall" "$log" || { echo "FAIL  hang not caught"; exit 1; }
grep -aq "$fault at 0x4be80000" "$log" || { echo "FAIL  read of an unmapped page not caught"; exit 1; }
grep -aq "$fetch at 0x4a" "$log" || { echo "FAIL  executing a writable page not caught (W^X)"; exit 1; }
echo "ok    the core reported and restarted every fault"
grep -aq "^core: idle: the network card's interrupt (\(GIC\|vector\) [0-9]*) woke a sleeping core [1-9][0-9]* times" "$log" || { echo "FAIL  the network card's interrupt never woke a sleeping core"; exit 1; }
echo "ok    $(grep -a "^core: idle: " "$log" | sed 's/^core: idle: //')"
if [ -n "${QEMU_SMP:-}" ] && [ "$QEMU_SMP" -gt 1 ]; then
  want=1 # one process: the app
  got=$(grep -ac "^ok    smp: core [1-9][0-9]* runs " "$log" || true)
  [ "$got" -ge "$want" ] || { echo "FAIL  expected processes on $want secondary cores, saw $got"; exit 1; }
  grep -a "^ok    smp: core [1-9][0-9]* runs " "$log" | sort -u | sed 's/^ok    /ok    /'
  # Home cores: the app on the core it asked for, and the network card
  # (its interrupt) with it.
  h=$(( 2 % QEMU_SMP ))
  grep -aq "^ok    home: app (process 0) on core $h (core=" "$log" || { echo "FAIL  the app asked for core=2 and is not at home on core $h"; exit 1; }
  grep -aq "^ok    home: the network card on core $h, with the first app that runs its own TCP" "$log" || { echo "FAIL  the network card's home is not the app's"; exit 1; }
  echo "ok    home: the app on core $h (core=2), with the network card's interrupt"
fi
grep -aq "^ok    own tcp: process 0 runs its own TCP" "$log" || { echo "FAIL  the core did not start the app with its own TCP"; exit 1; }
