#!/usr/bin/env bash
# A capability task serving HTTP (the probe, `probe serve`: linux/probe, no
# std, no libc) at EL0 under the isolation core, on the verified virtio-net
# driver, running its own TCP (tcp=own): smoltcp inside the task, on the
# frames of its network descriptor (`net_open`). The core hands the task the
# frames for its ports and checks every frame it sends (verified: our
# address, a port it holds, a connection opened only to a destination it may
# reach). From the host: serve pages, refuse bad pointers, keep its memory
# map's rules, survive and restart after a panic, an out-of-bounds read, a
# read of an unmapped page, a write to a read-only one, a jump into a
# writable one and a hang, wipe its memory between runs, and serve a
# 256 KiB download intact.
#
# With `x86_64` as the argument: the same task built for
# x86_64-unknown-none, in ring 3 under the x86-64 core (through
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
cargo build --release --target "$arch-unknown-none" --features isolation -q
(cd linux/probe && cargo build --release -q --target "$arch-unknown-none")
elf=linux/probe/target/$arch-unknown-none/release/probe
tmp="$(mktemp -d)"
# The app asks for core 2 (modulo the cores there are): the network card's
# interrupt follows it there.
# ip=dhcp: the core asks QEMU's DHCP server for its address, as on an AWS
# instance (where it is the default), and must be given 10.0.2.15.
# mem=64: the attacks use a one-unit window's addresses (0x4c00_0000 just
# past the end).
printf 'net=8080 abi=cap tcp=own core=2 ip=dhcp mem=64 probe serve 8080\0' > "$tmp/cmd0"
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

python3 - "$port" "$log" "$fault" "$fetch" <<'PY'
import http.client, re, sys, time
port, log, fault, fetch = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
def text():
    return open(log, "rb").read().decode(errors="replace")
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
assert "probe serve: up" in page, page
print("ok    the probe serves HTTP on its own TCP")
out = get("/attack-syscalls")
assert "ALLOWED" not in out and out.count("refused") == 6, out
print("ok    bad pointers passed to the core were refused:\n" + "".join("        " + l + "\n" for l in out.splitlines()), end="")
big = get("/big", raw=True)
assert len(big) == 256 * 1024 and all(b == i % 251 for i, b in enumerate(big)), "download corrupted"
print("ok    256 KiB download intact")
out = get("/pagemap")
assert "BAD" not in out and out.count(": ok") == 12, out
print("ok    page map from inside the task:\n" + "".join("        " + l + "\n" for l in out.splitlines()), end="")
get("/plant")
assert "residue: found" in get("/residue")
print("ok    /plant left a marker in the task's own memory, and the task reads it back")
for path in ["/panic", "/attack", "/read-unmapped", "/write-ro", "/exec-data", "/hang"]:
    try:
        get(path, timeout=8)
    except (OSError, http.client.HTTPException):
        pass
    page = up(60)
    assert "probe serve: up" in page, page
    print(f"ok    {path}: contained, task restarted, server is back")
t = text()
for what, line, word in [("an unmapped page", "reading unmapped page", fault), ("a read-only page", "writing read-only page", fault), ("a writable page (W^X)", "running writable page", fetch)]:
    m = re.search(rf"serve: {line} (0x[0-9a-f]+)", t)
    assert m and f"{word} at {m.group(1)}" in t, f"{what}: no {word} at its address"
    print(f"ok    {what}: the core reported it ({word} at {m.group(1)})")
big = get("/big", raw=True)
assert len(big) == 256 * 1024
print("ok    download intact after the attacks")
r = get("/residue")
assert "residue: none" in r, r
print("ok    after the restarts the task's memory was wiped: the marker is gone (zero on transfer)")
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
echo "ok    the core reported and restarted every fault"
grep -aq "^core: idle: the network card's interrupt (\(GIC\|vector\) [0-9]*) woke a sleeping core [1-9][0-9]* times" "$log" || { echo "FAIL  the network card's interrupt never woke a sleeping core"; exit 1; }
echo "ok    $(grep -a "^core: idle: " "$log" | sed 's/^core: idle: //')"
if [ -n "${QEMU_SMP:-}" ] && [ "$QEMU_SMP" -gt 1 ]; then
  want=1 # one process: the probe
  got=$(grep -ac "^ok    smp: core [1-9][0-9]* runs " "$log" || true)
  [ "$got" -ge "$want" ] || { echo "FAIL  expected processes on $want secondary cores, saw $got"; exit 1; }
  grep -a "^ok    smp: core [1-9][0-9]* runs " "$log" | sort -u | sed 's/^ok    /ok    /'
  # Home cores: the app on the core it asked for, and the network card
  # (its interrupt) with it.
  h=$(( 2 % QEMU_SMP ))
  grep -aq "^ok    home: app (process 0) on core $h (core=" "$log" || { echo "FAIL  the probe asked for core=2 and is not at home on core $h"; exit 1; }
  grep -aq "^ok    home: the network card on core $h, with the first app that runs its own TCP" "$log" || { echo "FAIL  the network card's home is not the app's"; exit 1; }
  echo "ok    home: the app on core $h (core=2), with the network card's interrupt"
fi
grep -aq "^ok    own tcp: process 0 runs its own TCP" "$log" || { echo "FAIL  the core did not start the app with its own TCP"; exit 1; }
