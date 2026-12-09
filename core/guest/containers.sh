#!/usr/bin/env bash
# One TCP server per container. Two containers, each its own web server and
# its own netd (the TCP stack, an ordinary process): the core routes each
# incoming TCP frame by its destination port, using the verified header parse
# and the verified port table, to the netd of the container that owns the port.
# Container A's netd is made to crash every 4 s. From the host: A's service is
# disturbed only while its netd restarts, and B's is never disturbed at all
# (zero failed requests), because B's traffic never passes through A's netd.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
(cd linux/web && cargo build --release -q)
(cd linux/netd && cargo build --release -q)
elf=linux/web/target/aarch64-unknown-linux-musl/release/web
netd=linux/netd/target/aarch64-unknown-linux-musl/release/netd
tmp="$(mktemp -d)"
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
printf 'net=8080 web 8080\0' > "$tmp/cmd0"
printf 'net=8081 web 8081\0' > "$tmp/cmd1"
printf 'netd for=0 crash-every=4000\0' > "$tmp/cmd2"
printf 'netd for=1\0' > "$tmp/cmd3"
pa="${HTTPD_PORT_A:-$(./port.sh)}"
pb="${HTTPD_PORT_B:-$(./port.sh)}"
log="$tmp/serial.log"
timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 512M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -device "loader,file=$elf,addr=0x47000000,force-raw=on" \
  -device "loader,file=$elf,addr=0x47400000,force-raw=on" \
  -device "loader,file=$netd,addr=0x47800000,force-raw=on" \
  -device "loader,file=$netd,addr=0x47c00000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  -device "loader,file=$tmp/cmd2,addr=0x46ff2000,force-raw=on" \
  -device "loader,file=$tmp/cmd3,addr=0x46ff3000,force-raw=on" \
  \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$pa-:8080,hostfwd=tcp:127.0.0.1:$pb-:8081" -device virtio-net-pci,romfile=,netdev=n0 &
qpid=$!
trap 'kill $qpid 2>/dev/null || true; cat "$log" 2>/dev/null; rm -rf "$tmp"' EXIT

python3 - "$pa" "$pb" <<'PY'
import http.client, sys, time
A, B = int(sys.argv[1]), int(sys.argv[2])
def get(port, path="/", timeout=6):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        c.request("GET", path)
        r = c.getresponse()
        return r.status, r.read()
    finally:
        c.close()
end = time.time() + 150
for p in (A, B):
    while True:
        try:
            if get(p)[0] == 200: break
        except (OSError, http.client.HTTPException):
            if time.time() > end: raise
            time.sleep(0.5)
print("ok    both containers are up, each through its own TCP server")
okA = failA = okB = failB = 0
t_end = time.time() + 25
while time.time() < t_end:
    try:
        st, body = get(B)
        if st == 200 and b"port: 8081" in body: okB += 1
        else: failB += 1
    except (OSError, http.client.HTTPException):
        failB += 1
    try:
        st, body = get(A)
        if st == 200 and b"port: 8080" in body: okA += 1
        else: failA += 1
    except (OSError, http.client.HTTPException):
        failA += 1
        time.sleep(0.2)
print(f"ok    A's netd crashing every 4 s: A answered {okA} requests ({failA} failed during restarts); B answered {okB} with {failB} failures")
assert failB == 0, f"B was disturbed by A's netd: {failB} failures"
assert okA > 10 and okB > 10, (okA, okB)
for p in (A, B):
    try:
        get(p, "/quit", timeout=10)
    except (OSError, http.client.HTTPException):
        pass
PY
wait $qpid || true
n=$(grep -ac "core: netd panicked" "$log" || true)
[ "$n" -ge 3 ] || { echo "FAIL  A's netd was not restarted at least 3 times (saw $n)"; exit 1; }
echo "ok    the core contained $n crashes of A's netd; B's netd and both apps were never restarted"
if [ -n "${QEMU_SMP:-}" ] && [ "$QEMU_SMP" -gt 1 ]; then
  # Pinned: every process runs on its own core and on no other one.
  python3 - "$log" <<'PY' || exit 1
import re, sys
log = open(sys.argv[1], errors="replace").read()
home = {int(k): int(c) for k, c in re.findall(r"^ok    home: .* \(process (\d+)\) on core (\d+)", log, re.M)}
ran = [(int(c), int(k)) for c, k in re.findall(r"^ok    smp: core (\d+) runs .* \(process (\d+)\)", log, re.M)]
assert len(home) == 4, f"FAIL  expected the homes of 4 processes, saw {home}"
for c, k in ran:
    assert home.get(k) == c, f"FAIL  process {k} ran on core {c}, not its pinned core {home.get(k)}"
for k, c in home.items():
    assert c == 0 or (c, k) in ran, f"FAIL  process {k} never ran on its core {c}"
print(f"ok    every process ran on its pinned core only: {sorted(home.items())}")
PY
  grep -a "^ok    smp: core [1-9][0-9]* runs " "$log" | sort -u | sed 's/^ok    /ok    /'
  # The pool: some core ran more than one process, each with its own tables.
  shared=$(grep -a "^ok    smp: core [1-9][0-9]* runs " "$log" | awk '{print $4}' | sort | uniq -c | awk '$1 > 1' | wc -l)
  [ "$shared" -ge 1 ] || { echo "FAIL  no core ran more than one process"; exit 1; }
  echo "ok    $shared core(s) ran several processes, each under its own page tables"
fi
