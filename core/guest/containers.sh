#!/usr/bin/env bash
# One TCP server per container. Two containers, each a web server running its
# own TCP (tcp=own: smoltcp linked into the app, its connections in its own
# memory): the core sends each incoming TCP frame to the container that holds
# its destination port, by the verified header parse and the verified port
# table. Container A is made to crash every 4 s (GET /panic). From the host:
# A's service is disturbed only while A restarts, and B's is never disturbed
# at all (zero failed requests), because none of B's TCP state is anywhere A
# can reach. With QEMU_SMP the two share core 1 (core=1), each under its own
# page tables.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation,linux -q
(cd linux/web && cargo build --release -q)
elf=linux/web/target/aarch64-unknown-linux-musl/release/web
tmp="$(mktemp -d)"
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
printf 'net=8080 tcp=own core=1 web 8080\0' > "$tmp/cmd0"
printf 'net=8081 tcp=own core=1 image=0 web 8081\0' > "$tmp/cmd1"
pa="${HTTPD_PORT_A:-$(./port.sh)}"
pb="${HTTPD_PORT_B:-$(./port.sh)}"
log="$tmp/serial.log"
timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 512M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -device "loader,file=$elf,addr=0x47000000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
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
okA = failA = okB = failB = crashes = 0
t_end = time.time() + 25
next_crash = time.time() + 4
while time.time() < t_end:
    if time.time() >= next_crash:
        try:
            get(A, "/panic", timeout=3)
        except (OSError, http.client.HTTPException):
            pass
        crashes += 1
        next_crash = time.time() + 4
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
print(f"ok    A crashing every 4 s ({crashes} times): A answered {okA} requests ({failA} failed during restarts); B answered {okB} with {failB} failures")
assert failB == 0, f"B was disturbed by A's crashes: {failB} failures"
assert okA > 10 and okB > 10, (okA, okB)
for p in (A, B):
    try:
        get(p, "/quit", timeout=10)
    except (OSError, http.client.HTTPException):
        pass
PY
wait $qpid || true
n=$(grep -ac "^core: app\[0\] panicked" "$log" || true)
[ "$n" -ge 3 ] || { echo "FAIL  A was not restarted at least 3 times (saw $n)"; exit 1; }
! grep -aq "^core: app\[1\] .*restarting it" "$log" || { grep -a "^core: app\[1\]" "$log" | head -3; echo "FAIL  B was restarted"; exit 1; }
echo "ok    the core contained $n crashes of A; B was never restarted"
if [ -n "${QEMU_SMP:-}" ] && [ "$QEMU_SMP" -gt 1 ]; then
  # Pinned: every process runs on its own core and on no other one.
  python3 - "$log" <<'PY' || exit 1
import re, sys
log = open(sys.argv[1], errors="replace").read()
home = {int(k): int(c) for k, c in re.findall(r"^ok    home: .* \(process (\d+)\) on core (\d+)", log, re.M)}
ran = [(int(c), int(k)) for c, k in re.findall(r"^ok    smp: core (\d+) runs .* \(process (\d+)\)", log, re.M)]
assert len(home) == 2, f"FAIL  expected the homes of 2 processes, saw {home}"
for c, k in ran:
    assert home.get(k) == c, f"FAIL  process {k} ran on core {c}, not its pinned core {home.get(k)}"
for k, c in home.items():
    assert c == 0 or (c, k) in ran, f"FAIL  process {k} never ran on its core {c}"
print(f"ok    every process ran on its pinned core only: {sorted(home.items())}")
PY
  grep -a "^ok    smp: core [1-9][0-9]* runs " "$log" | sort -u | sed 's/^ok    /ok    /'
  # Some core ran more than one process, each with its own tables.
  shared=$(grep -a "^ok    smp: core [1-9][0-9]* runs " "$log" | awk '{print $4}' | sort | uniq -c | awk '$1 > 1' | wc -l)
  [ "$shared" -ge 1 ] || { echo "FAIL  no core ran more than one process"; exit 1; }
  echo "ok    $shared core(s) ran several processes, each under its own page tables"
fi
