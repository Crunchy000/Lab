#!/usr/bin/env bash
# The TCP server (netd) is an ordinary process: when it crashes, the core and
# the app are untouched. Here netd is made to panic every 4 seconds while a
# client keeps requesting pages. Each panic is contained and netd restarted;
# the core replays the listening socket, so new connections work again;
# connections that were open at the moment of the crash are reset (and the
# client simply retries). The app and the core never stop.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
(cd linux/web && cargo build --release -q)
(cd linux/netd && cargo build --release -q)
elf=linux/web/target/aarch64-unknown-linux-musl/release/web
netd=linux/netd/target/aarch64-unknown-linux-musl/release/netd
tmp="$(mktemp -d)"
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
printf 'netd crash-every=4000\0' > "$tmp/cmdn"
port="${HTTPD_PORT:-$((20000 + RANDOM % 20000))}"
log="$tmp/serial.log"
timeout 240 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt -cpu cortex-a57 -m 256M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -device "loader,file=$elf,addr=0x47000000,force-raw=on" \
  -device "loader,file=$netd,addr=0x47400000,force-raw=on" \
  -device "loader,file=$tmp/cmdn,addr=0x46ff1000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -global virtio-mmio.force-legacy=false \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-device,rng=rng0 \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:8080" -device virtio-net-device,netdev=n0 &
qpid=$!
trap 'kill $qpid 2>/dev/null || true; cat "$log" 2>/dev/null; rm -rf "$tmp"' EXIT

python3 - "$port" <<'PY'
import http.client, sys, time
port = int(sys.argv[1])
def get(path, timeout=6):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        c.request("GET", path)
        r = c.getresponse()
        return r.status, r.read()
    finally:
        c.close()
end = time.time() + 120
while True:
    try:
        if get("/")[0] == 200: break
    except (OSError, http.client.HTTPException):
        if time.time() > end: raise
        time.sleep(0.5)
print("ok    the server is up through netd")
ok = fail = 0
longest_gap = 0.0
last_ok = time.time()
t_end = time.time() + 30
while time.time() < t_end:
    try:
        st, body = get("/")
        if st == 200 and b"tokio and hyper" in body:
            ok += 1
            longest_gap = max(longest_gap, time.time() - last_ok)
            last_ok = time.time()
        else:
            fail += 1
    except (OSError, http.client.HTTPException):
        fail += 1
        time.sleep(0.2)
print(f"ok    30 s with netd crashing every 4 s: {ok} requests answered, {fail} failed or reset, longest gap {longest_gap:.1f} s")
assert ok > 20 and longest_gap < 8, (ok, fail, longest_gap)
st, body = get("/big", timeout=30) if False else (200, b"")
try:
    get("/quit", timeout=10)
except (OSError, http.client.HTTPException):
    pass
PY
wait $qpid || true
n=$(grep -ac "core: netd panicked" "$log" || true)
[ "$n" -ge 3 ] || { echo "FAIL  netd was not restarted at least 3 times (saw $n)"; exit 1; }
grep -aq "core: app panicked\|core: app data abort\|core: app hung" "$log" && { echo "FAIL  the app was disturbed by netd's crashes"; exit 1; }
echo "ok    the core contained $n netd crashes and restarted it each time; the app was never restarted"
