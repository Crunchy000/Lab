#!/usr/bin/env bash
# One container cannot use up the core's heap. Container A (`hello fill`,
# limited to a 2 MiB share with `heap=2048`, and allowed 16 MiB of files with
# `disk=16384`, more than its share can hold) writes files until something
# gives: its share runs out mid-call, the call finishes on A's reserve
# segment (src/heap.rs), and the core restarts A once that segment is free
# again, over and over. Container B, a web server with its own netd, must
# answer every request meanwhile, and the machine must never stop.
#
# Container C is A without `disk=`: its overlay cap defaults to three
# quarters of its heap share, so its writes are refused with ENOSPC before
# the share runs out, and it is never restarted.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
(cd linux/web && cargo build --release -q)
(cd linux/netd && cargo build --release -q)
(cd linux/hello && cargo build --release -q)
web=linux/web/target/aarch64-unknown-linux-musl/release/web
netd=linux/netd/target/aarch64-unknown-linux-musl/release/netd
hello=linux/hello/target/aarch64-unknown-linux-musl/release/hello
tmp="$(mktemp -d)"
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
printf 'net=8080 web 8080\0' > "$tmp/cmd0"
printf 'netd for=0\0' > "$tmp/cmd1"
printf 'heap=2048 disk=16384 hello fill\0' > "$tmp/cmd2"
printf 'heap=2048 image=2 hello fill\0' > "$tmp/cmd3"
port="${HTTPD_PORT:-$((20000 + RANDOM % 10000))}"
log="$tmp/serial.log"
timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt -cpu cortex-a57 -m 512M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -device "loader,file=$web,addr=0x47000000,force-raw=on" \
  -device "loader,file=$netd,addr=0x47400000,force-raw=on" \
  -device "loader,file=$hello,addr=0x47800000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  -device "loader,file=$tmp/cmd2,addr=0x46ff2000,force-raw=on" \
  -device "loader,file=$tmp/cmd3,addr=0x46ff3000,force-raw=on" \
  -global virtio-mmio.force-legacy=false \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-device,rng=rng0 \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:8080" -device virtio-net-device,netdev=n0 &
qpid=$!
trap 'kill $qpid 2>/dev/null || true; rm -rf "$tmp"' EXIT

python3 - "$port" "$log" <<'PY'
import http.client, sys, time
port, log = int(sys.argv[1]), sys.argv[2]
def get(path="/", timeout=6):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        c.request("GET", path)
        r = c.getresponse()
        return r.status, r.read()
    finally:
        c.close()
def text():
    return open(log, errors="replace").read()
def restarts(k=2):
    return text().count(f"app[{k}] used up its share of the core's heap; restarting it")
def refusals():
    return text().count("files of 256 KiB, then refused")
end = time.time() + 150
while True:
    try:
        if get()[0] == 200: break
    except (OSError, http.client.HTTPException):
        if time.time() > end: raise
        time.sleep(0.5)
ok = fail = 0
t_end = time.time() + 120
while time.time() < t_end and (restarts() < 3 or refusals() < 3 or ok < 20):
    try:
        st, body = get()
        if st == 200 and b"port: 8080" in body: ok += 1
        else: fail += 1
    except (OSError, http.client.HTTPException):
        fail += 1
n = restarts()
print(f"ok    A used up its heap share {n} times and was restarted each time; B answered {ok} requests with {fail} failures meanwhile")
assert n >= 3, f"A's heap share never ran out ({n})"
print(f"ok    C's writes were refused (ENOSPC) {refusals()} times and C was restarted {restarts(3)} times")
assert refusals() >= 3, f"C's overlay never filled ({refusals()})"
assert restarts(3) == 0, f"C was restarted {restarts(3)} times: its disk cap did not keep it inside its heap share"
assert fail == 0 and ok >= 20, (ok, fail)
PY
grep -aq "FAIL\|panicked at\|allocation of" "$log" && { grep -a "FAIL\|panicked at\|allocation of" "$log" | head -5; echo "--- serial log, last 40 lines"; tail -n 40 "$log"; echo "FAIL  the core stopped or failed"; exit 1; }
grep -a "^ok    heap" "$log"
echo "ok    one container using up its heap share stopped only itself"
