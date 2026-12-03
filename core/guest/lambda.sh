#!/usr/bin/env bash
# Two task classes side by side, each on its own TCP port with its own netd:
#   * a lambda task (linux/lambda, `lambda=8090`): the core listens on its
#     port, starts it for one connection (descriptor 3), and when it exits
#     wipes its memory and files (verified chunk table) and loads a fresh
#     copy for the next connection;
#   * a service task (the tokio web app on 8080): a long-running container
#     that keeps its state between requests.
# From the host: every lambda answer comes from a fresh copy (its static
# counter is 1, and the file an earlier run wrote is gone), including when
# connections arrive at once and after one run crashes; the service's
# request counter keeps growing.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
(cd linux/lambda && cargo build --release -q)
(cd linux/web && cargo build --release -q)
(cd linux/netd && cargo build --release -q)
lam=linux/lambda/target/aarch64-unknown-linux-musl/release/lambda
web=linux/web/target/aarch64-unknown-linux-musl/release/web
netd=linux/netd/target/aarch64-unknown-linux-musl/release/netd
tmp="$(mktemp -d)"
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
printf 'net=8090 lambda=8090 lambda\0' > "$tmp/cmd0"
printf 'netd for=0\0' > "$tmp/cmd1"
printf 'net=8080 web 8080\0' > "$tmp/cmd2"
printf 'netd for=2\0' > "$tmp/cmd3"
pl="${LAMBDA_PORT:-$((20000 + RANDOM % 10000))}"
ps="${SERVICE_PORT:-$((30000 + RANDOM % 10000))}"
log="$tmp/serial.log"
timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt -cpu cortex-a57 -m 512M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -device "loader,file=$lam,addr=0x47000000,force-raw=on" \
  -device "loader,file=$netd,addr=0x47400000,force-raw=on" \
  -device "loader,file=$web,addr=0x47800000,force-raw=on" \
  -device "loader,file=$netd,addr=0x47c00000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  -device "loader,file=$tmp/cmd2,addr=0x46ff2000,force-raw=on" \
  -device "loader,file=$tmp/cmd3,addr=0x46ff3000,force-raw=on" \
  -global virtio-mmio.force-legacy=false \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-device,rng=rng0 \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$pl-:8090,hostfwd=tcp:127.0.0.1:$ps-:8080" -device virtio-net-device,netdev=n0 &
qpid=$!
trap 'kill $qpid 2>/dev/null || true; rm -rf "$tmp"' EXIT

python3 - "$pl" "$ps" <<'PY'
import http.client, sys, time, re
from concurrent.futures import ThreadPoolExecutor
L, S = int(sys.argv[1]), int(sys.argv[2])
def get(port, path="/", timeout=20):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        c.request("GET", path, headers={"Connection": "close"})
        r = c.getresponse()
        return r.status, r.read().decode()
    finally:
        c.close()
end = time.time() + 150
for p in (L, S):
    while True:
        try:
            if get(p, "/up")[0] == 200: break
        except (OSError, http.client.HTTPException):
            if time.time() > end: raise
            time.sleep(0.5)
print("ok    the lambda task and the service task are both up, each on its own port and netd")
def fresh(body):
    return "runs in this copy 1," in body and "earlier run no" in body
for i in range(6):
    st, body = get(L, f"/seq{i}")
    assert st == 200 and fresh(body) and f"/seq{i}" in body, body
print("ok    lambda: 6 connections one after another, each served by a fresh copy (no memory, no files from the run before)")
with ThreadPoolExecutor(4) as ex:
    rs = list(ex.map(lambda i: get(L, f"/par{i}"), range(4)))
assert all(st == 200 and fresh(b) for st, b in rs), rs
print("ok    lambda: 4 connections at once wait in the core's backlog and are each served by a fresh copy")
try:
    get(L, "/crash")
except (OSError, http.client.HTTPException):
    pass
st, body = get(L, "/after")
assert st == 200 and fresh(body), body
print("ok    lambda: a run that crashes is wiped like any other; the next connection is served")
hits = [int(re.search(r"requests: (\d+)", get(S)[1]).group(1)) for _ in range(3)]
assert hits == sorted(hits) and hits[2] > hits[0], hits
print(f"ok    service: the long-running task keeps its state between requests (its counter went {hits[0]} -> {hits[2]})")
PY
kill $qpid 2>/dev/null || true
wait $qpid 2>/dev/null || true
grep -a "lambda\|FAIL\|panicked" "$log" | head -20
! grep -aq "^FAIL" "$log" || { echo "FAIL  the core reported a failure"; exit 1; }
