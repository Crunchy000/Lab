#!/usr/bin/env bash
# Two task classes side by side, each on its own TCP port, each running its
# own TCP:
#   * a lambda task (linux/lambda, `lambda=8090`): it listens on its port
#     (a port group the core holds for the task's copies; here one copy)
#     and keeps its memory and files between requests; a crash restarts it,
#     wiped (verified chunk table);
#   * a service task (the tokio web app on 8080, `tcp=own`).
# From the host: the lambda copy counts its requests and sees the file an
# earlier request wrote; after a crash the next request finds a fresh copy;
# the service's request counter keeps growing.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation,linux -q
(cd linux/lambda && cargo build --release -q)
(cd linux/web && cargo build --release -q)
lam=linux/lambda/target/aarch64-unknown-linux-musl/release/lambda
web=linux/web/target/aarch64-unknown-linux-musl/release/web
tmp="$(mktemp -d)"
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
printf 'net=8090 lambda=8090 lambda\0' > "$tmp/cmd0"
printf 'net=8080 tcp=own web 8080\0' > "$tmp/cmd1"
pl="${LAMBDA_PORT:-$(./port.sh)}"
ps="${SERVICE_PORT:-$(./port.sh)}"
log="$tmp/serial.log"
timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 512M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -device "loader,file=$lam,addr=0x47000000,force-raw=on" \
  -device "loader,file=$web,addr=0x47400000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$pl-:8090,hostfwd=tcp:127.0.0.1:$ps-:8080" -device virtio-net-pci,romfile=,netdev=n0 &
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
print("ok    the lambda task and the service task are both up, each on its own port, each with its own TCP")
def count(body):
    return int(re.search(r"requests in this copy (\d+),", body).group(1))
st, first = get(L, "/seq0")
assert st == 200, first
n0 = count(first)
for i in range(1, 6):
    st, body = get(L, f"/seq{i}")
    assert st == 200 and f"/seq{i}" in body and count(body) == n0 + i and "earlier request yes" in body, body
print(f"ok    lambda: 6 connections one after another, served by one copy that keeps its memory and files (its count went {n0} -> {n0 + 5})")
with ThreadPoolExecutor(4) as ex:
    rs = list(ex.map(lambda i: get(L, f"/par{i}"), range(4)))
assert all(st == 200 for st, b in rs), rs
print("ok    lambda: 4 connections at once, all served")
t0 = time.time()
st, body = get(L, "/slow")
assert st == 200 and 1.4 < time.time() - t0 < 10, (st, body, time.time() - t0)
print(f"ok    lambda: a request that sleeps 1.5 s is answered after {time.time() - t0:.1f} s")
try:
    get(L, "/crash")
except (OSError, http.client.HTTPException):
    pass
end = time.time() + 60
while True:
    try:
        st, body = get(L, "/after", timeout=5)
        break
    except (OSError, http.client.HTTPException):
        if time.time() > end: raise
        time.sleep(0.5)
assert st == 200 and count(body) == 1 and "earlier request no" in body, body
print("ok    lambda: a copy that crashes is restarted wiped (count 1, no file); the next connection is served")
hits = [int(re.search(r"requests: (\d+)", get(S)[1]).group(1)) for _ in range(3)]
assert hits == sorted(hits) and hits[2] > hits[0], hits
print(f"ok    service: the long-running task keeps its state between requests (its counter went {hits[0]} -> {hits[2]})")
PY
kill $qpid 2>/dev/null || true
wait $qpid 2>/dev/null || true
grep -a "lambda\|FAIL\|panicked" "$log" | head -20
! grep -aq "^FAIL" "$log" || { echo "FAIL  the core reported a failure"; exit 1; }
