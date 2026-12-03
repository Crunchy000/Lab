#!/usr/bin/env bash
# A lambda pool: POOL copies (3 by default, up to 15) of the same lambda
# task (linux/lambda), one tenant (`tenant=0`), one port, all from one staged
# image (`image=0`). The first copy's port and the core's
# listening sockets serve the pool; each connection passes to an idle copy
# (verified: a socket passes only between processes of the same tenant),
# and each copy is wiped and reloaded after its connection.
# From the host: POOL slow requests at once are answered together by POOL
# different copies, each fresh; then more connections than copies are all
# served, each by a fresh copy.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
(cd linux/lambda && cargo build --release -q)
(cd linux/netd && cargo build --release -q)
lam=linux/lambda/target/aarch64-unknown-linux-musl/release/lambda
netd=linux/netd/target/aarch64-unknown-linux-musl/release/netd
tmp="$(mktemp -d)"
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
n="${POOL:-3}"
[ "$n" -ge 1 ] && [ "$n" -le 15 ] || { echo "POOL must be 1..15"; exit 2; }
for ((k = 0; k < n; k++)); do printf 'image=0 net=8090 lambda=8090 tenant=0 lambda\0' > "$tmp/cmd$k"; done
printf 'image=1 netd for=%s\0' "$(seq -s, 0 $((n - 1)))" > "$tmp/cmd$n"
# Memory: the core's 128 MiB, then 64 MiB per process (the copies and netd).
mem=$((128 + 64 * (n + 1)))
loaders=()
for ((k = 0; k <= n; k++)); do loaders+=(-device "loader,file=$tmp/cmd$k,addr=$(printf '0x%x' $((0x46ff0000 + k * 0x1000))),force-raw=on"); done
pl="${LAMBDA_PORT:-$((20000 + RANDOM % 10000))}"
log="$tmp/serial.log"
timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt -cpu cortex-a57 -m "${mem}M" ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -device "loader,file=$lam,addr=0x47000000,force-raw=on" \
  -device "loader,file=$netd,addr=0x47400000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  "${loaders[@]}" \
  -global virtio-mmio.force-legacy=false \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-device,rng=rng0 \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$pl-:8090" -device virtio-net-device,netdev=n0 &
qpid=$!
trap 'kill $qpid 2>/dev/null || true; rm -rf "$tmp"' EXIT

python3 - "$pl" "$n" <<'PY'
import http.client, sys, time, re
from concurrent.futures import ThreadPoolExecutor
L, N = int(sys.argv[1]), int(sys.argv[2])
def get(path="/", timeout=30):
    c = http.client.HTTPConnection("127.0.0.1", L, timeout=timeout)
    try:
        c.request("GET", path, headers={"Connection": "close"})
        r = c.getresponse()
        return r.status, r.read().decode()
    finally:
        c.close()
end = time.time() + 150
while True:
    try:
        if get("/up")[0] == 200: break
    except (OSError, http.client.HTTPException):
        if time.time() > end: raise
        time.sleep(0.5)
def fresh(b):
    return "runs in this copy 1," in b and "earlier run no" in b
def pid(b):
    return re.search(r"pid (\d+)", b).group(1)
# Warm: let every copy be loaded and waiting.
time.sleep(2)
t0 = time.time()
k = min(N, 8)  # the core keeps 8 listening sockets per lambda port
with ThreadPoolExecutor(k) as ex:
    rs = list(ex.map(lambda i: get(f"/slow"), range(k)))
dt = time.time() - t0
assert all(st == 200 and fresh(b) for st, b in rs), rs
pids = {pid(b) for _, b in rs}
print(f"ok    pool of {N}: {k} slow requests (1.5 s each) at once answered in {dt:.1f} s by {len(pids)} different copies, each fresh")
assert len(pids) == k, pids
assert dt < 1.5 * k or k == 1, dt
with ThreadPoolExecutor(8) as ex:
    rs = list(ex.map(lambda i: get(f"/many{i}"), range(8)))
assert all(st == 200 and fresh(b) for st, b in rs), rs
print(f"ok    pool of {N}: 8 connections at once, all served, each by a fresh copy ({len({pid(b) for _, b in rs})} copies used)")
for i in range(60):
    st, b = get(f"/soak{i}")
    assert st == 200 and fresh(b), (i, b)
print("ok    pool: 60 more connections in a row, every copy wiped and reloaded each time, all fresh")
PY
kill $qpid 2>/dev/null || true
wait $qpid 2>/dev/null || true
grep -a "lambda\|FAIL\|panicked" "$log" | head -10
! grep -aq "^FAIL" "$log" || { echo "FAIL  the core reported a failure"; exit 1; }
