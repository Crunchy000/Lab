#!/usr/bin/env bash
# A lambda pool: POOL copies (3 by default, up to 16) of the same lambda
# task (linux/lambda), one tenant (`tenant=0`), one port, all from one staged
# image (`image=0`), each running its own TCP. The copies are a
# port group: the core holds the port for them and spreads its connections
# over the copies that listen (verified: only one tenant's copies share a
# port), each keeping its memory between requests.
# From the host: every copy serves, each counting its own requests; slow
# requests at once are answered together; a copy that crashes is
# restarted wiped while the others go on serving.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation,linux -q
(cd linux/lambda && cargo build --release -q)
lam=linux/lambda/target/aarch64-unknown-linux-musl/release/lambda
tmp="$(mktemp -d)"
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
n="${POOL:-3}"
[ "$n" -ge 1 ] && [ "$n" -le 16 ] || { echo "POOL must be 1..16"; exit 2; }
for ((k = 0; k < n; k++)); do printf 'image=0 net=8090 lambda=8090 tenant=0 lambda\0' > "$tmp/cmd$k"; done
# Memory: the core's 128 MiB, then 128 MiB (the default) per copy.
mem=$((128 + 128 * n))
loaders=()
for ((k = 0; k < n; k++)); do loaders+=(-device "loader,file=$tmp/cmd$k,addr=$(printf '0x%x' $((0x46ff0000 + k * 0x1000))),force-raw=on"); done
pl="${LAMBDA_PORT:-$(./port.sh)}"
log="$tmp/serial.log"
timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m "${mem}M" ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -device "loader,file=$lam,addr=0x47000000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  "${loaders[@]}" \
  \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$pl-:8090" -device virtio-net-pci,romfile=,netdev=n0 &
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
def pid(b):
    return re.search(r"pid (\d+)", b).group(1)
def count(b):
    return int(re.search(r"requests in this copy (\d+),", b).group(1))
# Every copy up: enough connections that each copy gets some.
seen = {}
end = time.time() + 120
i = 0
while len(seen) < N:
    st, b = get(f"/warm{i}")
    assert st == 200, b
    seen.setdefault(pid(b), []).append(count(b))
    i += 1
    assert time.time() < end, f"only {len(seen)} of {N} copies answered in {i} connections"
print(f"ok    pool of {N}: every copy answered ({i} connections, spread over the copies by the core)")
for p, cs in seen.items():
    assert cs == sorted(cs) and len(set(cs)) == len(cs), (p, cs)
print("ok    pool: each copy counts its own requests: it keeps its memory between them")
k = min(2 * N, 12)
t0 = time.time()
with ThreadPoolExecutor(k) as ex:
    rs = list(ex.map(lambda i: get(f"/slow"), range(k)))
dt = time.time() - t0
assert all(st == 200 for st, b in rs), rs
pids = {pid(b) for _, b in rs}
print(f"ok    pool of {N}: {k} slow requests (1.5 s each) at once answered in {dt:.1f} s by {len(pids)} copies")
assert dt < 6, dt
# One copy crashes; the others go on serving while it restarts, and it
# comes back wiped: the first answer from it counts 1 and finds no file.
last = {}
for i in range(4 * N):
    st, b = get(f"/before{i}")
    last[pid(b)] = count(b)
try:
    get("/crash")
except (OSError, http.client.HTTPException):
    pass
ok, back = 0, None
end = time.time() + 60
i = 0
while (i < 30 or back is None) and time.time() < end:
    try:
        st, b = get(f"/after{i}", timeout=10)
        ok += (st == 200) and i < 30
        if back is None and count(b) < last.get(pid(b), 0):
            back = b
    except (OSError, http.client.HTTPException):
        pass
    i += 1
assert ok >= 25 or N == 1, ok
print(f"ok    pool: one copy crashed; {ok} of 30 connections right after were served")
assert back is not None and count(back) == 1 and "earlier request no" in back, back
print("ok    pool: the crashed copy came back wiped (its first answer counts 1, and finds no file) and serves again")
PY
kill $qpid 2>/dev/null || true
wait $qpid 2>/dev/null || true
grep -a "lambda\|FAIL\|panicked" "$log" | head -10
! grep -aq "^FAIL" "$log" || { echo "FAIL  the core reported a failure"; exit 1; }
