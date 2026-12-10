#!/usr/bin/env bash
# Requests per second through the core: the tokio web app and netd, a
# keep-alive HTTP client on the host. To compare builds of the core (the fuzz
# build's coverage counters and invariant checks against production):
#   guest/bench.sh                                  production build
#   CORE_KERNEL=target/fuzz-cov/aarch64-unknown-none/release/core guest/bench.sh
#   BENCH_SECS=20 BENCH_CONNS=4 QEMU_SMP=4 guest/bench.sh
#   OWN=1 guest/bench.sh          the app running its own TCP (tcp=own), no netd
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
(cd linux/web && cargo build --release -q)
(cd linux/netd && cargo build --release -q)
elf=linux/web/target/aarch64-unknown-linux-musl/release/web
netd=linux/netd/target/aarch64-unknown-linux-musl/release/netd
kernel="${CORE_KERNEL:-target/aarch64-unknown-none/release/core}"
tmp="$(mktemp -d)"
printf 'netd\0' > "$tmp/cmdn"
printf '%s' "${OWN:+tcp=own}" > "$tmp/cmd0"
nd=(-device "loader,file=$netd,addr=0x47400000,force-raw=on" -device "loader,file=$tmp/cmdn,addr=0x46ff1000,force-raw=on")
[ -n "${OWN:-}" ] && nd=(-device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on")
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
port="${HTTPD_PORT:-$(./port.sh)}"
"${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 256M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$tmp/serial.log" -semihosting-config enable=on,target=native \
  -kernel "$kernel" \
  -device "loader,file=$elf,addr=0x47000000,force-raw=on" \
  "${nd[@]}" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:8080" -device virtio-net-pci,romfile=,netdev=n0 &
qpid=$!
trap 'kill $qpid 2>/dev/null || true; rm -rf "$tmp"' EXIT
python3 - "$port" "${BENCH_SECS:-20}" "${BENCH_CONNS:-1}" <<'PY'
import http.client, sys, threading, time
port, secs, conns = int(sys.argv[1]), float(sys.argv[2]), int(sys.argv[3])
end = time.time() + 120
while True:
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5); c.request("GET", "/"); c.getresponse().read(); break
    except Exception:
        if time.time() > end: raise
        time.sleep(0.5)
lat, errs = [], [0]
def worker(stop):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    while time.time() < stop:
        t = time.time()
        try:
            c.request("GET", "/"); r = c.getresponse(); r.read()
            lat.append(time.time() - t)
        except Exception:
            errs[0] += 1
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
time.sleep(2)  # let it settle
stop = time.time() + secs
ts = [threading.Thread(target=worker, args=(stop,)) for _ in range(conns)]
[t.start() for t in ts]; [t.join() for t in ts]
lat.sort()
p = lambda q: lat[min(len(lat) - 1, int(q * len(lat)))] * 1000
print(f"bench: {len(lat) / secs:.0f} req/s over {conns} connection(s), p50 {p(0.5):.1f} ms, p99 {p(0.99):.1f} ms, {errs[0]} errors")
PY
