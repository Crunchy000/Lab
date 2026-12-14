#!/usr/bin/env bash
# The shared gateway's request rate: GATEWAYS copies of the gateway (one per
# core, a port group) in front of two tenants' handlers (one long-lived
# handler each, or clones with CLONES=N), on CORES cores; CLIENTS processes on the host each send
# GET /health for SECS seconds, alternating tenants, with keep-alive and
# then with a connection per request.
#   guest/gwbench.sh                                  1 core, 1 gateway
#   CORES=2 GATEWAYS=2 guest/gwbench.sh
#   CORES=2 CLONES=4 guest/gwbench.sh               (each request in a fresh clone)
#   CORES=2 CLONES=2 REUSE=1000 guest/gwbench.sh    (a clone serves up to 1000 requests)
#   QEMU_AARCH64=$PWD/kvm/qemu CORES=4 GATEWAYS=4 guest/gwbench.sh   (KVM, kvm/README.md)
set -euo pipefail
cd "$(dirname "$0")"
cores="${CORES:-1}"; gws="${GATEWAYS:-$cores}"; clients="${CLIENTS:-4}"; secs="${SECS:-10}"
cargo build --release --features isolation -q
[[ -n ${SKIP_WASILIBC:-} ]] || linux/wasilibc/build.sh >/dev/null
(cd linux/dispatch && cargo build --release -q)
(cd linux/relay && cargo build --release -q)
disp=linux/dispatch/target/aarch64-unknown-none/release/dispatch
relay=linux/relay/target/aarch64-unknown-none/release/relay
tmp="$(mktemp -d)"; qpid=
trap 'kill $qpid 2>/dev/null || true; rm -rf "$tmp"' EXIT
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
port="$(./port.sh)"
clones="${CLONES:-0}"
ld=(-device "loader,file=$disp,addr=0x47000000,force-raw=on" -device "loader,file=$disp,addr=0x47400000,force-raw=on")
cmd() { printf '%s\0' "$2" > "$tmp/cmd$1"; ld+=(-device "loader,file=$tmp/cmd$1,addr=$(printf '0x%x' $((0x46ff0000 + $1 * 0x1000))),force-raw=on"); }
k=2
if [[ $clones == 0 ]]; then
  # One long-lived handler per tenant.
  cmd 0 "abi=cap listen=acme restarts=3 dispatch acme"
  cmd 1 "abi=cap listen=beta restarts=3 dispatch beta"
else
  # Each tenant a template that freezes once set up, with CLONES clone
  # slots spread over the cores: every request runs in a fresh clone.
  cmd 0 "abi=cap listen=acme tenant=0 template=acme pool=${POOL_MIB:-8} reuse=${REUSE:-1} dispatch acme"
  cmd 1 "abi=cap listen=beta tenant=1 template=beta pool=${POOL_MIB:-8} reuse=${REUSE:-1} dispatch beta"
  for t in 0 1; do
    name=$([[ $t == 0 ]] && echo acme || echo beta)
    for ((j = 0; j < clones; j++)); do
      # (image=: the template's slot, as every process has one; a clone
      # runs its template's memory, copied on write.)
      cmd $k "clone abi=cap tenant=$t image=$t clone_of=$name core=$((j % cores))"
      k=$((k + 1))
    done
  done
fi
for ((g = 0; g < gws; g++)); do
  # Every copy from image slot 2 (there are four, 4 MiB each).
  cmd $k "abi=cap relay 8080 acme beta lambda=8080 tenant=9 image=2 core=$g link=acme link=beta restarts=0"
  k=$((k + 1))
done
ld+=(-device "loader,file=$relay,addr=0x47800000,force-raw=on")
"${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 1024M -smp "$cores" -display none \
  -nodefaults -no-reboot -serial "file:$tmp/serial.log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  "${ld[@]}" -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:8080" -device virtio-net-pci,romfile=,netdev=n0 &
qpid=$!
python3 - "$port" "$clients" "$secs" "$cores" "$gws" "$clones" "${REUSE:-1}" <<'PY' || { echo "--- serial log, last 40 lines"; grep -av "^ok    abi" "$tmp/serial.log" | grep -av "os error 11" | grep -av "^ok    \(abi\|link\|disk\|memory\|pci\)" | tail -n 60; exit 1; }
import multiprocessing as mp, socket, sys, time
port, clients, secs, cores, gws, clones, reuse = int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3]), sys.argv[4], sys.argv[5], int(sys.argv[6]), int(sys.argv[7])

def one(host, s=None):
    s = s or socket.create_connection(("127.0.0.1", port), timeout=10)
    s.sendall(f"GET /health HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
    buf = b""
    while not buf.endswith(b"0\r\n\r\n"):
        d = s.recv(4096)
        if not d:
            raise EOFError("closed mid-response")
        buf += d
    assert buf.startswith(b"HTTP/1.1 200"), buf[:40]
    return s

def worker(i, keep, q):
    n, s, end = 0, None, time.time() + secs
    while time.time() < end:
        s = one(("acme", "beta")[(n + i) % 2], s if keep else None)
        if not keep:
            s.close(); s = None
        n += 1
    q.put(n)

end = time.time() + 120
while True:
    try:
        one("acme").close(); one("beta").close(); break
    except Exception:
        assert time.time() < end, "the gateway did not come up"
        time.sleep(0.5)
for keep in (True, False):
    q = mp.Queue()
    ps = [mp.Process(target=worker, args=(i, keep, q)) for i in range(clients)]
    [p.start() for p in ps]
    total = sum(q.get() for _ in ps)
    [p.join() for p in ps]
    mode = "keep-alive" if keep else "a connection each"
    print(f"ok    gwbench: {total / secs:.0f} requests a second, {mode}: {cores} core(s), {gws} gateway(s), {clients} clients, " + ((f"a fresh clone per request ({clones} slots per tenant)" if reuse == 1 else f"a clone reused for up to {reuse} requests ({clones} slots per tenant)") if clones else "one handler per tenant"))
PY
# What a clone cost, as the core last said (every 1024 runs).
grep -ao "core: clones: .*" "$tmp/serial.log" | tail -n 1 | sed 's/^/      /' || true
