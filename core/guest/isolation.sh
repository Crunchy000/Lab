#!/usr/bin/env bash
# Boot the isolation core (core.rs) with the web app (app.rs) at EL0 on
# aarch64 `-M virt`, then attack the app from the host and check that the
# core contains every attack:
#   * the app asks the core to read/write memory it may not: refused (EFAULT)
#   * the app panics, reads core memory and scribbles on the DMA region,
#     pokes the virtio device's registers, or hangs: each time the core
#     reports the fault, restarts the app, and the web server is back
#   * a 256 KiB download is still intact afterwards, and GET /quit powers off
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --target aarch64-unknown-none --features isolation -q
rel=target/aarch64-unknown-none/release
port="${HTTPD_PORT:-$((20000 + RANDOM % 20000))}"
tmp="$(mktemp -d)"
log="$tmp/serial.log"

timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt -cpu cortex-a57 -m 256M \
  -display none -nodefaults -no-reboot -serial "file:$log" \
  -semihosting-config enable=on,target=native \
  -kernel "$rel/core" -device "loader,file=$rel/app,addr=0x47000000,force-raw=on" \
  -global virtio-mmio.force-legacy=false \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-device,rng=rng0 \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:80" -device virtio-net-device,netdev=n0 &
qpid=$!
trap 'kill $qpid 2>/dev/null || true; cat "$log" 2>/dev/null; rm -rf "$tmp"' EXIT

python3 - "$port" <<'PY'
import http.client, re, sys, time
port = int(sys.argv[1])

def get(path, timeout=20):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    c.request("GET", path)
    r = c.getresponse()
    body = r.read().decode()
    assert r.status == 200, f"{path}: HTTP {r.status}"
    return body

def status(deadline=60):
    end = time.time() + deadline
    while True:
        try:
            return get("/", timeout=5)
        except (OSError, http.client.HTTPException):
            if time.time() > end: raise
            time.sleep(0.5)

page = status(120)
assert "isolation: app at EL0" in page, page
print("ok    web app is up at EL0:\n" + "".join("        " + l + "\n" for l in page.splitlines()), end="")

out = get("/attack-syscalls")
assert "ALLOWED" not in out and out.count("refused") == 5, out
print("ok    app asked the core to touch memory it may not; every syscall refused:")
print("".join("        " + l + "\n" for l in out.splitlines()), end="")

attacks = [
    ("/panic", "panicked"),
    ("/attack", "data abort at 0x40080000"),
    ("/attack-device", "data abort at 0xa003e70"),
    ("/hang", "hung"),
]
for n, (path, fault) in enumerate(attacks, 1):
    try:
        get(path, timeout=15)
        raise AssertionError(f"{path} answered: the attack was not stopped")
    except (OSError, http.client.HTTPException):
        pass
    end = time.time() + 60
    while True:
        page = status()
        if f"app restarts: {n}" in page: break
        assert time.time() < end, page
        time.sleep(0.5)
    last = re.search(r"last app fault: (.*)", page).group(1)
    assert fault in last, page
    print(f"ok    GET {path:<15} contained: {last}; app restarted, server back")

big = get("/big").encode()
assert big == bytes(ord("a") + i % 26 for i in range(256 * 1024)), "256 KiB download corrupted"
print("ok    256 KiB download intact after 4 restarts")
assert get("/quit") == "bye\n"
PY

set +e
wait $qpid
rc=$?
set -e
trap 'rm -rf "$tmp"' EXIT
cat "$log"
[[ $rc == 0 ]] || { echo "FAIL  core exited with status $rc"; exit 1; }
grep -q "after 4 restarts" "$log" || { echo "FAIL  core did not report 4 restarts"; exit 1; }
echo "ok    the verified core contained every attack and powered off cleanly"
