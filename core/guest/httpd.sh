#!/usr/bin/env bash
# Boot the picoserve guest (httpd.rs) on aarch64 -M virt,highmem-ecam=off, or with
# `httpd.sh x86_64` on x86-64 -M q35 (qemu-x86_64.sh), with a virtio-net
# device on QEMU user networking, then talk HTTP to it from the host.
# Checks: the index page, 20 keep-alive requests on one connection, 8
# parallel connections, a 256 KiB download, then GET /quit, which makes the
# guest exit with success.
set -euo pipefail
cd "$(dirname "$0")"
what="${1:-aarch64}"
case "$what" in
  aarch64) machine=("${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57
                    -semihosting-config enable=on,target=native) ;;
  x86_64) machine=(./qemu-x86_64.sh) ;;
  *) echo "httpd.sh: unknown architecture $what (aarch64, x86_64)"; exit 2 ;;
esac
cargo build --release -q --target "$what-unknown-none" --bin httpd
elf="target/$what-unknown-none/release/httpd"
port="${HTTPD_PORT:-$(./port.sh)}"

tmp="$(mktemp -d)"
log="$tmp/serial.log"
qemu=("${machine[@]}"
      -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:80" -device virtio-net-pci,romfile=,netdev=n0
      -m 256M -display none -nodefaults -no-reboot -serial "file:$log" -kernel "$elf")
ok=0

timeout 300 "${qemu[@]}" &
qpid=$!
trap 'kill $qpid 2>/dev/null || true; cat "$log" 2>/dev/null; rm -rf "$tmp"' EXIT

python3 - "$port" "$what" <<'PY'
import http.client, sys, time, concurrent.futures as cf
port, what = int(sys.argv[1]), sys.argv[2]

def get(path, conn=None):
    c = conn or http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    c.request("GET", path)
    r = c.getresponse()
    body = r.read()
    assert r.status == 200, f"{path}: HTTP {r.status}"
    return body

deadline = time.time() + 120
while True:   # the guest is up once the first request works
    try:
        page = get("/").decode(); break
    except (OSError, http.client.HTTPException):
        if time.time() > deadline: raise
        time.sleep(0.5)
assert "Verus-verified virtio-net" in page, page
print(f"ok    GET / from the host:\n" + "".join("        " + l + "\n" for l in page.splitlines()), end="")

c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
for _ in range(20):
    assert b"requests:" in get("/", c)
c.close()
print("ok    20 requests on one keep-alive connection")

with cf.ThreadPoolExecutor(8) as ex:
    pages = list(ex.map(lambda _: get("/"), range(8)))
assert all(b"requests:" in p for p in pages)
print("ok    8 parallel connections")

t = time.time()
big = get("/big")
want = bytes(ord("a") + i % 26 for i in range(256 * 1024))
assert big == want, f"/big: {len(big)} bytes, content differs"
print(f"ok    256 KiB download intact ({len(big) / 1024 / (time.time() - t):.0f} KiB/s under TCG)")

print("ok    " + get("/").decode().splitlines()[-1].strip())
assert get("/quit") == b"bye\n"
PY

set +e
wait $qpid
rc=$?
set -e
trap 'rm -rf "$tmp"' EXIT
cat "$log"
[[ $rc == "$ok" ]] || { echo "FAIL  $what guest exited with status $rc"; exit 1; }
echo "ok    picoserve served HTTP from the $what guest, which then shut down cleanly"
