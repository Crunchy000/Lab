#!/usr/bin/env bash
# Boot the picoserve guest (httpd.rs) with a virtio-net device on QEMU user
# networking, then talk HTTP to it from the host:
#   guest/httpd.sh aarch64           QEMU -M virt     (virtio-mmio)
#   guest/httpd.sh x86_64 [machine]  QEMU -M microvm  (virtio-mmio, the default)
#                                    QEMU -M q35/pc   (virtio-pci)
# Checks: the index page, 20 keep-alive requests on one connection, 8
# parallel connections, a 256 KiB download, then GET /quit, which makes the
# guest exit with success.
set -euo pipefail
cd "$(dirname "$0")"
arch="${1:?usage: httpd.sh aarch64|x86_64 [microvm|q35|pc]}"
machine="${2:-}"
target="$arch-unknown-none"
cargo build --release --target "$target" -q
elf="target/$target/release/httpd"
port="${HTTPD_PORT:-$((20000 + RANDOM % 20000))}"

tmp="$(mktemp -d)"
log="$tmp/serial.log"
net=(-netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:80")
common=(-m 256M -display none -nodefaults -no-reboot -serial "file:$log" -kernel "$elf")
case "$arch" in
  aarch64)
    qemu=("${QEMU_AARCH64:-qemu-system-aarch64}" -M virt -cpu cortex-a57
          -semihosting-config enable=on,target=native -global virtio-mmio.force-legacy=false
          "${net[@]}" -device virtio-net-device,netdev=n0)
    ok=0 ;;
  x86_64)
    machine="${machine:-microvm}"
    case "$machine" in
      microvm) dev=(-global virtio-mmio.force-legacy=false -device virtio-net-device,netdev=n0) ;;
      q35|pc)  dev=(-device virtio-net-pci,netdev=n0,disable-legacy=on) ;;
      *) echo "unknown x86_64 machine $machine" >&2; exit 2 ;;
    esac
    qemu=("${QEMU_X86_64:-qemu-system-x86_64}" -M "$machine"
          -device isa-debug-exit,iobase=0xf4,iosize=4 "${net[@]}" "${dev[@]}")
    ok=1 ;;   # isa-debug-exit: status = (code << 1) | 1
  *) echo "unknown arch $arch" >&2; exit 2 ;;
esac
what="$arch${machine:+ ($machine)}"

timeout 300 "${qemu[@]}" "${common[@]}" &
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
