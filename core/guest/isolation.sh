#!/usr/bin/env bash
# Boot the isolation core (core.rs) with a capability task serving HTTP
# (the probe, `probe serve`: linux/probe) at EL0 on
# aarch64 `-M virt,highmem-ecam=off` (or, with `x86_64` as the argument, in
# ring 3 on x86-64 `-M q35`, through qemu-x86_64.sh: under KVM where the
# host has it), then attack the task from the host and check that the
# core contains every attack:
#   * the task asks the core to read/write memory it may not: refused (EFAULT)
#   * the task panics, reads core memory and scribbles on the DMA region,
#     pokes the virtio device's registers, runs an instruction only the core
#     may, or hangs: each time the core reports the fault, restarts the
#     task, and the server is back
#   * a 256 KiB download is still intact afterwards, and GET /quit powers off
set -euo pipefail
cd "$(dirname "$0")"
arch="${1:-aarch64}"
case "$arch" in
  aarch64) qemu=("${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -semihosting-config enable=on,target=native)
           level="EL0"; fault="data abort"; refused="undefined instruction" ;;
  x86_64)  qemu=(./qemu-x86_64.sh); level="ring 3"; fault="page fault"; refused="general protection fault" ;;
  *) echo "usage: $0 [aarch64|x86_64]" >&2; exit 2 ;;
esac
cargo build --release --target "$arch-unknown-none" --features isolation -q
rel=target/$arch-unknown-none/release
(cd linux/probe && cargo build --release -q --target "$arch-unknown-none")
probe=linux/probe/target/$arch-unknown-none/release/probe
port="${HTTPD_PORT:-$(./port.sh)}"
tmp="$(mktemp -d)"
log="$tmp/serial.log"
printf 'net=80 abi=cap tcp=own mem=64 probe serve 80\0' > "$tmp/cmd0"

timeout 300 "${qemu[@]}" -m 256M \
  -display none -nodefaults -no-reboot -serial "file:$log" \
  -kernel "${CORE_KERNEL:-$rel/core}" -device "loader,file=$probe,addr=0x47000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:80" -device virtio-net-pci,romfile=,netdev=n0 &
qpid=$!
trap 'kill $qpid 2>/dev/null || true; cat "$log" 2>/dev/null; rm -rf "$tmp"' EXIT

python3 - "$port" "$log" "$level" "$fault" "$refused" <<'PY'
import http.client, re, sys, time
port, log, level, fault_word, refused = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]

def text():
    return open(log, "rb").read().decode(errors="replace")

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
assert "probe serve: up" in page, page
assert re.search(rf"process 0 loaded at {level}", text()), f"not at {level}"
print(f"ok    the task is up at {level}")

out = get("/attack-syscalls")
assert "ALLOWED" not in out and out.count("refused") == 6, out
print("ok    the task asked the core to touch memory it may not; every call refused:")
print("".join("        " + l + "\n" for l in out.splitlines()), end="")

attacks = [
    ("/panic", "panicked"),
    ("/attack", f"{fault_word} at 0x40080000"),
    ("/attack-device", f"{fault_word} at 0x3f010004"),
    ("/attack-privileged", f"{refused} at 0x"),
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
        m = re.search(rf"^core: app (.*?); .*restart #{n}\b", text(), re.M)
        if m: break
        assert time.time() < end, f"{path}: no restart #{n}"
        time.sleep(0.5)
    assert fault in m.group(1), m.group(0)
    status()
    print(f"ok    GET {path:<18} contained: {m.group(1)}; task restarted, server back")

c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
c.request("GET", "/big")
big = c.getresponse().read()
assert big == bytes(i % 251 for i in range(256 * 1024)), "256 KiB download corrupted"
print("ok    256 KiB download intact after 5 restarts")
assert get("/quit") == "bye\n"
PY

set +e
wait $qpid
rc=$?
set -e
trap 'rm -rf "$tmp"' EXIT
cat "$log"
[[ $rc == 0 ]] || { echo "FAIL  core exited with status $rc"; exit 1; }
grep -q "after 5 restarts" "$log" || { echo "FAIL  core did not report 5 restarts"; exit 1; }
echo "ok    the verified core contained every attack and powered off cleanly"
