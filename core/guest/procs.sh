#!/usr/bin/env bash
# Two processes at EL0 under the isolation core, each its own copy of the
# tokio + hyper server (linux/web), each in its own verified address space,
# with its own ports, memory and ephemeral filesystem overlay. From the
# host: they cannot see each other's memory, files or ports; attacks on one
# (panic, reading memory it does not own, a hang) restart only that one while
# the other keeps answering.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
(cd linux/web && cargo build --release -q)
(cd linux/netd && cargo build --release -q)
netd=linux/netd/target/aarch64-unknown-linux-musl/release/netd
elf=linux/web/target/aarch64-unknown-linux-musl/release/web
tmp="$(mktemp -d)"
printf 'netd\0' > "$tmp/cmdn"
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
printf 'net=8080 web 8080\0' > "$tmp/cmd0"
printf 'net=8081 web 8081\0' > "$tmp/cmd1"
pa="${HTTPD_PORT_A:-$((20000 + RANDOM % 10000))}"
pb="${HTTPD_PORT_B:-$((30000 + RANDOM % 10000))}"
log="$tmp/serial.log"
timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt -cpu cortex-a57 -m 512M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -device "loader,file=$elf,addr=0x47000000,force-raw=on" \
  -device "loader,file=$elf,addr=0x47400000,force-raw=on" \
  -device "loader,file=$netd,addr=0x47800000,force-raw=on" \
  -device "loader,file=$tmp/cmdn,addr=0x46ff2000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  -global virtio-mmio.force-legacy=false \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-device,rng=rng0 \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$pa-:8080,hostfwd=tcp:127.0.0.1:$pb-:8081" -device virtio-net-device,netdev=n0 &
qpid=$!
trap 'kill $qpid 2>/dev/null || true; cat "$log" 2>/dev/null; rm -rf "$tmp"' EXIT

python3 - "$pa" "$pb" <<'PY'
import http.client, sys, time
A, B = int(sys.argv[1]), int(sys.argv[2])

def get(port, path, timeout=20):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    c.request("GET", path)
    r = c.getresponse()
    body = r.read().decode()
    assert r.status == 200, f"{path}: HTTP {r.status}"
    return body

def up(port, deadline=120):
    end = time.time() + deadline
    while True:
        try:
            return get(port, "/", timeout=5)
        except (OSError, http.client.HTTPException):
            if time.time() > end: raise
            time.sleep(0.5)

def attack(port, path, timeout=8):
    try:
        get(port, path, timeout)
    except (OSError, http.client.HTTPException):
        pass

a, b = up(A), up(B)
assert "port: 8080" in a and "port: 8081" in b, (a, b)
print("ok    two processes are up, each on its own port: 8080 and 8081")

# separate memory: the same static variable at the same address in each
for _ in range(3): get(A, "/poke")
get(B, "/poke")
assert get(A, "/peek") == "pokes: 3\n" and get(B, "/peek") == "pokes: 1\n"
print("ok    separate address spaces: the same variable at the same address holds 3 in one and 1 in the other")

# separate filesystems
get(A, "/scratch"); sa = get(A, "/scratch"); sb = get(B, "/scratch")
assert "scratch count: 2" in sa and "scratch count: 1" in sb, (sa, sb)
print("ok    separate overlays: /tmp/count is 2 in one process and 1 in the other")

# ports: policy and ownership
r = get(A, "/bind-other")
assert "refused: errno 13" in r, r
r = get(A, "/bind-self")
assert "refused: errno 98" in r, r
print("ok    ports: a process may not bind the other's port (EACCES) or one that is taken (EADDRINUSE)")

# bad pointers refused for both
for p in (A, B):
    out = get(p, "/attack-syscalls")
    assert "ALLOWED" not in out and out.count("refused") == 4, out
print("ok    bad pointers passed to the core are refused for both processes")

# attacks on A: B must keep its state and keep answering
for path in ("/panic", "/attack-other", "/attack"):
    attack(A, path)
    assert "port: 8081" in get(B, "/"), "the other process stopped answering"
    assert "port: 8080" in up(A, 60)
    assert get(B, "/peek") == "pokes: 1\n", "the other process was restarted"
    print(f"ok    {path} on process A: contained, A restarted, B unaffected and still holds its state")
assert get(A, "/peek") == "pokes: 0\n"
print("ok    A came back with fresh memory (its counter is 0 again)")

# a hung process does not stop the other: preemption
try:
    c = http.client.HTTPConnection("127.0.0.1", A, timeout=2)
    c.request("GET", "/hang")
except OSError:
    pass
t0 = time.time()
for _ in range(5):
    assert "port: 8081" in get(B, "/", timeout=5)
print(f"ok    while A spins in a loop, B still answers (5 requests in {time.time() - t0:.1f}s): preemptive scheduling")
assert "port: 8080" in up(A, 60)
print("ok    the watchdog restarted the hung process; both are serving again")

attack(B, "/quit")
attack(A, "/quit")
PY
wait $qpid || true
grep -aq "app\[0\] panicked" "$log" || { echo "FAIL  panic not reported"; exit 1; }
grep -aq "app\[0\] data abort at 0x4c000000" "$log" || { echo "FAIL  cross-process read not caught"; exit 1; }
grep -aq "app\[0\] data abort at 0x40080000" "$log" || { echo "FAIL  core read not caught"; exit 1; }
grep -aq "app\[0\] hung: no syscall" "$log" || { echo "FAIL  hang not caught"; exit 1; }
if grep -aq "app\[1\].*restarting" "$log"; then echo "FAIL  the other process was restarted"; exit 1; fi
echo "ok    the core reported and restarted every fault of process A, and never touched process B"
