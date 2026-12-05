#!/usr/bin/env bash
# Per-tenant control: a tenant's own control task (linux/control, at EL0)
# takes program updates signed by the *tenant's* key and hands good ones to
# the core's LOAD call; the core checks only that the caller may load into
# the target (verified src/envelope.rs) and that the image is a program that
# fits (verified src/elf.rs). The core never sees the tenant's key.
#
#   process 0  tenant 1's control task, on port 7000 (holds tenant 1's key)
#   process 1  tenant 1's workload "a" (job v1)
#   process 2  tenant 2's workload "b" (job v1)
#   process 3  netd, for the control task
#
# Then, from the host:
#   * job v2 signed by tenant 1's key, for process 1: loaded; "a" runs v2
#     while "b" keeps running v1
#   * an update signed by another key: refused by the control task
#   * correctly signed updates for process 2 (another tenant), for the
#     control task itself and for netd: the control task asks, the core
#     refuses (EPERM) - the gate holds even if the control task is subverted
#   * a correctly signed image with a segment outside the window: the core
#     refuses it (ENOEXEC)
#   * an older version (rollback): refused by the control task
set -euo pipefail
cd "$(dirname "$0")"
tmp="$(mktemp -d)"
(cd ../tools/bundle && cargo build --release -q)
tool=../tools/bundle/target/release/bundle
$tool keygen "$tmp/tenant.key"
$tool keygen "$tmp/other.key"
cargo build --release --features isolation --bin core -q
(cd linux/control && TENANT_KEY="$tmp/tenant.key.pub" cargo build --release -q)
(cd linux/netd && cargo build --release -q)
bin=linux/control/target/aarch64-unknown-linux-musl/release
netd=linux/netd/target/aarch64-unknown-linux-musl/release/netd
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
printf 'net=7000 control 7000 role=control tenant=1\0' > "$tmp/cmd0"
printf 'job a tenant=1\0' > "$tmp/cmd1"
printf 'job b tenant=2\0' > "$tmp/cmd2"
printf 'netd for=0\0' > "$tmp/cmd3"

python3 - "$bin/job-v1" "$tmp/outside.elf" <<'PY'
import struct, sys
b = bytearray(open(sys.argv[1], "rb").read())
phoff, = struct.unpack_from("<Q", b, 0x20)
phent, phnum = struct.unpack_from("<HH", b, 0x36)
for i in range(phnum):
    p = phoff + i * phent
    if struct.unpack_from("<I", b, p)[0] == 1:
        struct.pack_into("<Q", b, p + 16, 0x1000)   # p_vaddr: below the app window
        break
open(sys.argv[2], "wb").write(b)
PY
$tool update "$tmp/tenant.key" "$bin/job-v2" "$tmp/v2.upd" --target 1 --version 2
$tool update "$tmp/other.key" "$bin/job-v2" "$tmp/otherkey.upd" --target 1 --version 3
$tool update "$tmp/tenant.key" "$bin/job-v2" "$tmp/cross.upd" --target 2 --version 5
$tool update "$tmp/tenant.key" "$bin/job-v2" "$tmp/self.upd" --target 0 --version 5
$tool update "$tmp/tenant.key" "$bin/job-v2" "$tmp/netd.upd" --target 3 --version 5
$tool update "$tmp/tenant.key" "$tmp/outside.elf" "$tmp/outside.upd" --target 1 --version 6
$tool update "$tmp/tenant.key" "$bin/job-v1" "$tmp/rollback.upd" --target 1 --version 1

port="${CONTROL_PORT:-$((20000 + RANDOM % 20000))}"
log="$tmp/serial.log"
timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt -cpu cortex-a57 -m 512M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -device "loader,file=$bin/control,addr=0x47000000,force-raw=on" \
  -device "loader,file=$bin/job-v1,addr=0x47400000,force-raw=on" \
  -device "loader,file=$bin/job-v1,addr=0x47800000,force-raw=on" \
  -device "loader,file=$netd,addr=0x47c00000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  -device "loader,file=$tmp/cmd2,addr=0x46ff2000,force-raw=on" \
  -device "loader,file=$tmp/cmd3,addr=0x46ff3000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -global virtio-mmio.force-legacy=false \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-device,rng=rng0 \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:7000" -device virtio-net-device,netdev=n0 &
qpid=$!
trap 'kill $qpid 2>/dev/null || true; [ -n "${SHOW_LOG:-}" ] && cat "$log"; rm -rf "$tmp"' EXIT

python3 - "$port" "$tmp" "$log" <<'PY'
import socket, struct, sys, time
port, d, log = int(sys.argv[1]), sys.argv[2], sys.argv[3]

def serial():
    try:
        return open(log, "rb").read().decode("utf-8", "replace")
    except FileNotFoundError:
        return ""

def wait_for(text, t=120):
    end = time.time() + t
    while text not in serial():
        if time.time() > end:
            print(serial()); raise SystemExit(f"FAIL  never saw: {text}")
        time.sleep(0.25)

def ticks(name):
    return serial().count(name)

def send(name, t=60):
    msg = open(f"{d}/{name}", "rb").read()
    end = time.time() + t
    while True:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=30)
            s.sendall(struct.pack("<I", len(msg)) + msg)
            # Half-close at once, before the answer: the end of the data must
            # still arrive whole ahead of the FIN (netd holds the end-of-stream
            # state until its queued bytes have reached the core).
            s.shutdown(socket.SHUT_WR)
            out = b""
            while True:
                c = s.recv(4096)
                if not c: break
                out += c
            s.close()
            if out: return out.decode().strip()
        except OSError:
            pass
        if time.time() > end:
            print(serial()); raise SystemExit(f"FAIL  no answer for {name}")
        time.sleep(0.5)

def expect(name, want, what):
    got = send(name)
    if not got.startswith(want):
        print(serial()); raise SystemExit(f"FAIL  {what}: got {got!r}, wanted {want!r}")
    print(f"ok    {what}: {got}")

wait_for("verified gate")
wait_for("control: listening on port 7000")
wait_for("job v1 (a): tick 2")
wait_for("job v1 (b): tick 2")
print("ok    booted: tenant 1's control task, its workload a (v1), tenant 2's workload b (v1)")

expect("v2.upd", "ok: version 2 loaded into process 1", "tenant-signed v2 for its own workload")
wait_for("job v2 (a): tick 2", 30)
b0 = ticks("job v1 (b): tick")
a1 = ticks("job v1 (a): tick")
wait_for("job v2 (a): tick 4", 30)
assert ticks("job v1 (b): tick") > b0, "workload b stopped"
assert ticks("job v1 (a): tick") == a1, "workload a still runs v1"
assert "job v2 (b)" not in serial(), "the other tenant's workload got v2"
print("ok    a now runs v2, in its old envelope; b (another tenant) kept running v1 untouched")

expect("otherkey.upd", "refused: bad signature", "signed by another key")
expect("cross.upd", "refused by the core: errno 1", "signed by the tenant, for another tenant's process")
wait_for("core: process 0 may not load into process 2")
expect("self.upd", "refused by the core: errno 1", "signed by the tenant, for the control task itself")
expect("netd.upd", "refused by the core: errno 1", "signed by the tenant, for netd")
expect("outside.upd", "refused by the core: errno 8", "signed by the tenant, a segment outside the window")
wait_for("refused: not a program this core loads (Window)")
expect("rollback.upd", "refused: version 1 is not newer than 2", "an older version (rollback)")

a2, b2 = ticks("job v2 (a): tick"), ticks("job v1 (b): tick")
time.sleep(3)
assert ticks("job v2 (a): tick") > a2 and ticks("job v1 (b): tick") > b2, "a workload stopped"
assert "job v2 (b)" not in serial() and "job v1 (a): tick" not in serial()[serial().index("loaded a "):]
assert "FAIL" not in serial(), "the core reported a failure"
print("ok    after every refusal: a still runs v2, b still runs v1, the core reported nothing wrong")
PY
echo "ok    per-tenant control: only the tenant's own key's updates load, and only into that tenant's own processes"
