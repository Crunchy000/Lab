#!/usr/bin/env bash
# Per-tenant caps. Tenant 1 has two processes, A and B, with
# tenant_tcp=8 tenant_udp=6 tenant_disk=2048 tenant_heap=8192: together they
# may hold 8 TCP socket records (two listeners of 4 ready sockets) and 6 UDP
# sockets, and each gets half of 2 MiB of files and half of 8 MiB of the
# core's heap. Tenant 2 has one process, C, with no tenant caps:
# it gets its own per-process limits whatever tenant 1 holds. Each process
# takes UDP sockets, listeners on its ports and 64 KiB files until refused,
# reports what it got, and holds on to it.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
(cd linux/netd && cargo build --release -q)
(cd linux/hello && cargo build --release -q)
netd=linux/netd/target/aarch64-unknown-linux-musl/release/netd
hello=linux/hello/target/aarch64-unknown-linux-musl/release/hello
tmp="$(mktemp -d)"
trap 'kill $qpid 2>/dev/null || true; rm -rf "$tmp"' EXIT
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
printf 'net=8001,8002,8003 hello tenant A 8001,8002,8003 tenant=1 tenant_tcp=8 tenant_udp=6 tenant_disk=2048 tenant_heap=8192\0' > "$tmp/cmd0"
printf 'net=8004,8005,8006 image=0 hello tenant B 8004,8005,8006 tenant=1\0' > "$tmp/cmd1"
printf 'net=8007,8008,8009 image=0 hello tenant C 8007,8008,8009 tenant=2\0' > "$tmp/cmd2"
printf 'image=3 netd for=0,1,2\0' > "$tmp/cmd3"
log="$tmp/serial.log"
: > "$log" # the reader below may start before QEMU creates it
timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt -cpu cortex-a57 -m 512M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -device "loader,file=$hello,addr=0x47000000,force-raw=on" \
  -device "loader,file=$netd,addr=0x47c00000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  -device "loader,file=$tmp/cmd2,addr=0x46ff2000,force-raw=on" \
  -device "loader,file=$tmp/cmd3,addr=0x46ff3000,force-raw=on" \
  -global virtio-mmio.force-legacy=false \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-device,rng=rng0 \
  -netdev user,id=n0 -device virtio-net-device,netdev=n0 &
qpid=$!

python3 - "$log" <<'PY'
import re, sys, time
log = sys.argv[1]
end = time.time() + 240
got = {}
while time.time() < end and len(got) < 3:
    for m in re.finditer(r"tenant-probe (\w): udp=(\d+) listeners=(\d+) disk=(\d+) KiB", open(log, errors="replace").read()):
        got[m.group(1)] = tuple(int(x) for x in m.groups()[1:])
    time.sleep(1)
text = open(log, errors="replace").read()
assert len(got) == 3, f"not every process reported: {got}\n" + text[-3000:]
for k in "ABC":
    u, l, d = got[k]
    print(f"ok    {k}: {u} UDP sockets, {l} listeners, {d} KiB of files")
a, b, c = got["A"], got["B"], got["C"]
assert a[0] + b[0] == 6, f"tenant 1 holds {a[0] + b[0]} UDP sockets, cap 6"
assert a[1] + b[1] == 2, f"tenant 1 holds {a[1] + b[1]} listeners, cap 8 sockets = 2 listeners"
assert a[2] == 1024 and b[2] == 1024, f"tenant 1's 2 MiB of disk not split evenly: {a[2]}, {b[2]}"
assert c[0] == 4 and c[1] == 3, f"tenant 2 was held back by tenant 1's caps: {c}"
assert c[2] > 1024, f"tenant 2's disk was cut by tenant 1's cap: {c[2]}"
for k in (0, 1):
    assert f"ok    heap: process {k} is limited to 4096 KiB of the core's heap (its part of tenant 1's tenant_heap=)" in text, f"process {k}'s heap share is not half of tenant_heap="
assert "ok    tenant 1: its 2 processes hold at most 8 TCP and 6 UDP sockets together" in text, "no tenant cap line at boot"
print("ok    tenant 1's processes together stayed inside its caps (6 UDP, 2 listeners, 1 MiB of files each); tenant 2 kept its own limits")
PY
grep -a "FAIL\|panicked at\|restarting it" "$tmp/serial.log" && { echo "FAIL  a process failed or was restarted"; exit 1; }
echo "ok    per-tenant caps held"
