#!/usr/bin/env bash
# Wall-clock time. QEMU's PL031 real-time clock is read once at boot, so
# CLOCK_REALTIME and gettimeofday are seconds since the Unix epoch (within a
# few seconds of the host's clock), while CLOCK_MONOTONIC still counts from
# boot. A second boot with `-rtc base=2001-02-03` must report that date.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
(cd linux/hello && cargo build --release -q)
hello=linux/hello/target/aarch64-unknown-linux-musl/release/hello
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
printf 'hello clock\0' > "$tmp/cmd0"
boot() { # boot LOG [QEMU ARGS...]
  local log="$1"; shift
  timeout 120 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt -cpu cortex-a57 -m 256M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
    -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -device "loader,file=$hello,addr=0x47000000,force-raw=on" \
    -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
    -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
    -global virtio-mmio.force-legacy=false "$@" \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-device,rng=rng0 || true
}
before=$(date -u +%s)
boot "$tmp/a.log"
after=$(date -u +%s)
boot "$tmp/b.log" -rtc base=2001-02-03T04:05:06
python3 - "$tmp" "$before" "$after" <<'PY'
import sys
d, before, after = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
def probe(log):
    text = open(log, errors="replace").read()
    v = {}
    for l in text.splitlines():
        if l.startswith("clock-probe: "):
            k, _, rest = l[len("clock-probe: "):].partition(" ")
            v[k] = rest.split()
    return text, v
def need(cond, what, text):
    if not cond:
        print(text[-3000:])
        sys.exit(f"FAIL  {what}")
    print(f"ok    {what}")
a, va = probe(f"{d}/a.log")
need("ok    wall clock: PL031" in a, "the core found the real-time clock", a)
wall = int(va.get("realtime", ["0"])[0])
need(before - 5 <= wall <= after + 5, f"CLOCK_REALTIME is the host's time ({wall}, host {before}..{after})", a)
g = va.get("gettimeofday", ["-1", "0"])
need(g[0] == "0" and abs(int(g[1]) - wall) <= 2, "gettimeofday agrees with CLOCK_REALTIME", a)
mono = int(va.get("monotonic", ["-1"])[0])
need(0 <= mono < 60, f"CLOCK_MONOTONIC still counts from boot ({mono} s)", a)
b, vb = probe(f"{d}/b.log")
want = 981173106  # 2001-02-03T04:05:06Z
wb = int(vb.get("realtime", ["0"])[0])
need(want <= wb <= want + 60, f"-rtc base= sets the wall clock ({wb})", b)
print("clock: all checks passed")
PY
