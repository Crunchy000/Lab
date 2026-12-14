#!/usr/bin/env bash
# Wall-clock time. QEMU's PL031 real-time clock is read once at boot, so
# CLOCK_REALTIME and gettimeofday are seconds since the Unix epoch (within a
# few seconds of the host's clock), while CLOCK_MONOTONIC still counts from
# boot. A second boot with `-rtc base=2001-02-03` must report that date.
# The clocks are read through the vDSO (guest/vdso.rs), which must agree
# with the system call and be cheaper than it.
# With `x86_64` as the argument: the same on the x86-64 core (the PC's CMOS
# clock; the vDSO reads the TSC).
set -euo pipefail
cd "$(dirname "$0")"
arch="${1:-aarch64}"
case "$arch" in
  aarch64) qemu=("${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -semihosting-config enable=on,target=native)
           rtc="wall clock: PL031" ;;
  x86_64)  qemu=(./qemu-x86_64.sh); rtc="wall clock: the PC's real-time clock" ;;
  *) echo "usage: $0 [aarch64|x86_64]" >&2; exit 2 ;;
esac
cargo build --release --target "$arch-unknown-none" --features isolation,linux -q
(cd linux/hello && cargo build --release -q --target "$arch-unknown-linux-musl")
hello=linux/hello/target/$arch-unknown-linux-musl/release/hello
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
printf 'hello clock\0' > "$tmp/cmd0"
boot() { # boot LOG [QEMU ARGS...]
  local log="$1"; shift
  timeout 120 "${qemu[@]}" -m 256M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
    -nodefaults -no-reboot -serial "file:$log" \
    -kernel "${CORE_KERNEL:-target/$arch-unknown-none/release/core}" \
    -device "loader,file=$hello,addr=0x47000000,force-raw=on" \
    -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
    -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
    "$@" \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 || true
}
before=$(date -u +%s)
boot "$tmp/a.log"
after=$(date -u +%s)
boot "$tmp/b.log" -rtc base=2001-02-03T04:05:06
python3 - "$tmp" "$before" "$after" "$rtc" <<'PY'
import sys
d, before, after, rtc = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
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
need(f"ok    {rtc}" in a, "the core found the real-time clock", a)
wall = int(va.get("realtime", ["0"])[0])
need(before - 5 <= wall <= after + 5, f"CLOCK_REALTIME is the host's time ({wall}, host {before}..{after})", a)
g = va.get("gettimeofday", ["-1", "0"])
need(g[0] == "0" and abs(int(g[1]) - wall) <= 2, "gettimeofday agrees with CLOCK_REALTIME", a)
mono = int(va.get("monotonic", ["-1"])[0])
need(0 <= mono < 60, f"CLOCK_MONOTONIC still counts from boot ({mono} s)", a)
need(va.get("vdso") == ["0x4be40000"], "the core gave the program its vDSO (AT_SYSINFO_EHDR, at vmem::VDSO)", a)
need(va.get("ordered") == ["3000", "of", "3000"], "for every clock the vDSO answers, a read through it, one by the system call and another through it never go backwards", a)
cpu = [int(x) for x in va.get("cputime", ["0", "0"])]
need(0 < cpu[0] <= cpu[1], f"CLOCK_PROCESS_CPUTIME_ID still counts through libc, which makes the system call for it ({cpu[0]} ns, then {cpu[1]})", a)
cost = [int(x) for x in va.get("cost_ns", ["0", "0"])]
need(0 < 2 * cost[0] <= cost[1], f"a clock read through the vDSO costs {cost[0]} ns, by the system call {cost[1]} ns", a)
b, vb = probe(f"{d}/b.log")
want = 981173106  # 2001-02-03T04:05:06Z
wb = int(vb.get("realtime", ["0"])[0])
need(want <= wb <= want + 60, f"-rtc base= sets the wall clock ({wb})", b)
print("clock: all checks passed")
PY
