#!/usr/bin/env bash
# Memory sizes per process. A asks for mem=512 (8 units of 64 MiB) and maps
# 400 MiB, writes every page and reads it back, and has the core write the
# end of that mapping to the console; B asks for the smallest, mem=64 (the
# default is 128 MiB, `control.sh` checks it), is refused
# 400 MiB and cannot have the core read from 0x4c000000, past its window
# (EFAULT). Then two boots that must stop with a reason: a tenant
# whose processes ask for more than its tenant_mem=, and processes that ask
# for more memory than the machine has.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation,linux -q
(cd linux/hello && cargo build --release -q)
hello=linux/hello/target/aarch64-unknown-linux-musl/release/hello
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
boot() { # boot MEM LOG CMD0 CMD1
  printf '%s\0' "$3" > "$tmp/cmd0"
  printf '%s\0' "$4" > "$tmp/cmd1"
  timeout 240 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m "$1" ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
    -nodefaults -no-reboot -serial "file:$2" -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -device "loader,file=$hello,addr=0x47000000,force-raw=on" \
    -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
    -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
    -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
    \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 || true
}
boot 768M "$tmp/a.log" "hello memprobe A 400 mem=512 tenant=1 tenant_mem=600" "image=0 hello memprobe B 400 mem=64 tenant=2"
boot 768M "$tmp/b.log" "hello memprobe A 400 mem=512 tenant=1 tenant_mem=256" "image=0 hello memprobe B 400 mem=64 tenant=2"
boot 512M "$tmp/c.log" "hello memprobe A 400 mem=512 tenant=1" "image=0 hello memprobe B 400 mem=64 tenant=2"
python3 - "$tmp" <<'PY'
import re, sys
d = sys.argv[1]
a, b, c = (open(f"{d}/{x}.log", errors="replace").read() for x in "abc")
def need(cond, what, log):
    if not cond:
        print(log[-4000:])
        sys.exit(f"FAIL  {what}")
    print(f"ok    {what}")
need("ok    memory: process 0 has 512 MiB (8 units, mem=)" in a, "A got 512 MiB at boot", a)
need("ok    memory: tenant 1 holds 512 MiB of its tenant_mem=600 MiB" in a, "the boot reports tenant 1 inside its cap", a)
need(re.search(r"mem-probe A: mmap 400 MiB at 0x[0-9a-f]+, every page written and read back: true", a), "A mapped 400 MiB and every page held what it wrote", a)
need("mem-probe A: a Vec of 200 MiB: true" in a, "A's Rust allocator gave it 200 MiB", a)
need("mem-probe A: write from the end of the mapping: 16" in a, "the core reads A's buffer in its last unit for it", a)
need("mem-probe B: mmap 400 MiB refused (errno Some(12))" in a, "B (64 MiB) was refused 400 MiB with ENOMEM", a)
need("mem-probe B: write from 0x4c000000: -1 errno Some(14)" in a, "B cannot reach past its window (EFAULT)", a)
need("tenant 1: its processes ask for 512 MiB, more than its tenant_mem=256" in b and "mem-probe" not in b,
     "a tenant over its tenant_mem= stops the boot, saying why", b)
need("the processes ask for 576 MiB of memory units, the machine has room for 384 MiB" in c and "mem-probe" not in c,
     "more memory than the machine has stops the boot, saying why", c)
PY
echo "ok    per-process memory sizes and tenant memory caps"
