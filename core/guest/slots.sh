#!/usr/bin/env bash
# Image slots of any size. The staged-image area is 16 MiB; `slot=OFF+SIZE`
# (MiB) on a command line gives a process any part of it. The programs are
# the capability task `probe` (guest/linux/probe), in `slot` mode.
#   boot 1: a 9 MiB program in a 12 MiB slot (the fixed slots are 4 MiB),
#           beside a small one in a 1 MiB slot: it reads all its data back.
#   boot 2: sixteen processes, each its own program in its own 1 MiB slot
#           (the fixed slots allow four programs): each copy is marked, and
#           each process says the marker of its own copy.
#   boot 3: two slots that overlap: the boot stops and says so.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
# CORE_ARCH=x86_64 (x86.sh): the programs for the x86-64 core.
triple="${CORE_ARCH:-aarch64}-unknown-none"
(cd linux/probe && cargo build --release -q --target "$triple")
probe=linux/probe/target/$triple/release/probe
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
head -c $((9 << 20)) /dev/urandom > "$tmp/blob"
(cd linux/probe && BIG_BLOB="$tmp/blob" cargo build --release -q --features big --target "$triple" --target-dir "$tmp/big")
big="$tmp/big/$triple/release/probe"
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
python3 - "$probe" "$tmp" <<'PY'
import sys
b = open(sys.argv[1], "rb").read()
old = b"slot-marker:unpatched!"
assert b.count(old) == 1, "the marker is not in the program exactly once"
for k in range(16):
    open(f"{sys.argv[2]}/copy{k}", "wb").write(b.replace(old, b"slot-marker:copy-%02d!!!" % k))
PY
qemu() { # qemu MEM LOG [loader args...]
  local mem="$1" log="$2"; shift 2
  timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m "$mem" ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
    -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" "$@" \
    \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 || true
}
cmd() { printf '%s\0' "$2" > "$tmp/cmd$1"; echo "-device loader,file=$tmp/cmd$1,addr=$(printf '0x%x' $((0x46ff0000 + $1 * 0x1000))),force-raw=on"; }

# Boot 1: 12 MiB + 1 MiB.
qemu 512M "$tmp/a.log" \
  -device "loader,file=$big,addr=0x47000000,force-raw=on" \
  -device "loader,file=$probe,addr=0x47c00000,force-raw=on" \
  $(cmd 0 "abi=cap probe slot big slot=0+12") $(cmd 1 "abi=cap probe slot small slot=12+1")

# Boot 2: sixteen programs.
args=()
for k in $(seq 0 15); do
  args+=(-device "loader,file=$tmp/copy$k,addr=$(printf '0x%x' $((0x47000000 + k * 0x100000))),force-raw=on")
  args+=($(cmd "$k" "abi=cap probe slot p$k slot=$k+1"))
done
qemu 2304M "$tmp/b.log" "${args[@]}"

# Boot 3: overlapping slots.
qemu 512M "$tmp/c.log" \
  -device "loader,file=$probe,addr=0x47000000,force-raw=on" \
  -device "loader,file=$probe,addr=0x47100000,force-raw=on" \
  $(cmd 0 "abi=cap probe slot x slot=0+2") $(cmd 1 "abi=cap probe slot y slot=1+2")

python3 - "$tmp" "$(stat -c %s "$big")" <<'PY'
import re, sys
d, size = sys.argv[1], int(sys.argv[2])
a, b, c = (open(f"{d}/{x}.log", errors="replace").read() for x in "abc")
def need(cond, what, log):
    if not cond:
        print(log[-4000:])
        sys.exit(f"FAIL  {what}")
    print(f"ok    {what}")
blob = open(f"{d}/blob", "rb").read()
want = 0
for x in blob:
    want = (want * 31 + x) & 0xffffffffffffffff
need(size > 9 << 20, f"the big program is {size >> 20} MiB on disk (a fixed slot is 4 MiB)", a)
need("ok    image: process 0 runs from its own slot, 12 MiB at 0x47000000" in a, "the core gave it a 12 MiB slot", a)
need(f"slot-probe big: slot-marker:unpatched! blob {len(blob)} bytes checksum {want}" in a, "it ran and read all 9 MiB of its data back intact", a)
need("slot-probe small: slot-marker:unpatched! blob 0 bytes" in a, "the small program beside it, in a 1 MiB slot, ran too", a)
got = dict(re.findall(r"slot-probe (p\d+): slot-marker:(copy-\d\d)!!!", b))
need(len(got) == 16 and all(got.get(f"p{k}") == f"copy-{k:02d}" for k in range(16)),
     f"sixteen processes each ran its own program from its own 1 MiB slot ({len(got)} reported)", b)
need("their image slots overlap (0+2 MiB and 1+2 MiB)" in c and "slot-probe" not in c, "overlapping slots stop the boot", c)
print("slots: all checks passed")
PY
