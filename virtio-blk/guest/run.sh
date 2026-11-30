#!/usr/bin/env bash
# Build the verified driver as a bare-metal guest and run it in QEMU.
#   guest/run.sh aarch64           QEMU -M virt     (virtio-mmio, PL011, semihosting exit)
#   guest/run.sh x86_64 [machine]  QEMU -M microvm  (virtio-mmio, the default)
#                                  QEMU -M q35/pc   (virtio-pci)
#                                  x86_64 guests use COM1 and isa-debug-exit
# The guest reads the disk, rewrites it and checks it; afterwards this script
# checks the disk image from the host.
set -euo pipefail
cd "$(dirname "$0")"
arch="${1:?usage: run.sh aarch64|x86_64 [microvm|q35|pc]}"
machine="${2:-}"
target="$arch-unknown-none"
cargo build --release --target "$target" -q
elf="target/$target/release/guest"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
disk="$tmp/disk.img"
python3 - "$disk" <<'PY'
import sys
# scenario::pattern(0xA5, off), 4096 sectors
open(sys.argv[1], "wb").write(bytes(((o * 31) ^ (o >> 9) ^ 0xA5) & 0xff for o in range(4096 * 512)))
PY

common=(-m 256M -display none -nodefaults -no-reboot -serial stdio
        -kernel "$elf" -drive "if=none,id=d0,file=$disk,format=raw")
mmio=(-device virtio-blk-device,drive=d0 -global virtio-mmio.force-legacy=false)
pci=(-device virtio-blk-pci,drive=d0,disable-legacy=on)
set +e
case "$arch" in
  aarch64)
    timeout 600 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt -cpu cortex-a57 \
      -semihosting-config enable=on,target=native "${common[@]}" "${mmio[@]}"
    rc=$?; ok=0 ;;
  x86_64)
    machine="${machine:-microvm}"
    case "$machine" in
      microvm) dev=("${mmio[@]}") ;;
      q35|pc)  dev=("${pci[@]}") ;;
      *) echo "unknown x86_64 machine $machine" >&2; exit 2 ;;
    esac
    timeout 600 "${QEMU_X86_64:-qemu-system-x86_64}" -M "$machine" \
      -device isa-debug-exit,iobase=0xf4,iosize=4 "${common[@]}" "${dev[@]}"
    rc=$?; ok=1 ;;   # isa-debug-exit: status = (code << 1) | 1
  *) echo "unknown arch $arch" >&2; exit 2 ;;
esac
set -e
what="$arch${machine:+ ($machine)}"
[[ $rc == "$ok" ]] || { echo "FAIL  $what guest exited with status $rc"; exit 1; }

python3 - "$disk" <<'PY'
import sys
want = bytes(((o * 31) ^ (o >> 9) ^ 0x3C) & 0xff for o in range(4096 * 512))
assert open(sys.argv[1], "rb").read() == want, "disk image differs from what the guest wrote"
PY
echo "ok    host-side disk image matches what the $what guest wrote"
