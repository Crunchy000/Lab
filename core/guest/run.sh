#!/usr/bin/env bash
# Build the verified driver as a bare-metal guest and run it in QEMU: on
# aarch64 -M virt,highmem-ecam=off (virtio-blk-pci, PL011, semihosting
# exit), or with `run.sh x86_64` on x86-64 -M q35 (virtio-blk-pci, COM1,
# isa-debug-exit; under KVM where the host has it: qemu-x86_64.sh). The
# guest reads the disk, rewrites it and checks it; afterwards this script
# checks the disk image from the host.
set -euo pipefail
cd "$(dirname "$0")"
arch="${1:-aarch64}"
case "$arch" in
  aarch64) qemu=("${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57
                 -semihosting-config enable=on,target=native) ;;
  x86_64) qemu=(./qemu-x86_64.sh) ;;
  *) echo "run.sh: unknown architecture $arch (aarch64, x86_64)"; exit 2 ;;
esac
cargo build --release -q --target "$arch-unknown-none" --bin guest
elf="target/$arch-unknown-none/release/guest"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
disk="$tmp/disk.img"
python3 - "$disk" <<'PY'
import sys
# scenario::pattern(0xA5, off), 4096 sectors
open(sys.argv[1], "wb").write(bytes(((o * 31) ^ (o >> 9) ^ 0xA5) & 0xff for o in range(4096 * 512)))
PY

set +e
timeout 600 "${qemu[@]}" -m 256M -display none -nodefaults \
  -no-reboot -serial stdio -kernel "$elf" -drive "if=none,id=d0,file=$disk,format=raw" \
  -device virtio-blk-pci,drive=d0
rc=$?
set -e
[[ $rc == 0 ]] || { echo "FAIL  guest exited with status $rc"; exit 1; }

python3 - "$disk" <<'PY'
import sys
want = bytes(((o * 31) ^ (o >> 9) ^ 0x3C) & 0xff for o in range(4096 * 512))
assert open(sys.argv[1], "rb").read() == want, "disk image differs from what the guest wrote"
PY
echo "ok    host-side disk image matches what the guest wrote"
