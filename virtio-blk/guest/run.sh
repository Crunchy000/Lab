#!/usr/bin/env bash
# Build the verified driver as a bare-metal aarch64 guest and run it in QEMU
# -M virt (virtio-mmio, PL011, semihosting exit). The guest reads the disk,
# rewrites it and checks it; afterwards this script checks the disk image
# from the host.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release -q
elf="target/aarch64-unknown-none/release/guest"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
disk="$tmp/disk.img"
python3 - "$disk" <<'PY'
import sys
# scenario::pattern(0xA5, off), 4096 sectors
open(sys.argv[1], "wb").write(bytes(((o * 31) ^ (o >> 9) ^ 0xA5) & 0xff for o in range(4096 * 512)))
PY

set +e
timeout 600 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt -cpu cortex-a57 \
  -semihosting-config enable=on,target=native -m 256M -display none -nodefaults \
  -no-reboot -serial stdio -kernel "$elf" -drive "if=none,id=d0,file=$disk,format=raw" \
  -device virtio-blk-device,drive=d0 -global virtio-mmio.force-legacy=false
rc=$?
set -e
[[ $rc == 0 ]] || { echo "FAIL  guest exited with status $rc"; exit 1; }

python3 - "$disk" <<'PY'
import sys
want = bytes(((o * 31) ^ (o >> 9) ^ 0x3C) & 0xff for o in range(4096 * 512))
assert open(sys.argv[1], "rb").read() == want, "disk image differs from what the guest wrote"
PY
echo "ok    host-side disk image matches what the guest wrote"
