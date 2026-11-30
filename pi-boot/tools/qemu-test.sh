#!/bin/sh
# Boot kernel8.img on QEMU's raspi3b, drive the shell over the serial port,
# and check the replies. QEMU exits when the kernel resets the board.
set -eu
img=${1:-build/kernel8.img}
out=$(mktemp)
trap 'rm -f "$out"' EXIT
( sleep 2; printf 'info\r'; sleep 0.3; printf 'crc 123456789\r'; sleep 0.3
  printf 'echo  hello pi \r'; sleep 0.3; printf 'reboot\r'; sleep 5 ) |
  timeout 30 qemu-system-aarch64 -M raspi3b -kernel "$img" -serial stdio \
      -display none -monitor none -no-reboot > "$out" 2>&1 || true
cat "$out"
fail=0
for want in "pi-boot unikernel (safe Rust) on Raspberry Pi 3" \
            "selftest: crc32 ok" "board=Raspberry Pi 3 periph=0x3f000000" \
            "cbf43926" "hello pi" "rebooting"; do
  if grep -qF "$want" "$out"; then echo "ok: $want"; else echo "MISSING: $want"; fail=1; fi
done
exit $fail
