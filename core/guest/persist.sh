#!/usr/bin/env bash
# Persistent volumes. One process with vol=64 (KiB) keeps a counter in /data
# on a virtio-blk disk image (write-through). Each start reads it, writes the
# next value to a temporary file, renames it over the counter and fsyncs.
#
#   boot 1: count 0 -> saves 1, then crashes; the core restarts it: count 1
#           (the file it wrote after the sync is gone) -> saves 2, exits.
#   boot 2, same disk: count 2 -> saves 3, exits.
#   the host corrupts the newest copy's payload on the disk
#   boot 3: the corrupt copy is refused, the previous one is used: count 2.
#
# Also: a sync of more than the volume holds fails with ENOSPC, and the
# disk outside the process's region is never written. PERSIST_DISK=NVMe puts
# the disk on an NVMe controller instead (nvme.sh), after another NVMe disk
# that holds a GPT header, as an AWS instance's boot disk does: the core
# must pass it over, and never write it.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation,linux -q
(cd linux/hello && cargo build --release -q)
hello=linux/hello/target/aarch64-unknown-linux-musl/release/hello
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
bootdisk=()
case "${PERSIST_DISK:-virtio-blk}" in
  virtio-blk) disk=virtio-blk-pci ;;
  NVMe)
    disk=nvme,serial=lab-nvme0
    # The "boot disk": 1 MiB of a marker with "EFI PART" at sector 1.
    python3 -c "d = bytearray(b'\x5a' * (1 << 20)); d[512:520] = b'EFI PART'; open('$tmp/boot.img', 'wb').write(d)"
    cp "$tmp/boot.img" "$tmp/boot.orig"
    bootdisk=(-drive "file=$tmp/boot.img,if=none,format=raw,id=b0,cache=writethrough" -device "nvme,drive=b0,serial=lab-boot0")
    ;;
  *) echo "PERSIST_DISK must be virtio-blk or NVMe"; exit 2 ;;
esac
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
# 1 MiB disk, filled with a marker so writes outside the region show up.
python3 -c "open('$tmp/disk.img','wb').write(b'\xa5' * (1 << 20))"
boot() {
  printf 'vol=64 hello persist %s\0' "$1" > "$tmp/cmd0"
  timeout 120 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 256M -display none \
    -nodefaults -no-reboot -serial stdio -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    "${bootdisk[@]}" \
    -drive "file=$tmp/disk.img,if=none,format=raw,id=d0,cache=writethrough" -device "$disk,drive=d0" \
    -device "loader,file=$hello,addr=0x47000000,force-raw=on" \
    -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
    -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" > "$tmp/out.log" 2>&1 || true
  cat "$tmp/out.log" >> "$tmp/all.log"
}
want() { grep -aq "$1" "$tmp/out.log" || { echo "FAIL  $2"; tail -30 "$tmp/out.log"; exit 1; }; }

boot crash
want "ok    volumes: ${PERSIST_DISK:-virtio-blk} disk" "the core did not bring up the volume"
want 'persist: count=0 unsynced=false dir=""' "boot 1 did not start from an empty volume"
want "persist: sync with 100 KiB in a 64 KiB volume: errno Some(28)" "a sync bigger than the volume was not refused with ENOSPC"
want "persist: crash on purpose after saving 1" "boot 1 did not crash"
want 'persist: count=1 unsynced=false dir="kept"' "after the crash, the synced counter, the directory, or a file written after the sync came back wrong"
want "persist: saved count=2" "boot 1 did not save 2"
echo "ok    boot 1: saved 1, crashed, restarted with 1 (the unsynced file was gone), saved 2"
if [[ ${#bootdisk[@]} -gt 0 ]]; then
  want "has a partition table (GPT): not written" "the core did not say it passed over the disk with a GPT header"
  want "ok    volumes: NVMe disk at [0-9a-f][0-9a-f]:[0-9a-f][0-9a-f].0, after 1 with a partition table" "the volumes are not on the second NVMe disk"
fi

boot ""
want 'persist: count=2 unsynced=false dir="kept"' "boot 2 did not find the counter on the disk"
want "persist: saved count=3" "boot 2 did not save 3"
echo "ok    boot 2 (same disk): found 2, saved 3"

python3 - "$tmp/disk.img" <<'PY'
import sys
d = bytearray(open(sys.argv[1], "rb").read())
# The region: two halves of (64 KiB / 4 KiB + 1) * 8 = 136 sectors each.
half = 136 * 512
# Saves alternate halves: 1 in half 0, 2 in half 1, 3 in half 0.
assert d[0:8] == b"LABVOL01" and d[half:half + 8] == b"LABVOL01", "no headers where the layout puts them"
assert all(b == 0xa5 for b in d[2 * half:]), "the disk was written outside the process's region"
d[8 * 512 + 9] ^= 0xff  # a payload byte of the newest copy (half 0)
open(sys.argv[1], "wb").write(d)
print("ok    the disk outside the region is untouched; corrupted the newest copy's payload")
PY
boot ""
want 'persist: count=2 unsynced=false dir="kept"' "the corrupt newest copy was not refused in favour of the previous one"
echo "ok    boot 3: the corrupt copy was refused (SHA-256), the previous one used: count 2"
if [[ ${#bootdisk[@]} -gt 0 ]]; then
  cmp -s "$tmp/boot.img" "$tmp/boot.orig" || { echo "FAIL  the NVMe disk with a GPT header was written"; exit 1; }
  echo "ok    the NVMe disk with a GPT header (a boot disk) was passed over and never written"
fi
n=$(grep -ac "panicked at" "$tmp/all.log" || true)
[ "$n" = 1 ] || { echo "FAIL  $n panics, expected only the one on purpose"; exit 1; }
echo "ok    persistent volume: synced data survives crashes and reboots, unsynced data does not, a torn or corrupt copy falls back"
# rootport.sh reads the serial logs, to see where the disk was found.
if [[ -n ${PERSIST_LOG:-} ]]; then cp "$tmp/all.log" "$PERSIST_LOG"; fi
