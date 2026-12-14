#!/usr/bin/env bash
# Raw disk regions. One process with vol=64 (KiB) region=8 (MiB) reads and
# writes /dev/region in place (`hello region`): the region is laid out after
# the volume, unaligned writes keep the rest of their blocks, writes past
# the end are cut short or refused, and what a run synced is there at the
# next start, after a crash and after a reboot.
#
#   boot 1: run 1 writes its pattern, syncs, crashes; restarted, run 2
#           finds run 1's bytes, writes its own.
#   boot 2, same disk: run 3 finds run 2's bytes.
#   then: the disk outside the volume and the region is untouched.
#   boot 3: the benchmark, and the /data volume's sync rate beside it.
#
# The disk is cache=writeback (QEMU's default): the driver negotiates
# FLUSH and every sync flushes. REGION_DISK=NVMe puts it on an NVMe
# controller instead.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation,linux -q
(cd linux/hello && cargo build --release -q)
hello=linux/hello/target/aarch64-unknown-linux-musl/release/hello
case "${REGION_DISK:-virtio-blk}" in
  virtio-blk) disk=virtio-blk-pci ;;
  NVMe) disk=nvme,serial=lab-nvme0 ;;
  *) echo "REGION_DISK must be virtio-blk or NVMe"; exit 2 ;;
esac
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
# 16 MiB disk, filled with a marker so writes outside the regions show up.
python3 -c "open('$tmp/disk.img','wb').write(b'\xa5' * (16 << 20))"
boot() {
  printf '%s\0' "$1" > "$tmp/cmd0"
  timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 256M -display none \
    -nodefaults -no-reboot -serial stdio -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -drive "file=$tmp/disk.img,if=none,format=raw,id=d0,cache=${REGION_CACHE:-writeback}" -device "$disk,drive=d0" \
    -device "loader,file=$hello,addr=0x47000000,force-raw=on" \
    -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
    -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" > "$tmp/out.log" 2>&1 || true
  cat "$tmp/out.log" >> "$tmp/all.log"
  if [[ -n ${REGION_LOG:-} ]]; then cat "$tmp/out.log" >> "$REGION_LOG"; fi
}
want() { grep -aq "$1" "$tmp/out.log" || { echo "FAIL  $2"; tail -30 "$tmp/out.log"; exit 1; }; }

boot "vol=64 region=8 hello region crash"
want "ok    volumes: ${REGION_DISK:-virtio-blk} disk" "the core did not bring up the disk"
want "1 volume(s), 1 raw region(s)" "the core did not lay out the region"
want "region: size=8388608 previous run=0" "boot 1 did not start from a fresh 8 MiB region"
want "region: past the end: write 10 of 100, write at the end errno Some(28), read 0" "the region's end was not kept"
want "region: crash on purpose after run 1" "boot 1 did not crash"
want "region: size=8388608 previous run=1" "after the crash, run 1's bytes were not there"
want "region: saved run 2" "run 2 did not save"
echo "ok    boot 1: run 1 wrote and synced, crashed; run 2 found its bytes (unaligned, 3 MiB, 7 bytes) and wrote its own"

boot "vol=64 region=8 hello region"
want "region: size=8388608 previous run=2" "boot 2 did not find run 2's bytes on the disk"
want "region: saved run 3" "boot 2 did not save"
echo "ok    boot 2 (same disk): run 3 found run 2's bytes"

python3 - "$tmp/disk.img" <<'PY'
import sys
d = open(sys.argv[1], "rb").read()
# The volume: two halves of (64 KiB / 4 KiB + 1) * 8 = 136 sectors; the
# region right after it, 8 MiB.
vol = 2 * 136 * 512
reg = 8 << 20
assert d[vol:vol + 8] == b"REGION01", "the region's first block is not where the layout puts it"
assert all(b == 0xa5 for b in d[vol + reg:]), "the disk was written past the region"
# The bytes past the region's end that the cut-short write would have hit.
print("ok    the region is where the verified layout puts it, and the disk past it is untouched")
PY

if [[ -z ${REGION_NO_BENCH:-} ]]; then
  boot "vol=1024 region=8 hello region bench"
  want "region-bench:" "the benchmark did not run"
  grep -a "region-bench:" "$tmp/out.log" | sed 's/^/      /'
  boot "vol=1024 hello volbench"
  want "volbench:" "the volume benchmark did not run"
  grep -a "volbench:" "$tmp/out.log" | sed 's/^/      /'
fi
n=$(grep -ac "panicked at" "$tmp/all.log" || true)
[ "$n" = 1 ] || { echo "FAIL  $n panics, expected only the one on purpose"; grep -a "panicked" "$tmp/all.log"; exit 1; }
echo "ok    raw region: read and written in place, synced data survives crashes and reboots, never outside its region"
