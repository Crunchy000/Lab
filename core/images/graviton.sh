#!/usr/bin/env bash
# Build a disk image an AWS Graviton instance boots the core from, and the
# files to make an AMI of it (images/README.md, "Graviton"):
#
#   OUT/core-graviton.raw     a GPT disk with one EFI system partition:
#                             \EFI\BOOT\BOOTAA64.EFI is the EFI loader with
#                             the core and the programs built in. 1 GiB, the
#                             least an EBS volume holds; sparse.
#   OUT/BOOTAA64.EFI          the loader on its own
#   OUT/stage.img             the programs (images/mkstage.py)
#   OUT/test                  which test, and the deadline it runs under
#
#   images/graviton.sh [TEST] [OUT]     TEST: hello (default), threads, web,
#                                       db, or crash and hang, which must
#                                       end early (disk and node: to fix)
#
# web: the probe's HTTP server (probe serve) on port 8080, running its own
# TCP over the network card (ENA on an instance), its address from DHCP;
# GET /quit ends the run. lab-aws boot-native talks to it from the helper.
#
# db: one node of the lab's database cluster (images/db-stage.sh): the
# gateway on 8080, the registry's runtime, the egress and db tasks on S3
# (DB_STORE, required, the db task's s3:// URL; its keys from the
# instance's role). lab-aws boot-db launches three behind one ALB target
# group. DEADLINE defaults to 2700 s here; NODE_IP=A.B.C.D/N fixes the
# address (for QEMU) instead of DHCP.
#
# disk and node are to fix: they ran Linux programs (ROADMAP.md).
#
# disk: a 64 MiB raw region on the instance's data volume (the second NVMe
# disk: the boot disk, partitioned, is never written), checked from boot to
# boot of one instance and timed (hello disk). lab-aws boot-native attaches
# the volume, lets the instance stop, starts it again, and reads both runs.
#
# node: one storage node of the lab's cluster (images/node-stage.sh):
# objstore and sqlrep, write-all, read-one, each in its own raw region of
# the data volume, each taking its id from the instance's own address
# among 10.42.1.51, 10.42.2.51 and 10.42.3.51 (one per subnet). One image for all three nodes; lab-aws
# boot-cluster launches them at those addresses and checks them from the
# helper (aws/driver/nodecheck.py). DEADLINE defaults to 2700 s here (45 min from each boot);
# NODE_IP=A.B.C.D/N fixes the address (for QEMU) instead of DHCP.
#
# What a first boot on an instance must show, on its serial console (EC2:
# the serial console, or get-console-output afterwards), is all built in:
# the loader prints each ACPI table, in hex too (feature `dump`), and the
# firmware's memory map; the core says which UART, memory, interrupt
# controller and PCI host it found, and a fault's registers. No run can
# cost more than it should: the programs may not restart (restarts=0: a
# crash ends the run), the run ends after DEADLINE seconds (default 300)
# whatever it does, every end powers the instance off (PSCI SYSTEM_OFF;
# launch it with --instance-initiated-shutdown-behavior terminate), and
# the loader starts the core at most BOOT_LIMIT times (default 3) on one
# instance, then powers it off.
#
# Needs the repository's Rust toolchain, sgdisk (gdisk), mkfs.vfat
# (dosfstools) and mcopy (mtools).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
core="$(dirname "$here")"
test="${1:-hello}"
out="${2:-$here/out/graviton}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
deadline="${DEADLINE:-$([[ $test == node || $test == db ]] && echo 2700 || echo 300)}"
for t in sgdisk mkfs.vfat mcopy mmd; do
  command -v "$t" >/dev/null || { echo "graviton.sh: need $t (apt install gdisk dosfstools mtools)"; exit 1; }
done
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

cd "$core/guest"
cargo build --release --features isolation --bin core -q
elf="$core/guest/target/aarch64-unknown-none/release/core"
# Every test runs the capability task `probe` (linux/probe).
(cd linux/probe && cargo build --release -q --target aarch64-unknown-none)
prog=linux/probe/target/aarch64-unknown-none/release/probe
tar=()
case "$test" in
  hello|crash|hang)
    # crash: the program panics after 0.2 s, and the run must end there
    # (exit 3); hang: it sleeps 10 minutes, and the deadline must end the
    # run first (exit 4). images/graviton-test.sh boots both.
    case "$test" in
      hello) cmd="dir=/etc::/etc:ro probe" ;;
      crash) cmd="probe crash first 200" ;;
      hang) cmd="probe crash late 600000" ;;
    esac
    tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$work/base.tar" .
    tar=(--tar "$work/base.tar")
    ;;
  web) cmd="net=8080 tcp=own probe serve 8080" ;;
  threads) cmd="probe threads" ;;
  db) ;;
  disk|node)
    # They ran Linux programs (hello disk; objstore and sqlrep) on the
    # core's Linux layer, which is gone: to fix on the capability ABI.
    echo "graviton.sh: the $test image is to fix: it ran Linux programs (ROADMAP.md)"; exit 1 ;;
  *) echo "graviton.sh: unknown test $test (hello, threads, web, db, crash, hang; disk and node are to fix)"; exit 1 ;;
esac
if [[ $test == db ]]; then
  DEADLINE="$deadline" "$here/db-stage.sh" "$out/stage.img" ${NODE_IP:+"$NODE_IP"}
else
  cmd="$cmd restarts=0 deadline=$deadline${EXTRA_CMD:+ $EXTRA_CMD}"
  python3 "$here/mkstage.py" "$out/stage.img" "${tar[@]}" --proc "$cmd" "$prog"
fi
(( $(stat -c %s "$out/stage.img") <= 0x2000000 )) || { echo "graviton.sh: stage.img is over the 32 MiB at 0x4600_0000"; exit 1; }

(cd "$core/uefi" && CORE_ELF="$elf" STAGE_IMG="$out/stage.img" BOOT_LIMIT="${BOOT_LIMIT:-3}" \
  cargo build --release --target aarch64-unknown-uefi --features dump -q)
cp "$core/uefi/target/aarch64-unknown-uefi/release/core-uefi.efi" "$out/BOOTAA64.EFI"

# The EFI system partition: FAT32 from 1 MiB to the end of the disk's
# first 64 MiB; the rest of the 1 GiB is empty (and sparse).
esp="$work/esp.img"
mkfs.vfat -F 32 -n LABCORE -C "$esp" $((63 * 1024)) >/dev/null
mmd -i "$esp" ::/EFI ::/EFI/BOOT
mcopy -i "$esp" "$out/BOOTAA64.EFI" ::/EFI/BOOT/BOOTAA64.EFI
disk="$out/core-graviton.raw"
rm -f "$disk"
truncate -s 1G "$disk"
sgdisk -o -n 1:2048:+63M -t 1:ef00 -c 1:"EFI system partition" "$disk" >/dev/null
dd if="$esp" of="$disk" bs=1M seek=1 conv=notrunc,sparse status=none
printf '%s restarts=0 deadline=%s boot_limit=%s\n' "$test" "$deadline" "${BOOT_LIMIT:-3}" > "$out/test"
echo "graviton.sh: $disk ($test, deadline ${deadline} s, at most ${BOOT_LIMIT:-3} boots)"
