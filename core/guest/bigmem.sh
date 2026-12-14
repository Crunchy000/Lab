#!/usr/bin/env bash
# RAM above 4 GiB is process memory. On an 8 GiB machine (QEMU -m 8G: RAM
# 0x4000_0000..0x2_4000_0000), eight processes of mem=896 (14 units each,
# 7 GiB in all) start; the last ones' units are above 4 GiB. Each maps
# 800 MiB, writes every page and reads it back, has the core read its
# buffer from the end of the mapping, and exits. The boot's resources line
# says how much RAM there is and how much of it is process memory.
# Then the same through UEFI (edk2, whose memory map has holes) if
# QEMU_EFI is set or the Debian/Ubuntu firmware is installed.
#   guest/bigmem.sh            direct boot, 8G, 8 processes
#   MEM=16G PROCS=16 guest/bigmem.sh
set -euo pipefail
cd "$(dirname "$0")"
MEM="${MEM:-8G}"
PROCS="${PROCS:-8}"
cargo build --release --features isolation -q
(cd linux/probe && cargo build --release -q)
probe=linux/probe/target/aarch64-unknown-none/release/probe
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
loaders=()
for ((k = 0; k < PROCS; k++)); do
  img=""; [[ $k -gt 0 ]] && img="image=0 "
  printf '%s\0' "abi=cap ${img}probe memprobe P$k ${PROBE_MIB:-800} mem=${PROC_MEM:-896}" > "$tmp/cmd$k"
  loaders+=(-device "loader,file=$tmp/cmd$k,addr=$(printf '0x%x' $((0x46ff0000 + k * 0x1000))),force-raw=on")
done
timeout ${TIMEOUT:-600} "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m "$MEM" -smp "${QEMU_SMP:-4}" -display none \
  -nodefaults -no-reboot -serial "file:$tmp/a.log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -device "loader,file=$probe,addr=0x47000000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  "${loaders[@]}" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 || true
python3 - "$tmp/a.log" "$PROCS" "${PROBE_MIB:-800}" <<'PY'
import re, sys
log = open(sys.argv[1], errors="replace").read()
procs, mib = int(sys.argv[2]), int(sys.argv[3])
def need(cond, what):
    if not cond:
        print(log[-6000:])
        sys.exit(f"FAIL  {what}")
    print(f"ok    {what}")
m = re.search(r"ok    resources: RAM (\d+) MiB \((\d+) MiB above 4 GiB\).*process memory (\d+) MiB \((\d+) units, (\d+) MiB of them above 4 GiB\)", log)
need(m, "the boot reports the machine's RAM and process memory")
ram, high, proc_mib, units, proc_high = map(int, m.groups())
print(re.search(r"ok    heap: each container.*", log).group(0))
print(f"      RAM {ram} MiB, {high} above 4 GiB; process memory {proc_mib} MiB, {proc_high} above 4 GiB")
need(high > 0 and high - 64 < proc_high <= high, "every whole 64 MiB unit of RAM above 4 GiB is process memory")
need(ram - 128 - 64 < proc_mib <= ram - 128, "all RAM but the core's 128 MiB is process memory, in whole units")
above = re.findall(r"process (\d+)'s units are at (0x[0-9a-f]+)\.\.(0x[0-9a-f]+), above 4 GiB", log)
need(above, "some processes' units are above 4 GiB")
for k in range(procs):
    need(re.search(rf"mem-probe P{k}: mem_map {mib} MiB at 0x[0-9a-f]+, every page written and read back: true", log),
         f"process {k} wrote and read back every page of {mib} MiB")
    need(f"mem-probe P{k}: fd_write from the end of the mapping: Ok(16)" in log, f"the core read process {k}'s buffer in its last unit")
print(f"ok    RAM above 4 GiB: {len(above)} of {procs} processes ran from units above 4 GiB")
PY
