#!/usr/bin/env bash
# The core booted through UEFI (qemu-uefi.sh) on machines of different RAM
# sizes, takes its memory from the firmware's memory map: the core, then
# process memory up to the first memory the firmware keeps for itself
# (edk2 keeps its runtime services and ACPI tables at the top of the RAM
# below 4 GiB, as Graviton's firmware does), never on it; and RAM above
# 4 GiB, a run of its own, is process memory too. Each boot is on a
# Neoverse N1 (Graviton 2's core) at EL1, as an instance is.
#   * 1G (Graviton's low gigabyte): a process of 768 MiB (12 units) maps and
#     writes 700 MiB of it; one of 896 MiB (14 units) does not fit below the
#     firmware's memory, and the boot stops saying so
#   * 3G: RAM to 4 GiB, a process of 896 MiB (the most one may have)
#   * 5G: 2 GiB of it above 4 GiB (edk2 keeps its memory at the top of
#     that instead): four processes of 896 MiB, the fourth reaching above
#     4 GiB, each writes 800 MiB
#   * 256M: room for one 64 MiB unit below the firmware's memory: two
#     processes of mem=64 stop the boot (before, the second one's unit was the
#     firmware's runtime memory)
# Needs UEFI_LOADER built (uefi.sh builds it), or builds it.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation --bin core -q
(cd ../uefi && CORE_ELF="$PWD/../guest/target/aarch64-unknown-none/release/core" cargo build --release --target aarch64-unknown-uefi -q)
export UEFI_LOADER="$PWD/../uefi/target/aarch64-unknown-uefi/release/core-uefi.efi"
(cd linux/probe && cargo build --release -q)
probe=linux/probe/target/aarch64-unknown-none/release/probe
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
boot() { # boot MEM LOG CMD0 [CMD1 ...]
  local mem="$1" log="$2" k=0 more=()
  shift 2
  printf '%s\0' "$1" > "$tmp/cmd0"
  shift
  for c in "$@"; do
    k=$((k + 1))
    printf '%s\0' "$c" > "$tmp/cmd$k"
    more+=(-device "loader,file=$tmp/cmd$k,addr=$(printf '0x%x' $((0x46ff0000 + k * 0x1000))),force-raw=on")
  done
  set -- "$mem" "$log"
  QEMU_UEFI_MEM="$1" timeout 240 ./qemu-uefi.sh -M virt,highmem-ecam=off -cpu neoverse-n1 -m "$1" -display none \
    -nodefaults -no-reboot -serial "file:$2" -semihosting-config enable=on,target=native \
    -kernel core \
    -device "loader,file=$probe,addr=0x47000000,force-raw=on" \
    -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
    -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
    "${more[@]}" || true
}
boot 1G "$tmp/a.log" "abi=cap probe memprobe A 700 mem=768"
boot 1G "$tmp/b.log" "abi=cap probe memprobe A 700 mem=896"
boot 3G "$tmp/c.log" "abi=cap probe memprobe A 800 mem=896"
boot 5G "$tmp/d.log" "abi=cap probe memprobe A 800 mem=896" "abi=cap image=0 probe memprobe B 800 mem=896" "abi=cap image=0 probe memprobe C 800 mem=896" "abi=cap image=0 probe memprobe D 800 mem=896"
boot 256M "$tmp/e.log" "abi=cap probe memprobe A 10 mem=64" "abi=cap image=0 probe memprobe B 10 mem=64"
python3 - "$tmp" <<'PY'
import re, sys
d = sys.argv[1]
a, b, c, dd, e = (open(f"{d}/{x}.log", errors="replace").read().replace("\r", "") for x in "abcde")
def need(cond, what, log):
    if not cond:
        print(log[-6000:])
        sys.exit(f"FAIL  {what}")
    print(f"ok    {what}")
def run_end(log):
    m = re.search(r"ok    memory map: usable from 0x40000000 to (0x[0-9a-f]+) without a gap", log)
    return int(m.group(1), 16) if m else None
need("core-uefi: the firmware's memory map (type, start, end):" in a, "1G: the loader printed the firmware's memory map", a)
need("ok    console: PL011 at 0x9000000" in a and "from the ACPI SPCR" in a, "1G: the console is the UART the SPCR names", a)
need(re.search(r"core:   SPCR +80 bytes", a), "1G: the core listed the ACPI tables it was given", a)
end = run_end(a)
need(end is not None and 0x7000_0000 < end <= 0x8000_0000, "1G: usable memory from the core to below the firmware's at the top of the gigabyte (%s)" % (hex(end) if end else None), a)
need("ok    memory: process 0 has 768 MiB (12 units, mem=)" in a, "1G: a process of 768 MiB fits", a)
need(re.search(r"mem-probe A: mem_map 700 MiB at 0x[0-9a-f]+, every page written and read back: true", a), "1G: it wrote and read back 700 MiB", a)
need("the processes ask for 896 MiB of memory units, the machine has room for" in b and "mem-probe" not in b,
     "1G: 896 MiB does not fit below the firmware's memory, and the boot stops saying so", b)
end = run_end(c)
need(end is not None and end > 0xf000_0000, "3G: usable memory up to the firmware's, near 4 GiB (%s)" % (hex(end) if end else None), c)
need(re.search(r"mem-probe A: mem_map 800 MiB at 0x[0-9a-f]+, every page written and read back: true", c), "3G: a process of 896 MiB wrote and read back 800 MiB", c)
m = re.search(r"ok    memory map: (\d+) MiB usable below 4 GiB, (\d+) MiB above", dd)
need(m and int(m.group(2)) >= 2000, "5G: the RAM above 4 GiB is in the map (%s MiB)" % (m.group(2) if m else None), dd)
m = re.search(r"ok    resources: RAM \d+ MiB \((\d+) MiB above 4 GiB\).*process memory \d+ MiB \(\d+ units, (\d+) MiB of them above 4 GiB\)", dd)
# Whole 64 MiB units only: edk2 keeps a few MiB at the top of the RAM.
need(m and int(m.group(1)) >= 2000 and int(m.group(1)) - 64 < int(m.group(2)) <= int(m.group(1)), "5G: every whole unit of the RAM above 4 GiB is process memory (%s)" % ((m.groups() if m else None),), dd)
m = re.search(r"process 3's units are at (0x[0-9a-f]+)\.\.(0x[0-9a-f]+), (?:above 4 GiB|\d+ MiB of them above 4 GiB)", dd)
need(m and int(m.group(2), 16) > 0x1_0000_0000, "5G: the fourth process's units reach above 4 GiB (%s)" % ((m.groups() if m else None),), dd)
for p in "ABCD":
    need(re.search(rf"mem-probe {p}: mem_map 800 MiB at 0x[0-9a-f]+, every page written and read back: true", dd), f"5G: process {p} wrote and read back 800 MiB", dd)
end = run_end(e)
need(end is not None and end < 0x5000_0000, "256M: the firmware's memory at the top of the RAM ends the usable run (%s)" % (hex(end) if end else None), e)
need("the processes ask for 128 MiB of memory units, the machine has room for 64 MiB" in e and "mem-probe" not in e,
     "256M: two processes do not fit, and the boot stops saying so", e)
PY
echo "ok    through UEFI, the core's memory comes from the firmware's memory map, at every size"
