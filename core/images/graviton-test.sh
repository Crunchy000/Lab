#!/usr/bin/env bash
# Boot the Graviton disk image (graviton.sh) the way an instance does: edk2
# (AAVMF, with a variable store that lasts from boot to boot) finds the EFI
# system partition on an NVMe disk and starts \EFI\BOOT\BOOTAA64.EFI, on a
# Neoverse N1 with a GICv3 and 1 GiB of RAM below 4 GiB. Checks:
#   * hello (the probe): the loader prints the tables (in hex too: tables-from-log.py
#     gets them back whole) and the memory map; the core runs the program
#     to the end and powers off
#   * crash: the program's panic ends the run (restarts=0, exit 3)
#   * hang: the deadline ends the run though the program never does (exit 4)
#   * boot limit: the same instance booted again and again: the loader
#     starts the core BOOT_LIMIT times (3), then powers off at once
#   * threads, on 4 cores
#   * web: the probe's HTTP server on a virtio-net card, its own TCP, its
#     address from DHCP (ip=dhcp, as on an instance), serving the host
#     until GET /quit
#   * node: the cluster node image (objstore and sqlrep) as node 0 of 3,
#     at a fixed address, its regions on a data disk
#   * resources: the probe (hello) on 6 GiB with its NVMe disk behind a PCIe root port,
#     as on a metal instance: the core reports all 4 cores, the RAM above
#     4 GiB as process memory, and the disk found behind the port
#   images/graviton-test.sh [OUT]     OUT: default images/out/graviton-test
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="${1:-$here/out/graviton-test}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
code="${AAVMF_CODE:-/usr/share/AAVMF/AAVMF_CODE.fd}"
vars0="${AAVMF_VARS:-/usr/share/AAVMF/AAVMF_VARS.fd}"
[[ -f $code && -f $vars0 ]] || { echo "graviton-test.sh: need edk2's AAVMF_CODE.fd and AAVMF_VARS.fd (apt install qemu-efi-aarch64)"; exit 1; }

boot() { # boot DIR LOG [SMP [MEM [rootport]]]: one boot of DIR's disk, with DIR's variables
  local d="$1" rc=0 port=() bus="" m=virt,gic-version=3
  # The core reaches ECAM below 1 GiB (hw::PCI_LIMIT): QEMU puts it there
  # with highmem-ecam=off.
  if [[ ${5:-} == rootport ]]; then port=(-device pcie-root-port,id=rp1,chassis=1,slot=1); bus=",bus=rp1"; m=$m,highmem-ecam=off; fi
  timeout 300 qemu-system-aarch64 -M "$m" -cpu neoverse-n1 -m "${4:-1G}" -smp "${3:-2}" -display none \
    -nodefaults -no-reboot -serial "file:$2" -semihosting-config enable=on,target=native \
    -drive "if=pflash,format=raw,readonly=on,file=$code" -drive "if=pflash,format=raw,file=$d/vars.fd" \
    "${port[@]}" -drive "if=none,file=$d/disk.raw,format=raw,id=d0" -device "nvme,drive=d0,serial=lab0$bus" || rc=$?
  tr -d '\r' < "$2" | sed 's/\x1b\[[0-9;=]*[a-zA-Z]//g' > "$2.txt"
  echo "$rc"
}
fresh() { # fresh TEST: build TEST's image, and an instance of it
  local d="$out/$1"
  DEADLINE="${2:-300}" "$here/graviton.sh" "$1" "$d" >/dev/null
  cp "$d/core-graviton.raw" "$d/disk.raw"
  cp "$vars0" "$d/vars.fd"
  echo "$d"
}
need() { # need COND-STATUS WHAT LOG
  if [[ $1 != 0 ]]; then tail -40 "$3"; echo "FAIL  $2"; exit 1; fi
  echo "ok    $2"
}
has() { grep -aq -- "$1" "$2"; echo $?; }

d=$(fresh hello)
rc=$(boot "$d" "$d/boot1.log")
l="$d/boot1.log.txt"
need "$(has 'starting Boot0001 "UEFI QEMU NVMe' "$l")" "edk2 booted the image from the NVMe disk's EFI system partition" "$l"
need "$(has 'core-uefi: boot 00000001 of at most 00000003' "$l")" "the loader counted the boot in a UEFI variable" "$l"
need "$(has "core-uefi: the firmware's memory map" "$l")" "the loader printed the memory map" "$l"
python3 "$here/../uefi/tables-from-log.py" "$l" "$d/tables.acpi" > "$d/tables.txt" || { cat "$d/tables.txt"; exit 1; }
need "$(has 'APIC' "$d/tables.txt")" "the tables printed in hex come back whole: $(cat "$d/tables.txt")" "$l"
need "$(has 'core-uefi: boot services left; jumping to the core' "$l")" "the loader left boot services and said so on the SPCR's UART" "$l"
need "$(has 'ok    deadline: the run ends after 300 s' "$l")" "the run has a deadline" "$l"
need "$(has 'all pointer checks held' "$l")" "the program the image carries ran" "$l"
need "$(has 'core: app exited normally' "$l")" "and ended, and the core powered off" "$l"
[[ $rc == 0 ]]; need $? "exit 0" "$l"

rc=$(boot "$d" "$d/boot2.log")
need "$(has 'core-uefi: boot 00000002 of at most 00000003' "$d/boot2.log.txt")" "booted again, the count is 2" "$d/boot2.log.txt"
rc=$(boot "$d" "$d/boot3.log")
rc=$(boot "$d" "$d/boot4.log")
l="$d/boot4.log.txt"
need "$(has 'core-uefi: this machine has booted the core more times than BOOT_LIMIT' "$l")" "the fourth boot: the loader refuses to start the core" "$l"
need "$([[ $(has 'core: verified isolation core' "$l") != 0 ]]; echo $?)" "and the core did not run" "$l"
[[ $rc == 0 ]]; need $? "and the machine powered off (ResetSystem), exit 0" "$l"

d=$(fresh crash)
rc=$(boot "$d" "$d/boot.log")
l="$d/boot.log.txt"
need "$(has 'no restarts left (restarts=0' "$l")" "crash: the program's panic ends the run, no restart" "$l"
[[ $rc == 3 ]]; need $? "crash: exit 3 (got $rc)" "$l"

d=$(fresh hang 5)
rc=$(boot "$d" "$d/boot.log")
l="$d/boot.log.txt"
need "$(has "FAIL  core: the run's deadline passed" "$l")" "hang: the deadline ends a run that would last 10 minutes" "$l"
[[ $rc == 4 ]]; need $? "hang: exit 4 (got $rc)" "$l"

d=$(fresh threads)
rc=$(boot "$d" "$d/boot.log" 4)
l="$d/boot.log.txt"
need "$(has 'smp: 4 core(s) running' "$l")" "threads: four cores" "$l"
[[ $rc == 0 ]]; need $? "threads: exit 0 (got $rc)" "$l"
d=$(fresh hello)
rc=$(boot "$d" "$d/boot.log" 4 6G rootport)
l="$d/boot.log.txt"
need "$(has 'starting Boot0001 "UEFI QEMU NVMe' "$l")" "resources: edk2 booted the image from the NVMe disk behind a root port" "$l"
need "$(has 'ok    resources: CPU 4 of 4 cores running: all of them' "$l")" "resources: all four cores run" "$l"
m=$(grep -aoE 'ok    resources: RAM [0-9]+ MiB \([0-9]+ MiB above 4 GiB\).*process memory [0-9]+ MiB \([0-9]+ units, [0-9]+ MiB of them above 4 GiB\)' "$l" || true)
hi=$(sed -E 's/.*process memory [0-9]+ MiB \([0-9]+ units, ([0-9]+) MiB of them above 4 GiB\).*/\1/' <<< "$m")
need "$([[ -n $m && ${hi:-0} -ge 1024 ]]; echo $?)" "resources: the RAM above 4 GiB is process memory: ${m#ok    resources: }" "$l"
need "$(has 'root port 1b36:000c, bus 0[0-9a-f] behind it: 0[0-9a-f]:00.0 1b36:0010 NVMe disk controller' "$l")" "resources: the core reaches the NVMe disk behind the root port" "$l"
[[ $rc == 0 ]]; need $? "resources: exit 0 (got $rc)" "$l"

# disk: the raw region on a second NVMe disk, as an instance's data volume,
# across two boots of the same machine; the boot disk (GPT) is never
# written by the core.
d=$(fresh disk)
truncate -s 128M "$d/data.raw"
for k in 1 2; do
  timeout 300 qemu-system-aarch64 -M virt,gic-version=3,highmem-ecam=off -cpu neoverse-n1 -m 1G -smp 2 -display none \
    -nodefaults -no-reboot -serial "file:$d/boot$k.log" -semihosting-config enable=on,target=native \
    -drive "if=pflash,format=raw,readonly=on,file=$code" -drive "if=pflash,format=raw,file=$d/vars.fd" \
    -drive "if=none,file=$d/disk.raw,format=raw,id=d0" -device "nvme,drive=d0,serial=lab0" \
    -drive "if=none,file=$d/data.raw,format=raw,id=d1" -device "nvme,drive=d1,serial=lab1" || true
  tr -d '\r' < "$d/boot$k.log" | sed 's/\x1b\[[0-9;=]*[a-zA-Z]//g' > "$d/boot$k.log.txt"
done
l="$d/boot1.log.txt"
need "$(has 'has a partition table (GPT): not written' "$l")" "disk: the core passed over the boot disk (GPT)" "$l"
need "$(has 'ok    volumes: NVMe disk at 00:0[0-9a-f].0, after 1 with a partition table' "$l")" "disk: the region is on the second NVMe disk" "$l"
need "$(has 'disk: a blank region; saved run 1 (region 64 MiB)' "$l")" "disk: boot 1 found a blank region and saved run 1" "$l"
need "$(has 'core: app exited normally' "$l")" "disk: boot 1 ended cleanly" "$l"
l="$d/boot2.log.txt"
need "$(has "disk: run 1's 2 MiB came back whole; saved run 2" "$l")" "disk: boot 2 of the same machine found run 1's bytes" "$l"
grep -ah "disk-bench:" "$d/boot2.log.txt" | sed 's/^/      /'
cmp -s "$d/disk.raw" "$out/disk/core-graviton.raw" && echo "ok    disk: the boot disk is as built: the core never wrote it" || { echo "FAIL  disk: the boot disk changed"; exit 1; }

# web: the server on the network card, from the host through QEMU's user
# networking (port 8080 forwarded), its address from QEMU's DHCP server.
# ECAM below 1 GiB, as for the root port (hw::PCI_LIMIT).
d=$(EXTRA_CMD=ip=dhcp fresh web)
l="$d/boot.log"
webport=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
timeout 300 qemu-system-aarch64 -M virt,gic-version=3,highmem-ecam=off -cpu neoverse-n1 -m 1G -smp 2 -display none \
  -nodefaults -no-reboot -serial "file:$l" -semihosting-config enable=on,target=native \
  -drive "if=pflash,format=raw,readonly=on,file=$code" -drive "if=pflash,format=raw,file=$d/vars.fd" \
  -drive "if=none,file=$d/disk.raw,format=raw,id=d0" -device "nvme,drive=d0,serial=lab0" \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$webport-:8080" -device virtio-net-pci,romfile=,netdev=n0 &
qpid=$!
web=0
python3 - "$webport" <<'PY' || web=$?
import http.client, sys, time
port = int(sys.argv[1])
def get(path, timeout=20):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    c.request("GET", path)
    r = c.getresponse()
    return r.status, r.read()
end = time.time() + 240
while True:
    try:
        st, page = get("/", 5)
        break
    except (OSError, http.client.HTTPException):
        if time.time() > end:
            raise
        time.sleep(1)
assert st == 200 and b"probe serve: up" in page, (st, page[:200])
st, big = get("/big")
assert st == 200 and len(big) == 256 * 1024 and all(b == i % 251 for i, b in enumerate(big)), "download corrupted"
t = time.time()
st, mib = get("/mib/16", 120)
assert st == 200 and len(mib) == 16 << 20 and not any(mib), ("16 MiB download", st, len(mib))
print(f"note  web: 16 MiB in {time.time() - t:.2f} s under QEMU", file=sys.stderr)
try:
    get("/quit", 10)
except (OSError, http.client.HTTPException):
    pass
PY
rc=0
wait $qpid || rc=$?
tr -d '\r' < "$l" | sed 's/\x1b\[[0-9;=]*[a-zA-Z]//g' > "$l.txt"
l="$l.txt"
need "$web" "web: the server answered the host (the page, 256 KiB and 16 MiB downloads intact), then /quit" "$l"
need "$(has 'ok    address: 10.0.2.15/24, gateway 10.0.2.2, from DHCP' "$l")" "web: the core took its address from DHCP" "$l"
need "$(has 'serve: quitting' "$l")" "web: /quit ended the server" "$l"
[[ $rc == 0 ]]; need $? "web: exit 0 (got $rc)" "$l"
# node: the cluster node image (objstore and sqlrep) as one node of three,
# at 10.42.1.51 (fixed here: QEMU's user network as 10.42.0.0/16), its
# regions on a second NVMe disk. The other two nodes are not there: each
# program must still take id 0 from the address and answer (guest/nodes.sh
# runs all three). The deadline ends the run.
d=$(NODE_IP=10.42.1.51/16 fresh node 150)
truncate -s 2G "$d/data.raw"
l="$d/boot.log"
s3port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
sqlport=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
timeout 300 qemu-system-aarch64 -M virt,gic-version=3,highmem-ecam=off -cpu neoverse-n1 -m 1G -smp 2 -display none \
  -nodefaults -no-reboot -serial "file:$l" -semihosting-config enable=on,target=native \
  -drive "if=pflash,format=raw,readonly=on,file=$code" -drive "if=pflash,format=raw,file=$d/vars.fd" \
  -drive "if=none,file=$d/disk.raw,format=raw,id=d0" -device "nvme,drive=d0,serial=lab0" \
  -drive "if=none,file=$d/data.raw,format=raw,id=d1" -device "nvme,drive=d1,serial=lab1" \
  -netdev "user,id=n0,net=10.42.0.0/16,host=10.42.0.1,dhcpstart=10.42.0.100,hostfwd=tcp:127.0.0.1:$s3port-10.42.1.51:9000,hostfwd=tcp:127.0.0.1:$sqlport-10.42.1.51:8080" \
  -device virtio-net-pci,romfile=,netdev=n0 &
qpid=$!
node=0
python3 - "$s3port" "$sqlport" <<'PY' || node=$?
import http.client, json, sys, time
s3, sql = int(sys.argv[1]), int(sys.argv[2])
def get(port, path, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("GET", path, headers=headers or {})
    r = c.getresponse()
    return r.status, r.read()
end = time.time() + 120
while True:
    try:
        st, o = get(s3, "/_objstore/stats", {"x-objstore-secret": "objsecret0123456789"})
        st2, q = get(sql, "/status")
        if st == 200 and st2 == 200:
            break
    except (OSError, http.client.HTTPException):
        pass
    if time.time() > end:
        sys.exit("no answer from objstore and sqlrep in 120 s")
    time.sleep(1)
o, q = json.loads(o), json.loads(q)
assert o["writeall"]["node"] == 0 and q["id"] == 0 and q["role"] == "primary", (o, q)
PY
rc=0
wait $qpid || rc=$?
tr -d '\r' < "$l" | sed 's/\x1b\[[0-9;=]*[a-zA-Z]//g' > "$l.txt"
l="$l.txt"
need "$node" "node: objstore and sqlrep answered the host, both as node 0" "$l"
need "$(has 'sqlrep 0: node 0 of 3 (nodes=), at 10.42.1.51' "$l")" "node: sqlrep took id 0 from the address 10.42.1.51" "$l"
need "$(has 'objstore: node 0 of 3, peers 10.42.2.51:9100 10.42.3.51:9100' "$l")" "node: objstore took node 0 and its two peers from the address" "$l"
need "$(has 'ok    volumes: NVMe disk at 00:0[0-9a-f].0, after 1 with a partition table, [0-9]* sectors, 0 volume(s), 2 raw region(s)' "$l")" "node: both regions on the data disk, not the boot disk" "$l"
need "$(has 'ok    deadline: the run ends after 150 s' "$l")" "node: the deadline is set" "$l"
cmp -s "$d/disk.raw" "$out/node/core-graviton.raw" && echo "ok    node: the boot disk is as built" || { echo "FAIL  node: the boot disk changed"; exit 1; }
echo "ok    the Graviton disk image boots through edk2 from NVMe, and no run can go on for ever"
