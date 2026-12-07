#!/usr/bin/env bash
# A Linux guest under the core (vm.rs): the core at EL2 with VHE (QEMU
# virtualization=on, a Neoverse N1, GICv3) runs process 0, `vm=linux`, a
# VM whose staged image is our small guest kernel (linux/vm/build.sh).
# The guest (two vCPUs, the second started with PSCI CPU_ON) reports
# through the emulated UART (lines `vm0: ...` in the core's log) and the
# virtio console (`vm0 hvc0: ...`), hands the console a ring outside its
# RAM (refused), sleeps on its own timer and powers off through PSCI,
# which ends the process. Then four vCPUs beside a spinning process on one
# core, a guest that reads past its RAM (stopped, restarted), a guest with
# a disk (its volume) over two runs, a guest with ports that serves the
# host over its own TCP stack, and two tenants' VMs side by side.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
image="$(linux/vm/build.sh | tail -1)"
(cd linux/hello && cargo build --release -q)
hello=linux/hello/target/aarch64-unknown-linux-musl/release/hello
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
log="$tmp/serial.log"
fail() { echo "FAIL  $1"; exit 1; }
check() {
  grep -aq "$1" "$log" || fail "$2"
  echo "ok    $2"
}

# boot SECONDS CMD0 [CMD1]: the VM is process 0 (slot 0, 12 MiB); CMD1, if
# given, is process 1, the hello program staged in slot 3.
boot() {
  local secs="$1" extra=()
  printf '%s\0' "$2" > "$tmp/cmd0"
  if [[ $# -ge 3 ]]; then
    printf '%s\0' "$3" > "$tmp/cmd1"
    extra=(-device "loader,file=$hello,addr=0x47c00000,force-raw=on" -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on")
  fi
  if [[ -n "${DISK:-}" ]]; then
    extra+=(-drive "file=$DISK,if=none,format=raw,id=d0,cache=writethrough" -device virtio-blk-pci,drive=d0)
  fi
  set +e
  timeout "$secs" "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off,virtualization=on,gic-version=3 \
    -cpu neoverse-n1 -m 1G -smp "${QEMU_SMP:-2}" -display none -nodefaults -no-reboot \
    -serial "file:$log" -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -device "loader,file=$image,addr=0x47000000,force-raw=on" \
    -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" "${extra[@]}"
  rc=$?
  set -e
  cat "$log"
}

# 1. The guest alone.
boot 300 'vm=linux mem=256 slot=0+12 vcpus=2 vmarg=badring'
check "level: EL2 with VHE" "the core runs at EL2 with VHE"
check "process 0 is a VM" "process 0 is a VM"
check "vm0: guest: Linux .*-coreguest up" "Linux booted as a guest under the core and ran its init"
check "vm0: guest: sum=42" "the guest's shell computes"
check "vm0 hvc0: guest: hello over virtio-console" "the guest writes through a virtqueue to the core's virtio console"
check "core: vm0: its virtio console's ring names memory outside its RAM" "a virtqueue ring outside the guest's RAM is refused"
check "vm0: guest: still running after a bad virtio ring" "a bad ring stops the device, not the guest or the core"
check "vm0: guest: cpus=2" "smp: the guest started its second vCPU (PSCI CPU_ON)"
check "vm0: guest: irq IPI0: *[1-9][0-9]* *[1-9][0-9]* *Rescheduling" "smp: its vCPUs interrupt each other (virtual SGIs)"
check "vm0: guest: irq .*arch_timer" "the guest's timer interrupts reach it through the virtual GIC"
check "vm0: guest: slept 1 s on its own timer" "the guest sleeps on its own virtual timer"
[[ $rc == 0 ]] || fail "QEMU exited with status $rc"
echo "ok    the guest powered off through PSCI, and the core ended with success"

# 2. The guest and a process at EL0 that spins for 4 s, on one core: the
# tick preempts each for the other.
QEMU_SMP=1 boot 300 'vm=linux mem=256 slot=0+12 vcpus=4' 'image=3 hello spin el0 4'
check "vm0: guest: cpus=4" "one core: the guest has four vCPUs on it"
check "vm0: guest: slept 1 s on its own timer" "one core: the guest ran to the end beside a spinning process"
check "spin-probe el0: cpu_ms" "one core: the spinning process ran to the end beside the guest"
[[ $rc == 0 ]] || fail "QEMU exited with status $rc"
echo "ok    one core shared by a VM's four vCPUs and a process, all preempted by the tick"

# 3. The guest reads an address past its RAM: no stage-2 mapping, so the
# core stops it (and restarts it, as it restarts a crashing process).
boot 60 'vm=linux mem=256 slot=0+12 vmarg=probe' || true
check "vm0: guest: reading IPA 0x50000000" "probe: the guest tries an address past its RAM"
check "core: vm0: an access at IPA 0x50000000, which it was not given" "probe: the core stopped the guest at that read"
grep -aq "vm0: guest: still running after the read" "$log" && fail "probe: the guest went on after the read"
check "restart #1" "probe: the core restarted the guest, as a crashing process"
echo "ok    a guest reaches only its own memory"

# 4. A guest with a volume: its virtio disk is the volume's region of the
# core's disk, raw. What one run writes, the next reads; and it lands only
# inside that region.
disk="$tmp/disk.img"
truncate -s 64M "$disk"
DISK="$disk" boot 120 'vm=linux mem=256 slot=0+12 vcpus=2 vol=4096'
check "ok    volumes: virtio-blk disk" "disk: the core brought up its volume disk"
check "vm0: guest: disk of 8192 sectors says: \[\]" "disk: the guest sees its volume (vol=4096: 4 MiB) as an empty disk"
check "vm0: guest: wrote the disk" "disk: the guest wrote its disk"
[[ $rc == 0 ]] || fail "disk: QEMU exited with status $rc"
DISK="$disk" boot 120 'vm=linux mem=256 slot=0+12 vcpus=2 vol=4096'
check "vm0: guest: disk of [0-9]* sectors says: \[left on the disk by the guest's last run\]" "disk: the next run reads what the last one wrote"
[[ $rc == 0 ]] || fail "disk: QEMU exited with status $rc"
[[ "$(grep -ac "left on the disk by the guest's last run" "$disk")" == 1 ]] || fail "disk: the guest's bytes are on the disk once"
echo "ok    a guest's disk is its process's volume, and lasts from run to run"

# 5. A guest with ports: its network card. The guest is the process's TCP
# server (the core's own address and MAC, port 8080 forwarded from the
# host), and serves one HTTP request with its own TCP stack.
port=$((20000 + RANDOM % 20000))
leak=$((port + 1))
printf '%s\0' "net=8080 vm=linux mem=256 slot=0+12 vcpus=2 vmarg=leak=$leak" > "$tmp/cmd0"
# A listener on the host the guest tries to reach from a port it does not
# hold (QEMU's 10.0.2.2 is the host): nothing may arrive.
python3 - "$leak" "$tmp/leaked" <<'PY' &
import socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1])))
s.listen(1)
s.settimeout(150)
try:
    c, _ = s.accept()
    open(sys.argv[2], "w").write("connected\n")
except socket.timeout:
    pass
PY
lpid=$!
: > "$log"
"${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off,virtualization=on,gic-version=3 \
  -cpu neoverse-n1 -m 1G -smp 2 -display none -nodefaults -no-reboot \
  -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -device "loader,file=$image,addr=0x47000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:8080" -device virtio-net-pci,romfile=,netdev=n0 &
qpid=$!
body="$(python3 - "$port" <<'PY'
import http.client, sys, time
port = int(sys.argv[1])
end = time.time() + 120
while time.time() < end:
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        c.request("GET", "/from-the-host")
        r = c.getresponse()
        print(r.read().decode().strip())
        break
    except Exception:
        time.sleep(1)
PY
)"
for _ in $(seq 60); do kill -0 $qpid 2>/dev/null || break; sleep 1; done
kill $qpid 2>/dev/null || true
wait $qpid 2>/dev/null || true
cat "$log"
kill $lpid 2>/dev/null || true
check "vm0: guest: connecting out to the host's port $leak: failed" "net: a connection out from a port the process does not hold fails"
[[ -e "$tmp/leaked" ]] && fail "net: the guest reached the host from a port its process does not hold"
echo "ok    net: nothing reached the host from it"
check "process 0 (a VM) has a network card: the guest is its own TCP server, holding port(s) \[8080\]" "net: the core gave the VM its port"
check "vm0: guest: eth0 52:54:00:12:34:56 up" "net: the guest's card has the core's MAC"
[[ "$body" == "hello from a guest's own TCP stack" ]] || fail "net: the host did not get the guest's answer (got: $body)"
echo "ok    net: the host fetched a page from the guest, through the core"
check "vm0: guest: served GET /from-the-host HTTP/1.1" "net: the guest saw the host's request"
check "core: app exited normally" "net: the guest then powered off"
echo "ok    a guest is its process's TCP server, on its process's ports"

# 6. Per-tenant VMs: two VMs at once from one staged kernel, each in its own
# tenant with two vCPUs. Tenant 1's has a disk; tenant 2's is capped at
# half a core and reads past its RAM, so the core stops and restarts it,
# again and again, while tenant 1's runs to the end untouched.
disk="$tmp/disk6.img"
truncate -s 64M "$disk"
DISK="$disk" boot 60 'vm=linux mem=256 slot=0+12 vcpus=2 tenant=1 vol=4096' 'vm=linux mem=256 slot=0+12 vcpus=2 tenant=2 tenant_cpu=50 vmarg=probe' || true
check "process 1 is a VM" "tenants: two VMs at once"
check "cpu: tenant 2 may use 50% of one core" "tenants: tenant 2's VM is capped at half a core"
check "vm0: guest: disk of 8192 sectors says: \[\]" "tenants: tenant 1's VM has its disk"
check "vm0: guest: cpus=2" "tenants: tenant 1's VM has two vCPUs"
check "core: vm1: an access at IPA 0x50000000, which it was not given" "tenants: tenant 2's VM is stopped at its bad read"
check "restart #2" "tenants: and restarted, more than once"
check "vm0: guest: slept 1 s on its own timer" "tenants: tenant 1's VM ran to the end beside it"
check "core: app\[0\] exited normally after 0 restarts" "tenants: tenant 1's VM never restarted"
grep -aq "vm0: guest: reading IPA" "$log" && fail "tenants: tenant 2's command line reached tenant 1's VM"
echo "ok    per-tenant VMs: each its own memory, vCPUs, CPU share and fate"
