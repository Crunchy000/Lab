#!/usr/bin/env bash
# CPU accounting and CPU caps, per tenant and per task. Four processes
# compute for 10 s:
#   A  tenant 1, tenant_cpu=20: gets about 20% of the core
#   B  tenant 2, no cap: gets what the others leave (about 60%)
#   C, D  tenant 3, tenant_cpu=20: 20% between the two of them, and D
#         task_cpu=5: no more than 5% of it for D, the rest for C
# Each says how much CPU time it got (CLOCK_PROCESS_CPUTIME, `probe spin`); the core's
# own count, and its usage report per tenant, must agree. One core, so the
# shares are of that core.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
(cd linux/probe && cargo build --release -q)
probe=linux/probe/target/aarch64-unknown-none/release/probe
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
printf 'abi=cap probe spin A 10 tenant=1 tenant_cpu=20\0' > "$tmp/cmd0"
printf 'abi=cap image=0 probe spin B 10 tenant=2\0' > "$tmp/cmd1"
printf 'abi=cap image=0 probe spin C 10 tenant=3 tenant_cpu=20\0' > "$tmp/cmd2"
printf 'abi=cap image=0 probe spin D 10 tenant=3 task_cpu=5\0' > "$tmp/cmd3"
log="$tmp/serial.log"
timeout 120 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 640M -smp 1 -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -device "loader,file=$probe,addr=0x47000000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  -device "loader,file=$tmp/cmd2,addr=0x46ff2000,force-raw=on" \
  -device "loader,file=$tmp/cmd3,addr=0x46ff3000,force-raw=on" \
  \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 || true
python3 - "$log" <<'PY'
import re, sys
text = open(sys.argv[1], errors="replace").read()
def need(cond, what):
    if not cond:
        print(text[-4000:])
        sys.exit(f"FAIL  {what}")
    print(f"ok    {what}")
cpu, rounds = {}, {}
for m in re.finditer(r"spin-probe (\w): cpu_ms (\d+) wall_ms (\d+) rounds (\d+)", text):
    cpu[m[1]], rounds[m[1]] = int(m[2]), int(m[4])
need(set(cpu) == set("ABCD"), f"all four finished: {cpu}")
need("ok    cpu: tenant 1 may use 20% of one core" in text and "ok    cpu: tenant 3 may use 20% of one core" in text, "the core read both caps")
need(1700 <= cpu["A"] <= 2400, f"A (tenant_cpu=20) got {cpu['A']} ms of 10 s")
cd = cpu["C"] + cpu["D"]
need(1700 <= cd <= 2400, f"C and D (one tenant, tenant_cpu=20) got {cpu['C']} + {cpu['D']} = {cd} ms between them")
need("ok    cpu: process 3 may use 5% of one core (5 ms of every 100 ms) on its own (task_cpu=)" in text, "the core read D's own cap")
need(400 <= cpu["D"] <= 650, f"D (task_cpu=5) got {cpu['D']} ms of 10 s")
need(cpu["C"] >= 2 * cpu["D"], f"and C took the rest of their tenant's 20%: {cpu['C']} ms")
need(cpu["B"] >= 4500, f"B (no cap) got the rest: {cpu['B']} ms")
need(rounds["B"] > 2 * rounds["A"], f"and did the work to match: {rounds['B']} rounds to A's {rounds['A']}")
core = {int(m[1]): int(m[2]) for m in re.finditer(r"core: process (\d) \(tenant \d\) used (\d+) ms of CPU", text)}
need(len(core) == 4 and all(abs(core[i] - cpu[n]) <= 150 for i, n in enumerate("ABCD")), f"the core's own count agrees: {core}")
need("core: tenant 1 used its tenant_cpu= part" in text, "the core said when a tenant first ran out")
need("tenant 2) used" in text and re.search(r"tenant 2\) used \d+ ms of CPU \(\d+ ms of it in the core\); its tenant ran out of CPU in 0 windows", text), "the uncapped tenant never ran out")
need("its own (task_cpu=) in" in text, "the core said D ran out of its own cap")
usage = {int(m[1]): int(m[2]) // 1000 for m in re.finditer(r"cpu: usage tenant (\d+) cpu_us (\d+) user_us \d+ core_us \d+ runs \d+", text)}
want = {1: cpu["A"], 2: cpu["B"], 3: cpu["C"] + cpu["D"]}
need(all(t in usage and abs(usage[t] - ms) <= 200 for t, ms in want.items()), f"the usage report per tenant agrees: {usage} against {want}")
print("cpu: all checks passed")
PY
