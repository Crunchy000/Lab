#!/usr/bin/env bash
# Speculation hardening between tenants (src/nospec.rs, user::init,
# cores_apart in core.rs), on QEMU's models of the cores the core runs on.
#
#   1. On each model (Cortex-A57, the CI default; Cortex-A76, the Pi 5;
#      Neoverse N1, V1: Graviton 2 and 3) the boot log names the core and
#      the branch-history clearing Arm lists for it (a loop of 8, 24, 24,
#      32), speculative store bypass is off where the core has SSBS, and a
#      program (the capability task `probe`) runs to its end through that
#      core's vector table. QEMU
#      runs no speculation, so this checks the choice and that the entry
#      code works, not that the processor is mitigated; that the tables do
#      what Arm says is proved on the binary (tests/asm_proof.py, B1).
#   2. Two tenants on one core: the boot log says they share it; with
#      tenant_cores=own on one of them the boot stops and says why.
#   3. The same two tenants on two cores, each placed with core=: the
#      boot log says the tenant shares no core.
#   4. clock_us=100: every clock the process can read, the counter
#      included, is rounded to 100 µs; without it, the counter is the
#      processor's own.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
(cd linux/probe && cargo build --release -q)
probe=linux/probe/target/aarch64-unknown-none/release/probe
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .

# boot CPU SMP CMDLINE...: the machine with one process per command line
# (each the probe), until it powers off; its log in $tmp/serial.log.
boot() {
  local cpu="$1" smp="$2" k=0
  shift 2
  local loaders=()
  for c in "$@"; do
    printf '%s\0' "$c" > "$tmp/cmd$k"
    loaders+=(-device "loader,file=$tmp/cmd$k,addr=$(printf '0x%x' $((0x46ff0000 + k * 0x1000))),force-raw=on")
    k=$((k + 1))
  done
  timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu "$cpu" -smp "$smp" -m 512M -display none \
    -nodefaults -no-reboot -serial "file:$tmp/serial.log" -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -device "loader,file=$probe,addr=0x47000000,force-raw=on" \
    -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
    "${loaders[@]}" \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 || true
}

fail() {
  echo "FAIL  $1"
  echo "--- serial log, last 40 lines"
  tail -n 40 "$tmp/serial.log"
  exit 1
}

for model in "cortex-a57:Cortex-A57:8:no" "cortex-a76:Cortex-A76:24:yes" "neoverse-n1:Neoverse N1:24:yes" "neoverse-v1:Neoverse V1:32:yes"; do
  IFS=: read -r cpu name k ssbs <<< "$model"
  boot "$cpu" 1 "abi=cap probe"
  line="$(grep -a '^ok    speculation: ' "$tmp/serial.log" || true)"
  [[ -n "$line" ]] || fail "$cpu: no speculation line at boot"
  [[ "$line" == *"$name (MIDR"* ]] || fail "$cpu: the core is not named $name: $line"
  [[ "$line" == *"branch history cleared by a loop of $k branches on every entry from EL0"* ]] || fail "$cpu: not Arm's loop of $k: $line"
  if [[ "$ssbs" == yes ]]; then
    [[ "$line" == *"speculative store bypass off at EL1 and EL0 (SSBS)"* ]] || fail "$cpu: SSBS not used: $line"
  fi
  [[ "$line" == *"a branch-predictor context (ASID) per process"* ]] || fail "$cpu: $line"
  grep -aq "probe: 1000 entries" "$tmp/serial.log" || fail "$cpu: the probe did not run"
  grep -aq "app exited normally after 0 restarts" "$tmp/serial.log" || fail "$cpu: the probe did not end cleanly"
  echo "ok    $cpu: $name, a loop of $k on entry from EL0$([[ $ssbs == yes ]] && echo ", SSBS off"); the probe ran to its end"
done

boot cortex-a57 1 "abi=cap probe tenant=1" "abi=cap image=0 probe tenant=2"
grep -aq "^note  core 0 runs processes of tenants 1, 2 one after another" "$tmp/serial.log" || fail "two tenants on one core, and the boot log does not say so"
echo "ok    two tenants on one core: the boot log says they share it"

boot cortex-a57 1 "abi=cap probe tenant=1" "abi=cap image=0 probe tenant=2 tenant_cores=own"
grep -aq "^FAIL  core: tenant 2 says tenant_cores=own, and core 0 is home to processes of tenants 1, 2" "$tmp/serial.log" || fail "tenant_cores=own with a shared core, and the boot went on"
grep -aq "probe: 1000 entries" "$tmp/serial.log" && fail "a process ran although the boot should have stopped"
echo "ok    tenant_cores=own with a shared core: the boot stops and says which core"

boot cortex-a57 2 "abi=cap probe tenant=1 core=0" "abi=cap image=0 probe tenant=2 tenant_cores=own core=1"
grep -aq "^ok    cores: tenant 2 shares no core with another tenant (tenant_cores=own)" "$tmp/serial.log" || fail "tenant 2 on a core of its own, and the boot log does not say so"
grep -aq "^note  core" "$tmp/serial.log" && fail "a core is reported shared although each tenant has its own"
[[ "$(grep -ac 'probe: 1000 entries' "$tmp/serial.log")" == 2 ]] || fail "both processes should have run"
echo "ok    tenant_cores=own with core= on two cores: each tenant on its own core, both ran"
# 4. A coarse clock (clock_us=100): the counter read straight from the
#    processor, CLOCK_MONOTONIC and CLOCK_REALTIME (`clock_time_get`)
#    are all multiples of 100 µs, clock_res_get says so, time still moves and
#    never goes backwards. Without clock_us= the counter is the
#    processor's own (not a multiple, at QEMU's 62.5 MHz).
boot cortex-a57 1 "abi=cap probe timer clock_us=100"
grep -aq "^ok    clock: process 0 reads the time to 100 µs (clock_us=)" "$tmp/serial.log" || fail "no clock_us= line at boot"
python3 - "$tmp/serial.log" 100 <<'PY' || fail "clock_us=100 not kept"
import re, sys
text = open(sys.argv[1], errors="replace").read()
res_us = int(sys.argv[2])
m = re.search(r"timer-probe res_ns (\d+) frq (\d+)", text)
assert m, "no timer-probe output"
res_ns, frq = int(m.group(1)), int(m.group(2))
assert res_ns == res_us * 1000, f"clock_res_get says {res_ns} ns"
ticks = frq * res_us // 1_000_000
rows = [tuple(map(int, r)) for r in re.findall(r"timer-probe cnt (\d+) mono_ns (\d+) tod_us (\d+)", text)]
assert len(rows) >= 2, f"only {len(rows)} readings"
for c, m_, t in rows:
    assert c % ticks == 0, f"counter {c} is not a multiple of {ticks} ticks ({res_us} µs at {frq} Hz)"
    assert m_ % (res_us * 1000) == 0, f"CLOCK_MONOTONIC {m_} ns is not a multiple of {res_us} µs"
    assert t % res_us == 0, f"CLOCK_REALTIME {t} µs is not a multiple of {res_us} µs"
assert rows[-1][0] > rows[0][0] and rows[-1][1] > rows[0][1], "time did not move"
d = re.search(r"timer-probe done: (\d+) reads, (\d+) backwards", text)
assert d and int(d.group(2)) == 0, f"time went backwards: {d and d.group(0)}"
print(f"ok    clock_us={res_us}: {len(rows)} sampled readings of {d.group(1)}, counter, CLOCK_MONOTONIC and CLOCK_REALTIME all rounded to {res_us} µs, none backwards")
PY
grep -aq "app exited normally after 0 restarts" "$tmp/serial.log" || fail "the timer probe did not end cleanly"

boot cortex-a57 1 "abi=cap probe timer"
python3 - "$tmp/serial.log" <<'PY' || fail "without clock_us= the counter should be the processor's own"
import re, sys
text = open(sys.argv[1], errors="replace").read()
rows = [int(c) for c in re.findall(r"timer-probe cnt (\d+) ", text)]
assert len(rows) >= 2 and any(c % 6250 for c in rows), f"the counter looks rounded: {rows[:4]}"
assert re.search(r"timer-probe res_ns 1000 ", text), "clock_res_get is not 1 µs"
print(f"ok    without clock_us=: the counter is the processor's own ({len(rows)} readings), clock_res_get 1 µs")
PY

echo "ok    speculation: every check passed"
