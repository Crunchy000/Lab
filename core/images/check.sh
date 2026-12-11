#!/usr/bin/env bash
# Check the console log of a run of one of the nightly tests in a VM
# (images/run.sh), the way the QEMU scripts check theirs.
#
#   images/check.sh TEST LOG    TEST: threads, hello, shootdown, resources
#
# Prints one line per check and exits non-zero if any failed.
set -uo pipefail
test="$1" log="$2"
fail=0
ok() { echo "ok    $1"; }
need() { # pattern, what
  if grep -aqE "$1" "$log"; then ok "$2"; else echo "FAIL  $2 (no line matching: $1)"; fail=1; fi
}
never() { # pattern, what
  if grep -aqE "$1" "$log"; then echo "FAIL  $2: $(grep -aE "$1" "$log" | head -1)"; fail=1; else ok "$2"; fi
}
# On whatever interrupt controller (a GIC on arm64, the local APIC on
# x86-64) and number of vCPUs the VM was given.
need '^ok    MMU on' "the MMU is on with the core's verified tables"
need '^ok    interrupts: (GICv|local APIC)' "the interrupt controller is up"
need '^ok    smp: [0-9]+ core\(s\)' "the other vCPUs were started"
# The threads test asks for a 16th thread on purpose, to see it refused.
# The core reports a refused clone on a FAIL line (it is a fault anywhere
# else), so that one line is expected there, and only there.
if [[ $test == threads ]]; then
  need '^FAIL  core: process 0 has no free thread slot for clone \(EAGAIN\)' "the core reported the 16th thread it refused"
  other="$(grep -aE '^FAIL ' "$log" | grep -avE 'has no free thread slot for clone \(EAGAIN\)' | head -1)"
  if [[ -n $other ]]; then echo "FAIL  no other FAIL line: $other"; fail=1; else ok "no other FAIL line"; fi
else
  never '^FAIL ' "no FAIL line"
fi
case "$test" in
  threads)
    for c in spawn/join atomics mutex condvar barrier sleep timeout slots; do need "^$c: ok" "threads: $c"; done
    need 'threads: all ok' "threads finished"
    need 'app exited normally after 0 restarts' "the core saw a clean exit"
    n=$(grep -a '^cores: ' "$log" | awk '{print $2}' | head -1)
    if [[ $n == 1 ]]; then ok "busy threads all ran on their process's one core (pinned)"; else echo "FAIL  a pinned process's busy threads ran on ${n:-?} cores"; fail=1; fi
    ;;
  hello)
    need 'hello from std: 1000 entries' "a std program ran"
    need 'heap ok: 100000 bytes' "its heap"
    need 'all pointer checks held' "bad pointers refused"
    need 'filesystem ok' "the container filesystem"
    need 'app exited normally after 0 restarts' "the core saw a clean exit"
    ;;
  shootdown)
    need '^shootdown: reader on core' "reader and unmapper started"
    never 'shootdown: FAIL' "the reader stopped at once"
    need '(data abort|page fault) at' "the reader faulted on the unmapped page"
    need 'no restarts left \(restarts=0' "the fault ended the run (restarts=0)"
    ;;
  resources)
    # The machine, as the core found and used it (every deployment prints
    # the same lines: images/run.sh in a VM, the Graviton image on serial).
    need '^ok    resources: CPU [0-9]+ of [0-9]+ cores running: all of them' "every core the firmware lists runs"
    need '^ok    resources: RAM [0-9]+ MiB' "the RAM the firmware gives is reported"
    for k in 0 1 2 3 4 5 6; do
      need "^res-probe P$k: memory 800 MiB at 0x[0-9a-f]+, every word written and read back: true" "process $k wrote and read back 800 MiB"
    done
    need '^res-probe P0: cpu 4 threads did 4x the work' "four threads timed against one"
    need '^ok    resources: PCI [0-9]+ device' "the PCI devices are listed"
    need '^ok    volumes: .*NVMe disk' "the NVMe disk behind the root port holds the first process's volume"
    need '^res-probe P0: disk 1 MiB written and synced to the volume in .* read back intact' "the first process wrote 1 MiB to its volume, synced it and read it back"
    python3 - "$log" <<'PY' || true
import re, sys
log = open(sys.argv[1], errors="replace").read()
for l in log.splitlines():
    if l.startswith("ok    resources:") or l.startswith("res-probe ") or l.startswith("ok    pci:") or "resources:" in l:
        print("      " + l)
PY
    n=$(grep -ac '^core: app\[[0-9]\] exited normally\|^core: app exited normally' "$log")
    if [[ $n -ge 7 ]]; then ok "all seven processes exited normally"; else echo "FAIL  $n of 7 processes exited normally"; fail=1; fi
    ;;
  *) echo "unknown test $test"; exit 2 ;;
esac
if [[ $test == shootdown ]]; then
  need '^=== exit 3' "the core finished with status 3 (the reader's fault, restarts=0)"
else
  need '^=== exit 0' "the core finished with status 0"
fi
exit $fail
