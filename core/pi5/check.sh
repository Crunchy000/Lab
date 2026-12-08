#!/usr/bin/env bash
# Check a bare Raspberry Pi 5 run's console log (captured from the debug
# UART) the way the QEMU scripts check theirs.
#
#   pi5/check.sh TEST LOG       TEST: threads, hello, shootdown
#
# CHECK_BOARD=vm checks a log from the same programs in a VM instead
# (images/run.sh): the lines only a Pi 5 prints are not asked for.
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
if [[ ${CHECK_BOARD:-pi5} == pi5 ]]; then
  need '^ok    machine: Raspberry Pi 5' "the Pi 5 build booted"
  need '^ok    level: EL2 with VHE' "the firmware entered it at EL2, and it kept EL2 with VHE"
  need '^ok    clock: generic timer at 54 MHz' "the generic timer runs at the Pi's 54 MHz"
  need '^ok    MMU on' "the MMU is on with the core's verified tables"
  need '^ok    interrupts: GICv2' "the GIC-400 is up"
  need '^ok    smp: 4 core\(s\)' "PSCI CPU_ON started all four Cortex-A76 cores"
else
  # CHECK_BOARD=vm: the same programs in a VM (the nightly KVM/QEMU
  # bundle's run.sh), on whatever GIC and number of vCPUs it was given.
  need '^ok    MMU on' "the MMU is on with the core's verified tables"
  need '^ok    interrupts: GICv' "the GIC is up"
  need '^ok    smp: [0-9]+ core\(s\)' "PSCI CPU_ON started the vCPUs"
fi
never '^FAIL ' "no FAIL line"
case "$test" in
  threads)
    for c in spawn/join atomics mutex condvar barrier sleep timeout slots; do need "^$c: ok" "threads: $c"; done
    need 'threads: all ok' "threads finished"
    need 'app exited normally after 0 restarts' "the core saw a clean exit"
    n=$(grep -a '^cores: ' "$log" | awk '{print $2}' | head -1)
    if [[ -n $n && $n -ge 2 ]]; then ok "busy threads ran on $n cores"; else echo "FAIL  busy threads ran on ${n:-?} core(s)"; fail=1; fi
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
    need 'data abort at' "the reader faulted on the unmapped page"
    need 'no restarts left \(restarts=0' "the fault ended the run (restarts=0)"
    ;;
  *) echo "unknown test $test"; exit 2 ;;
esac
if [[ $test == shootdown ]]; then
  need '^=== exit 3' "the core finished with status 3 (the reader's fault, restarts=0), then reset the board"
else
  need '^=== exit 0' "the core finished with status 0, then reset the board"
fi
exit $fail
