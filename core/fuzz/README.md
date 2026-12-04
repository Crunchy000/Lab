# Host fuzz targets for the verified core

`run.sh` builds each target in `fuzz_targets/` against the core's own sources
(`../src`, compiled as the guest compiles them: plain rustc, ghost code erased)
with libFuzzer, and runs it:

    fuzz/run.sh                  # every target, 60 s each
    FUZZ_SECS=600 fuzz/run.sh ip # one target, longer

A failing input is saved under `artifacts/<target>/`; run the target binary
on it to replay. Each target checks the claims in `../ASSURANCE.md` against a
reference written independently here (RFC parsers, plain models), not against
the Verus specs, so a spec weaker than its claim shows up as a disagreement.

## Coverage

`coverage.sh` rebuilds the targets with LLVM source coverage, runs every
saved input once, and writes llvm-cov JSON; `../tools/fuzz_coverage.py`
turns it (and the system-call fuzzer's `FUZZ_EDGES` output) into a report of
lines and functions reached per file, and what changed since the last run:

    fuzz/coverage.sh /tmp/host.json
    tools/fuzz_coverage.py --host /tmp/host.json --state /tmp/fuzz-state

The nightly CI run does both, keeps the corpora and the history between
nights, and puts the report in its job summary.
