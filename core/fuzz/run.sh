#!/usr/bin/env bash
# Build the host fuzz targets with libFuzzer's coverage (the flags cargo-fuzz
# uses, on stable Rust; no sanitizer: the code under test is safe Rust, so a
# memory bug would already be a panic) and run each for a while.
#   fuzz/run.sh                 every target, 60 s each
#   FUZZ_SECS=600 fuzz/run.sh   longer
#   fuzz/run.sh udp ip          some targets
#   FUZZ_JOBS=1 fuzz/run.sh     one at a time (default: one per core)
# A crash leaves the input in fuzz/artifacts/<target>/; replay it with
#   fuzz/target/<host triple>/release/<target> fuzz/artifacts/<target>/crash-...
set -euo pipefail
cd "$(dirname "$0")"
secs="${FUZZ_SECS:-60}"
targets=("$@")
# Every target in Cargo.toml, unless some are named.
[[ ${#targets[@]} == 0 ]] && mapfile -t targets < <(awk '/^\[\[bin\]\]/{b=1} b&&/^name = /{gsub(/"/,"",$3); print $3; b=0}' Cargo.toml)
export RUSTFLAGS="--cfg fuzzing -Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
-Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table \
-Cllvm-args=-sanitizer-coverage-trace-compares -Cdebug-assertions -Coverflow-checks"
# --target: the flags then reach only the targets, not build scripts or proc macros.
triple="$(rustc -vV | sed -n 's/^host: //p')"
cargo build --release -q --bins --target "$triple"
bin="target/$triple/release"
# Start from the seeds kept in the repository as well as the saved corpus.
python3 seeds.py unpack "${targets[@]}"
# Several targets at once, one per core (FUZZ_JOBS to change it).
jobs="${FUZZ_JOBS:-$(nproc)}"
status=0
one() {
  local t="$1"
  mkdir -p "corpus/$t" "artifacts/$t"
  if "$bin/$t" -max_total_time="$secs" -max_len=4096 -print_final_stats=1 \
       -artifact_prefix="artifacts/$t/" "corpus/$t" 2> "target/$t.log"; then
    echo "== $t ($secs s): $(grep -E "^stat::(number_of_executed_units|new_units_added)" "target/$t.log" | tr '\n' ' ')"
  else
    echo "== $t ($secs s): FAILED"
    grep -E "panicked|assert|SUMMARY|Test unit written" -A3 "target/$t.log" | head -20
    return 1
  fi
}
pids=()
for t in "${targets[@]}"; do
  while (( $(jobs -rp | wc -l) >= jobs )); do sleep 1; done
  one "$t" &
  pids+=($!)
done
for p in "${pids[@]}"; do
  wait "$p" || status=1
done
exit $status
