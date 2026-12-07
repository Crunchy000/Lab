#!/usr/bin/env bash
# Build the host fuzz targets with libFuzzer's coverage (the flags cargo-fuzz
# uses, on stable Rust; no sanitizer: the code under test is safe Rust, so a
# memory bug would already be a panic) and run each for a while.
#   fuzz/run.sh                 every target, 60 s each
#   FUZZ_SECS=600 fuzz/run.sh   longer
#   fuzz/run.sh udp ip          some targets
# A crash leaves the input in fuzz/artifacts/<target>/; replay it with
#   fuzz/target/<host triple>/release/<target> fuzz/artifacts/<target>/crash-...
set -euo pipefail
cd "$(dirname "$0")"
secs="${FUZZ_SECS:-60}"
targets=("$@")
[[ ${#targets[@]} == 0 ]] && targets=(udp ip reasm netd_msg paths tables page_map files stage2)
export RUSTFLAGS="--cfg fuzzing -Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
-Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table \
-Cllvm-args=-sanitizer-coverage-trace-compares -Cdebug-assertions -Coverflow-checks"
# --target: the flags then reach only the targets, not build scripts or proc macros.
triple="$(rustc -vV | sed -n 's/^host: //p')"
cargo build --release -q --bins --target "$triple"
bin="target/$triple/release"
status=0
for t in "${targets[@]}"; do
  mkdir -p "corpus/$t" "artifacts/$t"
  echo "== $t ($secs s)"
  if "$bin/$t" -max_total_time="$secs" -max_len=4096 -print_final_stats=1 \
       -artifact_prefix="artifacts/$t/" "corpus/$t" 2> "target/$t.log"; then
    grep -E "^stat::(number_of_executed_units|new_units_added)|cov: " "target/$t.log" | tail -3
  else
    status=1
    grep -E "panicked|assert|SUMMARY|Test unit written" -A3 "target/$t.log" | head -20
  fi
done
exit $status
