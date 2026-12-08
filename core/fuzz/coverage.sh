#!/usr/bin/env bash
# Source coverage of the core's verified modules reached by the host fuzz
# corpus: builds the targets with LLVM source-based coverage (no libFuzzer
# counters), runs every saved input once (libFuzzer -runs=0), and exports
# what was reached as llvm-cov JSON for tools/fuzz_coverage.py.
#   fuzz/coverage.sh [out.json]        default: target/cov/host.json
#   fuzz/coverage.sh out.json udp ip   some targets
#   MISSED=mmu.rs,pages.rs fuzz/coverage.sh   ... and list the lines no input reaches
# Needs the llvm-tools rustup component (added here if missing).
set -euo pipefail
cd "$(dirname "$0")"
out="$(realpath -m "${1:-target/cov/host.json}")"
shift || true
targets=("$@")
# Every target in Cargo.toml, unless some are named.
[[ ${#targets[@]} == 0 ]] && mapfile -t targets < <(awk '/^\[\[bin\]\]/{b=1} b&&/^name = /{gsub(/"/,"",$3); print $3; b=0}' Cargo.toml)
toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)"
rustup component add llvm-tools --toolchain "$toolchain" >/dev/null 2>&1 || true
triple="$(rustc -vV | sed -n 's/^host: //p')"
llvm="$(rustc --print sysroot)/lib/rustlib/$triple/bin"
export RUSTFLAGS="--cfg fuzzing -Cinstrument-coverage"
cargo build --release -q --bins --target "$triple" --target-dir target/cov
bin="target/cov/$triple/release"
python3 seeds.py unpack "${targets[@]}"
prof="target/cov/profiles"
rm -rf "$prof" && mkdir -p "$prof" "$(dirname "$out")"
for t in "${targets[@]}"; do
  mkdir -p "corpus/$t"
  n=$(find "corpus/$t" -type f | wc -l)
  echo "== $t: replaying $n saved inputs"
  # A crash here is already a fuzz failure; keep the coverage of the rest.
  LLVM_PROFILE_FILE="$prof/$t-%p.profraw" "$bin/$t" -runs=0 "corpus/$t" > "target/cov/$t.log" 2>&1 \
    || echo "   (the target stopped early; see target/cov/$t.log)"
done
"$llvm/llvm-profdata" merge -sparse "$prof"/*.profraw -o target/cov/host.profdata
# Only the core's own sources (../src), not the targets, libFuzzer or std.
# One binary at a time: given them all at once, llvm-cov drops the counts of
# every function whose copies differ between them (merge_cov.py says more).
ignore='fuzz_targets/|fuzz/src/(lib|rfc8554)\.rs$|unit/src/|guest/vfs\.rs$|/\.cargo/|^/rustc/'
rm -rf target/cov/json && mkdir -p target/cov/json
for t in "${targets[@]}"; do
  "$llvm/llvm-cov" export -format=lcov -instr-profile=target/cov/host.profdata -ignore-filename-regex="$ignore" "$bin/$t" > "target/cov/json/$t.lcov" 2> /dev/null
  "$llvm/llvm-cov" export -format=text -skip-expansions -instr-profile=target/cov/host.profdata -ignore-filename-regex="$ignore" "$bin/$t" > "target/cov/json/$t.json" 2> /dev/null
done
python3 merge_cov.py ${MISSED:+--missed "$MISSED"} "$out" target/cov/json/*.lcov
echo "coverage: $out"
