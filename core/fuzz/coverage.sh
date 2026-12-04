#!/usr/bin/env bash
# Source coverage of the core's verified modules reached by the host fuzz
# corpus: builds the targets with LLVM source-based coverage (no libFuzzer
# counters), runs every saved input once (libFuzzer -runs=0), and exports
# what was reached as llvm-cov JSON for tools/fuzz_coverage.py.
#   fuzz/coverage.sh [out.json]        default: target/cov/host.json
#   fuzz/coverage.sh out.json udp ip   some targets
# Needs the llvm-tools rustup component (added here if missing).
set -euo pipefail
cd "$(dirname "$0")"
out="$(realpath -m "${1:-target/cov/host.json}")"
shift || true
targets=("$@")
[[ ${#targets[@]} == 0 ]] && targets=(udp ip reasm netd_msg paths tables page_map files)
toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)"
rustup component add llvm-tools --toolchain "$toolchain" >/dev/null 2>&1 || true
triple="$(rustc -vV | sed -n 's/^host: //p')"
llvm="$(rustc --print sysroot)/lib/rustlib/$triple/bin"
export RUSTFLAGS="--cfg fuzzing -Cinstrument-coverage"
cargo build --release -q --bins --target "$triple" --target-dir target/cov
bin="target/cov/$triple/release"
prof="target/cov/profiles"
rm -rf "$prof" && mkdir -p "$prof" "$(dirname "$out")"
objects=()
for t in "${targets[@]}"; do
  mkdir -p "corpus/$t"
  n=$(find "corpus/$t" -type f | wc -l)
  echo "== $t: replaying $n saved inputs"
  # A crash here is already a fuzz failure; keep the coverage of the rest.
  LLVM_PROFILE_FILE="$prof/$t-%p.profraw" "$bin/$t" -runs=0 "corpus/$t" > "target/cov/$t.log" 2>&1 \
    || echo "   (the target stopped early; see target/cov/$t.log)"
  objects+=(-object "$bin/$t")
done
"$llvm/llvm-profdata" merge -sparse "$prof"/*.profraw -o target/cov/host.profdata
# Only the core's own sources (../src), not the targets, libFuzzer or std.
"$llvm/llvm-cov" export -format=text -instr-profile=target/cov/host.profdata \
  -ignore-filename-regex='fuzz_targets/|fuzz/src/lib\.rs$|/\.cargo/|^/rustc/' "${objects[@]:1}" > "$out"
"$llvm/llvm-cov" report -instr-profile=target/cov/host.profdata \
  -ignore-filename-regex='fuzz_targets/|fuzz/src/lib\.rs$|/\.cargo/|^/rustc/' "${objects[@]:1}" | tail -n +1
echo "coverage: $out"
