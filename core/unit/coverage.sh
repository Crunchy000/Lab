#!/usr/bin/env bash
# Which lines of the core's own sources (../src), and of the guest's glue
# that builds here (../guest/vol.rs, entropy.rs, phy.rs, vfs.rs), do the
# host tests execute? Builds the unit tests with LLVM source coverage, runs
# them, and prints the lines reached per source file. Ghost code is erased
# before the compiler counts anything, so only lines that end up in the core
# are counted.
#
#   unit/coverage.sh               the table, as Markdown
#   unit/coverage.sh --lines       also every line no test reaches
#   unit/coverage.sh --json FILE   also the numbers and the missed lines, as JSON
#   unit/coverage.sh --unit-only   leave out the bundle signer's tests
#
# Signed bundles (../src/bundle.rs) are tested where the signer is, in
# ../tools/bundle, so that suite's quick tests are run here too and the two
# are added up line by line. Its three slow tests (every bit flipped, the RFC
# vectors with every bit flipped, a second implementation) are left out: with
# counters in SHA-256 they take minutes and reach no line the rest does not.
#
# Needs the llvm-tools rustup component (added here if missing).
set -euo pipefail
cd "$(dirname "$0")"
unit="$PWD"
core="$(realpath ..)"
lines=0 json="" bundle=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --lines) lines=1 ;;
    --json) json="$(realpath -m "$2")"; shift ;;
    --unit-only) bundle=0 ;;
    *) sed -n '2,17s/^# \{0,1\}//p' "$0" >&2; exit 2 ;;
  esac
  shift
done

toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)"
rustup component add llvm-tools --toolchain "$toolchain" >/dev/null 2>&1 || true
llvm="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin"
[[ -x "$llvm/llvm-cov" ]] || { echo "no llvm-cov in $llvm (rustup component add llvm-tools)" >&2; exit 1; }

out="${CARGO_TARGET_DIR:-$unit/target}/cov"
mkdir -p "$out"
# Counters only in the crate that holds the core's sources: not in vstd, std
# or the signer's dependencies, which would only slow the tests down.
cat > "$out/rustc-wrapper" <<'EOF'
#!/bin/sh
rustc="$1"; shift
case " $* " in
  *" --crate-name $COV_CRATE "*) exec "$rustc" "$@" -Cinstrument-coverage ;;
  *) exec "$rustc" "$@" ;;
esac
EOF
chmod +x "$out/rustc-wrapper"

# measure NAME CRATE DIR [cargo test arguments]: leaves $out/NAME.txt, llvm-cov's
# line-by-line counts for every source file of that test program.
measure() {
  local name="$1" crate="$2" dir="$3"; shift 3
  rm -rf "$out/$name.profraw" && mkdir -p "$out/$name.profraw"
  local bin
  bin="$(cd "$dir" && RUSTC_WRAPPER="$out/rustc-wrapper" COV_CRATE="$crate" \
      cargo test --target-dir "$out/$name" --no-run --message-format=json "${build[@]}" 2>"$out/$name.build.log" \
    | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | tail -1)"
  [[ -n "$bin" ]] || { cat "$out/$name.build.log" >&2; echo "$name: the tests did not build" >&2; exit 1; }
  (cd "$dir" && LLVM_PROFILE_FILE="$out/$name.profraw/%p-%m.profraw" "$bin" --quiet "$@" >"$out/$name.test.log" 2>&1) \
    || { cat "$out/$name.test.log" >&2; echo "$name: the tests failed, so there is no coverage to report" >&2; exit 1; }
  "$llvm/llvm-profdata" merge -sparse "$out/$name.profraw"/*.profraw -o "$out/$name.profdata"
  "$llvm/llvm-cov" show -instr-profile="$out/$name.profdata" "$bin" \
    -show-instantiations=false -show-expansions=false -show-line-counts-or-regions=false > "$out/$name.txt" 2>"$out/$name.show.log"
}

build=(--lib)
measure unit core_unit "$unit"
suites=("$out/unit.txt")
if [[ $bundle == 1 ]]; then
  build=(--release)
  measure bundle bundle "$core/tools/bundle" \
    --skip every_flipped_bit_is_refused --skip rfc8554_test_vectors --skip agrees_with_an_independent_implementation
  suites+=("$out/bundle.txt")
fi

python3 - "$core" "$lines" "$json" "${suites[@]}" <<'PY'
import json, os, re, sys
core, show_lines, json_out, suites = sys.argv[1], sys.argv[2] == "1", sys.argv[3], sys.argv[4:]
src = os.path.join(core, "src") + os.sep
glue = {os.path.join(core, "guest", f) for f in ("entropy.rs", "phy.rs", "vfs.rs", "vol.rs")}
# file -> line -> [reached by some test, the source line]
files = {}
for suite in suites:
    name = None
    for row in open(suite, errors="replace"):
        if row.startswith("/") and row.rstrip().endswith(":"):
            path = os.path.normpath(row.rstrip()[:-1])
            name = path[len(core) + 1:] if path.startswith(src) or path in glue else None
            continue
        m = re.match(r" *(\d+)\| *([0-9.]+[kMGTEPZY]?)\|(.*)", row)
        if name and m:
            line = files.setdefault(name, {}).setdefault(int(m.group(1)), [False, m.group(3)])
            line[0] = line[0] or m.group(2) != "0"
if not files:
    sys.exit("no line of ../src was counted: has llvm-cov's output changed?")
print("| File | Lines reached | of | |")
print("|---|---:|---:|---:|")
report = {}
totals = {}
for part, label in (("src/", "**All of src**"), ("guest/", "**All of the glue**")):
    total = totals.setdefault(part, [0, 0])
    for name in sorted(f for f in files if f.startswith(part)):
        hit = sum(1 for reached, _ in files[name].values() if reached)
        n = len(files[name])
        total[0] += hit
        total[1] += n
        report[name] = {"reached": hit, "lines": n, "missed": sorted(k for k, (reached, _) in files[name].items() if not reached)}
        print(f"| {name} | {hit} | {n} | {100 * hit / n:.1f}% |")
    if total[1]:
        print(f"| {label} | {total[0]} | {total[1]} | {100 * total[0] / total[1]:.1f}% |")
if json_out:
    s, g = totals["src/"], totals["guest/"]
    json.dump({"reached": s[0], "lines": s[1], "glue": {"reached": g[0], "lines": g[1]}, "files": report}, open(json_out, "w"), indent=1)
if show_lines:
    print("\nLines no test reaches:\n")
    for name in sorted(files):
        for k in sorted(files[name]):
            if not files[name][k][0]:
                print(f"{name}:{k}:{files[name][k][1]}")
PY
