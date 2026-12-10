#!/usr/bin/env bash
# The interpreter benchmark (../../interp-bench.sh) on an arm64 Linux
# machine, with the same static binaries: the programs built for the core
# are ordinary static aarch64 Linux executables, so Linux runs them as
# they are. Real times, to set beside the core's under QEMU.
#
# usage: linux.sh DIR   (DIR holds python, python.wasm, wasm-rootfs/,
#                        rootfs/, jsrun, jsrun.wasm and wasm: the CI job
#                        gathers them from the builds)
# BENCH_OUT=FILE also writes the table there (Markdown).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
d="$(cd "$1" && pwd)"
[[ $(uname -m) == aarch64 ]] || { echo "linux.sh: run on an arm64 Linux machine" >&2; exit 1; }
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cp "$here/bench.py" "$here/bench.js" "$tmp/"
chmod +x "$d/python" "$d/jsrun" "$d/wasm"
{
  PYTHONHOME="$d/rootfs/usr" "$d/python" "$tmp/bench.py" | sed 's/^/py-native /'
  # Inside Wasm the stdlib is at /usr/lib, as on the core.
  "$d/wasm" --time --dir "$d/wasm-rootfs/usr::/usr" --dir "$tmp::/app" --env PYTHONHOME=/usr "$d/python.wasm" /app/bench.py 2>&1 | sed 's/^/py-wasm /'
  "$d/jsrun" "$tmp/bench.js" | sed 's/^/js-native /'
  "$d/wasm" --time --dir "$tmp::/app" "$d/jsrun.wasm" /app/bench.js 2>&1 | sed 's/^/js-wasm /'
} | tee "$tmp/all.txt"
cpu="$(lscpu | awk -F: '/Model name/ {gsub(/^ +/, "", $2); print $2; exit}')"
python3 "$here/table.py" "arm64 Linux ($cpu), $(nproc) CPUs, natively" < "$tmp/all.txt" | tee "${BENCH_OUT:-/dev/null}"
