#!/usr/bin/env bash
# Build the browser core: the wasm container (box/, rbox) for WASI 0.1 and
# for WASI 0.3, the p3 bundler (p3/plan) and the wasm core into web/, then run
# the headless checks under Node. With clang 23 on PATH, also the
# cooperative-threads task (p3/threads), checked in a browser by
# test/browser.mjs.
#   ./build.sh          build + test
#   ./build.sh serve    build, then serve web/ on http://localhost:8000
set -euo pipefail
cd "$(dirname "$0")"
(cd box && cargo build --release --target wasm32-wasip1)
cp box/target/wasm32-wasip1/release/rbox.wasm web/rbox.wasm
box/p3.sh
(cd p3/plan && cargo build --release)
p3/plan/target/release/p3plan --max-mib 64 box/target/wasm32-wasip3/release/rbox.wasm web/rbox-p3.p3b
cargo build --release --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/core_wasm.wasm web/core.wasm
if command -v "${CLANG:-clang-23}" > /dev/null; then
  p3/threads/build.sh
else
  echo "skip p3/threads (needs clang 23 for wasi-libc's cooperative threads)"
fi
ls -l web/core.wasm web/rbox.wasm web/rbox-p3.p3b
node test/rbox.mjs web/core.wasm web/rbox.wasm > /dev/null
echo "wasm container test (WASI 0.1): PASS"
node test/p3.mjs web/core.wasm web/rbox-p3.p3b > /dev/null
echo "wasm task test (WASI 0.3): PASS"
if [[ "${1:-}" == serve ]]; then
  cd web && python3 -m http.server 8000
fi
