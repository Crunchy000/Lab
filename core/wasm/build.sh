#!/usr/bin/env bash
# Build the browser core: the wasm container (box/, rbox) and the wasm core
# into web/, then run the headless check under Node.
#   ./build.sh          build + test
#   ./build.sh serve    build, then serve web/ on http://localhost:8000
set -euo pipefail
cd "$(dirname "$0")"
(cd box && cargo build --release --target wasm32-wasip1)
cp box/target/wasm32-wasip1/release/rbox.wasm web/rbox.wasm
cargo build --release --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/core_wasm.wasm web/core.wasm
ls -l web/core.wasm web/rbox.wasm
node test/rbox.mjs web/core.wasm web/rbox.wasm > /dev/null
echo "wasm container test: PASS"
if [[ "${1:-}" == serve ]]; then
  cd web && python3 -m http.server 8000
fi
