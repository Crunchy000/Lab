#!/usr/bin/env bash
# Build the browser core: the aarch64 shell (app/), the wasm container
# (box/, rbox), then the wasm core that embeds the shell, into web/. Then
# run both headless checks under Node.
#   ./build.sh          build + test
#   ./build.sh serve    build, then serve web/ on http://localhost:8000
set -euo pipefail
cd "$(dirname "$0")"
(cd app && cargo build --release)
(cd box && cargo build --release --target wasm32-wasip1)
cp box/target/wasm32-wasip1/release/rbox.wasm web/rbox.wasm
cargo build --release --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/core_wasm.wasm web/core.wasm
ls -l web/core.wasm web/rbox.wasm
node test/smoke.mjs web/core.wasm > /dev/null
echo "aarch64 mode smoke test: PASS"
node test/rbox.mjs web/core.wasm web/rbox.wasm > /dev/null
echo "wasm mode test: PASS"
if [[ "${1:-}" == serve ]]; then
  cd web && python3 -m http.server 8000
fi
