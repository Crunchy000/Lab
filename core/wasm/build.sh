#!/usr/bin/env bash
# Build the browser core: the aarch64 shell (app/), then the wasm core that
# embeds it, into web/core.wasm. Then run the headless check under Node.
#   ./build.sh          build + test
#   ./build.sh serve    build, then serve web/ on http://localhost:8000
set -euo pipefail
cd "$(dirname "$0")"
(cd app && cargo build --release)
cargo build --release --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/core_wasm.wasm web/core.wasm
ls -l web/core.wasm
node test/smoke.mjs web/core.wasm > /dev/null && echo "smoke test: PASS"
if [[ "${1:-}" == serve ]]; then
  cd web && python3 -m http.server 8000
fi
