#!/usr/bin/env bash
# Build the WASI 0.1 / 0.2 test task (test/compat.mjs) and rbox for 0.1 and
# 0.2, and bundle them: web/compat-p1.p3b, web/compat-p2.p3b,
# web/rbox-p1.p3b, web/rbox-p2.p3b. The 0.1 builds are core modules; p3plan
# wraps them with the wasi_snapshot_preview1 adapter (../adapter.sh).
set -euo pipefail
cd "$(dirname "$0")"
NIGHTLY=nightly-2026-12-02
for t in wasm32-wasip1 wasm32-wasip2; do
  rustup +"$NIGHTLY" target list --installed | grep -q "$t" || rustup target add --toolchain "$NIGHTLY" "$t"
done
ADAPTER=$(../adapter.sh)
PLAN=../plan/target/release/p3plan
(cd ../plan && cargo build --release -q)
cargo +"$NIGHTLY" build --release -q --target wasm32-wasip1
cargo +"$NIGHTLY" build --release -q --target wasm32-wasip2
(cd ../../box && cargo +"$NIGHTLY" build --release -q --target wasm32-wasip1 && cargo +"$NIGHTLY" build --release -q --target wasm32-wasip2)
"$PLAN" --adapter "$ADAPTER" target/wasm32-wasip1/release/compat.wasm ../../web/compat-p1.p3b
"$PLAN" target/wasm32-wasip2/release/compat.wasm ../../web/compat-p2.p3b
"$PLAN" --adapter "$ADAPTER" ../../box/target/wasm32-wasip1/release/rbox.wasm ../../web/rbox-p1.p3b
"$PLAN" ../../box/target/wasm32-wasip2/release/rbox.wasm ../../web/rbox-p2.p3b
