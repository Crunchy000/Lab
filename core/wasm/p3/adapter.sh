#!/usr/bin/env bash
# Fetch the wasi_snapshot_preview1 command adapter (Wasmtime's, as shipped
# in the @bytecodealliance/jco npm package) that p3plan uses to wrap WASI 0.1
# programs, check its hash, and print its path.
set -euo pipefail
cd "$(dirname "$0")"
JCO=1.43.0
SHA=2a652d711c1fff34f9d5a0e073e50ef7eeb8fe7d8a6d559eae643a4c049a7b94
out=adapter/wasi_snapshot_preview1.command.wasm
if [[ ! -f "$out" ]] || ! echo "$SHA  $out" | sha256sum -c --status; then
  mkdir -p adapter
  curl -fsSL --retry 4 "https://registry.npmjs.org/@bytecodealliance/jco/-/jco-$JCO.tgz" \
    | tar xzf - -C adapter --strip-components=2 package/lib/wasi_snapshot_preview1.command.wasm
  echo "$SHA  $out" | sha256sum -c --status || { echo "adapter.sh: hash mismatch for $out" >&2; rm -f "$out"; exit 1; }
fi
echo "$PWD/$out"
