#!/usr/bin/env bash
# Prebuilt interpreters for the demo, unmodified WASI 0.1 builds, each
# wrapped by p3plan with the 0.1 adapter and given a 128 MiB memory budget:
#   web/python.p3b  CPython 3.12.0 (VMware Wasm Labs' webassembly-language-
#                   runtimes; its stdlib is packed inside with wasi-vfs)
#   web/ruby.p3b    CRuby 3.4 (ruby.wasm 2.10.1, "minimal" profile; no
#                   stdlib, so run it with --disable-gems)
# Pinned by URL and SHA-256; cached in prebuilt/ (not committed).
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p prebuilt
fetch() { # url sha256 file
  if [[ ! -f "$3" ]] || ! echo "$2  $3" | sha256sum -c --status; then
    curl -fsSL --retry 4 -o "$3" "$1"
    echo "$2  $3" | sha256sum -c --status || { echo "prebuilt.sh: hash mismatch for $3" >&2; rm -f "$3"; exit 1; }
  fi
}
fetch "https://github.com/vmware-labs/webassembly-language-runtimes/releases/download/python%2F3.12.0%2B20231211-040d5a6/python-3.12.0.wasm" \
  e5dc5a398b07b54ea8fdb503bf68fb583d533f10ec3f930963e02b9505f7a763 prebuilt/python.wasm
fetch "https://github.com/ruby/ruby.wasm/releases/download/2.10.1/ruby-3.4-wasm32-unknown-wasip1-minimal.tar.gz" \
  af1572d0e28e21ecfecc183b7930d7cff36d0f76a779e373ab3c02e7c8426d5d prebuilt/ruby.tar.gz
if [[ ! -f prebuilt/ruby.wasm ]]; then
  tar xzf prebuilt/ruby.tar.gz -O ruby-3.4-wasm32-unknown-wasip1-minimal/usr/local/bin/ruby > prebuilt/ruby.wasm
fi
echo "9cfd90b86b1b4d27b60cf7251b237de2400afc62f1c3fb53a7fa8e2e3964891d  prebuilt/ruby.wasm" | sha256sum -c --status
ADAPTER=$(./adapter.sh)
(cd plan && cargo build --release -q)
plan/target/release/p3plan --max-mib 128 --adapter "$ADAPTER" prebuilt/python.wasm ../web/python.p3b
plan/target/release/p3plan --max-mib 128 --adapter "$ADAPTER" prebuilt/ruby.wasm ../web/ruby.p3b
