#!/usr/bin/env bash
# Build the browser core: rbox (box/, uutils coreutils for WASI 0.3), the
# p3 bundler (p3/plan) and the wasm core into web/, the WASI 0.1 and 0.2
# test tasks (p3/compat: rbox and a small checker for both), the prebuilt
# interpreters (p3/prebuilt.sh: CPython and CRuby, WASI 0.1), the page's code
# editor (editor/: CodeMirror, bundled into web/editor.js), then run the
# headless task checks under Node. With clang 23 on PATH, also the
# cooperative-threads task (p3/threads), checked in a browser by
# test/browser.mjs.
#   ./build.sh          build + test
#   ./build.sh serve    build, then serve web/ on http://localhost:8000
set -euo pipefail
cd "$(dirname "$0")"
box/p3.sh
(cd p3/plan && cargo build --release)
p3/plan/target/release/p3plan --max-mib 128 box/target/wasm32-wasip3/release/rbox.wasm web/rbox-p3.p3b
cargo build --release --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/core_wasm.wasm web/core.wasm
if command -v "${CLANG:-clang-23}" > /dev/null; then
  p3/threads/build.sh
else
  echo "skip p3/threads (needs clang 23 for wasi-libc's cooperative threads)"
fi
p3/compat/build.sh
p3/prebuilt.sh
(cd editor && npm ci --no-audit --no-fund -q && npm run -s build)   # web/editor.js, web/yaml.js
ls -l web/core.wasm web/*.p3b
node test/p3.mjs web/core.wasm web/rbox-p3.p3b > /dev/null
echo "wasm task test (WASI 0.3): PASS"
node test/compat.mjs web/core.wasm web/rbox-p2.p3b web/rbox-p1.p3b web/compat-p2.p3b web/compat-p1.p3b > /dev/null
echo "wasm task test (WASI 0.2 and 0.1): PASS"
node test/prebuilt.mjs web/core.wasm web/python.p3b web/ruby.p3b > /dev/null
echo "prebuilt python and ruby: PASS"
node test/kube.mjs web/core.wasm web/rbox-p3.p3b web/python.p3b web/ruby.p3b > /dev/null
node test/pip.mjs web/core.wasm web/rbox-p3.p3b web/python.p3b > /dev/null
node test/kube-storage.mjs web/core.wasm web/rbox-p3.p3b web/python.p3b > /dev/null
node test/kube-nodes.mjs web/core.wasm web/rbox-p3.p3b web/python.p3b web/ruby.p3b > /dev/null
node test/kube-course.mjs web/core.wasm web/rbox-p3.p3b web/python.p3b web/ruby.p3b > /dev/null
echo "kubernetes lab (docker build, registry, kubectl, services, gateway, pip, config and storage, node resets, course, probes, jobs, daemonsets): PASS"
# Fuzzing runs nightly (core-nightly.yml, a new random seed each night);
# FUZZ_P3=0 skips it here (per-PR CI). FUZZ_SEED picks the calls; the
# default is fixed, so a local run repeats the same calls.
if [[ "${FUZZ_P3:-1}" != 0 ]]; then
  seed="${FUZZ_SEED:-24301}" calls="${FUZZ_CALLS:-20000}"
  echo "p3 host fuzz: seed $seed (replay: node test/fuzz-p3.mjs web/core.wasm $calls $seed)"
  node test/fuzz-p3.mjs web/core.wasm "$calls" "$seed" > /dev/null
  echo "p3 host fuzz ($calls calls): PASS"
fi
if [[ "${1:-}" == serve ]]; then
  cd web && python3 -m http.server 8000
fi
