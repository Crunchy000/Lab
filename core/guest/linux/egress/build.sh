#!/usr/bin/env bash
# Build the egress task (Cargo.toml): ring 0.17.14 from its crate, pinned
# by SHA-256, with `none` added to the systems that take its Linux
# assembly (ring-none/, made once), then the task. Arguments go to cargo.
set -euo pipefail
cd "$(dirname "$0")"
v=0.17.14
sha=a4689e6c2294d81e88dc6261c768b63bc4fcdb852be6d1352498b114f61383b7
if [[ ! -f ring-none/.patched-$v ]]; then
  rm -rf ring-none ring.crate
  mkdir -p ring-none
  curl -sSfL --retry 4 -o ring.crate "https://static.crates.io/crates/ring/ring-$v.crate"
  echo "$sha  ring.crate" | sha256sum -c --quiet
  tar -xzf ring.crate --strip-components=1 -C ring-none
  rm ring.crate
  python3 - <<'PY'
p = "ring-none/build.rs"
s = open(p).read()
old = 'const LINUX_ABI: &[&str] = &[\n    "android",'
assert s.count(old) == 1, "ring's build.rs is not the one this patch is for"
open(p, "w").write(s.replace(old, 'const LINUX_ABI: &[&str] = &[\n    "none",\n    "android",'))
PY
  touch "ring-none/.patched-$v"
fi
cargo build --release -q "$@"
