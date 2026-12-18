#!/usr/bin/env bash
# Build the egress task (Cargo.toml): ring patched for the task's target
# (../captls/ring.sh), then the task. Arguments go to cargo.
set -euo pipefail
cd "$(dirname "$0")"
../captls/ring.sh
cargo build --release -q "$@"
