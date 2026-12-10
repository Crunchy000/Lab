#!/usr/bin/env bash
# Build sqlrep: for this machine (the Linux test) and, with Zig's C compiler
# for libSQL (../zig.sh), for the core (static aarch64 musl).
#   ./build.sh          both; prints the two paths
#   ./build.sh host     this machine only
#   ./build.sh core     the core only
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here"
which="${1:-both}"
host="$(rustc -vV | sed -n 's/host: //p')"
if [[ $which != core ]]; then
  cargo build --release -q --target "$host"
  echo "$here/target/$host/release/sqlrep"
fi
if [[ $which != host ]]; then
  cache="${SQLREP_CACHE:-$here/cache}"
  source "$here/../zig.sh" >&2
  # cc-rs adds --target=aarch64-unknown-linux-musl, which Zig does not
  # read (its own -target is already in $tc/cc): drop it.
  printf '#!/bin/sh\nfor a; do shift; case $a in --target=*) ;; *) set -- "$@" "$a" ;; esac; done\nexec "%s" "$@"\n' "$tc/cc" > "$tc/cc-rs"
  chmod +x "$tc/cc-rs"
  CC_aarch64_unknown_linux_musl="$tc/cc-rs" AR_aarch64_unknown_linux_musl="$tc/ar" \
  CFLAGS_aarch64_unknown_linux_musl="-O2" \
    cargo build --release -q --target aarch64-unknown-linux-musl
  echo "$here/target/aarch64-unknown-linux-musl/release/sqlrep"
fi
