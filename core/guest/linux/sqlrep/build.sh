#!/usr/bin/env bash
# Build sqlrep: for this machine (the Linux test) and, with Zig's C compiler
# for libSQL (../zig.sh), for the core (static aarch64 musl).
#   ./build.sh          both; prints the two paths
#   ./build.sh host     this machine only
#   ./build.sh core     the core only (CORE_ARCH=x86_64: the x86-64 core's)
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
  arch="${CORE_ARCH:-aarch64}"   # x86_64: the x86-64 core
  source "$here/../zig.sh" >&2
  # cc-rs adds --target=aarch64-unknown-linux-musl, which Zig does not
  # read (its own -target is already in $tc/cc): drop it.
  printf '#!/bin/sh\nfor a; do shift; case $a in --target=*) ;; *) set -- "$@" "$a" ;; esac; done\nexec "%s" "$@"\n' "$tc/cc" > "$tc/cc-rs"
  chmod +x "$tc/cc-rs"
  t="${arch}_unknown_linux_musl"
  env "CC_$t=$tc/cc-rs" "AR_$t=$tc/ar" "CFLAGS_$t=-O2" \
    cargo build --release -q --target "$arch-unknown-linux-musl"
  echo "$here/target/$arch-unknown-linux-musl/release/sqlrep"
fi
