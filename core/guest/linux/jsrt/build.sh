#!/usr/bin/env bash
# Build jsrt (Cargo.toml): quickjs-ng's C by clang against wasi-libc's
# headers, with the bindings generated for this target, then the runtime.
#
#   build.sh [APP.js]   -> target/aarch64-unknown-none/release/jsrt
#
# APP.js is the handler module embedded in the binary (default
# test/app.js). Needs clang, lld and libclang (bindgen), and the
# aarch64-unknown-none Rust target.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
wl="$here/../wasilibc"
sr="$wl/out/sysroot"
[[ -f $sr/lib/aarch64-unknown-none-elf/libc.a ]] || "$wl/build.sh" >/dev/null
inc=(-isystem "$sr/include")
# Older builds of the sysroot kept wasm32's pointer limits in
# <bits/stdint.h> (INTPTR_MAX of 2^31-1 beside a 64-bit intptr_t), which
# turns on quickjs-ng's NaN-boxing for 32-bit hosts. Put the 64-bit ones
# first if so.
if grep -q 'define INTPTR_MAX *INT32_MAX' "$sr/include/bits/stdint.h"; then
  fix="$here/target/stdint-fix"
  mkdir -p "$fix/bits"
  sed -e 's/\(INTPTR_M[AI][XN] *\)INT32_/\1INT64_/; s/\(PTRDIFF_M[AI][XN] *\)INT32_/\1INT64_/' \
      -e 's/\(UINTPTR_MAX *\)UINT32_MAX/\1UINT64_MAX/; s/\(SIZE_MAX *\)UINT32_MAX/\1UINT64_MAX/' \
      "$sr/include/bits/stdint.h" > "$fix/bits/stdint.h"
  inc=(-isystem "$fix" "${inc[@]}")
fi
# Not -ffreestanding: it stops clang treating memcpy, the math functions
# and the like as builtins, which cost quickjs-ng about 15% (README).
cflags="--target=aarch64-unknown-none-elf -D__wasi__ -fno-pic -fno-stack-protector -mno-outline-atomics ${inc[*]}"
export CC_aarch64_unknown_none=clang AR_aarch64_unknown_none=llvm-ar
export CFLAGS_aarch64_unknown_none="$cflags"
export BINDGEN_EXTRA_CLANG_ARGS="--target=aarch64-unknown-none-elf -D__wasi__ ${inc[*]}"
[[ $# -ge 1 ]] && export JSRT_APP="$(realpath "$1")"
cd "$here"
cargo build --release -q
