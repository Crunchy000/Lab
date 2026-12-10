#!/usr/bin/env bash
# Build QuickJS (Fabrice Bellard's) for the core: `qjs`, one static aarch64
# Linux (musl) ELF linked at the app window (0x4800_0000), like every other
# guest/linux program. Its std and os modules are built in.
#
#   build.sh   -> out/qjs
#
# Cross-compiled with Zig's C compiler (../zig.sh). The REPL's bytecode is
# made by a qjsc built for the host from the same source.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cache="${QJS_CACHE:-$here/cache}"
out="$here/out"
QJS_VER=2026-06-04
QJS_SHA=b376e839b322978313d929fd20663b11ba58b75df5a46c126dd19ea2fa70ad2a
source "$here/../zig.sh"
fetch "https://bellard.org/quickjs/quickjs-$QJS_VER.tar.xz" "$QJS_SHA"
src="$cache/quickjs-$QJS_VER"
[[ -d $src ]] || tar -C "$cache" -xf "$cache/quickjs-$QJS_VER.tar.xz"

# The REPL (repl.js) as C, by the host's qjsc.
[[ -f $src/repl.c ]] || (cd "$src" && make -s qjsc >/dev/null 2>&1 && ./qjsc -s -c -o repl.c -m repl.js)

obj="$cache/obj-aarch64"
rm -rf "$obj" && mkdir -p "$obj" "$out"
flags=(-O2 -D_GNU_SOURCE "-DCONFIG_VERSION=\"$QJS_VER\"" -Wno-date-time -fwrapv)
pids=()
for f in qjs repl quickjs dtoa libregexp libunicode cutils quickjs-libc; do
  "$tc/cc" "${flags[@]}" -c "$src/$f.c" -o "$obj/$f.o" & pids+=($!)
done
for p in "${pids[@]}"; do wait "$p"; done
"$tc/cc" -static -Wl,--image-base=0x48000000 -o "$obj/qjs" "$obj"/*.o -lm
"${LLVM_STRIP:-llvm-strip}" -o "$out/qjs" "$obj/qjs"
ls -la "$out/qjs"
