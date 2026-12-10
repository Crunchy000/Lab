#!/usr/bin/env bash
# Build QuickJS (Fabrice Bellard's) for the core: `qjs`, one static aarch64
# Linux (musl) ELF linked at the app window (0x4800_0000), like every other
# guest/linux program. Its std and os modules are built in.
#
#   build.sh   -> out/qjs         the interpreter with its std and os modules
#                 out/jsrun       the engine alone (jsrun.c: print and now)
#                 out/jsrun.wasm  the same for WASI (wasm32-wasip1), to run in
#                                 a Wasm runtime and compare (guest/interp-bench.sh)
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
"$tc/cc" "${flags[@]}" -I"$src" -c "$here/jsrun.c" -o "$obj/jsrun.o"
eng=("$obj"/{quickjs,dtoa,libregexp,libunicode,cutils}.o)
"$tc/cc" -static -Wl,--image-base=0x48000000 -o "$obj/qjs" "$obj"/{qjs,repl,quickjs-libc}.o "${eng[@]}" -lm
"$tc/cc" -static -Wl,--image-base=0x48000000 -o "$obj/jsrun" "$obj/jsrun.o" "${eng[@]}" -lm
"${LLVM_STRIP:-llvm-strip}" -o "$out/qjs" "$obj/qjs"
"${LLVM_STRIP:-llvm-strip}" -o "$out/jsrun" "$obj/jsrun"

# The engine and jsrun for WASI, with the same flags. Two changes, both for
# wasi-libc: no Atomics (they need OS threads; QuickJS leaves them out for
# Emscripten the same way), and wasi/ supplies an empty <setjmp.h> (dtoa.c
# includes it unused) and malloc_usable_size (QuickJS's memory accounting
# then counts requested sizes).
wasi_sdk
wobj="$cache/obj-wasm"
rm -rf "$wobj" && mkdir -p "$wobj"
python3 -c '
import sys
s = sys.stdin.read()
a = "#if !defined(__EMSCRIPTEN__)\n#define CONFIG_ATOMICS\n#endif"
assert s.count(a) == 1, "QuickJS: the CONFIG_ATOMICS switch moved"
sys.stdout.write(s.replace(a, "#if !defined(__EMSCRIPTEN__) && !defined(__wasi__)\n#define CONFIG_ATOMICS\n#endif"))
' < "$src/quickjs.c" > "$wobj/quickjs.c"
cp "$src"/{dtoa,libregexp,libunicode,cutils}.c "$wobj/"
pids=()
for f in quickjs dtoa libregexp libunicode cutils; do
  "${wasicc[@]}" "${flags[@]}" -I"$src" -I"$here/wasi" -include "$here/wasi/shim.h" -c "$wobj/$f.c" -o "$wobj/$f.o" & pids+=($!)
done
for p in "${pids[@]}"; do wait "$p"; done
"${wasicc[@]}" -O2 -I"$src" -c "$here/jsrun.c" -o "$wobj/jsrun.o"
"${wasicc[@]}" -O2 -Wl,-z,stack-size=1048576 -o "$wobj/jsrun.wasm" "$wobj"/*.o -lm
"${LLVM_STRIP:-llvm-strip}" -o "$out/jsrun.wasm" "$wobj/jsrun.wasm"
ls -la "$out/qjs" "$out/jsrun" "$out/jsrun.wasm"
