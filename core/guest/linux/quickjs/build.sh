#!/usr/bin/env bash
# Build QuickJS (Fabrice Bellard's) for the core: `qjs`, one static aarch64
# Linux (musl) ELF linked at the app window (0x4800_0000), like every other
# guest/linux program. Its std and os modules are built in, and a small
# "net" module of our own (net.c: TCP listen, accept, connect, as fds for
# os.read/os.write/os.setReadHandler), since QuickJS has no sockets.
#
# Linked with ../apptcp, the TCP stack an app runs inside itself under
# tcp=own (smoltcp behind the libc socket calls; without tcp=own the calls
# pass through to the core).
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
arch="${CORE_ARCH:-aarch64}"   # x86_64: the x86-64 core, into out-x86_64 (no Wasm build)
out="$here/out"; [[ $arch == aarch64 ]] || out="$here/out-$arch"
QJS_VER=2026-06-04
QJS_SHA=b376e839b322978313d929fd20663b11ba58b75df5a46c126dd19ea2fa70ad2a
source "$here/../zig.sh"
fetch "https://bellard.org/quickjs/quickjs-$QJS_VER.tar.xz" "$QJS_SHA"
src="$cache/quickjs-$QJS_VER"
[[ -d $src ]] || tar -C "$cache" -xf "$cache/quickjs-$QJS_VER.tar.xz"

# The REPL (repl.js) as C, by the host's qjsc.
[[ -f $src/repl.c ]] || (cd "$src" && make -s qjsc >/dev/null 2>&1 && ./qjsc -s -c -o repl.c -m repl.js)

obj="$cache/obj-$arch"
rm -rf "$obj" && mkdir -p "$obj" "$out"
flags=(-O2 -D_GNU_SOURCE "-DCONFIG_VERSION=\"$QJS_VER\"" -Wno-date-time -fwrapv)
pids=()
for f in repl quickjs dtoa libregexp libunicode cutils quickjs-libc; do
  "$tc/cc" "${flags[@]}" -c "$src/$f.c" -o "$obj/$f.o" & pids+=($!)
done
# qjs.c registers the net module with std and os.
sed 's|^\( *\)js_init_module_os(ctx, "os");|&\n\1js_init_module_net(ctx, "net");|; s|^static JSContext \*JS_NewCustomContext|JSModuleDef *js_init_module_net(JSContext *ctx, const char *module_name);\n&|' \
  "$src/qjs.c" > "$obj/qjs-net.c"
grep -q 'js_init_module_net(ctx, "net")' "$obj/qjs-net.c" || { echo "qjs.c: could not add the net module" >&2; exit 1; }
"$tc/cc" "${flags[@]}" -I"$src" -c "$obj/qjs-net.c" -o "$obj/qjs.o" & pids+=($!)
"$tc/cc" "${flags[@]}" -I"$src" -c "$here/net.c" -o "$obj/net.o" & pids+=($!)
(cd "$here/../apptcp" && cargo build --release -q --target "$arch-unknown-linux-musl") & pids+=($!)
for p in "${pids[@]}"; do wait "$p"; done
"$tc/cc" "${flags[@]}" -I"$src" -c "$here/jsrun.c" -o "$obj/jsrun.o"
eng=("$obj"/{quickjs,dtoa,libregexp,libunicode,cutils}.o)
# qjs: apptcp before libc, so its socket calls are the ones linked;
# libunwind for the Rust standard library inside it.
"$tc/cc" -static -Wl,--image-base=0x48000000 -o "$obj/qjs" "$obj"/{qjs,net,repl,quickjs-libc}.o "${eng[@]}" \
  "$here/../apptcp/target/$arch-unknown-linux-musl/release/libapptcp.a" -lunwind -lm
"$tc/cc" -static -Wl,--image-base=0x48000000 -o "$obj/jsrun" "$obj/jsrun.o" "${eng[@]}" -lm
"${LLVM_STRIP:-llvm-strip}" -o "$out/qjs" "$obj/qjs"
"${LLVM_STRIP:-llvm-strip}" -o "$out/jsrun" "$obj/jsrun"
[[ $arch == aarch64 ]] || { ls -la "$out/qjs" "$out/jsrun"; exit 0; }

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
