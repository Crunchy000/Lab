#!/usr/bin/env bash
# Build CPython for the core: one static aarch64 Linux (musl) ELF, linked
# at the app window (0x4800_0000) like every other guest/linux program,
# with every stdlib extension module built in (MODULE_BUILDTYPE=static, as
# CPython's own WASI build does), and the pure-Python stdlib as a
# compiled zip the interpreter imports from the container's base tar.
#
#   build.sh            -> out/python      the interpreter (stripped)
#                          out/rootfs/     /usr/lib/python314.zip and
#                                          /usr/lib/python3.14/lib-dynload/
#                          out/python.wasm the same CPython for WASI
#                                          (wasm32-wasip1, wasi-sdk), for
#                          out/wasm-rootfs/ its stdlib zip (guest/wasm.sh,
#                                          guest/interp-bench.sh)
#
# Linked with ../apptcp, the TCP stack an app runs inside itself under
# tcp=own (smoltcp behind the libc socket calls; without tcp=own the calls
# pass through to the core).
#
# Cross-compiled on any x86_64 Linux host with Zig's C compiler (../zig.sh:
# it ships musl and compiler-rt for aarch64), so no aarch64 toolchain or
# machine is needed.
# Sources are fetched once into $PY_CACHE (default: ./cache) and checked
# against the hashes below.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cache="${PY_CACHE:-$here/cache}"
arch="${CORE_ARCH:-aarch64}"       # x86_64: the x86-64 core, into out-x86_64 (no Wasm build)
out="$here/out"; [[ $arch == aarch64 ]] || out="$here/out-$arch"
jobs="$(nproc)"

PY_VER=3.14.11
PY_SHA=700b6544c39dab58dcde2d9358e77a3408995aa1bf9fa6eb51105432fe4e6335
ZLIB_VER=1.3.1
ZLIB_SHA=9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23
mm="${PY_VER%.*}"                  # 3.14

source "$here/../zig.sh"           # fetch, and $tc: Zig as an aarch64 musl cross toolchain
mkdir -p "$out"
fetch "https://www.python.org/ftp/python/$PY_VER/Python-$PY_VER.tar.xz" "$PY_SHA"
fetch "https://github.com/madler/zlib/releases/download/v$ZLIB_VER/zlib-$ZLIB_VER.tar.gz" "$ZLIB_SHA"

work="$cache/work"
mkdir -p "$work"
[[ -d $work/Python-$PY_VER ]] || tar -C "$work" -xf "$cache/Python-$PY_VER.tar.xz"
[[ -d $work/zlib-$ZLIB_VER ]] || tar -C "$work" -xf "$cache/zlib-$ZLIB_VER.tar.gz"

# 1. The build Python: a cross build needs the same version on the host.
hostpy="$work/hostpy/bin/python$mm"
if [[ ! -x $hostpy ]]; then
  mkdir -p "$work/build-host"
  (cd "$work/build-host" && "../Python-$PY_VER/configure" -q --prefix="$work/hostpy" --without-ensurepip &&
     make -s -j"$jobs" && make -s install) > "$work/build-host.log" 2>&1 || { tail -40 "$work/build-host.log"; exit 1; }
fi

# 2. zlib for aarch64 (zlib and zipimport of compressed archives).
sysroot="$work/sysroot"; zsrc="$work/zlib-$ZLIB_VER"
if [[ $arch != aarch64 ]]; then   # its own zlib tree and sysroot
  sysroot="$work/sysroot-$arch"; zsrc="$work/zlib-$arch"
  [[ -d $zsrc ]] || cp -r "$work/zlib-$ZLIB_VER" "$zsrc"
fi
if [[ ! -f $sysroot/lib/libz.a ]]; then
  (cd "$zsrc" && make -s distclean >/dev/null 2>&1; CC="$tc/cc" AR="$tc/ar" RANLIB="$tc/ranlib" CFLAGS="-O2" \
     ./configure --static --prefix="$sysroot" && make -s -j"$jobs" libz.a && make -s install) > "$work/zlib.log" 2>&1 \
     || { tail -40 "$work/zlib.log"; exit 1; }
fi

# 3. CPython for aarch64-linux-musl, static, every module built in, with
#    apptcp ahead of libc (LIBC, empty otherwise, comes last on the link
#    line) and libunwind for the Rust standard library inside it.
(cd "$here/../apptcp" && cargo build --release -q --target "$arch-unknown-linux-musl")
apptcp="$here/../apptcp/target/$arch-unknown-linux-musl/release/libapptcp.a"
bld="$work/build-$arch"
rm -rf "$bld" && mkdir -p "$bld"
(cd "$bld" &&
  CONFIG_SITE="$here/config.site" MODULE_BUILDTYPE=static \
  PKG_CONFIG_PATH= PKG_CONFIG_LIBDIR="$sysroot/lib/pkgconfig" PKG_CONFIG_SYSROOT_DIR= \
  CC="$tc/cc" AR="$tc/ar" RANLIB="$tc/ranlib" \
  CFLAGS="-O2 -Wno-date-time" CPPFLAGS="-I$sysroot/include" \
  LDFLAGS="-static -L$sysroot/lib -Wl,--image-base=0x48000000" \
  ZLIB_CFLAGS="-I$sysroot/include" ZLIB_LIBS="-L$sysroot/lib -lz" \
  "../Python-$PY_VER/configure" -q \
    --host="$arch-linux-musl" --build="$(uname -m)-linux-gnu" \
    --with-build-python="$hostpy" \
    --prefix=/usr --disable-shared --without-ensurepip --disable-test-modules \
    --without-static-libpython --with-pymalloc --disable-ipv6 &&
  make -s -j"$jobs" python pybuilddir.txt LIBC="$apptcp -lunwind") > "$work/build-$arch.log" 2>&1 || { tail -60 "$work/build-$arch.log"; exit 1; }
"${LLVM_STRIP:-llvm-strip}" -o "$out/python" "$bld/python"

# 4. The stdlib: compiled (no sources), in one zip, minus what cannot run on
#    the core (no Tk, no subprocesses' helpers, no test suite, no ensurepip).
rm -rf "$out/rootfs" && mkdir -p "$out/rootfs/usr/lib/python$mm/lib-dynload"
"$hostpy" "$here/stdlib_zip.py" "$work/Python-$PY_VER/Lib" "$bld" "$out/rootfs/usr/lib/python${mm/./}.zip"
[[ $arch == aarch64 ]] || { ls -la "$out/python" "$out/rootfs/usr/lib/python${mm/./}.zip"; exit 0; }

# 5. The same CPython for WASI (wasm32-wasip1), as CPython's own WASI build
#    (Tools/wasm/wasi: its config.site, wasi-sdk), with zlib, to run in a
#    Wasm runtime on the core and compare with the native build.
wasi_sdk
wsys="$work/sysroot-wasm"
if [[ ! -f $wsys/lib/libz.a ]]; then
  rm -rf "$work/zlib-wasm" && cp -r "$work/zlib-$ZLIB_VER" "$work/zlib-wasm"
  (cd "$work/zlib-wasm" && make -s distclean >/dev/null 2>&1; CC="${wasicc[*]}" AR="$wasisdk/bin/llvm-ar" RANLIB="$wasisdk/bin/llvm-ranlib" CFLAGS="-O2" \
     ./configure --static --prefix="$wsys" && make -s -j"$jobs" libz.a && make -s install) > "$work/zlib-wasm.log" 2>&1 \
     || { tail -40 "$work/zlib-wasm.log"; exit 1; }
fi
wbld="$work/build-wasm"
rm -rf "$wbld" && mkdir -p "$wbld"
(cd "$wbld" &&
  CONFIG_SITE="$work/Python-$PY_VER/Tools/wasm/wasi/config.site-wasm32-wasi" \
  CC="$wasisdk/bin/clang" CPP="$wasisdk/bin/clang-cpp" AR="$wasisdk/bin/llvm-ar" RANLIB="$wasisdk/bin/ranlib" \
  PKG_CONFIG_PATH= PKG_CONFIG_LIBDIR="$wsys/lib/pkgconfig" PKG_CONFIG_SYSROOT_DIR= \
  ZLIB_CFLAGS="-I$wsys/include" ZLIB_LIBS="-L$wsys/lib -lz" \
  "../Python-$PY_VER/configure" -q \
    --host=wasm32-wasip1 --build="$(uname -m)-pc-linux-gnu" --with-build-python="$hostpy" \
    --prefix=/usr --disable-test-modules --without-ensurepip &&
  make -s -j"$jobs" python.wasm pybuilddir.txt) > "$work/build-wasm.log" 2>&1 || { tail -60 "$work/build-wasm.log"; exit 1; }
"${LLVM_STRIP:-llvm-strip}" -o "$out/python.wasm" "$wbld/python.wasm"
# Its stdlib: the same .pyc files, with the WASI build's sysconfig data.
# (No lib-dynload directory: Python in WASI fails to import from an empty
# one through the runtime's directory handles.)
rm -rf "$out/wasm-rootfs" && mkdir -p "$out/wasm-rootfs/usr/lib"
"$hostpy" "$here/stdlib_zip.py" "$work/Python-$PY_VER/Lib" "$wbld" "$out/wasm-rootfs/usr/lib/python${mm/./}.zip"
ls -la "$out/python" "$out/rootfs/usr/lib/python${mm/./}.zip" "$out/python.wasm" "$out/wasm-rootfs/usr/lib/python${mm/./}.zip"
