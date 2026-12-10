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
#
# Cross-compiled on any host with Zig's C compiler (it ships musl and
# compiler-rt for aarch64), so no aarch64 toolchain or machine is needed.
# Sources are fetched once into $PY_CACHE (default: ./cache) and checked
# against the hashes below.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cache="${PY_CACHE:-$here/cache}"
out="$here/out"
jobs="$(nproc)"

PY_VER=3.14.11
PY_SHA=700b6544c39dab58dcde2d9358e77a3408995aa1bf9fa6eb51105432fe4e6335
ZIG_VER=0.17.1
ZIG_SHA=3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a
ZLIB_VER=1.3.1
ZLIB_SHA=9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23
mm="${PY_VER%.*}"                  # 3.14
[[ $(uname -m) == x86_64 ]] && zarch=x86_64 || zarch=aarch64

mkdir -p "$cache" "$out"
fetch() { # URL SHA256 -> $cache/<name>
  local f="$cache/${1##*/}"
  [[ -f $f ]] || curl -sSfL --retry 4 -o "$f.part" "$1" && { [[ -f $f ]] || mv "$f.part" "$f"; }
  echo "$2  $f" | sha256sum -c --quiet - || { rm -f "$f"; echo "bad hash: $1" >&2; exit 1; }
}
fetch "https://www.python.org/ftp/python/$PY_VER/Python-$PY_VER.tar.xz" "$PY_SHA"
fetch "https://ziglang.org/download/$ZIG_VER/zig-$zarch-linux-$ZIG_VER.tar.xz" \
  "$([[ $zarch == x86_64 ]] && echo "$ZIG_SHA" || echo "${ZIG_SHA_AARCH64:?set ZIG_SHA_AARCH64 to build on an arm64 host}")"
fetch "https://github.com/madler/zlib/releases/download/v$ZLIB_VER/zlib-$ZLIB_VER.tar.gz" "$ZLIB_SHA"

work="$cache/work"
mkdir -p "$work"
[[ -d $work/zig ]] || { mkdir -p "$work/zig" && tar -C "$work/zig" --strip-components=1 -xf "$cache/zig-$zarch-linux-$ZIG_VER.tar.xz"; }
[[ -d $work/Python-$PY_VER ]] || tar -C "$work" -xf "$cache/Python-$PY_VER.tar.xz"
[[ -d $work/zlib-$ZLIB_VER ]] || tar -C "$work" -xf "$cache/zlib-$ZLIB_VER.tar.gz"
export ZIG_GLOBAL_CACHE_DIR="$work/zig-cache" ZIG_LOCAL_CACHE_DIR="$work/zig-cache"

# Zig's driver, as a plain cc/ar/ranlib for configure.
tc="$work/tc"
mkdir -p "$tc"
for t in cc:"cc -target aarch64-linux-musl" ar:ar ranlib:ranlib; do
  printf '#!/bin/sh\nexec "%s" %s "$@"\n' "$work/zig/zig" "${t#*:}" > "$tc/${t%%:*}"
  chmod +x "$tc/${t%%:*}"
done

# 1. The build Python: a cross build needs the same version on the host.
hostpy="$work/hostpy/bin/python$mm"
if [[ ! -x $hostpy ]]; then
  mkdir -p "$work/build-host"
  (cd "$work/build-host" && "../Python-$PY_VER/configure" -q --prefix="$work/hostpy" --without-ensurepip &&
     make -s -j"$jobs" && make -s install) > "$work/build-host.log" 2>&1 || { tail -40 "$work/build-host.log"; exit 1; }
fi

# 2. zlib for aarch64 (zlib and zipimport of compressed archives).
sysroot="$work/sysroot"
if [[ ! -f $sysroot/lib/libz.a ]]; then
  (cd "$work/zlib-$ZLIB_VER" && CC="$tc/cc" AR="$tc/ar" RANLIB="$tc/ranlib" CFLAGS="-O2" \
     ./configure --static --prefix="$sysroot" && make -s -j"$jobs" libz.a && make -s install) > "$work/zlib.log" 2>&1 \
     || { tail -40 "$work/zlib.log"; exit 1; }
fi

# 3. CPython for aarch64-linux-musl, static, every module built in.
bld="$work/build-aarch64"
rm -rf "$bld" && mkdir -p "$bld"
(cd "$bld" &&
  CONFIG_SITE="$here/config.site" MODULE_BUILDTYPE=static \
  PKG_CONFIG_PATH= PKG_CONFIG_LIBDIR="$sysroot/lib/pkgconfig" PKG_CONFIG_SYSROOT_DIR= \
  CC="$tc/cc" AR="$tc/ar" RANLIB="$tc/ranlib" \
  CFLAGS="-O2 -Wno-date-time" CPPFLAGS="-I$sysroot/include" \
  LDFLAGS="-static -L$sysroot/lib -Wl,--image-base=0x48000000" \
  ZLIB_CFLAGS="-I$sysroot/include" ZLIB_LIBS="-L$sysroot/lib -lz" \
  "../Python-$PY_VER/configure" -q \
    --host=aarch64-linux-musl --build="$(uname -m)-linux-gnu" \
    --with-build-python="$hostpy" \
    --prefix=/usr --disable-shared --without-ensurepip --disable-test-modules \
    --without-static-libpython --with-pymalloc --disable-ipv6 &&
  make -s -j"$jobs" python) > "$work/build-aarch64.log" 2>&1 || { tail -60 "$work/build-aarch64.log"; exit 1; }
"${LLVM_STRIP:-llvm-strip}" -o "$out/python" "$bld/python"

# 4. The stdlib: compiled (no sources), in one zip, minus what cannot run on
#    the core (no Tk, no subprocesses' helpers, no test suite, no ensurepip).
rm -rf "$out/rootfs" && mkdir -p "$out/rootfs/usr/lib/python$mm/lib-dynload"
"$hostpy" "$here/stdlib_zip.py" "$work/Python-$PY_VER/Lib" "$bld" "$out/rootfs/usr/lib/python${mm/./}.zip"
ls -la "$out/python" "$out/rootfs/usr/lib/python${mm/./}.zip"
