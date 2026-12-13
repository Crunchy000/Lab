#!/usr/bin/env bash
# CPython 3.14 for the capability ABI (abi=cap, ../../../../CAPABI.md):
# CPython's own WASI port (--host=*-wasip1, its config.site, every module
# built in), compiled by clang for aarch64 (or CORE_ARCH=x86_64) against
# wasi-libc built native (../../wasilibc), so the interpreter's only
# system calls are WASI preview 1 calls and the core's own few (_lab.c).
#
#   build.sh  -> out-cap/python                      the interpreter
#                out-cap/rootfs/usr/lib/python314.zip its stdlib
#                out-cap/rootfs/usr/lib/lab/         the HTTP runtime (lib/)
#
# Needs clang, lld, llvm-ar (as wasi-libc does) and a host C compiler for
# the build Python. Sources as ../build.sh fetches them, checked the same.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
py="$(dirname "$here")"
cache="${PY_CACHE:-$py/cache}"
arch="${CORE_ARCH:-aarch64}"
out="$py/out-cap"; [[ $arch == aarch64 ]] || out="$py/out-cap-$arch"
jobs="$(nproc)"

# The same versions and hashes as ../build.sh.
PY_VER=3.14.11
PY_SHA=700b6544c39dab58dcde2d9358e77a3408995aa1bf9fa6eb51105432fe4e6335
ZLIB_VER=1.3.1
ZLIB_SHA=9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23
mm="${PY_VER%.*}"
mkdir -p "$cache"
fetch() { # URL SHA256 -> $cache/<name>
  local f="$cache/${1##*/}"
  if [[ ! -f $f ]]; then curl -sSfL --retry 4 -o "$f.part" "$1" && mv "$f.part" "$f"; fi
  echo "$2  $f" | sha256sum -c --quiet - || { rm -f "$f"; echo "bad hash: $1" >&2; exit 1; }
}
fetch "https://www.python.org/ftp/python/$PY_VER/Python-$PY_VER.tar.xz" "$PY_SHA"
fetch "https://github.com/madler/zlib/releases/download/v$ZLIB_VER/zlib-$ZLIB_VER.tar.gz" "$ZLIB_SHA"
work="$cache/work"
mkdir -p "$work"
[[ -d $work/Python-$PY_VER ]] || tar -C "$work" -xf "$cache/Python-$PY_VER.tar.xz"
[[ -d $work/zlib-$ZLIB_VER ]] || tar -C "$work" -xf "$cache/zlib-$ZLIB_VER.tar.gz"
src="$work/Python-$PY_VER"

# Two edits to the source, harmless to the other builds of it:
# configure takes any *-wasi* host, not only wasm32/wasm64 ones;
grep -q '| \*-\*-wasi\*)' "$src/configure" ||
  sed -i 's/^\twasm32-\*-\* | wasm64-\*-\*)$/\twasm32-*-* | wasm64-*-* | *-*-wasi*)/' "$src/configure"
grep -q '| \*-\*-wasi\*)' "$src/configure" || { echo "build.sh: configure did not take the edit" >&2; exit 1; }
# and the time module reads a clock id (a pointer in wasi-libc) as a long
# where a long is 64 bits.
grep -q '__DragonFly__) || (defined(__wasi__)' "$src/Modules/timemodule.c" ||
  sed -i 's/^#elif defined(__DragonFly__)$/#elif defined(__DragonFly__) || (defined(__wasi__) \&\& SIZEOF_LONG == 8)/' "$src/Modules/timemodule.c"
grep -q '__DragonFly__) || (defined(__wasi__)' "$src/Modules/timemodule.c" || { echo "build.sh: timemodule.c did not take the edit" >&2; exit 1; }

# 1. The build Python (as ../build.sh).
hostpy="$work/hostpy/bin/python$mm"
if [[ ! -x $hostpy ]]; then
  mkdir -p "$work/build-host"
  (cd "$work/build-host" && "$src/configure" -q --prefix="$work/hostpy" --without-ensurepip &&
     make -s -j"$jobs" && make -s install) > "$work/build-host.log" 2>&1 || { tail -40 "$work/build-host.log"; exit 1; }
fi

# 2. wasi-libc, native, and a compiler that links against it: crt1, libc,
#    compiler-rt's builtins, and empty libm, libpthread, ... (they are all
#    in libc.a, as in wasi-sdk). The Wasm-only link flags CPython's WASI
#    configure adds (stack and memory sizes) mean nothing here: dropped.
"$py/../wasilibc/build.sh" > /dev/null
wl="$py/../wasilibc/out"; [[ $arch == aarch64 ]] || wl="$py/../wasilibc/out-$arch"
sysroot="$wl/sysroot"; lib="$sysroot/lib/$arch-unknown-none-elf"
tc="$work/cap-$arch"
rm -rf "$tc" && mkdir -p "$tc/empty"
for l in m rt pthread crypt util xnet resolv dl atomic; do llvm-ar crs "$tc/empty/lib$l.a"; done
extra=""; [[ $arch == aarch64 ]] && extra="-mno-outline-atomics"
cat > "$tc/cc" <<CC
#!/usr/bin/env bash
args=(); link=1; skip=0
for a in "\$@"; do
  if ((skip)); then skip=0; continue; fi
  case \$a in
    -z) skip=1; continue;;
    -Wl,--stack-first|-Wl,--initial-memory=*|-Wl,--max-memory=*) continue;;
    -c|-E|-S|-M|-MM) link=0;;
  esac
  args+=("\$a")
done
base=(--target=$arch-unknown-none-elf -D__wasi__ -fno-pic -fno-stack-protector $extra -nostdlibinc -isystem "$sysroot/include" -Wno-unused-command-line-argument)
if ((link)); then
  exec clang "\${base[@]}" -nostdlib -static -fuse-ld=lld -Wl,--image-base=0x48000000 -Wl,-z,norelro \\
    -L"$lib" -L"$tc/empty" "$lib/crt1.o" "\${args[@]}" "$lib/libc.a" "$lib/libbuiltins.a"
else
  exec clang "\${base[@]}" "\${args[@]}"
fi
CC
chmod +x "$tc/cc"

# 3. zlib with it.
zsys="$work/sysroot-cap-$arch"; zsrc="$work/zlib-cap-$arch"
if [[ ! -f $zsys/lib/libz.a ]]; then
  rm -rf "$zsrc" && cp -r "$work/zlib-$ZLIB_VER" "$zsrc"
  (cd "$zsrc" && make -s distclean >/dev/null 2>&1; CC="$tc/cc" AR=llvm-ar RANLIB=llvm-ranlib CFLAGS="-O2" \
     ./configure --static --prefix="$zsys" && make -s -j"$jobs" libz.a && make -s install) > "$work/zlib-cap-$arch.log" 2>&1 \
     || { tail -40 "$work/zlib-cap-$arch.log"; exit 1; }
fi

# 4. CPython, with _lab built in beside the other modules.
bld="$work/build-cap-$arch"
rm -rf "$bld" && mkdir -p "$bld/Modules"
cp "$here/_lab.c" "$src/Modules/_lab.c"   # makesetup takes sources from Modules/
printf '*static*\n_lab _lab.c\n' > "$bld/Modules/Setup.local"
(cd "$bld" &&
  PY_WASI_SITE="$src/Tools/wasm/wasi/config.site-wasm32-wasi" CONFIG_SITE="$here/config.site" MODULE_BUILDTYPE=static \
  CC="$tc/cc" CPP="$tc/cc -E" AR=llvm-ar RANLIB=llvm-ranlib \
  PKG_CONFIG_PATH= PKG_CONFIG_LIBDIR="$zsys/lib/pkgconfig" PKG_CONFIG_SYSROOT_DIR= \
  CFLAGS="-O2 -Wno-date-time" ZLIB_CFLAGS="-I$zsys/include" ZLIB_LIBS="-L$zsys/lib -lz" \
  "$src/configure" -q --host="$arch-unknown-wasip1" --build="$(uname -m)-pc-linux-gnu" --with-build-python="$hostpy" \
    --prefix=/usr --disable-test-modules --without-ensurepip --disable-ipv6 &&
  make -s -j"$jobs" python.wasm pybuilddir.txt) > "$work/build-cap-$arch.log" 2>&1 || { grep -a "error" "$work/build-cap-$arch.log" | tail -20; tail -20 "$work/build-cap-$arch.log"; exit 1; }
rm -rf "$out" && mkdir -p "$out/rootfs/usr/lib/lab"
"${LLVM_STRIP:-llvm-strip}" -o "$out/python" "$bld/python.wasm"

# 5. The stdlib zip (as ../build.sh, with this build's sysconfig data) and
#    the HTTP runtime.
"$hostpy" "$py/stdlib_zip.py" "$src/Lib" "$bld" "$out/rootfs/usr/lib/python${mm/./}.zip"
cp "$here"/lib/*.py "$out/rootfs/usr/lib/lab/"
ls -la "$out/python" "$out/rootfs/usr/lib/python${mm/./}.zip"
