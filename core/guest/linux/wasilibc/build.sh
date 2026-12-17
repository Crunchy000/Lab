#!/usr/bin/env bash
# Build wasi-libc as a native C library for the capability ABI (abi=cap,
# ../../../CAPABI.md): the same C sources as the WebAssembly build (musl
# for the upper half, cloudlibc and wasi-libc's own for the lower half,
# dlmalloc), compiled by clang for aarch64 (or, CORE_ARCH=x86_64, x86-64),
# with every WASI import turned into a `svc #2` system call (gen.py,
# patch.py). A program links it like any libc, and can make no system call
# but the ones of WASI preview 1 the core implements.
#
#   build.sh  -> out/sysroot/include, out/sysroot/lib/{libc.a,crt1.o}
#                out/hello   test/hello.c, the test guest/wasilibc.sh runs
#                out/tmpfiles test/tmpfiles.c, the test guest/tmpfiles.sh runs
#
# Needs clang, lld, llvm-ar (any recent LLVM; CI's runner has 18).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cache="${WASILIBC_CACHE:-$here/cache}"
arch="${CORE_ARCH:-aarch64}"
out="$here/out"; [[ $arch == aarch64 ]] || out="$here/out-$arch"
# The source as Ubuntu 24.04 packages it (wasi-libc at upstream commit
# 4362b18, January 2023): a pinned, checked tarball.
WL_VER=0.0~git20230113.4362b18
WL_SHA=58821da562132abb1cf11bf38957a82c95bea3ae2509f5fb9c1084cbc2701c35
WL_URL="http://archive.ubuntu.com/ubuntu/pool/universe/w/wasi-libc/wasi-libc_$WL_VER.orig.tar.xz"
mkdir -p "$cache"
tarball="$cache/${WL_URL##*/}"
[[ -f $tarball ]] || { curl -sSfL --retry 4 -o "$tarball.part" "$WL_URL" && mv "$tarball.part" "$tarball"; }
echo "$WL_SHA  $tarball" | sha256sum -c --quiet - || { rm -f "$tarball"; echo "bad hash: $WL_URL" >&2; exit 1; }

src="$cache/src-$arch"
rm -rf "$src" && mkdir -p "$src"
tar -C "$src" --strip-components=1 -xf "$tarball"
python3 -I "$here/patch.py" "$src" "$here/../capabi/src/nr.rs" "$here/native"

triple="$arch-unknown-none-elf"
# -fno-math-errno: wasi-libc's math-builtins.c is sqrt() { return
# __builtin_sqrt(x); } and the like, one instruction each in Wasm; with
# errno semantics (as -ffreestanding implies) clang compiles each to a call
# of itself, a loop.
flags="-O2 -DNDEBUG -D__wasi__ -ffreestanding -fno-math-errno -fno-pic -fno-stack-protector -fno-builtin-malloc"
flags+=" -Wno-unused-command-line-argument -Wno-unknown-attributes -Wno-ignored-attributes"
# The heap: dlmalloc over sbrk (native/sbrk.c), whose memory need not be
# contiguous.
flags+=" -DMORECORE_CONTIGUOUS=0"
[[ $arch == aarch64 ]] && flags+=" -mno-outline-atomics" || true
rm -rf "$out" && mkdir -p "$out" "$src/build/$triple"
make -s -C "$src" -j"$(nproc)" CC=clang AR=llvm-ar NM=llvm-nm \
  TARGET_TRIPLE="$triple" EXTRA_CFLAGS="$flags" BULK_MEMORY_SOURCES= \
  SYSROOT="$out/sysroot" startup_files libc

# The test program, linked at the app window like every guest/linux program.
cc=(clang --target="$triple" -D__wasi__ -O2 -fno-pic -ffreestanding -fno-stack-protector -isystem "$out/sysroot/include"
    -nostdlib -static -fuse-ld=lld -Wl,--image-base=0x48000000 -Wl,-z,norelro)
lib="$out/sysroot/lib/$triple"
# The compiler's helpers (128-bit integers, the 128-bit long double):
# compiler-rt's builtins as Rust ships them for the same bare target.
rtarget="$arch-unknown-none"
rlib=("$(rustc --print sysroot)/lib/rustlib/$rtarget/lib/"libcompiler_builtins-*.rlib)
[[ -f ${rlib[0]} ]] || { echo "build.sh: rustup target add $rtarget" >&2; exit 1; }
rm -rf "$cache/builtins-$arch" && mkdir -p "$cache/builtins-$arch"
(cd "$cache/builtins-$arch" && llvm-ar x "${rlib[0]}" && rm -f lib.rmeta*)
llvm-ar crs "$lib/libbuiltins.a" "$cache/builtins-$arch"/*.o
for t in hello tmpfiles; do
  "${cc[@]}" -o "$out/$t" "$here/test/$t.c" "$lib/crt1.o" "$lib/libc.a" "$lib/libbuiltins.a"
  echo "built $out/$t"
done
