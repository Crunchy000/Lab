#!/usr/bin/env bash
# Build the cooperative-threads check (a WASI 0.3 task using std::thread).
#
# Rust's wasm32-wasip3 links its own wasi-libc, built without threads: there
# std::thread::spawn fails ("Unsupported"). wasi-libc can be built with
# -DENABLE_COOP_THREADS=ON, which implements pthreads with the component
# model's cooperative thread built-ins (thread.new-indirect, thread.suspend,
# thread.yield, ...); that needs clang 23. This script builds that libc from
# a pinned commit into sysroot/ (not committed) and links the program against
# it. Output: ../../web/threads-p3.p3b.
#   CLANG=clang-23 ./build.sh
set -euo pipefail
cd "$(dirname "$0")"
NIGHTLY=nightly-2026-12-02
WASI_LIBC=304dc040def1e3eb80eca15820aad5c3876d667b   # wasi-libc main, 2026-12-01
CLANG=${CLANG:-clang-23}
LLVM_SUFFIX=${CLANG#clang}
if [[ ! -f sysroot/lib/wasm32-wasip3/libc.a ]]; then
  rm -rf wasi-libc
  git init -q wasi-libc
  git -C wasi-libc fetch -q --depth 1 https://github.com/WebAssembly/wasi-libc "$WASI_LIBC"
  git -C wasi-libc checkout -q FETCH_HEAD
  cmake -S wasi-libc -B wasi-libc/build -G Ninja -DCMAKE_C_COMPILER="$CLANG" \
    -DCMAKE_AR="llvm-ar$LLVM_SUFFIX" -DCMAKE_NM="llvm-nm$LLVM_SUFFIX" \
    -DTARGET_TRIPLE=wasm32-wasip3 -DENABLE_COOP_THREADS=ON -DBUILD_SHARED=OFF \
    -DCMAKE_INSTALL_PREFIX="$PWD/sysroot" > /dev/null
  ninja -C wasi-libc/build install > /dev/null
fi
rustup toolchain list | grep -q "^$NIGHTLY" || rustup toolchain install "$NIGHTLY" --profile minimal --target wasm32-wasip3
LIB=$PWD/sysroot/lib/wasm32-wasip3
RUSTFLAGS="-C link-self-contained=no -L $LIB -C link-arg=$LIB/crt1-command.o" \
  cargo +"$NIGHTLY" build --release --target wasm32-wasip3
(cd ../plan && cargo build --release -q)
../plan/target/release/p3plan target/wasm32-wasip3/release/threads.wasm ../../web/threads-p3.p3b
# The same without fuel, for the browser test of killing a worker.
../plan/target/release/p3plan --fuel 0 target/wasm32-wasip3/release/threads.wasm ../../test/browser/threads-nofuel.p3b
