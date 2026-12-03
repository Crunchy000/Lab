#!/usr/bin/env bash
# Build rbox for WASI 0.3 (wasm32-wasip3): the same source as the wasip1
# build, as a component. Rust's wasm32-wasip3 target is nightly-only, so the
# nightly is pinned here. Two dependencies need a one-line change each for
# p3 (they know p1 and p2 only); they are copied from the cargo registry into
# vendor-p3/ (not committed), patched, and swapped in with --config, so the
# wasip1 build (Cargo.toml, Cargo.lock) is untouched:
#   * uucore 0.13.0: treats `target_env = "p2"` as the component targets;
#     add p3 next to it (3 cfg lines in fs.rs and fsext).
#   * getrandom 0.2.17 (through rand 0.8, num-bigint): calls the p1
#     `random_get` import, which would pull a p1->p2 adapter into the
#     component; on p3 use wasi-libc's getentropy (wasi:random) instead.
# Output: target/wasm32-wasip3/release/rbox.wasm (a component).
set -euo pipefail
cd "$(dirname "$0")"
NIGHTLY=nightly-2026-12-02
rustup toolchain list | grep -q "^$NIGHTLY" || rustup toolchain install "$NIGHTLY" --profile minimal --target wasm32-wasip3
rustup +"$NIGHTLY" target list --installed | grep -q wasm32-wasip3 || rustup target add --toolchain "$NIGHTLY" wasm32-wasip3
cargo +"$NIGHTLY" fetch -q
REG=$(dirname "$(cargo +"$NIGHTLY" metadata --format-version 1 -q | python3 -c 'import json,sys; m=json.load(sys.stdin); print(next(p["manifest_path"] for p in m["packages"] if p["name"]=="uucore"))')")
REG=$(dirname "$REG")
rm -rf vendor-p3 && mkdir vendor-p3
cp -r "$REG/uucore-0.13.0" vendor-p3/uucore
cp -r "$REG/getrandom-0.2.17" vendor-p3/getrandom
# uucore's build script embeds each applet's messages by scanning the crates
# next to it (uu_*-<version>); link them next to the copy.
for d in "$REG"/uu_*-0.13.0; do ln -s "$d" vendor-p3/; done
grep -rl 'target_env = "p2"' vendor-p3/uucore/src | xargs sed -i 's/target_env = "p2"/any(target_env = "p2", target_env = "p3")/g'
cat > vendor-p3/getrandom/src/wasi.rs <<'RS'
//! WASI: p1 has `random_get`; p3 (patched for rbox, see box/p3.sh) uses
//! wasi-libc's getentropy, which wasi-libc implements with wasi:random.
use crate::Error;
use core::mem::MaybeUninit;

#[cfg(not(target_env = "p3"))]
pub fn getrandom_inner(dest: &mut [MaybeUninit<u8>]) -> Result<(), Error> {
    use core::num::{NonZeroU16, NonZeroU32};
    unsafe { wasi::random_get(dest.as_mut_ptr() as *mut u8, dest.len()) }.map_err(|e| {
        match NonZeroU16::new(e.raw()) {
            Some(r) => Error::from(NonZeroU32::from(r)),
            None => Error::ERRNO_NOT_POSITIVE,
        }
    })
}

#[cfg(target_env = "p3")]
pub fn getrandom_inner(dest: &mut [MaybeUninit<u8>]) -> Result<(), Error> {
    extern "C" {
        fn getentropy(buf: *mut u8, len: usize) -> i32;
    }
    for chunk in dest.chunks_mut(256) {
        if unsafe { getentropy(chunk.as_mut_ptr() as *mut u8, chunk.len()) } != 0 {
            return Err(Error::UNEXPECTED);
        }
    }
    Ok(())
}
RS
# The patches rewrite Cargo.lock's sources; keep the wasip1 lock as committed.
cp Cargo.lock vendor-p3/Cargo.lock.orig
trap 'cp vendor-p3/Cargo.lock.orig Cargo.lock' EXIT
cargo +"$NIGHTLY" build --release --target wasm32-wasip3 \
  --config 'patch.crates-io.uucore.path="vendor-p3/uucore"' \
  --config 'patch.crates-io.getrandom.path="vendor-p3/getrandom"'
