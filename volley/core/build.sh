#!/usr/bin/env bash
# Build volley for the isolation core (../../core): one static aarch64 musl
# ELF, non-PIE, linked at the app window (0x4800_0000) like every
# core/guest/linux program, with apptcp (TCP inside the process when the
# core starts it with tcp=own). Pure Rust: no TLS, HTTP/3 or scripting
# (those need a C compiler for aarch64 musl), so HTTP/1.1 and h2c only.
#
# The same binary runs on aarch64 Linux too: apptcp's calls find no core
# there and go straight to the kernel. So one binary is measured on the
# core, in a Linux VM and on the host.
#
#   core/build.sh     -> core/out/volley
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here/.."
toolchain="${VOLLEY_CORE_TOOLCHAIN:-$(sed -n 's/^channel = "\(.*\)"/\1/p' ../core/guest/rust-toolchain.toml)}"
rustup toolchain list | grep -q "^$toolchain" || rustup toolchain install "$toolchain" --profile minimal
rustup target list --toolchain "$toolchain" --installed | grep -q aarch64-unknown-linux-musl \
  || rustup target add --toolchain "$toolchain" aarch64-unknown-linux-musl
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C linker-flavor=ld.lld -C relocation-model=static -C target-feature=+crt-static -C link-self-contained=yes -C link-arg=--image-base=0x48000000"
cargo "+$toolchain" build --release -q --no-default-features --features core \
  --target aarch64-unknown-linux-musl --target-dir target/core --config profile.release.strip=true
mkdir -p "$here/out"
cp target/core/aarch64-unknown-linux-musl/release/volley "$here/out/volley"
echo "ok    $here/out/volley ($(du -h "$here/out/volley" | cut -f1))"
