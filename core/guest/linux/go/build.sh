#!/usr/bin/env bash
# Build the Go toolchain for the isolation core: the pinned Go release with
# corevm.patch applied (a GOEXPERIMENT that sizes the heap for a container's
# 64 MiB window: heap addresses below 2^36 and 4 MiB arenas instead of 2^48
# and 64 MiB). Stock Go reserves over 1 GiB of address space at startup
# (page-summary and scavenger index arrays sized for 48-bit addresses, plus a
# 64 MiB arena) and dies with "failed to reserve page summary memory".
#
# Prints the path of the patched `go` binary. Build a program for the core with
#   GOEXPERIMENT=corevm CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
#     "$(linux/go/build.sh)" build -ldflags='-s -w -T 0x48001000' ...
# (-T puts the text at the bottom of the app window, as rust-lld's
# --image-base=0x48000000 does for the Rust programs.)
set -euo pipefail
GO_VERSION="${GO_VERSION:-1.24.7}"
GO_SHA256="${GO_SHA256:-da18191ddb7db8a9339816f3e2b54bdded8047cdc2a5d67059478f8d1595c43f}"
here="$(cd "$(dirname "$0")" && pwd)"
dest="$here/.goroot/$GO_VERSION"
patch_sum="$(sha256sum "$here/corevm.patch" | cut -c1-16)"
if [[ ! -x "$dest/go/bin/go" || "$(cat "$dest/patched" 2>/dev/null)" != "$patch_sum" ]]; then
  rm -rf "$dest" && mkdir -p "$dest"
  url="https://go.dev/dl/go$GO_VERSION.linux-amd64.tar.gz"
  echo "downloading $url" >&2
  curl -fsSL --retry 4 -o "$dest/go.tgz" "$url"
  echo "$GO_SHA256  $dest/go.tgz" | sha256sum -c --quiet
  mkdir -p "$dest/bootstrap"
  tar -C "$dest/bootstrap" -xzf "$dest/go.tgz"
  tar -C "$dest" -xzf "$dest/go.tgz"
  rm "$dest/go.tgz"
  (cd "$dest/go/src" && patch -s -p0 < "$here/corevm.patch")
  (cd "$dest/go/src" && GOROOT_BOOTSTRAP="$dest/bootstrap/go" ./make.bash >&2)
  rm -rf "$dest/bootstrap"
  echo "$patch_sum" > "$dest/patched"
fi
echo "$dest/go/bin/go"
