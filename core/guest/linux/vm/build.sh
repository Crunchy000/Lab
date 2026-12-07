#!/usr/bin/env bash
# Build the guest kernel vm.sh runs: Linux (LTS, pinned by SHA-256), our
# own small config (guest.config) with busybox (Debian's static build,
# pinned) and `init` built in. Prints the Image's path. Cached in
# $VM_WORK (default linux/vm/work) by the inputs' hash.
set -euo pipefail
cd "$(dirname "$0")"
work="${VM_WORK:-$PWD/work}"
mkdir -p "$work"
ver=6.18.67
ksha=5101aecb9198c8153f6915b5f5186333b8e5f01b7f19ae465f39c14dc3a0a54c
bbsha1=87bf504541e6583e6fef6ec0bc67537f53c327f2
bbsha=732c9135564fc71337e0e05fb4da4d11e6c28c1834bce3e405e575afef2a52f5
key="$(cat build.sh guest.config init | sha256sum | cut -c1-16)"
out="$work/Image-$key"
if [[ -f "$out" ]]; then echo "$out"; exit 0; fi
get() { # file sha256 url...
  local f="$1" sum="$2"; shift 2
  if [[ -f "$work/$f" ]] && echo "$sum  $work/$f" | sha256sum -c --quiet 2>/dev/null; then return; fi
  for u in "$@"; do curl -fsSL --retry 3 -o "$work/$f" "$u" && break; done
  echo "$sum  $work/$f" | sha256sum -c --quiet >&2
}
get "linux-$ver.tar.xz" "$ksha" "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-$ver.tar.xz"
get busybox.deb "$bbsha" "https://deb.debian.org/debian/pool/main/b/busybox/busybox-static_1.35.0-4+deb12u1+b1_arm64.deb" "https://snapshot.debian.org/file/$bbsha1"
src="$work/linux-$ver"
[[ -d "$src" ]] || tar -C "$work" -xf "$work/linux-$ver.tar.xz"
root="$work/root"
rm -rf "$root" "$work/bb" && mkdir -p "$root"/{bin,proc,sys,dev} "$work/bb"
dpkg-deb -x "$work/busybox.deb" "$work/bb"
cp "$work/bb/bin/busybox" "$root/bin/" && cp init "$root/init"
sed "s|@ROOT@|$root|" guest.config > "$work/guest.config"
make -s -C "$src" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- allnoconfig KCONFIG_ALLCONFIG="$work/guest.config" >&2
make -s -C "$src" -j"$(nproc)" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- Image >&2
cp "$src/arch/arm64/boot/Image" "$out"
echo "$out"
