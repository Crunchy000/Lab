# Sourced by the C program builds in guest/linux (python/, quickjs/, wamr/):
# Zig's C compiler as an aarch64-linux-musl cross toolchain, so any x86_64
# Linux host builds static programs for the core.
#
# Defines: fetch URL SHA256 (into $cache, checked), and $tc/cc, $tc/c++,
# $tc/ar, $tc/ranlib (Zig's driver as a plain toolchain), with $zig.
# Needs $cache set by the caller.
ZIG_VER=0.17.1
ZIG_SHA=3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a
[[ $(uname -m) == x86_64 ]] || { echo "zig.sh: build on an x86_64 Linux host" >&2; exit 1; }

mkdir -p "$cache"
fetch() { # URL SHA256 -> $cache/<name>
  local f="$cache/${1##*/}"
  if [[ ! -f $f ]]; then curl -sSfL --retry 4 -o "$f.part" "$1" && mv "$f.part" "$f"; fi
  echo "$2  $f" | sha256sum -c --quiet - || { rm -f "$f"; echo "bad hash: $1" >&2; exit 1; }
}
fetch "https://ziglang.org/download/$ZIG_VER/zig-x86_64-linux-$ZIG_VER.tar.xz" "$ZIG_SHA"
zig="$cache/zig-$ZIG_VER/zig"
[[ -x $zig ]] || { mkdir -p "$cache/zig-$ZIG_VER" && tar -C "$cache/zig-$ZIG_VER" --strip-components=1 -xf "$cache/zig-x86_64-linux-$ZIG_VER.tar.xz"; }
export ZIG_GLOBAL_CACHE_DIR="$cache/zig-cache" ZIG_LOCAL_CACHE_DIR="$cache/zig-cache"
tc="$cache/tc"
mkdir -p "$tc"
for t in cc:"cc -target aarch64-linux-musl" c++:"c++ -target aarch64-linux-musl" ar:ar ranlib:ranlib; do
  printf '#!/bin/sh\nexec "%s" %s "$@"\n' "$zig" "${t#*:}" > "$tc/${t%%:*}"
  chmod +x "$tc/${t%%:*}"
done
