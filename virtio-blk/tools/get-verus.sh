#!/usr/bin/env bash
# Download the pinned Verus binary release (verifier + vstd + Z3) into .verus/.
# Usage: tools/get-verus.sh   -> prints the path of the `verus` binary
set -euo pipefail
VERUS_VERSION="${VERUS_VERSION:-0.2026.11.29.f823b28}"
TOOLCHAIN="${VERUS_TOOLCHAIN:-1.100.0}"   # must match the release's rust-toolchain
here="$(cd "$(dirname "$0")/.." && pwd)"
dest="$here/.verus/$VERUS_VERSION"
bin="$dest/verus-x86-linux/verus"
if [[ ! -x "$bin" ]]; then
  mkdir -p "$dest"
  # Use the weekly release, not "rolling/": rolling builds are pruned after a few days.
  url="https://github.com/verus-lang/verus/releases/download/release/$VERUS_VERSION/verus-$VERUS_VERSION-x86-linux.zip"
  echo "downloading $url" >&2
  curl -fsSL --retry 4 -o "$dest/verus.zip" "$url"
  unzip -q -o "$dest/verus.zip" -d "$dest"
  rm "$dest/verus.zip"
fi
if command -v rustup >/dev/null && ! rustup toolchain list | grep -q "^$TOOLCHAIN"; then
  rustup toolchain install "$TOOLCHAIN" --profile minimal >&2
fi
echo "$bin"
