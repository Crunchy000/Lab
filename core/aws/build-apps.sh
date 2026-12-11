#!/usr/bin/env bash
# The lab's apps for a Linux host of this machine's architecture, as the
# AWS nodes install them (node/install.sh): sqlrep and objstore, built for
# Linux (glibc, not the core's musl), in one tarball with its checksum.
#
#   aws/build-apps.sh OUT      OUT/lab-apps-linux-<arch>.tar.gz and OUT/SHA256SUMS-apps-<arch>
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
core="$(dirname "$here")"
out="${1:?OUT}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
arch="$(uname -m)"
host="$(cd "$core/guest" && rustc -vV | sed -n 's/host: //p')"
(cd "$core/guest/linux/sqlrep" && cargo build --release -q --target "$host")
(cd "$core/guest/linux/objstore" && cargo build --release -q --target "$host")
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/bin"
cp "$core/guest/linux/sqlrep/target/$host/release/sqlrep" "$core/guest/linux/objstore/target/$host/release/objstore" "$stage/bin/"
strip "$stage/bin/"* 2>/dev/null || true
git -C "$core" rev-parse HEAD > "$stage/APPS_COMMIT" 2>/dev/null || echo unknown > "$stage/APPS_COMMIT"
tar --owner=0 --group=0 -C "$stage" -czf "$out/lab-apps-linux-$arch.tar.gz" bin APPS_COMMIT
(cd "$out" && sha256sum "lab-apps-linux-$arch.tar.gz" > "SHA256SUMS-apps-$arch")
echo "$out/lab-apps-linux-$arch.tar.gz"
