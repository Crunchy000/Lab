#!/usr/bin/env bash
# Build the nightly images (images/README.md, .github/workflows/images-nightly.yml):
#
#   OUT/core-kvm-arm64.tar.gz   the core for KVM or QEMU on an arm64 host:
#                               the core for a direct kernel boot, a stage
#                               image for each test, run.sh and check.sh;
#                               and the EFI loader for a UEFI boot
#   OUT/core-kvm-x86_64.tar.gz  the same for an x86-64 host (QEMU -M q35,
#                               direct kernel boot; no UEFI loader yet)
#   OUT/SHA256SUMS              their checksums
#
#   images/build.sh [OUT]       OUT: default images/out
#
# Each bundle also has its own SHA256SUMS (of every file in it), COMMIT (what
# it was built from), ARCH (which core it holds: run.sh reads it) and
# README.md (this directory's).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
core="$(dirname "$here")"
out="${1:-$here/out}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
commit="${COMMIT:-$(git -C "$core" rev-parse HEAD)}"
when="$(git -C "$core" show -s --format=%cI "$commit" 2>/dev/null || date -u +%FT%TZ)"
epoch="$(git -C "$core" show -s --format=%ct "$commit" 2>/dev/null || date +%s)"
tests=(threads hello shootdown resources)
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
info() { # bundle dir, what
  printf '%s\nCrunchy000/Lab, committed %s: %s\n' "$commit" "$when" "$2" > "$1/COMMIT"
  cp "$here/README.md" "$1/README.md"
}

# KVM/QEMU: the core (feature isolation) as QEMU's -kernel, a stage image
# for each test (images/stage.sh), and the KVM wrapper and checks the guest
# tests use.
kvm="$work/core-kvm-arm64"
mkdir -p "$kvm/stage"
(cd "$core/guest" && cargo build --release --features isolation,linux --bin core -q)
elf="$core/guest/target/aarch64-unknown-none/release/core"
cp "$elf" "$kvm/core"
for t in "${tests[@]}"; do
  # The resources test has an NVMe disk in the VM (run.sh): its first
  # process gets a volume there and times it.
  vol=""; [[ $t == resources ]] && vol=16384
  RES_VOL=$vol "$here/stage.sh" "$t" "$work/stage/$t" >/dev/null
  cp "$work/stage/$t/stage.img" "$kvm/stage/$t.img"
done
cp "$here/run.sh" "$here/check.sh" "$kvm/"
cp "$core/guest/kvm/qemu" "$kvm/qemu"
(cd "$core/uefi" && CORE_ELF="$elf" cargo build --release --target aarch64-unknown-uefi -q)
mkdir -p "$kvm/uefi"
cp "$core/uefi/target/aarch64-unknown-uefi/release/core-uefi.efi" "$kvm/uefi/core-uefi.efi"
info "$kvm" "KVM or QEMU on arm64: ./run.sh; direct kernel boot, and UEFI (uefi/core-uefi.efi)"

echo aarch64 > "$kvm/ARCH"

# The same for x86-64: the core built for that processor (QEMU loads it
# through its PVH note), the same four tests built for it, and the wrapper
# the x86-64 guest tests use. No EFI loader yet.
x86="$work/core-kvm-x86_64"
mkdir -p "$x86/stage"
(cd "$core/guest" && cargo build --release --features isolation,linux --bin core -q --target x86_64-unknown-none)
cp "$core/guest/target/x86_64-unknown-none/release/core" "$x86/core"
for t in "${tests[@]}"; do
  vol=""; [[ $t == resources ]] && vol=16384
  ARCH=x86_64 RES_VOL=$vol "$here/stage.sh" "$t" "$work/stage-x86_64/$t" >/dev/null
  cp "$work/stage-x86_64/$t/stage.img" "$x86/stage/$t.img"
done
cp "$here/run.sh" "$here/check.sh" "$x86/"
cp "$core/guest/qemu-x86_64.sh" "$x86/qemu"
echo x86_64 > "$x86/ARCH"
info "$x86" "KVM or QEMU on x86-64: ./run.sh; direct kernel boot"

for b in core-kvm-arm64 core-kvm-x86_64; do
  (cd "$work/$b" && find . -type f ! -name SHA256SUMS -printf '%P\n' | LC_ALL=C sort | xargs sha256sum > SHA256SUMS)
  tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$epoch" -C "$work" -czf "$out/$b.tar.gz" "$b"
done
(cd "$out" && sha256sum core-kvm-arm64.tar.gz core-kvm-x86_64.tar.gz > SHA256SUMS)
echo "images: $out"
cat "$out/SHA256SUMS"
