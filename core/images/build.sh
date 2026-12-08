#!/usr/bin/env bash
# Build the nightly images (images/README.md, .github/workflows/images-nightly.yml):
#
#   OUT/core-pi5.tar.gz         a bare Raspberry Pi 5: kernel8.img, stage.img
#                               and tryboot.txt for each test, and the scripts
#                               that install, read and check a run (pi5/)
#   OUT/core-kvm-arm64.tar.gz   the core for KVM or QEMU on an arm64 host:
#                               the core for a direct kernel boot, the same
#                               stage images, run.sh; and the EFI loader for
#                               a UEFI boot, once core/uefi is on main
#   OUT/SHA256SUMS              the checksums of both
#
#   images/build.sh [OUT]       OUT: default images/out
#
# Each bundle also has its own SHA256SUMS (of every file in it), COMMIT (what
# it was built from) and README.md (this directory's).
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

# The bare Pi 5: pi5/build.sh for each test, and the scripts that use them.
pi="$work/core-pi5"
mkdir -p "$pi/pi5" "$pi/out"
for t in "${tests[@]}"; do
  "$core/pi5/build.sh" "$t" "$pi/out/$t"
  echo "$commit" > "$pi/out/$t/commit"   # pi5/install.sh notes it for the report
done
for f in README.md install.sh report.sh check.sh ramlog.py lab-ramlog.dts setup-reporter.sh lab-pi5-report.service tryboot.txt; do
  cp "$core/pi5/$f" "$pi/pi5/"
done
info "$pi" "a bare Raspberry Pi 5 (2 GB or more): pi5/install.sh out/TEST"

# KVM/QEMU: the core (feature isolation) as QEMU's -kernel, the same stage
# images, and the KVM wrapper and checks the guest tests use.
kvm="$work/core-kvm-arm64"
mkdir -p "$kvm/stage"
(cd "$core/guest" && cargo build --release --features isolation --bin core -q)
elf="$core/guest/target/aarch64-unknown-none/release/core"
cp "$elf" "$kvm/core"
for t in "${tests[@]}"; do cp "$pi/out/$t/stage.img" "$kvm/stage/$t.img"; done
# In a VM the resources test has an NVMe disk (run.sh): its first process
# gets a volume there and times it.
RES_VOL=16384 "$core/pi5/build.sh" resources "$work/res-vm" >/dev/null
cp "$work/res-vm/stage.img" "$kvm/stage/resources.img"
cp "$here/run.sh" "$core/pi5/check.sh" "$kvm/"
cp "$core/guest/kvm/qemu" "$kvm/qemu"
uefi="no UEFI loader (core/uefi is not on this commit): direct kernel boot only"
if [[ -f $core/uefi/Cargo.toml ]]; then
  (cd "$core/uefi" && CORE_ELF="$elf" cargo build --release --target aarch64-unknown-uefi -q)
  mkdir -p "$kvm/uefi"
  cp "$core/uefi/target/aarch64-unknown-uefi/release/core-uefi.efi" "$kvm/uefi/core-uefi.efi"
  uefi="direct kernel boot, and UEFI (uefi/core-uefi.efi)"
fi
info "$kvm" "KVM or QEMU on arm64: ./run.sh; $uefi"

for b in "$pi" "$kvm"; do
  (cd "$b" && find . -type f ! -name SHA256SUMS -printf '%P\n' | LC_ALL=C sort | xargs sha256sum > SHA256SUMS)
  tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$epoch" -C "$work" -czf "$out/$(basename "$b").tar.gz" "$(basename "$b")"
done
(cd "$out" && sha256sum core-pi5.tar.gz core-kvm-arm64.tar.gz > SHA256SUMS)
echo "images: $out"
cat "$out/SHA256SUMS"
