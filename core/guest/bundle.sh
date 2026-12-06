#!/usr/bin/env bash
# Signed task bundles: the core runs a package only if the release key it
# pins signed it (src/bundle.rs, verified; the signature is HSS/LMS,
# RFC 8554, hash-only, checked by src/lms.rs, also verified). A fresh key is made for the
# run and its public half built into the core (CORE_RELEASE_KEY). Then, each in its own boot:
#   * a std program (linux/hello) in a signed bundle runs, with the heap,
#     memory (192 MiB) and ports its signed manifest grants
#   * two processes, each from its own signed bundle, both run
#   * the same bundle with one payload byte changed is refused at boot
#   * the same bundle with one manifest byte changed is refused at boot
#   * a bundle signed by another key is refused at boot
#   * a correctly signed bundle that asks for more heap than the core grants
#     is refused at boot
#   * the program itself, staged without a bundle around it, is refused at
#     boot: a core with a release key starts nothing unsigned. So is the
#     machine when the unsigned program is a second process beside a good
#     bundle
set -euo pipefail
cd "$(dirname "$0")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
(cd ../tools/bundle && cargo build --release -q)
tool=../tools/bundle/target/release/bundle
$tool keygen "$tmp/release.key"
pub="$tmp/release.key.pub"
$tool keygen "$tmp/other.key" >/dev/null
# A core with this run's key pinned, in its own target directory.
CORE_RELEASE_KEY="$(cd "$tmp" && pwd)/release.key.pub" CARGO_TARGET_DIR=target/bundle cargo build --release --features isolation --bin core -q
kernel=target/bundle/aarch64-unknown-none/release/core
(cd linux/hello && cargo build --release -q)
elf=linux/hello/target/aarch64-unknown-linux-musl/release/hello
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .

cp "$tmp/release.key" "$tmp/fresh.key"
$tool sign "$tmp/release.key" "$elf" "$tmp/good.pkg" --version 7 --heap-kib 16384 --mem-mib 192 --ports 8080,8443
# HSS keys are stateful: signing must spend a one-time key and save that first.
cmp -s "$tmp/release.key" "$tmp/fresh.key" && { echo "FAIL  signing did not advance the key file"; exit 1; }
$tool sign "$tmp/release.key" "$elf" "$tmp/second.pkg" --version 3 --heap-kib 16384 --ports 9090 > /dev/null
$tool sign "$tmp/other.key" "$elf" "$tmp/otherkey.pkg" --version 7 --heap-kib 16384 --ports 8080
$tool sign "$tmp/release.key" "$elf" "$tmp/greedy.pkg" --version 7 --heap-kib 1048576 --ports 8080
python3 - "$tmp" <<'PY'
import sys
d = sys.argv[1]
good = bytearray(open(f"{d}/good.pkg", "rb").read())
p = good[:]; p[32 + 2 * 2 + 4096] ^= 0x01          # one bit of the ELF
open(f"{d}/payload.pkg", "wb").write(p)
m = good[:]; m[32] ^= 0x01                          # port 8080 -> 8081
open(f"{d}/manifest.pkg", "wb").write(m)
PY
$tool check "$pub" "$tmp/good.pkg"

boot() { # process 0's image, then process 1's if there is to be one
  timeout 20 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt -cpu cortex-a57 -m 384M -display none \
    -nodefaults -no-reboot -serial stdio -semihosting-config enable=on,target=native \
    -kernel "$kernel" -global virtio-mmio.force-legacy=false \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-device,rng=rng0 \
    -device "loader,file=$1,addr=0x47000000,force-raw=on" \
    ${2:+-device "loader,file=$2,addr=0x47400000,force-raw=on"} \
    -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" > "$tmp/out.log" 2>&1 || true
}

boot "$tmp/good.pkg"
grep -aq "ok    bundle: process 0: HSS/LMS signature valid for the release key; version 7, heap 16384 KiB, memory 3 units, ports \[8080, 8443\]" "$tmp/out.log" \
  || { cat "$tmp/out.log"; echo "FAIL  the signed bundle was not admitted"; exit 1; }
grep -aq "memory: process 0 has 192 MiB (3 units, signed manifest)" "$tmp/out.log" \
  || { cat "$tmp/out.log"; echo "FAIL  the signed manifest's memory was not granted"; exit 1; }
grep -aq "heap: process 0 is limited to 16384 KiB of the core's heap (signed manifest)" "$tmp/out.log" \
  || { cat "$tmp/out.log"; echo "FAIL  the manifest's heap was not applied"; exit 1; }
# Only that it ran: whether linux/hello's own checks all pass is guest/linux.sh's job.
grep -aq "hello from std: 1000 entries" "$tmp/out.log" && grep -aq "all pointer checks held" "$tmp/out.log" \
  || { cat "$tmp/out.log"; echo "FAIL  the signed program did not run"; exit 1; }
echo "ok    a signed bundle was admitted and its program ran at EL0 under its signed manifest"

# Two processes, each from its own signed bundle: both are checked, both run.
boot "$tmp/good.pkg" "$tmp/second.pkg"
grep -aq "ok    bundle: process 0: HSS/LMS signature valid for the release key; version 7," "$tmp/out.log" \
  && grep -aq "ok    bundle: process 1: HSS/LMS signature valid for the release key; version 3, heap 16384 KiB, memory 0 units, ports \[9090\]" "$tmp/out.log" \
  || { cat "$tmp/out.log"; echo "FAIL  two signed bundles were not both admitted"; exit 1; }
grep -aq "core: app\[0\] exited normally after 0 restarts" "$tmp/out.log" && grep -aq "core: app\[1\] exited normally after 0 restarts" "$tmp/out.log" \
  || { cat "$tmp/out.log"; echo "FAIL  two signed programs did not both run to their end"; exit 1; }
echo "ok    two processes, each from its own signed bundle, were admitted and ran"

refused() { # the core's reason, what, process 0's image, process 1's if any
  boot "$3" "${4:-}"
  if grep -aq "hello from std" "$tmp/out.log"; then cat "$tmp/out.log"; echo "FAIL  $2: a program ran"; exit 1; fi
  grep -aq "FAIL  core: process $1" "$tmp/out.log" \
    || { cat "$tmp/out.log"; echo "FAIL  $2: not refused with: process $1"; exit 1; }
  echo "ok    refused at boot (process $1): $2"
}
refused "0: bundle refused: BadSignature" "one bit of the program changed" "$tmp/payload.pkg"
refused "0: bundle refused: BadSignature" "one bit of the manifest changed (a port)" "$tmp/manifest.pkg"
refused "0: bundle refused: BadSignature" "signed by another key" "$tmp/otherkey.pkg"
refused "0: bundle refused: OverLimits" "signed, but asks for 1 GiB of heap" "$tmp/greedy.pkg"
# The same program with no bundle around it: no signature to check is not a
# signature that passed. (A core built without a release key runs it; this
# one must not.)
refused "0: refused: not a signed bundle" "the program itself, unsigned" "$elf"
refused "1: refused: not a signed bundle" "a good bundle, and the unsigned program as a second process" "$tmp/good.pkg" "$elf"
echo "ok    the core ran only what the release key signed"
