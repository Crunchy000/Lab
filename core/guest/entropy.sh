#!/usr/bin/env bash
# random_get and the entropy device (the capability task `probe`, its
# `entropy` modes).
#
# The bytes come from the host through the verified virtio-rng driver
# (src/rng.rs). What the unverified glue around it (guest/entropy.rs) must
# never do is give a caller bytes from somewhere else because the device is
# slow. It did (proof review, December 2026): a device that once took over a
# second to answer was given up on for good, with the core's lock held for
# that second, and from then on every process got the bytes of a seeded
# generator, under a notice that said the machine had no device.
#
# Four boots, one process each:
#
#   slow   the device gives 64 bytes every 2 s (QEMU's max-bytes=, period=).
#          A call for 128 bytes waits for them (two more turns of the
#          device). Nothing is ever called "NOT cryptographically secure":
#          nothing was.
#   many   an ordinary device, 1000 calls of 256 bytes: no eight bytes come
#          out twice (each byte goes to one caller).
#   none   no device at all: the seeded generator, as documented, and the
#          core says so at boot and when the process first asks.
#   cpu    no device, on a CPU with its own generator (RNDR): it is used.
#
# (A Linux process's start took 16 bytes from the device for AT_RANDOM, and
# a fifth boot checked a silent device there; a capability task has none.)
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
(cd linux/probe && cargo build --release -q)
probe=linux/probe/target/aarch64-unknown-none/release/probe
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
log="$tmp/serial.log"

# boot SECONDS "<command line>" [the entropy device's properties | none | cpu]
# (cpu: no device, on a CPU that has RNDR, as Graviton3 does)
boot() {
  printf '%s\0' "$2" > "$tmp/cmd0"
  local rng=(-object rng-random,id=rng0,filename=/dev/urandom -device "virtio-rng-pci,rng=rng0${3:+,$3}") cpu=cortex-a57
  if [ "${3:-}" = none ]; then rng=(); fi
  if [ "${3:-}" = cpu ]; then rng=(); cpu=max; fi
  timeout "$1" "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu "$cpu" -m 512M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
    -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -device "loader,file=$probe,addr=0x47000000,force-raw=on" \
    -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
    -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
    "${rng[@]}" || true
}
need() { # a line the log must hold, what it shows
  grep -aqF "$1" "$log" || { cat "$log"; echo "FAIL  $2 (no line: $1)"; exit 1; }
}
never() {
  if grep -aqF "$1" "$log"; then grep -aF "$1" "$log"; echo "FAIL  $2"; exit 1; fi
}

boot 60 "abi=cap probe entropy slow" "max-bytes=64,period=2000"
never "entropy-probe: FAILED" "slow: the probe failed"
need "entropy-probe: random_get waited for the device" "slow: a call did not wait for the device"
need "core: app exited normally after 0 restarts" "slow: the process did not run to its end"
never "NOT cryptographically secure" "slow: bytes that are not the device's were given out"
echo "ok    slow device: random_get waits for it and never gives other bytes"

boot 60 "abi=cap probe entropy many"
never "entropy-probe: FAILED" "many: the probe failed"
need "entropy-probe: 256000 bytes and no eight of them came out twice" "many: bytes were given twice, or the calls did not finish"
never "NOT cryptographically secure" "many: bytes that are not the device's were given out"
echo "ok    ordinary device: 1000 calls of 256 bytes, no eight bytes given twice"

boot 60 "abi=cap probe entropy none" none
never "entropy-probe: FAILED" "none: the probe failed"
if grep -aqF "getrandom comes from the CPU's own generator (RDRAND)" "$log"; then
  # (As the x86-64 core, guest/x86.sh: QEMU's x86 CPU has RDRAND.)
  need "entropy-probe: with no device random_get gave 64 bytes twice, not the same" "none: random_get did not answer"
  echo "skip  no device: this x86-64 CPU has RDRAND, so the seeded generator is checked on aarch64 only"
else
  need "core: no virtio-rng device and no CPU generator; getrandom is NOT cryptographically secure" "none: the core did not say at boot that it has no entropy device"
  need "getrandom without virtio-rng is NOT cryptographically secure" "none: the core did not say so when the process asked"
  need "entropy-probe: with no device random_get gave 64 bytes twice, not the same" "none: random_get did not answer"
  echo "ok    no device: the seeded generator, and the core says it is not secure"
fi

boot 60 "abi=cap probe entropy none" cpu
never "entropy-probe: FAILED" "cpu: the probe failed"
need "ok    entropy: no virtio-rng; getrandom comes from the CPU's own generator (" "cpu: the core did not take the CPU's generator"
never "NOT cryptographically secure" "cpu: bytes that are not the generator's were given out"
need "entropy-probe: with no device random_get gave 64 bytes twice, not the same" "cpu: random_get did not answer"
echo "ok    no device, a CPU with a generator (RNDR; RDRAND as the x86-64 core): random_get comes from it"
echo "ok    random_get gives the entropy device's bytes or says that it does not"
