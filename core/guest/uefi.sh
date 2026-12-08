#!/usr/bin/env bash
# The core booted through UEFI firmware (QEMU's edk2, through qemu-uefi.sh)
# with a GICv3, as on AWS Graviton: the EFI loader (../uefi) copies the
# firmware's ACPI tables into the core's memory, loads the core and starts
# it with the MMU off, and the core finds the machine (its GIC and ITS, the
# PCI host, the network card's MSI-X vectors) in those tables, with no
# device tree:
#   * web.sh on four cores, the loader started at EL1
#   * the same at EL2, on a CPU with VHE (qemu-el2.sh), as on bare metal
#   * uefi-memory.sh: the core's memory from the UEFI memory map, at
#     several RAM sizes
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation --bin core -q
(cd ../uefi && CORE_ELF="$PWD/../guest/target/aarch64-unknown-none/release/core" cargo build --release --target aarch64-unknown-uefi -q)
export UEFI_LOADER="$PWD/../uefi/target/aarch64-unknown-uefi/release/core-uefi.efi"
export QEMU_AARCH64="$PWD/qemu-uefi.sh"
out="$(mktemp)"
trap 'rm -f "$out"' EXIT
check() {
  grep -aq "$1" "$out" || { echo "FAIL  $2"; exit 1; }
  echo "ok    $2"
}

run() {
  local how="$1"
  check "core-uefi: ACPI tables copied to 0x4000_0000" "$how: the loader copied the firmware's ACPI tables"
  check "core-uefi: boot services left; jumping to the core" "$how: the loader said on the SPCR's UART that it left boot services"
  check "ok    console: PL011 at 0x9000000" "$how: the core's console is the UART the SPCR names"
  check "ok    memory map: usable from 0x40000000 to" "$how: the core's memory came from the UEFI memory map"
  check "firmware: ACPI tables (booted through UEFI)" "$how: the core found the machine in the ACPI tables"
  check "interrupts: GICv3 (system registers, redistributors, affinity routing, ITS for MSIs)" "$how: the GICv3 and its ITS, from the MADT"
  check "device up: virtio-pci (MSI-X)" "$how: the network card on the PCI host from the MCFG and the DSDT"
  grep -aE "woken by its MSI-X vector \(GIC (8[0-9]{3}|9[0-9]{3})\)" "$out" >/dev/null \
    || { echo "FAIL  $how: the network card's MSI-X vector is not an LPI through the ITS"; exit 1; }
  echo "ok    $how: the network card's MSI-X vector is an LPI, its device id from the IORT"
  check "smp: 4 core(s)" "$how: four cores started (PSCI CPU_ON)"
  check "core: app exited normally" "$how: the server at EL0 ran to the end"
}

QEMU_SMP=4 ./web.sh 2>&1 | tee "$out"
check "level: EL1" "web: the loader started the core at EL1"
run web

QEMU_UEFI_REAL="$PWD/qemu-el2.sh" QEMU_SMP=4 ./web.sh 2>&1 | tee "$out"
check "level: EL2 with VHE" "web at EL2: the firmware and the loader ran at EL2, and the core stays there"
run "web at EL2"
echo "ok    the core boots through UEFI, finds the machine in its ACPI tables and runs as from a device tree"
./uefi-memory.sh
