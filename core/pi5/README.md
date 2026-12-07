# The core on a bare Raspberry Pi 5

The isolation core boots on a Raspberry Pi 5 with no Linux under it: the
Pi's firmware loads it, and from then on the core's own MMU tables, cache
maintenance, GIC driver, timer code and SMP start-up run on the Cortex-A76
cores and the GIC-400 directly. This is how its hardware code gets tested
on real silicon rather than on QEMU or under KVM.

**Status:** built and checked in CI (below). Not yet booted on a Pi: the
first run on the board is the real test.

The board keeps Raspberry Pi OS. The core is a file on the boot partition
that the firmware starts once, on request, with its *tryboot* mechanism. When
the core's test is over it resets the board, and the next boot is Linux
again. A hung core is reset by the BCM2712 watchdog within 15 seconds.

## What changes for the Pi 5 (feature `pi5`)

| | QEMU `-M virt` | Raspberry Pi 5 |
|---|---|---|
| Entry | QEMU jumps to `_start` at 0x4010_0000 | the firmware loads `kernel8.img` at 0x8_0000 or 0x20_0000 at EL2; `asm/pi5.S` moves the image to 0x4010_0000 and the device tree to 0x4000_0000 before anything else, so the rest of the core runs at the addresses it runs at under QEMU |
| Devices | the first GiB, identity mapped | the BCM2712's devices are the GiB at 0x10_4000_0000; the core's first GiB of virtual addresses maps there (`mmu::DEV_PA`). Physical addresses are 40 bits (`mmu::TCR_EL1.IPS`) |
| Console | PL011 at 0x0900_0000 | the debug UART (UART10, PL011) at 0x10_7d00_1000 |
| Interrupts | GICv2 or GICv3 from the device tree | the GIC-400, distributor 0x10_7fff_9000, CPU interface 0x10_7fff_a000 (`hw::PI5_GIC`); each core reads its CPU interface number from the GIC |
| Cores | PSCI over HVC (EL1) or SMC (EL2); MPIDR Aff0 = core | PSCI over SMC (firmware's BL31); the A76's MPIDR has MT set and Aff1 = core |
| Timer | 62.5 MHz | 54 MHz (read from `CNTFRQ_EL0`, as before) |
| Programs | QEMU loader devices at 0x4600_0000 (tar), 0x46ff_0000 (command lines), 0x4700_0000 (ELF images) | one file, `stage.img`, loaded by the firmware at 0x4600_0000 with the same bytes at the same addresses (`mkstage.py`); the core checks `/chosen` says so, and counts only the slots the file covers |
| Exit | semihosting, or PSCI SYSTEM_OFF under KVM | `=== exit N` on the console, then PSCI SYSTEM_RESET |
| Watchdog | none | the PM watchdog at 0x10_7d20_0000, 15 s, kicked by every timer tick |
| Absent | | virtio, fw_cfg, the PL031 clock (wall time counts from boot), PCI/RP1 (no Ethernet yet) |

The core also stops at boot, with the reason on the console, if the device
tree is not a BCM2712's, or if firmware reserves memory inside the core's
(0x4000_0000 up to the end of RAM below 4 GiB). Its memory is the same as
under QEMU, so it needs **a Pi 5 with 2 GB or more**: on a 1 GB board there
is no RAM at 0x4000_0000.

### What is proved and checked for this build

* `mmu.rs` (Verus): the isolation theorem for every one of the 2^32 virtual
  addresses holds in both layouts. The policy now says that outside a
  process's window an address maps to `phys(va)`: the identity, except
  the first GiB, which is at `DEV_PA`. `lemma_dev_pa`: that GiB's block is
  device memory, EL1-only, never executable, 1 GiB aligned and below 2^40.
  CI verifies `src/` twice, without and with `--cfg feature="pi5"`.
* `tests/mmu_asm_proof.py` and `tests/asm_proof.py` on the Pi binary: the
  MMU routines, the EL0 entry and exit, the aligned stacks, and that
  `BOOT_L1` is `mmu::build`'s level 1 with the Pi's `DEV_BLOCK`.
* `tools/panic_audit.py` on the Pi binary: no panic reachable after boot.
* `tests/pi5_boot_test.py`: the boot stub run on Unicorn from five load
  layouts (image at 0x8_0000, 0x20_0000 or already in place; tree low, at
  0x4000_0000 or absent). Each time the image and the tree end up byte for
  byte where the core expects them, nothing else is written, and execution
  reaches `el2_setup` at its link address. Five overlapping or oversized
  layouts are refused with a message on the UART and no writes.
* `unit/src/tests/mmu.rs` with `--features pi5`: a walker written from the
  Arm ARM finds the GIC, UART and watchdog at their physical addresses,
  EL1-only and never executable. `unit/src/tests/fdt.rs`: the device-tree
  reader on QEMU's tree, the Pi 5's shipped tree and trees filled in as the
  Pi's firmware does, and on damaged and random bytes.

Not covered until it runs on a board: the firmware itself, the cache
maintenance in `pi5.S` (Unicorn has no caches), the GIC-400 behind
BL31's security setup, and the watchdog registers.

## Running it

### What you need

* The Pi 5 (2 GB or more) with Raspberry Pi OS on its SD card, as it is now.
* For the console, a **Raspberry Pi Debug Probe** (about $12). Its 3-pin
  JST cable fits the Pi 5's `UART` connector, the small 3-pin socket
  between the two micro-HDMI ports. Plug the probe's USB into **another
  computer**, because Linux on the Pi is not running while the core is. Any
  3.3 V USB serial adapter works with a JST-SH 3-pin cable to the same
  connector. Never use a 5 V adapter.

Until results go to the SD card (next step, below), the console is the only
way to see what the core did.

### 1. Build (on the Pi, or download the CI artifact)

On the Pi, in the repository it already has for the KVM tests:

```sh
cd ~/Lab && git pull
sudo apt install -y llvm          # llvm-objcopy, llvm-nm
core/pi5/build.sh threads         # or: hello, shootdown
```

This writes `core/pi5/out/{kernel8.img,stage.img,tryboot.txt,test}`. The
same files for all three tests are in the `pi5-boot` artifact of the
`core` workflow's `pi5` job.

### 2. Watch the console (on the other computer)

```sh
picocom -b 115200 /dev/ttyACM0 | tee pi5-threads.log    # macOS: /dev/tty.usbmodem*
```

### 3. Boot the core once (on the Pi)

```sh
core/pi5/install.sh               # copies to /boot/firmware/core/, then reboot '0 tryboot'
```

The console shows the firmware's lines, then the core's: `ok    machine:
Raspberry Pi 5`, the level (EL2 with VHE), the 54 MHz clock, the MMU,
`interrupts: GICv2`, `smp: 4 core(s)`, the test's own lines, and `=== exit
0`. Then the board resets and Linux boots. If the core hangs, the watchdog
resets the board within 15 s.

### 4. Check the log

```sh
core/pi5/check.sh threads pi5-threads.log
```

Send back the log, whether it passes or not.

### If something goes wrong

* **Nothing at all on the console, not even the firmware.** Check the
  cable and that `/dev/ttyACM0` is the probe. `uart_2ndstage=1` in
  `tryboot.txt` makes the firmware print its own boot lines.
* **Firmware lines, then nothing.** The core stopped before its first
  line: in the boot stub (it prints `pi5: ...` if it refuses), or in the
  MMU switch. Send the log.
* **`FAIL  core: ...`.** The reason is in the line. The board resets.
* **Linux does not come back.** Power-cycle the board: tryboot lasts one
  boot only, so the next boot reads `config.txt`. To remove the core
  entirely: `sudo rm -r /boot/firmware/core /boot/firmware/tryboot.txt`.

## Next

* **Results without a console.** The core writes its log to a file that
  `install.sh` sets aside on the boot partition (a preallocated, contiguous
  file whose sectors the core is given), through an SD (SDHCI) driver. After
  the reset, a service on the Pi's Linux posts the log to GitHub with a
  fine-grained token that only Linux holds (Crunchy000/Lab, issues: write).
  No token is ever in a test image.
* **The getrandom source:** the BCM2712's RNG200 at 0x10_7d20_8000.
* **Ethernet:** RP1's Cadence GEM over PCIe (with `pciex4_reset=0` the
  firmware's PCIe setup stays in place), then the network tests.
