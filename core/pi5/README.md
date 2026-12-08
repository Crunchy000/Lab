# The core on a bare Raspberry Pi 5

The isolation core boots on a Raspberry Pi 5 with no Linux under it: the
Pi's firmware loads it, and from then on the core's own MMU tables, cache
maintenance, GIC driver, timer code and SMP start-up run on the Cortex-A76
cores and the GIC-400 directly. This is how its hardware code gets tested
on real silicon rather than on QEMU or under KVM.

**Status:** booted on a Pi 5 on 2026-12-08: `threads` (four cores) and
`hello` pass, with the fixes the board showed were needed (no
`device_tree_address`, the programs loaded below 1 GiB, the log in RAM).
`shootdown` crash-looped there until power-cycled; it now ends on its fault
(`restarts=0`) and is still to be rerun.

The board keeps Raspberry Pi OS. The core is a file on the boot partition
that the firmware starts once, on request, with its *tryboot* mechanism. When
the core's test is over it leaves its console log in its last MiB of RAM
and resets the board; the RAM survives the warm reset, and the next boot is
Linux again, which reads the log, checks it and posts the result to GitHub
as an issue. The core never writes the SD card. A hung core is reset by the
BCM2712 watchdog within 15 seconds.

## What changes for the Pi 5 (feature `pi5`)

| | QEMU `-M virt` | Raspberry Pi 5 |
|---|---|---|
| Entry | QEMU jumps to `_start` at 0x4010_0000 | the firmware loads `kernel8.img` at 0x8_0000 or 0x20_0000 at EL2, with the device tree low (about 0x2efe_c500); `asm/pi5.S` moves the image to 0x4010_0000 and the device tree to 0x4000_0000 before anything else, so the rest of the core runs at the addresses it runs at under QEMU. (Asked for `device_tree_address=0x40000000`, the firmware passes that address but leaves stale RAM there, so `tryboot.txt` does not ask.) |
| Devices | the first GiB, identity mapped | the BCM2712's devices are the GiB at 0x10_4000_0000; the core's first GiB of virtual addresses maps there (`mmu::DEV_PA`). Physical addresses are 40 bits (`mmu::TCR_EL1.IPS`) |
| Console | PL011 at 0x0900_0000 | the debug UART (UART10, PL011) at 0x10_7d00_1000 |
| Interrupts | GICv2 or GICv3 from the device tree | the GIC-400, distributor 0x10_7fff_9000, CPU interface 0x10_7fff_a000 (`hw::PI5_GIC`); each core reads its CPU interface number from the GIC |
| Cores | PSCI over HVC (EL1) or SMC (EL2); MPIDR Aff0 = core | PSCI over SMC (firmware's BL31); the A76's MPIDR has MT set and Aff1 = core |
| Timer | 62.5 MHz | 54 MHz (read from `CNTFRQ_EL0`, as before) |
| Programs | QEMU loader devices at 0x4600_0000 (tar), 0x46ff_0000 (command lines), 0x4700_0000 (ELF images) | one file, `stage.img` (`mkstage.py`), with the same bytes at the same offsets. The firmware loads no initramfs above 1 GiB, so it loads it at 0x2000_0000 and `asm/pi5.S` (`pi5_stage`) copies 0x1f0_0000 bytes up to 0x4600_0000 before the MMU is on; the core checks `/chosen` says the file is at 0x2000_0000 and fits, and counts only the slots the file covers |
| Exit | semihosting, or PSCI SYSTEM_OFF under KVM | `=== exit N` on the console, the log into RAM, then PSCI SYSTEM_RESET |
| Restarts | a crashed process restarts, without end | the same, but at most 10 times unless its command line says `restarts=N` (the shootdown test says `restarts=0`): the crash after that ends the run with exit code 3, so a crash loop cannot keep the board from Linux |
| Watchdog | none | the PM watchdog at 0x10_7d20_0000, 15 s, kicked by every timer tick |
| Log | the console | the console, and at exit the core's last MiB of RAM, 0x47f0_0000 (`ramlog.rs`), which the Pi's Linux reserves (`lab-ramlog.dts`) and reads after the reset. The second device gigabyte, 0x10_0000_0000, is mapped in the core's last GiB of virtual addresses (`mmu::DEV2_BLOCK`; unused for now: the SD controller and PCIe are there) |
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
* `ramlog.rs` (Verus): the log kept is the newest that fits after the
  64-byte header, never past the MiB; the header is the magic, the run
  number from the command line (`ramlog=RUN`, fresh for each run, so an
  earlier run's log is never taken for this one's), the exit code and the
  lengths, in the layout `ramlog.py` reads. `guest/core.rs` checks at
  compile time that the heap, the staged programs and the image area all
  end below it. `unit/src/tests/ramlog.rs`: the copy at exit
  (`guest/ramlog.rs`) on a plain buffer; `tests/pi5_report_test.py`: what
  `report.sh` says for a passing, failing, missing and stale log.
* `guest/backoff.sh` (QEMU): a process with `restarts=2` runs three times
  and its third crash ends the run with exit code 3.
* `tests/pi5_boot_test.py`: the boot stub run on Unicorn from five load
  layouts (image at 0x8_0000, 0x20_0000 or already in place; tree low, at
  0x4000_0000 or absent). Each time the image and the tree end up byte for
  byte where the core expects them, stage.img is copied from 0x2000_0000 to
  0x4600_0000 (exactly 0x1f0_0000 bytes, the RAM log after it untouched),
  nothing else is written, and execution reaches `el2_setup` at its link
  address. Five overlapping or oversized layouts are refused with a message
  on the UART and no writes.
* `unit/src/tests/mmu.rs` with `--features pi5`: a walker written from the
  Arm ARM finds the GIC, UART and watchdog at their physical addresses,
  EL1-only and never executable. `unit/src/tests/fdt.rs`: the device-tree
  reader on QEMU's tree, the Pi 5's shipped tree and trees filled in as the
  Pi's firmware does, and on damaged and random bytes.

Not covered until it runs on a board: the firmware itself, the cache
maintenance in `pi5.S` (Unicorn has no caches), the GIC-400 behind
BL31's security setup and the watchdog registers; all of them have now run
on a board, for threads and hello.

## Running it

### What you need

* The Pi 5 (2 GB or more) with Raspberry Pi OS, as it is now, booting from
  its SD card, USB or NVMe: the core writes none of them.
* A network connection for Linux, for the report.
* Optional, for a live console: a **Raspberry Pi Debug Probe** (about $12). Its 3-pin
  JST cable fits the Pi 5's `UART` connector, the small 3-pin socket
  between the two micro-HDMI ports. Plug the probe's USB into **another
  computer**, because Linux on the Pi is not running while the core is. Any
  3.3 V USB serial adapter works with a JST-SH 3-pin cable to the same
  connector. Never use a 5 V adapter.

Without the probe, the log left in RAM is how you see what the core did.
The probe also shows what happened if the core stops before its exit (a
hang, which the watchdog resets, loses the log) or the board loses power.

### 0. Once: the reporter (on the Pi)

Make a fine-grained token on GitHub (Settings, Developer settings,
Personal access tokens, Fine-grained tokens): resource owner your account,
repository access **Only select repositories: Crunchy000/Lab**, permissions
**Issues: Read and write** and nothing else, an expiry you are happy with.
Then on the Pi:

```sh
cd ~/Lab && git pull
core/pi5/setup-reporter.sh        # asks for the token
```

It keeps the token in `/etc/lab-pi5/github-token` (root only, mode 0600) and
installs `lab-pi5-report.service`, which runs at each boot and does nothing
unless a run is pending. The token never goes on the boot partition or into
a core image: the core only leaves its log in RAM, and Linux posts it.

### 1. Build (on the Pi, or download the CI artifact)

On the Pi, in the repository it already has for the KVM tests:

```sh
cd ~/Lab && git pull
sudo apt install -y llvm          # llvm-objcopy, llvm-nm
core/pi5/build.sh threads         # or: hello, shootdown, resources
```

This writes `core/pi5/out/{kernel8.img,stage.img,tryboot.txt,test}`. The
same files for all three tests are in the `pi5-boot` artifact of the
`core` workflow's `pi5` job, and, built from `main` every night with these
scripts and checksums, in `core-pi5.tar.gz` of the
[`nightly` release](https://github.com/Crunchy000/Lab/releases/tag/nightly)
(`images/README.md`: unpack it on the Pi and run `pi5/install.sh out/threads`).

### 2. Optional: watch the console (on the other computer)

```sh
picocom -b 115200 /dev/ttyACM0 | tee pi5-threads.log    # macOS: /dev/tty.usbmodem*
```

### 3. Boot the core once (on the Pi)

```sh
core/pi5/install.sh               # copies to /boot/firmware/core/, then reboot '0 tryboot'
```

`install.sh` also puts a fresh run number in
`/boot/firmware/core/cmdline.txt` (`ramlog=RUN`), which `tryboot.txt` hands
to the core and the core puts in its log's header. The first time, it
installs the overlay that keeps Linux off the log's MiB:
`/boot/firmware/overlays/lab-ramlog.dtbo` (from `lab-ramlog.dts`, with
`dtc`) and `dtoverlay=lab-ramlog` at the end of `config.txt`. That is the
only change to Linux's own boot.

The console shows the firmware's lines, then the core's: `ok    machine:
Raspberry Pi 5`, the level (EL2 with VHE), the 54 MHz clock, the MMU,
`interrupts: GICv2`, `smp: 4 core(s)`, the test's own lines, and `=== exit
0` (shootdown: `=== exit 3`, its reader's fault). Then the board resets and
Linux boots. If the core hangs, the watchdog resets the board within 15 s.

### 4. The result

Back in Linux, the reporter reads the log from RAM (`ramlog.py`, through
`/dev/mem` with aligned 32-bit loads: the reserved MiB is mapped as Device
memory, so `read()` and `memcpy` fail there), checks it (`check.sh`) and opens an issue
on Crunchy000/Lab titled `Pi 5 bare metal: TEST, pass|FAIL|no log (run
N)`, with the checks and the log. `journalctl -u lab-pi5-report` shows what
it did. Without the reporter, or to see it first:

```sh
core/pi5/report.sh --print                      # the issue it would post
sudo python3 core/pi5/ramlog.py log.txt         # the raw log, and its header
core/pi5/check.sh threads pi5-threads.log       # a log captured from the console
```

### If something goes wrong

* **Nothing at all on the console, not even the firmware.** Check the
  cable and that `/dev/ttyACM0` is the probe. `uart_2ndstage=1` in
  `tryboot.txt` makes the firmware print its own boot lines.
* **The issue says "no log".** There is no log of this run in RAM: the
  core did not reach its exit (the watchdog reset it, which keeps RAM but
  leaves no log), the board lost power (a cold boot clears RAM), or Linux
  booted without `dtoverlay=lab-ramlog`. With the probe, the console says
  which.
* **Firmware lines, then nothing.** The core stopped before its first
  line: in the boot stub (it prints `pi5: ...` if it refuses), or in the
  MMU switch. Send the log.
* **`FAIL  core: ...`.** The reason is in the line. The board resets.
* **Linux does not come back.** Power-cycle the board: tryboot lasts one
  boot only, so the next boot reads `config.txt`. To remove the core
  entirely: `sudo rm -r /boot/firmware/core /boot/firmware/tryboot.txt
  /var/lib/lab-pi5 /boot/firmware/overlays/lab-ramlog.dtbo`, remove the
  `dtoverlay=lab-ramlog` line from `config.txt`, and `sudo systemctl
  disable lab-pi5-report`.

## Next

* **The getrandom source:** the BCM2712's RNG200 at 0x10_7d20_8000.
* **Ethernet:** RP1's Cadence GEM over PCIe (with `pciex4_reset=0` the
  firmware's PCIe setup stays in place), then the network tests.
