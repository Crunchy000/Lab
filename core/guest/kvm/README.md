# The core under KVM on a Raspberry Pi 5

The guest tests normally run under QEMU's emulation (TCG). On a Raspberry Pi
5 they can run under KVM: the guest runs directly on the Pi's Cortex-A76
cores, and QEMU only emulates the devices. This page sets up a Pi 5 and runs
the tests there. It is the step before benchmarking.

**Status:** everything here has been tested in CI under QEMU's emulation,
with the same command line the Pi gets (Cortex-A76, GICv2, no
semihosting). It has not yet been run on a Pi 5. The first run on the Pi
is the real test: send back `kvm-results/` (see step 6).

## What changed for KVM, and why emulation never showed it

| Under TCG it worked because | On real hardware under KVM | Now |
|---|---|---|
| Semihosting (`hlt #0xf000`) ended QEMU with an exit status | KVM has no semihosting: `hlt` is an undefined instruction | `kvm/qemu` adds a fw_cfg file, `opt/lab/psci-exit`. The guest prints `=== exit N` and powers off with PSCI `SYSTEM_OFF`, and the wrapper turns that line back into exit status N |
| TCG has no caches, so running with the MMU off was harmless | With the MMU off every access is Device memory and bypasses the caches. QEMU's virtio devices access guest RAM through the caches, so rings written uncached are stale to them. Exclusive loads and stores (every lock) on Device memory may never succeed. Data written uncached can be hidden by stale cache lines | `_start` (`asm/boot.S`) turns the MMU and caches on before its first store, with a constant identity map, `BOOT_L1`. The blk test and the web server used to run with the MMU off the whole time. The isolation core now moves from the boot map to its own tables with `ttbr_switch`, and `tests/mmu_asm_proof.py` checks that the boot map is exactly `mmu::build`'s core region |
| TCG decodes any load or store to a device | KVM must decode a trapped device access from the syndrome alone, which works only for one plain `ldr`/`str` with no writeback and no pair. Otherwise the VM stops with "load/store instruction decoding not implemented" | Every device register access (PCI config space and BARs, GIC, UART, RTC, fw_cfg) goes through `hw::mmio`, written as inline assembly |
| QEMU resets `TPIDR_EL1` to 0 | KVM resets it to a poison value, so core 0's `core_id()` was 6 until the secondaries started | `_start` sets it to 0 |
| TCG has no instruction cache to go stale | App code is written through the data cache, so the instruction side may not see it | After each segment is loaded, `arch::clean_dcache` runs `dc cvau` over it (skipped when `CTR_EL0.IDC` is set), followed by the existing `ic ialluis` |

These were checked and needed no change:

* **Timers.** The core reads `CNTFRQ_EL0`, which is 54 MHz on a Pi 5 rather than QEMU's 62.5 MHz, so the clock code is unaffected. It uses the virtual timer (PPI 27) and the EL1 physical timer (PPI 30), which KVM provides.
* **GICv2.** The Pi 5 has a GIC-400, so KVM can only offer a GICv2, and the wrapper asks for `gic-version=2`.
* **PSCI over `hvc`.** KVM implements `CPU_ON` with a context ID.
* **Page tables and TLB maintenance.** The tables use inner-shareable, write-back walks. The `tlbi`/`dsb` sequences are already proved and checked against Arm's memory model.
* **`-cpu host` features.** Nothing in the core depends on CPU features beyond Armv8.0.

To run the core under KVM without building anything, download
`core-kvm-arm64.tar.gz` from the
[`nightly` release](https://github.com/Crunchy000/Lab/releases/tag/nightly)
and run its `run.sh` (`core/images/README.md`). Steps 1 to 3 below set up
the host for it too. The rest of this page builds and runs the full guest test suite.

## 1. Hardware and OS

* A Raspberry Pi 5 with 4 GB or more (the tests use at most 512 MB per VM), and a good power supply. Cooling helps once you benchmark.
* **Raspberry Pi OS (64-bit), Lite**, the current Trixie-based release, written with Raspberry Pi Imager. Turn on SSH in the Imager settings.
* Keep the default kernel. That is `kernel_2712.img`, with 16 KB pages, and KVM works with it. If step 2 shows KVM did not start its GIC, add `kernel=kernel8.img` to `/boot/firmware/config.txt` to use the 4 KB-page kernel, reboot, and check again.

Update the system and reboot:

```sh
sudo apt update && sudo apt full-upgrade -y && sudo reboot
```

## 2. Check that KVM is there

```sh
uname -m                       # aarch64
getconf PAGESIZE               # 16384 (kernel_2712) or 4096 (kernel8)
ls -l /dev/kvm                 # crw-rw---- root kvm ... /dev/kvm
sudo dmesg | grep -i kvm       # a line ending "mode initialized successfully"
                               # and nothing saying GICv2 (vgic) was disabled
sudo usermod -aG kvm "$USER"   # then log out and back in
```

If `/dev/kvm` is missing, or `dmesg` says the vgic or GICv2 emulation was disabled, try the `kernel8.img` change from step 1. If it still fails, send the output of `sudo dmesg | grep -iE 'kvm|gic'`.

## 3. Packages

```sh
sudo apt install -y git curl build-essential python3 qemu-system-arm
qemu-system-aarch64 --version   # 8.2 or newer; Trixie has 10.0
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
. "$HOME/.cargo/env"
```

The repository pins its Rust version and targets (`core/guest/rust-toolchain.toml`). rustup installs them the first time `cargo` runs in that folder. The first build takes a while on the Pi.

## 4. Get the code

```sh
git clone https://github.com/Crunchy000/Lab.git
cd Lab/core/guest
```

## 5. Run the tests under KVM

```sh
kvm/run-tests.sh
```

The script:

1. Checks the host: arm64, a usable `/dev/kvm`, and the QEMU and Rust versions.
2. Boots the blk guest once under KVM, and stops with QEMU's own error if that boot fails.
3. Runs about 20 guest tests through `kvm/qemu`, on 1 and on 4 cores. The devices are virtio-pci, with MSI-X through the GICv2m frame.

It writes one log per test and a `summary` to `kvm-results/`. These run the same way:

```sh
kvm/run-tests.sh linux.sh "QEMU_SMP=4 web.sh"   # just these
KVM_SMP=3 kvm/run-tests.sh                       # 3 vCPUs: leaves a core for QEMU's I/O
QEMU_AARCH64=$PWD/kvm/qemu ./linux.sh            # one script by hand
```

`kvm/qemu` is a drop-in for `qemu-system-aarch64`. Every guest script starts QEMU as `${QEMU_AARCH64:-qemu-system-aarch64}`, so they all run under KVM without changes. The wrapper:

* replaces `-cpu cortex-a57` with `-cpu host`
* adds `-accel kvm` and `-machine gic-version=2`
* drops `-semihosting-config`
* adds the fw_cfg file that asks the guest to exit with PSCI

Set `QEMU_REAL` to have it run another QEMU or wrapper. With `KVM_ACCEL=tcg` it uses emulation with a Cortex-A76 instead, which is how CI runs it.

## 6. What to send back

* `kvm-results/summary`
* the log of every test marked `FAIL`
* `sudo dmesg | grep -iE 'kvm|gic'`

## When something goes wrong

* **QEMU stops with `error: kvm run failed Function not implemented`, or the host's `dmesg` shows `load/store instruction decoding not implemented`.** A device access was not a plain load or store. The `PC` that QEMU prints gives the instruction (`llvm-objdump -d` on `target/aarch64-unknown-none/release/core`). It should go through `hw::mmio`.
* **`kvm/qemu: the guest powered off without an exit line`.** The guest stopped without `arch::exit`, for example a reset. The serial log is in the test's log.
* **`qemu-system-aarch64: ... gic-version=2 ... not supported`.** KVM's GICv2 emulation did not start. See step 2.
* **`virtio_bus_start_ioeventfd: failed. Fallback to userspace`.** This is harmless and only slower.
* **A test times out.** The timeouts were set for emulation, so under KVM everything should be faster. A timeout under KVM more likely means a hang, such as a lost interrupt or a core that never came up. The `smp:` line in the log says how many cores started.

## Before benchmarking

* Set the CPU governor to `performance`: `echo performance | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor`
* Use `-smp 3`, which leaves one core for QEMU's device threads. Compare with `-smp 4`.
* Under KVM, network throughput is limited by QEMU's `-netdev user` (slirp). For real numbers, use a tap device with vhost-net (`-netdev tap,vhost=on`), which needs root to set up.
