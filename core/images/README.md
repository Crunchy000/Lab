# Nightly images: deploy the core for testing

Every night at 04:30 UTC, `.github/workflows/images-nightly.yml` builds the
core from `main`, runs the result under QEMU, and publishes it as the
rolling **`nightly`** pre-release:
<https://github.com/Crunchy000/Lab/releases/tag/nightly>. Each night
replaces the last one. A change to the workflow or to `core/images/`
publishes again as soon as it is merged.

| File | What it is |
|---|---|
| `core-pi5.tar.gz` | The core for a **bare Raspberry Pi 5**, no Linux under it. Has `kernel8.img`, `stage.img` and `tryboot.txt` for each test, plus the scripts that install a run, read its log from RAM and check it. |
| `core-kvm-arm64.tar.gz` | The core as a **VM under KVM or QEMU**, on a Pi 5 running Linux or any other arm64 host. Has the core for a direct kernel boot, the same test programs, and `run.sh`, which runs and checks them. Also has the EFI loader in `uefi/` for a **UEFI (edk2) boot**, as on Graviton, from the first nightly after UEFI boot (`core/uefi`) reaches `main`. |
| `SHA256SUMS` | The checksums of both. Each bundle also has its own `SHA256SUMS` for every file in it, and a `COMMIT` file that says which commit it was built from. |

Every build, pull requests included, also keeps the same files for 14 days
as the `images-<commit>` artifact of its workflow run.

## Download and verify

```sh
mkdir lab-nightly && cd lab-nightly
base=https://github.com/Crunchy000/Lab/releases/download/nightly
curl -fLO $base/SHA256SUMS
curl -fLO $base/core-pi5.tar.gz           # for a bare Pi 5
curl -fLO $base/core-kvm-arm64.tar.gz     # for KVM / QEMU
sha256sum -c --ignore-missing SHA256SUMS
```

With the GitHub CLI you can use `gh release download nightly -R Crunchy000/Lab` instead.

## A bare Raspberry Pi 5

The board keeps Raspberry Pi OS. The core goes on the boot partition and the
firmware starts it **once** through its *tryboot* mechanism. When the test
is over, the core leaves its console log in its last MiB of RAM and resets
the board. The next boot is Linux again, which reads the log. The full
background is in `pi5/README.md`, which is also in the bundle.

### What you need

* A Raspberry Pi 5 with **2 GB of RAM or more**. On a 1 GB board there is no RAM at the addresses the core uses.
* Raspberry Pi OS (64-bit), booting as it does now, from SD, USB or NVMe. The core writes none of them.
* Optional: a Raspberry Pi Debug Probe, or any 3.3 V USB serial adapter, on the 3-pin `UART` connector between the HDMI ports, plugged into **another** computer at 115200 8N1. Without it, the RAM log is how you see the run.

### Why it is safe to try

* **tryboot lasts one boot.** `sudo reboot '0 tryboot'` makes the firmware read `tryboot.txt` instead of `config.txt` for the next boot only. Every boot after that is your normal Linux.
* **The core always gives the board back.** It resets the board when its test ends. If it hangs, the BCM2712 watchdog resets it within 15 seconds. A crash loop ends after at most 10 restarts, or 0 for the shootdown test (`restarts=N`). If the board ever stays dark, power-cycle it, and it boots Linux.
* **Your Linux boot changes in one line.** `install.sh` adds `dtoverlay=lab-ramlog` to the end of `config.txt` the first time. That keeps Linux off the 1 MiB where the core leaves its log. Everything else it writes goes in `/boot/firmware/core/`, `/boot/firmware/tryboot.txt` and `/var/lib/lab-pi5/`.

### 1. Unpack on the Pi

```sh
tar -xzf core-pi5.tar.gz && cd core-pi5
cat COMMIT                       # what was built
sha256sum -c --quiet SHA256SUMS  # every file is intact
```

| Test | What it runs | A pass ends with |
|---|---|---|
| `out/threads` | a Rust std program: threads, futexes, a mutex, a condvar, barriers and sleeps, busy threads on all four cores | `=== exit 0` |
| `out/hello` | a std program with its heap, the container filesystem and refused bad pointers | `=== exit 0` |
| `out/shootdown` | one thread reads a page while another, on a different core, unmaps it; the reader must fault at once | `=== exit 3` (the reader's fault, by design) |

### 2. Optional, once: post each result to GitHub

```sh
pi5/setup-reporter.sh            # asks for a fine-grained token: Crunchy000/Lab, Issues read and write only
```

This installs `lab-pi5-report.service`. After each run, Linux opens an issue
titled `Pi 5 bare metal: TEST, pass|FAIL|no log (run N)`, which includes the checks and the log.
The token stays in `/etc/lab-pi5/` (root only). It never goes on the boot partition.

### 3. Boot the core once

```sh
pi5/install.sh out/threads       # or out/hello, out/shootdown
```

This copies `kernel8.img` and `stage.img` to `/boot/firmware/core/` and
`tryboot.txt` to `/boot/firmware/tryboot.txt`. It gives the run a fresh
number (`/boot/firmware/core/cmdline.txt`) and adds the overlay the first
time. Then it waits 10 seconds and runs `sudo reboot '0 tryboot'`. Press
Ctrl-C to stop it there. To copy without rebooting, use
`pi5/install.sh --no-reboot out/threads`, then run `sudo reboot '0 tryboot'` yourself.

If the probe is connected, the console shows the firmware, then the core:
`ok    machine: Raspberry Pi 5`, `level: EL2 with VHE`, the 54 MHz clock,
`MMU on`, `interrupts: GICv2`, `smp: 4 core(s)`, the test's own lines, and
`=== exit N`. The board then resets into Linux. A run takes a few seconds.

### 4. Read the result (back in Linux)

```sh
pi5/report.sh --print                    # the checks and the log, as the issue would show them
sudo python3 pi5/ramlog.py log.txt       # the raw log from RAM, and its header as JSON
pi5/check.sh threads log.txt             # check a log by hand (or one captured from the UART)
journalctl -u lab-pi5-report             # what the reporter posted, if you set it up
```

`report.sh` reports one of three verdicts:

* **pass**: the log carries this run's number, and every check held.
* **FAIL**: the core finished, but a check did not hold. The failing line says which one.
* **no log**: there is no log for this run in RAM. The firmware did not boot the core, the core hung and the watchdog reset it, the board lost power (a cold boot clears RAM), or Linux booted without `dtoverlay=lab-ramlog`. The UART tells you which.

### Undo it

```sh
sudo rm -r /boot/firmware/core /boot/firmware/tryboot.txt /var/lib/lab-pi5 /boot/firmware/overlays/lab-ramlog.dtbo
sudo sed -i '/^dtoverlay=lab-ramlog$/d' /boot/firmware/config.txt
sudo systemctl disable lab-pi5-report    # if you set up the reporter
```

## KVM / QEMU on an arm64 host

The same three test programs run in a VM. On an arm64 Linux host with
`/dev/kvm`, such as a Pi 5 under Raspberry Pi OS, a bare-metal Graviton
instance or an Ampere box, the VM runs on the real cores under KVM. Anywhere else,
including an x86 laptop, `run.sh` falls back to QEMU's emulation, which runs the same thing more slowly.

### Set up the host

```sh
sudo apt install -y qemu-system-arm qemu-efi-aarch64   # qemu-efi-aarch64 is for --uefi only
ls -l /dev/kvm && sudo usermod -aG kvm "$USER"         # then log out and back in
```

On a **Pi 5**, use Raspberry Pi OS (64-bit) with its default kernel. The
Pi's GIC-400 is a GICv2, so the VM gets a GICv2 too (`run.sh` asks for
`gic-version=host`). If `sudo dmesg | grep -i kvm` says the vgic did not
start, follow step 1 of `core/guest/kvm/README.md` (add `kernel=kernel8.img`).

On **AWS**, only the `.metal` Graviton instances usually have `/dev/kvm`.
On other instances `run.sh` uses emulation. Booting the core itself as an
instance is a separate AMI build.

### Run it

```sh
tar -xzf core-kvm-arm64.tar.gz && cd core-kvm-arm64
./run.sh all                 # threads, hello and shootdown, direct kernel boot
./run.sh --uefi all          # the same through edk2 and the EFI loader (ACPI, no device tree)
./run.sh threads             # one test
KVM_SMP=3 ./run.sh all       # 3 vCPUs: leaves a Pi core for QEMU's own threads
KVM_ACCEL=tcg ./run.sh all   # force emulation
GIC=3 ./run.sh --uefi all    # a GICv3 (not on a Pi 5 under KVM)
```

Each test prints its checks and one line such as
`pass  threads (direct boot, kvm, exit 0, 1 s): results/direct-threads.log`.
The logs and a `summary` go in `results/`, and the exit status is 0 only
when every test passed. Under emulation `run.sh` says `tcg` where it would
say `kvm`. Check that before reading anything into the timings.

### By hand

`run.sh` wraps one QEMU command line per test. To adapt it:

```sh
qemu-system-aarch64 -accel kvm -cpu host -M virt,highmem-ecam=off,gic-version=host \
  -m 256M -smp 4 -display none -nodefaults -no-reboot -serial stdio \
  -fw_cfg name=opt/lab/psci-exit,string=1 \
  -kernel core -device loader,file=stage/threads.img,addr=0x46000000,force-raw=on
```

* For a UEFI boot, add `-bios /usr/share/qemu-efi-aarch64/QEMU_EFI.fd` and use `-kernel uefi/core-uefi.efi`.
* `-fw_cfg name=opt/lab/psci-exit,...` tells the core to print `=== exit N` and power off with PSCI. KVM has no semihosting, so this is how the core exits.
* The stage image goes at 0x4600_0000. It is byte for byte the `stage.img` that a bare Pi 5 boots.

### What to send back

* `results/summary`
* the log of every test marked `FAIL`
* on a KVM host, `sudo dmesg | grep -iE 'kvm|gic'`

## Build them yourself

```sh
core/images/build.sh /tmp/images         # needs the repository's Rust toolchain and llvm
```

The output is the same two bundles and `SHA256SUMS` as the release. The
Pi bundle is `core/pi5/build.sh` run for each test, plus the scripts it
needs. The KVM bundle is the isolation core (`guest/`), the same stage
images, `run.sh`, `pi5/check.sh` (run with `CHECK_BOARD=vm`) and
`guest/kvm/qemu`. If `core/uefi` exists, the bundle also gets the EFI loader with that core built in.
