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
| `core-kvm-arm64.tar.gz` | The core as a **VM under KVM or QEMU**, on a Pi 5 running Linux or any other arm64 host. Has the core for a direct kernel boot, the same test programs, and `run.sh`, which runs and checks them. Also has the EFI loader in `uefi/` for a **UEFI (edk2) boot**, as on Graviton. |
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
| `out/resources` | the machine, used whole: the core reports every core it runs, the RAM it was given and plans for processes (on an 8 GB Pi, processes above 4 GiB), and the PCIe devices it reaches (RP1 behind pcie2's root port). Seven processes of 896 MiB each write and read back 800 MiB and time it; one times four threads against one | `=== exit 0` |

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
./run.sh all                 # threads, hello, shootdown and resources, direct kernel boot
./run.sh resources           # on 8 GiB: every vCPU, RAM above 4 GiB, a network card and an
                             # NVMe disk behind PCIe root ports; prints what it found and timed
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

* For a UEFI boot, add `-bios /usr/share/qemu-efi-aarch64/QEMU_EFI.fd`, use `-kernel uefi/core-uefi.efi`, and give it `-m 1G`: edk2 keeps its runtime memory at the top of RAM.
* `-fw_cfg name=opt/lab/psci-exit,...` tells the core to print `=== exit N` and power off with PSCI. KVM has no semihosting, so this is how the core exits.
* The stage image goes at 0x4600_0000. It is byte for byte the `stage.img` that a bare Pi 5 boots.

### What to send back

* `results/summary`
* the log of every test marked `FAIL`
* on a KVM host, `sudo dmesg | grep -iE 'kvm|gic'`

## AWS Graviton (an AMI)

`.github/workflows/graviton-image.yml` builds `core-graviton.raw.zst`, a 1 GiB
GPT disk image (`images/graviton.sh`). Its EFI system partition holds
`\EFI\BOOT\BOOTAA64.EFI`: the EFI loader, with the core and one test
program built in. Every run of the workflow boots the image the way an
instance does: edk2 finds it on an NVMe disk (`images/graviton-test.sh`).
A push to main also uploads it to the `nightly` release, with
`SHA256SUMS-graviton`.

### What a first boot shows, and why it cannot run up a bill

Everything goes to the serial console. Read it live with the EC2 serial
console, or afterwards with `aws ec2 get-console-output --latest --instance-id ...`.

* **Before the firmware hands over**, the loader prints:
  * every ACPI table, as a list and in hex (`uefi/tables-from-log.py LOG
    out.acpi` turns the log back into tables the unit tests can read);
  * the firmware's memory map.
* **After the firmware hands over**, the loader prints one line on the UART
  the SPCR names.
* **The core** then says:
  * which UART, memory, interrupt controller and PCI host it found;
  * for a fault, its class, status, core, level and registers.
* **Limits on cost**:
  * The program may not restart (`restarts=0`), so a crash ends the run with
    exit 3.
  * The whole run ends after `deadline=` seconds (300 by default), whatever
    runs, with exit 4.
  * Every end powers the instance off (PSCI SYSTEM_OFF). Launch it with
    `--instance-initiated-shutdown-behavior terminate`, so that powering off
    also ends the billing for its volume.
  * The loader starts the core at most 3 times on one instance. It counts
    boots in a UEFI variable, so an instance that keeps resetting is powered
    off.
  * Any failure in the loader powers the instance off, rather than leaving
    it in the firmware's boot menu.
* **What is not covered**: a hang in the firmware itself, before the loader
  runs. Watch the first launch, or give it an outside time limit.

### Registering an AMI

The `register` job runs only by hand: Actions, graviton image, Run
workflow, with `register` ticked. It needs two repository variables
(Settings, Secrets and variables, Actions, Variables). These are not
secrets: the workflow gets short-lived credentials through GitHub's OIDC,
and no AWS key is stored.

* `AWS_REGION`: where the AMI goes, for example `us-east-1`.
* `AWS_AMI_ROLE_ARN`: an IAM role with the trust and permission policies
  below.

The job uploads the disk straight into an EBS snapshot with the EBS direct
APIs (`coldsnap`), so there is no S3 bucket and no `vmimport` role. It then
registers an arm64 UEFI AMI with ENA support from the snapshot. It launches
nothing.

Trust policy. The account needs the OIDC provider
`token.actions.githubusercontent.com`, with audience `sts.amazonaws.com`.

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "Federated": "arn:aws:iam::ACCOUNT_ID:oidc-provider/token.actions.githubusercontent.com" },
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {
      "StringEquals": {
        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
        "token.actions.githubusercontent.com:sub": "repo:Crunchy000/Lab:ref:refs/heads/main"
      }
    }
  }]
}
```

Permissions:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow",
      "Action": ["ebs:StartSnapshot", "ebs:PutSnapshotBlock", "ebs:CompleteSnapshot"],
      "Resource": "*" },
    { "Effect": "Allow",
      "Action": ["ec2:DescribeSnapshots", "ec2:RegisterImage", "ec2:DescribeImages", "ec2:CreateTags"],
      "Resource": "*" }
  ]
}
```

### Booting it

Use any Graviton instance type, for example `c7g.medium`. Turn the serial
console on for the account if you want to watch live. For example:

```sh
aws ec2 run-instances --image-id ami-... --instance-type c7g.medium \
  --instance-initiated-shutdown-behavior terminate --count 1
aws ec2 get-console-output --latest --instance-id i-... --output text
```

Send back the whole console output. It holds the tables, the memory map
and everything the core found.

## Build them yourself

```sh
core/images/build.sh /tmp/images         # needs the repository's Rust toolchain and llvm
```

The output is the same two bundles and `SHA256SUMS` as the release. The
Pi bundle is `core/pi5/build.sh` run for each test, plus the scripts it
needs. The KVM bundle is the isolation core (`guest/`), the same stage
images, `run.sh`, `pi5/check.sh` (run with `CHECK_BOARD=vm`) and
`guest/kvm/qemu`. If `core/uefi` exists, the bundle also gets the EFI loader with that core built in.

`core/images/graviton.sh [hello|threads|crash|hang] OUT` builds the Graviton
disk image (it needs `gdisk`, `dosfstools` and `mtools`).
`core/images/graviton-test.sh` boots it under edk2 and checks it.
