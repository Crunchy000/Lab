# Nightly images: deploy the core for testing

Every night at 04:30 UTC, `.github/workflows/images-nightly.yml` builds the
core from `main`, runs the result under QEMU, and publishes it as the
rolling **`nightly`** pre-release:
<https://github.com/Crunchy000/Lab/releases/tag/nightly>. Each night
replaces the last one. A change to the workflow or to `core/images/`
publishes again as soon as it is merged.

| File | What it is |
|---|---|
| `core-kvm-arm64.tar.gz` | The core as a **VM under KVM or QEMU**, on a Pi 5 running Linux or any other arm64 host. Has the core for a direct kernel boot, the test programs, and `run.sh`, which runs and checks them. Also has the EFI loader in `uefi/` for a **UEFI (edk2) boot**, as on Graviton. |
| `core-kvm-x86_64.tar.gz` | The same for an **x86-64 host** (any Intel or AMD Linux box with `/dev/kvm`): the x86-64 core for a direct kernel boot, the same four test programs built for x86-64, and the same `run.sh`. No UEFI loader yet. |
| `SHA256SUMS` | Their checksums. Each bundle also has its own `SHA256SUMS` for every file in it, and a `COMMIT` file that says which commit it was built from. |

Every build, pull requests included, also keeps the same files for 14 days
as the `images-<commit>` artifact of its workflow run.

## Download and verify

```sh
mkdir lab-nightly && cd lab-nightly
base=https://github.com/Crunchy000/Lab/releases/download/nightly
curl -fLO $base/SHA256SUMS
curl -fLO $base/core-kvm-arm64.tar.gz     # or core-kvm-x86_64.tar.gz
sha256sum -c --ignore-missing SHA256SUMS
```

With the GitHub CLI you can use `gh release download nightly -R Crunchy000/Lab` instead.

## KVM / QEMU on an arm64 host

The core runs as a VM, with one of four test programs. On an arm64 Linux host with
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
cat COMMIT                       # what was built
sha256sum -c --quiet SHA256SUMS  # every file is intact
./run.sh all                 # threads, hello, shootdown and resources, direct kernel boot
./run.sh resources           # on 8 GiB: every vCPU, RAM above 4 GiB, a network card and an
                             # NVMe disk behind PCIe root ports; prints what it found and timed
./run.sh --uefi all          # the same through edk2 and the EFI loader (ACPI, no device tree)
./run.sh threads             # one test
KVM_SMP=3 ./run.sh all       # 3 vCPUs: leaves a Pi core for QEMU's own threads
KVM_ACCEL=tcg ./run.sh all   # force emulation
GIC=3 ./run.sh --uefi all    # a GICv3 (not on a Pi 5 under KVM)
```

| Test | What it runs | A pass ends with |
|---|---|---|
| `threads` | the capability task `probe` (`guest/linux/probe`): threads, a futex lock under contention, a hand-off, the sixteen thread slots, busy threads on its one core | `=== exit 0` |
| `hello` | the probe with its heap, entropy, a read-only `/etc` and refused bad pointers | `=== exit 0` |
| `shootdown` | one thread reads a page while another unmaps it; the reader must fault at once | `=== exit 3` (the reader's fault, by design) |
| `resources` | the machine, used whole: the core reports every vCPU it runs, the RAM it was given and plans for processes, and the PCIe devices it reaches. Seven processes of 896 MiB each write and read back 800 MiB and time it; one times four threads against one. (The NVMe disk is listed; no task can write a volume until a capability task can: ROADMAP.md) | `=== exit 0` |

Each test prints its checks and one line such as
`pass  threads (direct boot, kvm, exit 0, 1 s): results/direct-threads.log`.
The logs and a `summary` go in `results/`, and the exit status is 0 only
when every test passed. Under emulation `run.sh` says `tcg` where it would
say `kvm`. Check that before reading anything into the timings.

### On an x86-64 host

The x86-64 bundle runs the same way, with the x86-64 core (a KVM guest on
QEMU's `-M q35`, entered through its PVH note):

```sh
sudo apt install -y qemu-system-x86
ls -l /dev/kvm && sudo usermod -aG kvm "$USER"         # then log out and back in
tar -xzf core-kvm-x86_64.tar.gz && cd core-kvm-x86_64
sha256sum -c --quiet SHA256SUMS
./run.sh all                 # threads, hello, shootdown and resources
KVM_ACCEL=tcg ./run.sh all   # force emulation
```

What differs from the arm64 bundle:

* `run.sh` uses KVM when the host is x86-64 and `/dev/kvm` is usable
  (`-cpu host`), and QEMU's emulation otherwise (`-cpu max`). Its first line
  says which.
* There is no `--uefi` yet, and `GIC=` means nothing: the interrupt
  controller is the local APIC (x2APIC with the TSC-deadline timer under
  KVM), and the network card and the disk interrupt through MSI-X.
* The core leaves through QEMU's exit device, not PSCI, so `run.sh` writes
  the `=== exit N` line from the status QEMU ended with.
* A PC's RAM starts at 0 and the core is linked at 1 GiB, as on arm64, so
  the wrapper gives the VM 1040 MiB more than `VM_MEM` says, which the core
  leaves alone.
* In `shootdown` the reader and the unmapper are on the same core: an
  x86-64 process's threads all run on its one core, and nothing needs to
  reach another core's TLB.

By hand, for the threads test:

```sh
qemu-system-x86_64 -M q35 -accel kvm -cpu host -device isa-debug-exit,iobase=0xf4,iosize=4 \
  -m 1296M -smp 4 -display none -nodefaults -no-reboot -serial stdio \
  -kernel core -device loader,file=stage/threads.img,addr=0x46000000,force-raw=on
```

QEMU then ends with status `((N + 16) << 1) | 1` for the core's exit code
`N` (33 for 0).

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
* The stage image goes at 0x4600_0000 (`images/mkstage.py` lays it out).

### What to send back

* `results/summary`
* the log of every test marked `FAIL`
* on a KVM host, `sudo dmesg | grep -iE 'kvm|gic'`

## Testing on AWS, staged

`core/aws/` creates a run of three nodes in three zones and a client (x86-64
and Graviton), runs the core's bundle on each (`boot`), then the network,
the disk, the object store, replicated SQLite and an application on top,
then the whole cluster through failures, and deletes it all again:
[`core/aws/README.md`](../aws/README.md). It installs the bundles above,
and `lab-apps-linux-*.tar.gz` (sqlrep and objstore for Linux) from the same
release.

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

The output is the same bundle and `SHA256SUMS` as the release: the
isolation core (`guest/`), a stage image for each test (`images/stage.sh`),
`run.sh`, `check.sh`, `guest/kvm/qemu`, and the EFI loader with that core
built in.

`core/images/graviton.sh [hello|threads|crash|hang] OUT` builds the Graviton
disk image (it needs `gdisk`, `dosfstools` and `mtools`).
`core/images/graviton-test.sh` boots it under edk2 and checks it.
