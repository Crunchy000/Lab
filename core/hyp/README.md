# Virtual machines on the core: design and a feasibility spike

**Status: exploration.** `hyp/` is a standalone spike, not part of the
core yet. It answers one question: how much does it take to run an
unmodified Linux kernel as a guest under our own code at EL2? Answer: about
1,000 lines of Rust and assembly, and Linux 6.1 (a stock Debian arm64 cloud
kernel) boots to a busybox shell under it on QEMU in a few seconds.

```
hyp/run.sh        # build, fetch the pinned kernel and busybox, boot, check (about 20 s)
hyp/run.sh -i     # an interactive shell in the guest (Ctrl-A X quits)
HYP_CPU=neoverse-n1 hyp/run.sh   # the same on a Graviton 2 core model
```

## Why

1. **Linux driver VMs.** Drivers we will never write (NVIDIA and AMD GPUs
   above all) run in a Linux guest that owns the device, fenced by stage-2
   translation for its CPU accesses and by the SMMU for the device's DMA, as
   seL4 and Qubes do. Rewriting the drivers against a "Linux driver API"
   layer is the alternative (FreeBSD's LinuxKPI does this for the DRM
   drivers); it is a large, ever-moving target, and the NVIDIA stack also
   needs its closed user-space libraries, which expect real Linux under them.
2. **Unmodified Linux software** that the core's Linux ABI does not (and
   need not) cover: anything wanting kernel modules, cgroups, eBPF, its own
   filesystems.
3. **Per-tenant VMs**: a tenant's processes inside its own VM, a second wall
   around the proven process isolation.

## What the spike does

| Piece | In the spike | File |
|---|---|---|
| Boot at EL2 | QEMU `-M virt,virtualization=on` starts the image at EL2; its own identity map (EL2 stage 1), vectors at VBAR_EL2 | `src/boot.S` |
| Stage 2 | 512 MiB of guest RAM at IPA `0x4000_0000`, backed by host memory at `0x4800_0000` (2 MiB blocks), plus the UART's one page; nothing else mapped | `src/main.rs` (`build_stage2`) |
| vCPU | one, on CPU 0; traps save x0..x30, EL1 system registers stay live (nothing else runs) | `src/boot.S`, `src/main.rs` |
| Interrupt controller | virtual GICv3: the hardware's virtual CPU interface (list registers, HW bit, so the guest's EOI deactivates the physical interrupt); distributor and redistributor emulated on trap | `src/vgic.rs`, `src/gic.rs` |
| Timer | the guest's virtual timer, on the hardware; its PPI is injected through a HW list register | `src/main.rs` (`irq`) |
| PSCI | 1.0 over HVC: version, features, migrate info, system off and reset | `src/main.rs` (`psci`) |
| MMIO trapping | data aborts decoded from ESR_EL2 / HPFAR_EL2, emulated or the guest stopped | `src/main.rs` (`dabt`) |
| Console | the PL011 passed through (its page and its SPI) | |
| Device tree | written by the hypervisor, naming only what the guest gets | `src/fdt.rs` |

`run.sh` checks three things: the shell answers commands and the guest
powers off through the hypervisor's PSCI; and a read of an address the
guest was not given (one byte past its RAM, and the RTC's page) traps to
EL2 and stops the guest rather than reaching host memory or a device.

Shortcuts a real version cannot take: the machine layout is constants for
QEMU's `virt` (not read from the device tree), there is one guest with one
vCPU and no world switch, there is no cache maintenance before the guest
starts with its MMU off (TCG has no caches; hardware needs the image
cleaned to the point of coherency, the lesson `guest/kvm` already learnt),
and the UART is handed over rather than shared.

## Where it goes: the core becomes the hypervisor

Two shapes were possible: a small separate monitor at EL2 under the core
at EL1, or the core itself at EL2. The second fits the core's design:

* **The core runs at EL2 with VHE** (HCR_EL2.E2H, Armv8.1; Graviton 2 and
  later have it). Its EL1 system register accesses (`vbar_el1`,
  `ttbr0_el1`, `elr_el1`, `esr_el1`, the `cntp`/`cntv` timers) are then
  redirected to the EL2 ones by the hardware, so the existing code mostly
  runs as is. `tpidr_el1` is the exception (it is not redirected and would
  be the guest's): it becomes `tpidr_el2`. EL0 processes run as today
  (HCR_EL2.TGE set); TGE is cleared only while a guest runs.
* **A VM is a task; a vCPU is a thread.** The verified thread table
  (`threads.rs`) already schedules threads of a task over the pool of
  cores under that task's page tables. A vCPU thread runs under its VM's
  stage-2 table (VTTBR_EL2) the way a process thread runs under its TTBR0;
  the world switch adds the guest's EL1 registers (about 30), its timer
  (CNTV_CTL/CVAL), and its virtual GIC state (list registers, ICH_VMCR,
  active priorities) to the FP/SIMD state already saved per thread.
* **Guest memory is chunks.** A container already owns whole 2 MiB chunks
  exclusively (`chunks.rs`), wiped on transfer. Stage 2 maps a VM's chunks
  as 2 MiB blocks, which is also the fastest stage-2 layout.
* **Where the core cannot be at EL2** (under KVM on a Raspberry Pi 5,
  whose Cortex-A76 has no nested virtualization), it keeps running at EL1
  as today, without VMs.

### What must be proved

* **Confinement (stage 2)**: for every IPA, the stage-2 walk either faults
  or lands in a chunk the VM owns or a device page granted to it. This is
  the stage-2 twin of what `mmu.rs` proves for EL0 page tables (every one
  of the 2^32 addresses), with stage-2 descriptor formats. Two VMs never
  share a frame; a VMID is reused only after `tlbi vmalls12e1is`.
* **World switch**: the save and restore routines move every guest
  register and leave none of another context's behind, checked on the
  binary like `tests/asm_proof.py` does for `run_user` today.
* **Interrupts**: a VM can enable, deactivate or be handed only the
  interrupts it owns (the spike mirrors enables only for its own INTIDs);
  everything else it writes to the emulated GIC stays in its own model.
* **Device emulation** (virtio backends) reads guest rings as hostile
  input: the device-side twin of `virtq.rs`, where the guest, not the
  device, is untrusted.
* **DMA**: a passed-through device's stream in the SMMU translates through
  that VM's own stage-2 table and nothing else.

### Devices for guests

* **virtio-mmio backends in the core**: console (into the core's logs),
  net (onto the verified port ownership, `netown.rs`: a VM is a container
  with its ports), blk (onto the volumes). The transport is a small
  register file on trap; the work is in the device-side virtqueue.
* **Passthrough** (GPUs, NICs): the device's BARs mapped at stage 2, its
  DMA confined by an SMMUv3 stream table entry using the VM's stage-2
  table, its MSIs through the GICv3 ITS. Graviton 2 has a GICv3 without GICv4 (later
  generations to check), so MSIs for a guest are injected by the core in software (ITS interrupt
  to EL2, then a list register).

### A GPU driver VM, concretely

A Linux guest with the GPU passed through, the NVIDIA or AMD driver
installed in it the ordinary way (DKMS builds the module against the
guest's own kernel; nothing of it touches the core). Either the whole VM
belongs to one tenant (as clouds do it), or it serves other tasks through a
paravirtual channel. It has a few vCPUs, each a thread in the pool, not one
per core: unlike the network path, the GPU does the heavy work itself.

## Plan

1. **Spike** (this). Linux to a shell at EL2 on QEMU.
2. **The core boots at EL2** with VHE where present and EL1 otherwise;
   every existing test still passes at both. Done: `guest/asm/el2.S`,
   checked by `guest/el2.sh`. (Touches boot, the vectors and
   the timers: to be sequenced with the Graviton boot and scheduler work.)
3. **VMs as tasks**: world switch, stage 2 from the chunk table with its
   proof, one VM with one vCPU; an emulated console so the core keeps its
   UART. Done: `guest/vm.rs`, checked by `guest/vm.sh`; stage 2 proved
   (`src/stage2.rs`), `run_vcpu` proved on the binary (`tests/asm_proof.py`).
4. **SMP guests** (PSCI CPU_ON, virtual SGIs: done), virtio-net and virtio-blk
   backends; per-tenant VMs (done: each VM is a process, in its tenant). Started: the virtio-mmio transport and a
   console backend (`Virtio` in `guest/vm.rs`), then a disk onto the
   process's volume, then a network card onto the process's ports (the
   guest is its own `netd`).
5. **Graviton bare metal**, then SMMUv3 and PCI passthrough; then a GPU
   driver VM (on a Graviton instance with a GPU, such as g5g, if its
   metal size exposes the SMMU: to check).

Testing: QEMU with `virtualization=on` in CI, as here; Graviton `.metal`
instances for hardware. Not a Raspberry Pi 5 under KVM (no nested
virtualization on the A76).
