# Roadmap and open security items

What is done lives in `ASSURANCE.md`. This file is what is still to do, in
rough order. Tick an item when it lands.

## Design decisions so far

* The Linux ABI stays in the core as long as the core is fully verified.
* One task model on arm and in the browser: many tasks per CPU, each with its own memory (on arm, its own page tables). The cores are one pool; a container owns whole 2 MiB memory chunks exclusively (no memory overcommit, no lending for now).
* High-throughput I/O goes over shared rings on the verified UDP path; TCP stays in a per-container `netd` for compatibility.
* Threads are required for compatibility with real software (`clone`, futex), scheduled on any core of the pool, each core switching page tables only between threads.
* SMP must be verified, not just working. Shared state in the core is kept tiny (core table, chunk table, cross-core messages), each with a proof.

## Build order

- [x] Verified core-ownership table (`cores.rs`), since replaced by the pool: the thread table records each core's installed page tables (`threads.rs`)
- [x] Verified memory chunk-ownership table (`chunks.rs`)
- [x] Zero-on-transfer for chunks: a chunk is handed over only once wiped (verified in `chunks.rs`); every process region comes from the table and is wiped at boot and on each restart (`guest/web.sh` checks a marker is gone)
- [x] Secondary cores start via PSCI under `-smp 4` and park (`QEMU_SMP=4 guest/web.sh`)
- [x] One process per core: each started secondary turns its MMU on, owned one process (verified placement in `cores.rs`), now replaced by the pool: any core runs any process at EL0 with that process's tables (verified in `threads.rs`); shared core state behind one lock; idle cores sleep until woken (`QEMU_SMP=4 guest/web.sh`, `QEMU_SMP=4 guest/containers.sh`)
- [x] Per-process page map behind `mmap`/`munmap`/`mremap`/`mprotect`/`madvise`: 4 KiB pages, level-3 tables, W^X by construction, partial unmap, zero on reuse (verified `PageMap` in `mmu.rs`; `guest/web.sh`). Moving memory chunks between containers on demand is still to do
- [ ] Wait queues and timers instead of retry-polling
- [ ] EEVDF-style fair share across the pool
- [x] Threads: `clone`, futex (wait, wake, requeue, timeouts), per-thread context, sleeps; verified thread table (`threads.rs`: one thread per core, each thread under its own task's page tables, futex isolation, kill and quiet before memory is reused); threads of one task run on several cores at once; cross-core unmap tested (`QEMU_SMP=4 guest/threads.sh`). TLB shootdown checked in Arm's VMSA memory model (`tests/tlb_litmus.py`: a thread on another core stops, cannot read the frame's new data, cannot write into it after the wipe). Still to do: frames reused across containers
- [x] Ring I/O interface for UDP (submission/completion rings in the container's memory, one syscall per batch; verified ring arithmetic in `uring.rs`; `guest/uring.sh`). Still to do: completions without a syscall (the core filling rings as datagrams arrive), epoll readiness for a ring
- [x] DNS for containers: `/etc/hosts`, `/etc/resolv.conf` (QEMU's forwarder), ephemeral UDP source ports for allow-listed containers (`guest/udp.sh`). DHCP still to do
- [x] HTTP/3 (QUIC, h3) over the ring interface: quinn + h3 with rustls on the `ring` provider inside the container, its datagrams through the core's UDP rings from a thread of its own (`guest/h3.sh`). Still to do: GSO-style batches (several datagrams per send entry), IPv6
- [ ] Multiqueue NIC (virtio-pci MSI-X), per-core interrupt routing, flow steering from the port table
- [ ] Boot on AWS Graviton (Nitro), where devices are PCI with no virtio:
  - [x] NVMe disk: verified queue pair and commands (`nvme.rs`), volumes on it (`guest/nvme.sh`)
  - [x] GICv3: distributor, redistributors, system-register CPU interface, affinity routing (`guest/gic.rs`, `guest/gic3.sh`)
  - [x] GICv3 ITS for MSI-X: each PCI device's vectors are events of its own ITS device, LPIs from 8192, moved to the core that watches the card (`guest/gic.rs`, `hw::its_lpi`; `guest/gic3.sh`, `unit/src/tests/pci.rs`). Device ids are bus 0's requester ids (QEMU's `msi-map` is the identity); Graviton's come from ACPI's IORT, with the UEFI work
  - [ ] ENA network card: verified admin, transmit and receive rings (`ena.rs`), tested against a model of the card (`unit/src/tests/ena.rs`); the core's network stack runs on it when there is no virtio-net card (`guest/phy.rs`, polled; `unit/src/tests/phy.rs`); still to do: a run on an instance. The driver puts descriptors in host memory: the card's low-latency queue (LLQ), which AWS recommends on Nitro v4 and later for speed, is still to do
  - [ ] UEFI boot and ACPI discovery; memory map, ECAM and BARs above 4 GiB from firmware. Done: an EFI loader (`uefi/`) that copies the firmware's ACPI tables into the core's memory (`hw::ACPI_MAGIC`), loads the core and starts it as a direct boot would, at EL1 or EL2; the core reads the tables (MADT: the GIC, its ITS and the cores; MCFG: ECAM; the DSDT's host bridge `_CRS`: the memory window; IORT: requester ids to ITS device ids), tested on QEMU's own tables (`unit/src/tests/acpi.rs`) and booted through QEMU's edk2 (`guest/uefi.sh`). Also done: the console from the SPCR (a PL011, or a 16550 as on Graviton), and the core's memory from the UEFI memory map, up to the first memory the firmware keeps (`guest/uefi-memory.sh`: 256 MiB to 5 GiB); the loader prints the tables and the map for a first boot. And a host bridge's window at 3..4 GiB: the core maps that gigabyte as its second device gigabyte and puts BARs in the top of Graviton's window, 0x8000_0000..0xffff_ffff (`hw::PCI_HIGH`, `unit/src/tests/acpi.rs`). Still to do: RAM above 4 GiB (reported, not used), devices behind root ports (a metal instance's), a `_CRS` that is a method, and a run on an instance
- [ ] Virtual machines (design: `hyp/README.md`; the spike, `hyp/run.sh`, boots Linux to a shell under its own EL2 code):
  - [x] The core runs at EL2 with VHE where it is started there and the CPU has it, at EL1 otherwise (`guest/asm/el2.S`, `guest/el2.sh`)
  - [x] A VM is a process, its vCPU a thread: world switch, stage 2 onto its own memory units, the virtual GICv3 and timer, PSCI, a 16550 console (`guest/vm.rs`, `guest/vm.sh`). The stage-2 confinement proof (`src/stage2.rs`), `run_vcpu` in `tests/asm_proof.py`, and the proof that the emulated devices, SGIs and PSCI act only on the guest's own RAM, disk and vCPUs (`src/vdev.rs`) are done. Still to do: a Linux distribution kernel
  - [ ] virtio backends for guests: the virtio-mmio transport and a console are done (`Virtio` in `guest/vm.rs`; the device walks the guest's rings as untrusted input, and a ring outside the guest's RAM stops the device, not the guest: `guest/vm.sh`). And a disk: a VM's `/dev/vda` is its process's volume (`vol=<KiB>`), raw, in 4 KiB blocks, and lasts from run to run. And a network card: a VM with ports (`net=`) is its own TCP server, a `netd` serving its own process, so the verified `netd` rules decide what reaches it (TCP to its ports, ARP replies) and what it may send (ARP, TCP from its ports, as the core's MAC and address). Still to do: UDP, and outgoing connections (the guest's ephemeral ports are not held)
  - [x] SMP guests: up to four vCPUs (`vcpus=`), each a thread of the VM's process, started by the guest with PSCI CPU_ON; virtual SGIs between them (the core running the target is interrupted), SPIs to vCPU 0; shared devices and the virtual distributor under a per-VM lock (`guest/vm.sh`: two vCPUs on two cores, four on one core beside a spinning process)
  - [x] Per-tenant VMs: VMs of different tenants side by side, each with its own memory units and stage 2, vCPUs, tenant CPU cap and restarts (`guest/vm.sh` scenario 6). A VM is a process, so the tenant rules for processes (CPU, heap, disk, ports) apply to it as they stand
  - [ ] Bare metal on Graviton; SMMUv3 and PCI passthrough; a GPU driver VM
- [ ] Bare metal on a Raspberry Pi 5 (`pi5/README.md`), to run the core's own MMU, cache, GIC, timer and SMP code on real silicon:
  - [x] The `pi5` build: `kernel8.img` that moves itself and the device tree into place (`guest/asm/pi5.S`, run on Unicorn by `tests/pi5_boot_test.py`), the device gigabyte at 0x10_4000_0000 (`mmu::DEV_PA`, both layouts verified), the debug UART, the GIC-400, A76 core numbering for PSCI, the watchdog, programs staged by the firmware (`pi5/mkstage.py`), booted once from Linux with tryboot (`pi5/install.sh`). Booted on a board on 2026-12-08: the firmware wants no `device_tree_address` and loads the programs only below 1 GiB (`pi5_stage` copies them up)
  - [x] Results without a console: at exit the core leaves its console log in its last MiB of RAM (`guest/ramlog.rs`, layout verified in `ramlog.rs`), which survives the warm reset; the Pi's Linux reserves that MiB (`pi5/lab-ramlog.dts`), reads it through `/dev/mem` and posts it to GitHub as an issue (`pi5/report.sh`, a token only Linux holds). The core never writes the boot card. Threads and hello pass on the board (2026-12-08); shootdown ends with `restarts=0` now, still to rerun
  - [ ] getrandom from the BCM2712's RNG200; Ethernet through RP1 (Cadence GEM over PCIe)
- [ ] Shared pool cores with per-container budgets (later; no overcommit until then)

## Security items to resolve

1. [x] **Copy-in-once.** Holds by construction: the glue (`linux.rs`, `sock.rs`, `vfs.rs`) touches app memory only through the verified `sys.rs` (`read_user` returns an owned copy; `write_user`/`clear_user` write bounded ranges), and has no raw pointer to user memory. Keep it so: a grep in CI that fails if the glue gains an `unsafe` user pointer is still to add.
2. [ ] **Residual data between containers.** FP/SIMD state is saved per process already; add a test that a restarted process starts with zeroed FP state. Zero struct padding copied to the app (`stat`, `sockaddr`, `epoll_event`). ASID reuse only after a flush.
3. [ ] **Unverified glue.** Done so far: the gate for untrusted `netd` messages (`netd_msg.rs`, verified); owner-checked socket handles (tested at boot, not proved). Still to do: fd/socket state machines, filesystem overlay structure, syscall argument decoding. Move syscall argument decoding under proof; fuzz the syscall ABI from EL0.
4. [ ] **Resource exhaustion inside the core.** Every core allocation made on a container's behalf is charged to a per-container budget (socket buffers, overlay, reassembly, netd messages); flood limits for interrupts and packets.
5. [ ] **Speculation (Spectre v1).** Index masking or `csdb` inside the verified index helpers (`fd_index`, port lookup, ring indices).
6. [ ] **Concurrency bugs in the core.** Fixed global lock order, small shared state, each shared structure proved; litmus-check the few shared primitives against Arm's memory model.
7. [ ] **Trusted base.** Reproducible builds; a written list of what is trusted rather than proved (Verus, rustc, assembly, QEMU, device).
8. [ ] Parked: PAC/BTI/MTE, Sail/Isla cross-check of `mmu::walk`, IPv6.
