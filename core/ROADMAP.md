# Roadmap and open security items

What is done lives in `ASSURANCE.md`. This file is what is still to do, in
rough order. Tick an item when it lands.

## Design decisions so far

* The Linux ABI stays in the core as long as the core is fully verified.
* One task model on arm and in the browser: many tasks per CPU, each with its own memory (on arm, its own page tables). Each task is pinned to one core (verified, `threads.rs`); a container owns whole 2 MiB memory chunks exclusively (no memory overcommit, no lending for now).
* High-throughput I/O goes over shared rings on the verified UDP path; TCP runs in each app (smoltcp linked in behind the libc socket calls, `tcp=own`).
* Threads are kept for compatibility with real software (`clone`, futex), but a process's threads share its one core: no multicore threading. A program scales out by running more copies of it, each pinned to a core of its own.
* Per-core ownership, no lock shared between cores where it can be avoided: each core owns the state of the processes pinned to it (sockets, files, process records), and what the cores still share (the network card, ports, memory chunks, tenants) moves to per-core queues, lock-free tables or messages. Networking becomes zero-copy. The plan, in stages: `PERCORE.md`.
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
  - [ ] UEFI boot and ACPI discovery; memory map, ECAM and BARs above 4 GiB from firmware. Done: an EFI loader (`uefi/`) that copies the firmware's ACPI tables into the core's memory (`hw::ACPI_MAGIC`), loads the core and starts it as a direct boot would, at EL1; the core reads the tables (MADT: the GIC, its ITS and the cores; MCFG: ECAM; the DSDT's host bridge `_CRS`: the memory window; IORT: requester ids to ITS device ids), tested on QEMU's own tables (`unit/src/tests/acpi.rs`) and booted through QEMU's edk2 (`guest/uefi.sh`). Also done: the console from the SPCR (a PL011, or a 16550 as on Graviton), and the core's memory from the UEFI memory map, up to the first memory the firmware keeps (`guest/uefi-memory.sh`: 256 MiB to 5 GiB); the loader prints the tables and the map for a first boot. And a host bridge's window at 3..4 GiB: the core maps that gigabyte as its second device gigabyte and puts BARs in the top of Graviton's window, 0x8000_0000..0xffff_ffff (`hw::PCI_HIGH`, `unit/src/tests/acpi.rs`). And a disk image for an instance, built and booted from NVMe under edk2 in CI (`images/graviton.sh`, `images/graviton-test.sh`, `.github/workflows/graviton-image.yml`), with the loader's tables in hex for the unit tests, a run deadline, a boot limit and power-off on every end; the AMI is registered by hand once an AWS role is set. And RAM above 4 GiB as process memory, from the map's runs (`guest/uefi-memory.sh`, `guest/bigmem.sh`). And devices behind PCIe root ports, each given bus `slot + 1` and its slot's part of the window (`guest/rootport.sh`: network through the GICv2m frame and the ITS, NVMe and virtio-blk; `images/graviton-test.sh` boots from NVMe behind a port). And up to 64 cores on a GICv3 (eight on a GICv2), numbered by Aff1 where MPIDR.MT is set as on Graviton, SGIs past Aff0 15 through the range selector (`QEMU_SMP=20` in `guest/gic3.sh`). Still to do: a `_CRS` that is a method, and a run on an instance
- Dropped (2026-12): hosting virtual machines (the core at EL2, a VM as a process) and the bare-metal build for a Raspberry Pi 5. The core is a guest under KVM or QEMU, at EL1, and nothing else; both are in the history before this change
- [ ] x86-64, as a guest under KVM or QEMU with virtio devices (QEMU `-M q35`; no bare metal, no hypervisor). Proofs are shared except where they have to be per architecture: the page tables and the entry code get x86 proofs of their own:
  - [x] Boot to a console and run the verified disk and network drivers: PVH entry, long mode, COM1, the TSC, PCI through ECAM (`guest/arch/x86_64.rs`, `hw.rs` `platform`; `guest/run.sh x86_64`, `guest/httpd.sh x86_64`, under KVM in CI where the runner has it)
  - [x] The architecture layer split out of `guest/core.rs` on Arm, with no change in behaviour: a thread's saved registers, entering it and the trap that ends its run, the installed tables and the TLB are `mod user` (`guest/arch/aarch64_user.rs`); the timers, the idle wait and the interrupt numbers are in `arch`; the interrupt controller is `mod intc` (`guest/gic.rs`). `core.rs` has no instruction of its own left
  - [x] One memory layout for both: the x86-64 guests are linked at the aarch64 guests' addresses (from 0x4000_0000; the machine's first gigabyte of RAM is left alone) and every device register is in the gigabyte from 0xc000_0000, so the layout in `src/mmu.rs`, the loader addresses and the process window need no x86 variant
  - [ ] Four-level page tables with their own Verus proof of the same isolation policy (the layout and `PageMap` stay shared; the entry format and the walk are per architecture)
  - [ ] One process on one core: GDT, IDT, TSS, `syscall`/`sysret`, the x86-64 Linux system call numbers, `arch_prctl`, the vDSO; the web server answers
  - [ ] x2APIC, the TSC-deadline timer, MSI-X, starting the other cores, IPIs; the guest tests under KVM in CI
  - [ ] The entry and MMU proofs on the x86 binary, their planted bugs, and the panic audit
  - [ ] Speculation mitigations between tenants; an AWS x86 instance (UEFI, ACPI, NVMe, ENA)
- [ ] Shared pool cores with per-container budgets (later; no overcommit until then)

## Security items to resolve

1. [x] **Copy-in-once.** Holds by construction: the glue (`linux.rs`, `sock.rs`, `vfs.rs`) touches app memory only through the verified `sys.rs` (`read_user` returns an owned copy; `write_user`/`clear_user` write bounded ranges), and has no raw pointer to user memory. Keep it so: a grep in CI that fails if the glue gains an `unsafe` user pointer is still to add.
2. [ ] **Residual data between containers.** FP/SIMD state is saved per process already; add a test that a restarted process starts with zeroed FP state. Zero struct padding copied to the app (`stat`, `sockaddr`, `epoll_event`). ASID reuse only after a flush.
3. [ ] **Unverified glue.** Done so far: the gate for the frames an app sends (`egress.rs`, verified); owner-checked socket handles (tested at boot, not proved). Still to do: fd/socket state machines, filesystem overlay structure, syscall argument decoding. Move syscall argument decoding under proof; fuzz the syscall ABI from EL0.
4. [ ] **Resource exhaustion inside the core.** Every core allocation made on a container's behalf is charged to a per-container budget (socket buffers, overlay, reassembly); flood limits for interrupts and packets.
5. [ ] **Speculation (Spectre v1).** Index masking or `csdb` inside the verified index helpers (`fd_index`, port lookup, ring indices).
6. [ ] **Concurrency bugs in the core.** Fixed global lock order, small shared state, each shared structure proved; litmus-check the few shared primitives against Arm's memory model.
7. [ ] **Trusted base.** Reproducible builds; a written list of what is trusted rather than proved (Verus, rustc, assembly, QEMU, device).
8. [ ] Parked: PAC/BTI/MTE, Sail/Isla cross-check of `mmu::walk`, IPv6.
