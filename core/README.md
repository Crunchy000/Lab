# virtio-blk (and virtio-net)

**Try it:** `./demo.sh` runs the proofs, a real tokio + hyper server at EL0
answering HTTP/1.1 and HTTP/2, and two isolated processes with one attacked.
[ASSURANCE.md](ASSURANCE.md) says what is proven, what is tested and what is
trusted, and [PROVEN.md](PROVEN.md) explains the proven design properties in
plain words.
**In the browser:** [`wasm/`](wasm/README.md) builds the verified pointer
checks and file store for WebAssembly and uses them as the WASI 0.3 host of
native wasm tasks in a web page.

virtio-blk and virtio-net drivers written in safe Rust and formally verified
with [Verus](https://github.com/verus-lang/verus). They run **inside aarch64
virtual machines** (QEMU `-M virt`; the two driver guests on x86-64 too, QEMU `-M q35`) and drive QEMU's real devices over
**virtio-pci** (with an MSI-X vector per queue, through the GICv2m frame or a GICv3 ITS). The same verified source is built once with Verus for the
proofs and once as a bare-metal guest. The port of the isolation core to
x86-64 has started ([`ROADMAP.md`](ROADMAP.md)): the two driver guests run
there, its four-level page tables have their proof of the same isolation
policy (`src/mmu_x86.rs`), and the core itself runs programs in ring 3
and contains the same attacks (`guest/isolation.sh x86_64`): its native
web app, and Linux programs built for x86-64 (a Rust std program,
threads, the tokio web server, two processes isolated from each other;
`src/abi_x86.rs` turns x86-64's system calls into the ones the core
knows), on as many cores as the machine has, with the network card's
MSI-X interrupt. The proofs on the x86-64 binary are next.
On top of the network driver, a [picoserve](https://github.com/sammhicks/picoserve)
web server runs inside the VM and the host fetches pages from it
([below](#picoserve-over-the-verified-virtio-net-driver)). And a small
**verified isolation core** can run that web server unprivileged, so a
panic, a stray pointer or a hang in the app is contained and the app is
restarted ([below](#isolation-core-the-app-at-el0)).

The split virtqueue at the centre of virtio is a pair of lock-free rings in
memory that the driver and the device share. So this is the SPSC ring from
[`verus-multicore`](../verus-multicore), except that the other end is a device
instead of a verified thread, and the memory is split so that each side can
only read the other side's half:

```
                 descriptor table + avail ring
   driver  ───── written by the driver, read-only for the device ─────▶  device
   (verified)                                                          (QEMU, untrusted)
           ◀──── used ring: written by the device, read-only for the driver ──
```

| File | Lines | Role |
|---|---|---|
| `src/virtq.rs` | ~780 | **Verified** split virtqueue: descriptor allocation, chain building, publishing, completions |
| `src/blk.rs` | ~310 | **Verified** virtio-blk: device initialization and request format |
| `src/net.rs` | ~320 | **Verified** virtio-net: initialization with two queues, receive and transmit buffer format |
| `src/nvme.rs` | ~670 | **Verified** NVMe driver over generic PCI (the disk of an AWS Nitro instance): submission and completion queue pair, initialization order, Read/Write commands with PRPs covering exactly the caller's buffer |
| `src/ena.rs` | ~640 | **Verified** ENA driver over generic PCI (the network card of an AWS Nitro instance): admin, transmit and receive rings, initialization order, one descriptor per frame covering exactly the frame or the receive buffer, received lengths checked |
| `src/mmu.rs` | ~400 | **Verified** aarch64 page tables: the app can reach only its own memory, for every one of the 2^32 addresses |
| `src/slots.rs` | ~190 | **Verified** capped slot table behind the descriptor table: never over its cap, never overwrites a live entry |
| `src/threads.rs` | ~900 | **Verified** thread table, each task pinned to one core (two threads of a task never on cores at once): one thread per core, each under its own task's page tables (a core switches tables only when empty); futex wakes stay inside a task; a killed task's threads never run again and its memory is reused only once none is left |
| `src/netown.rs` | ~1200 | **Verified** network ownership: a socket answers only to its process, a datagram reaches only the socket of its port's holder, an app sends UDP only from UDP ports it holds and larger datagrams only as one whole packet of its own for the core to fragment, a TCP frame reaches only its port's holder or a member of the one-tenant group that holds it, an app sends TCP only from its own ports or its group's, the raw device only on a single-process machine |
| `src/files.rs` | ~700 | **Verified** overlay storage: the disk limits (bytes, file size, entries) always hold, reads and writes stay inside the file |
| `src/bundle.rs` | ~260 | **Verified** signed task bundles: admitted exactly when signed by the pinned release key over every signed byte and inside the core's limits; never reads outside the bytes |
| `src/lms.rs`, `src/sha256.rs` | ~450, ~240 | **Verified total** post-quantum signature check, HSS/LMS (RFC 8554) over SHA-256: no out-of-bounds read, overflow, panic or unbounded loop for any key or signature; correctness tested against the RFC's vectors |
| `src/envelope.rs` | ~240 | **Verified** tenant envelopes: the LOAD gate lets only a tenant's control task load, only into that tenant's own workloads, only into an image slot no other process uses; the LOGS gate lets only that control task read logs, only its own tenant's; fixed at boot |
| `src/elf.rs` | ~230 | **Verified** ELF check, at boot and for LOAD: never reads outside the image, every segment inside the bytes and the app window, no write+execute segment, entry in the window |
| `src/capgate.rs` | ~70 | **Verified** gate between a task and the system-call layers: a task limited to the capability ABI (`abi=cap`, `CAPABI.md`) reaches only it (`svc #2`, WASI preview 1's calls on descriptors it was granted); any other call stops it unread. Every other task is answered as before |
| `src/sys.rs` | ~150 | **Verified** syscall boundary: every app pointer and length is checked before the core touches memory |
| `src/nospec.rs` | ~220 | Speculation hardening: `index` (a select and `CSDB` after a bounds check; **verified** spec, trusted instruction), the address clamp for user copies, and which branch-history clearing each Arm core needs (unit-tested against Linux's lists). See ASSURANCE.md, "Side channels" |
| `src/vmem.rs` | ~680 | **Verified** memory syscalls (brk, mmap, munmap, mremap, mprotect, madvise): no panic or wraparound for any arguments, memory handed out only from the brk heap and the mmap area |
| `src/abi.rs` | ~380 | **Verified** decoding of the structures syscalls pass in app memory (timespec, iovec, msghdr, sockaddr_in, epoll_event, pollfd): no panic or wraparound |
| `src/abi_x86.rs` | ~480 | **Verified** (no panic or wraparound) translation of x86-64's Linux system calls into the aarch64 calls the core knows: the numbers, the older calls (`open`, `stat`, `poll`, ...), `clone`'s argument order; x86-64's `struct stat` and packed `epoll_event`. That the numbers and layouts are Linux's is checked by unit tests, some against the kernel running them |
| `src/hw.rs` | ~1900 | **Trusted** boundary: typed access to shared memory and registers, with specs; the virtio-pci and virtio-mmio register layouts behind `Transport`, with generic PCI (bus 0, BARs, capabilities, MSI-X through GICv2m or a GICv3 ITS) under virtio-pci; NVMe controller registers and queue memory; the machine from its device tree or ACPI tables (MADT, MCFG, DSDT `_CRS`, IORT, SPCR) and the UEFI memory map; ENA registers (readless register reads, reset, admin and event queues) and ring memory; plus the `Bus` transports (guest, host qtest, unit-test model) |
| `src/scenario.rs` | ~170 | Unverified device test, shared by the host harness and the guests |
| `src/test.rs` | ~30 | Host harness: runs the scenario over QEMU's qtest port |
| `uefi/` | ~450 | The EFI loader: boots the core from UEFI firmware (AWS Graviton, QEMU's edk2), handing it the ACPI tables and the memory map in place of a device tree (`guest/uefi.sh`, `guest/uefi-memory.sh`) |
| `guest/` | ~2200 | Bare-metal VM guests: per-arch boot, console, exit and clock, the interrupt controller (GICv2 or GICv3 with its ITS, `gic.rs`), a heap, the blk test (`main.rs`), the web app (`server.rs`) run directly (`httpd.rs`, `phy.rs`) or at EL0 under the isolation core (`core.rs`, `app.rs`, `user/`) |
| `src/life.rs` | ~520 | **Verified** process lifecycle: running, ending, backing off, reloading, done; a container's memory is reloaded only once the thread table says no thread of it is left; crash-loop backoff (1 s doubling to 60 s after 3 quick crashes); never past `restarts=N`; rollback of a program on trial only to a kept one |
| `src/spsc.rs` | ~810 | **Verified** lock-free single-producer, single-consumer ring (from `verus-multicore`): no slot read before it is written or reused while unread; what comes out is a prefix of what went in, in order. The network card's per-core send rings |
| `src/rfree.rs` | ~260 | **Verified** lock-free stack of blocks freed by a core that does not own them (many pushers, one taker who takes all): a block's link is written before it is published and never after, and the owner's walk visits each published block once, in order, and ends. Each heap arena's and core cache's remote frees (`guest/rt.rs`) |
| `src/heap.rs` | ~260 | **Verified** heap reserve: one segment per container, never overlapping; an emptied segment has room for a whole call |
| `src/pages.rs` | ~530 | **Trusted** piece storage for overlay files (4 KiB pieces, zeros take no memory), fuzzed against a model and unit-tested (`unit/`). Reads and writes copy a piece at a time: which bytes go to which piece is **verified**, the copy inside one piece is trusted |
| `tests/mutants.py` | | Plants 304 bugs and requires Verus to reject each one |
| `tools/panic_audit.py` | ~600 | Finds every branch to the panic handler in the linked core (aarch64 or x86-64) and requires each to be proven unreachable (Verus), library-internal or an allocation failure; `tests/panic_mutants.py` plants panics it must catch |

## What is proven

These hold for **any device behaviour**. Nothing the device writes (used ring,
status bytes, read data, config) has a spec, so the proofs cannot depend on it.

**Shared-ring protocol (`virtq.rs`)**

* **Ownership partition.** Every descriptor is either free (on the driver's
  free stack) or owned by exactly one in-flight request, never both and never
  two. The ghost map `own` records which, and `VirtQueue::wf` is the invariant.
* **No writes to memory the device is reading.** From publication until the
  device reports a chain in the used ring, its descriptors are *locked*, and
  `VqMem::write_desc` requires an unlocked descriptor. So the driver provably
  never modifies a descriptor the device may be reading.
* **The device only sees complete, well-formed chains.** `VqMem::publish`
  (the `avail.idx` store) requires that the chain at the new avail slot is
  already fully written, stays in bounds, terminates (no cycles), and shares no
  descriptor with any chain the device already owns. The chain the device would
  walk is exactly the buffer list the caller passed (`device_view(h) == bufs`).
* **Exactly-once completion.** `pending()` maps each in-flight head to the
  caller's token. `submit` adds exactly one entry; `poll` removes exactly the
  one the device names and returns the token that was submitted with it.
* **Untrusted used ring.** An id that is out of range, an id that is not in
  flight (for example a duplicate completion), and a `used.idx` jump larger than
  the queue are all reported as `DeviceBug`. The queue then refuses further
  work, and its invariants still hold.

**virtio-blk (`blk.rs`)**

* **Initialization follows virtio 1.2 §3.1.1.** The `Transport` ghost `Phase` only
  allows reset → ACKNOWLEDGE → DRIVER → negotiate → FEATURES_OK → re-read and
  confirm → queue setup → DRIVER_OK. The driver accepts only features that the
  device offered (`f & offered == f`, proven with `bit_vector`) and requires
  VERSION_1.
* **Every request the device can see is well formed per §5.2.6**
  (`request_ok`): a 16-byte device-readable header that encodes the right type
  and sector (little-endian), a data buffer whose direction matches the request
  (device-writable for reads, device-readable for writes), a 1-byte
  device-writable status, and a sector range inside the disk.
* **Buffer ownership round trip.** A request's `DmaBuf`s are not `Clone`. They
  move into the queue on `submit` and come back, exactly once, from `poll`, and
  the spec says they are the same buffers for the same sector and direction.
  While the device holds them, the driver cannot touch them.

**virtio-net (`net.rs`)**

* **Initialization** follows the same §3.1.1 state machine, accepts only
  VERSION_1 and MAC (no offloads, no merged buffers), and cannot reach
  DRIVER_OK until **both** the receive and the transmit queue are set up: the
  `Transport` spec now knows the device type, and `queues_needed` says how many
  queues each type must have ready.
* **Every receive buffer the device can see** (`rx_ok`) is one
  device-writable descriptor of at least 1526 bytes, enough for the 12-byte
  `virtio_net_hdr` plus a full 1514-byte frame (§5.1.6.3).
* **Every transmit buffer the device can see** (`tx_ok`) is one
  device-readable descriptor covering exactly the header plus the frame
  (1 to 1514 bytes), inside the buffer, with the header zeroed: no checksum
  offload and no GSO are ever requested (§5.1.6.2).
* **Received lengths are untrusted.** A used-ring length shorter than the
  header or longer than the buffer comes back as `Rx::BadLength`; a frame
  handed up always lies inside its buffer.
* **Buffers round trip exactly once,** each on the queue it was posted on.

**NVMe (`nvme.rs`)**, the disk on AWS Nitro, where there is no virtio

* **No writes to memory the device is reading.** A submission queue entry
  is locked from the tail doorbell that hands it over until its command's
  completion is read, and `NvmeQ::write_sqe` requires an unlocked slot; the
  command identifier is the slot. At most `size - 1` entries are the
  controller's at once (NVMe §4.1.2), so a full queue never reads as empty.
* **Exactly-once completion, untrusted completions.** Each command
  completes once, with its own buffer; a completion naming a slot out of
  range or not in flight is a `DeviceBug`, and the queue then stops.
* **Every Read and Write the controller can see** (`io_ok`) is of namespace
  1, inside it, a whole number of its blocks starting on one, with PRP1,
  PRP2 and, past two pages, the PRP list PRP2 points to covering exactly
  the caller's page-aligned buffer (up to 128 KiB, less if the
  controller's MDTS says so), and writes carry Force Unit Access.
* **Initialization in order** (NVMe §3.5.1): disabled before the admin
  queue is set, enabled only after.

**ENA (`ena.rs`)**, the network card on AWS Nitro, laid out as the Linux
driver's published headers describe it (QEMU has no ENA: it is tested
against a model of the card, `unit/src/device/ena.rs`)

* **No writes to memory the card is reading.** The admin queue and the
  transmit and receive rings work as the NVMe queues do: a descriptor is
  locked from the doorbell until its completion is read, the request id is
  the slot, at most `size - 1` descriptors are the card's at once, each
  buffer comes back exactly once, and a completion naming a slot out of
  range or not in flight is a `DeviceBug` that stops the ring.
* **Every descriptor the card can see is one whole packet in one buffer**:
  a frame being sent covers exactly the frame (1 to 1514 bytes) inside its
  buffer (`tx_ok`); a receive buffer is posted whole and holds a full
  frame (`rx_ok`); every address is inside the card's 48-bit reach.
* **Received lengths are untrusted.** An empty frame, one longer than its
  buffer, or one spread over several buffers comes back as
  `Rx::BadLength` with its buffer.
* **Initialization in order**: the card is reset before it is given its
  admin queue, and a transmit or receive ring gets descriptors only after
  the card has created it and named a doorbell inside its registers.

**Isolation core (`mmu.rs`, `sys.rs`)**: see
[below](#isolation-core-the-app-at-el0).

Result: `verified: 955  errors: 0`.

## Proofs have teeth: mutation check

`tests/mutants.py` plants 304 realistic bugs, one at a time, and requires
Verus to reject each one with a verification error:

| Area | Planted bug |
|---|---|
| ring | `avail.idx` published before the ring slot is written |
| ring | last descriptor keeps the NEXT flag (the device walks off the chain) |
| ring | descriptor links to itself (the device loops forever) |
| ring | free stack not shrunk, so in-flight descriptors stay allocatable |
| ring | no free-descriptor check |
| ring | used-ring id trusted without a range check |
| ring | descriptors recycled while the device may still read them |
| ring | descriptor double-free on completion |
| blk | read request marks its data buffer device-readable |
| blk | read request sent with the write opcode |
| blk | sector written at the wrong header offset |
| blk | no end-of-disk check |
| init | DRIVER_OK set instead of FEATURES_OK |
| init | FEATURES_OK not re-read before the queue is set up |
| init | driver accepts a feature the device did not offer |
| net | receive buffer posted device-readable |
| net | receive buffer smaller than a full frame accepted |
| net | transmit header left uninitialized (stale offload flags) |
| net | transmit length not checked against the buffer |
| net | transmit descriptor omits the virtio-net header |
| net | received length trusted without checking that it fits the buffer |
| net | DRIVER_OK before the transmit queue is set up |
| mmu | app region starts one 2 MiB block early, opening the core's last block to the app |
| mmu | core memory mapped with EL0 access |
| mmu | core memory executable by the app (UXN clear) |
| mmu | app memory executable by the core (PXN clear: ret2user) |
| mmu | device memory (virtio, GIC, UART) open to the app |
| mmu | an unused level-1 entry points at a table nobody built |
| mmu | the builder's app range is off by one |
| mmu | half of the core region left unmapped |
| sys | user pointer checked but not its length |
| sys | `write_user` ignores the app's buffer capacity |
| sys | ELF segment placed without a range check |
| threads | dispatch ignores the core's page tables (a thread runs under another task's tables) |
| threads | install switches a core's tables while a thread (running or dying) is on it, or records them for the wrong core |
| threads | exit changes a core's recorded tables (outside install) |
| threads | dispatch puts a second thread on a core that is already running one |
| threads | a waiting thread is dispatched |
| threads | a new thread takes a slot that holds a live thread |
| threads | futex wake wakes another container's thread at the same address, ignores the address, or wakes more than asked |
| threads | futex requeue moves another container's waiter |
| threads | kill leaves a waiting thread to run later, or forgets one still on a core |
| threads | `quiet` ignores dying threads (memory wiped while one still runs) |
| threads | exit frees, or park and wait accept, a thread on another core |
| network | raw device calls allowed with several processes; a handle, bind, close or send working on another process's socket; a datagram delivered by port alone, or to the owner's socket on another port; a dead process keeping its UDP ports; UDP bind ignoring the allow-list |
| network | a TCP frame routed by port number, not holder; a group's port routed to another group, or a block's to a group number; a port group taking in another tenant's process; a process using another's port or any group's; an app sending fragments, UDP from a port it does not hold, or a large datagram that is not exactly one packet of its own; a source port read without the IP header length |
| disk | a file growing past the per-file limit, a write or truncate past the total, a write not charged, a deleted file's bytes not given back, an entry past the limit, a read one byte too long, a write at the wrong offset, a base file over the size limit copied in |
| tenants | LOAD allowed into another tenant's process, from a process that is not a control task, into a control task, or into a process whose image slot another process shares; slot sharing checked only below the target; the gate's spec without the tenant |
| ELF | a segment's file range, start or end not checked; a write+execute segment accepted; the entry point outside the window; no cap on segments; a program header read past the image |

## Running in VMs

```sh
./verify.sh                # proofs, host test, all guests (blk and web server)
./verify.sh --verify       # proofs only
guest/run.sh               # blk driver in a VM guest
guest/httpd.sh             # picoserve guest
guest/run.sh x86_64        # the same two on x86-64 (QEMU -M q35; under KVM on an x86-64 host that has it)
guest/httpd.sh x86_64
guest/isolation.sh         # isolation core + app at EL0, attacked from the host
guest/isolation.sh x86_64  # the same on x86-64, the app in ring 3
guest/clock.sh x86_64      # wall clock and the vDSO on x86-64
guest/linux.sh x86_64      # Linux programs on the x86-64 core: a std program,
guest/threads.sh x86_64    #   threads,
guest/web.sh x86_64        #   the tokio + hyper server,
guest/procs.sh x86_64      #   and two processes (QEMU_SMP=4 before any of the last three: four cores)
guest/x86.sh tenants       # any other guest script (tenants, apptcp, objstore, sqlrep, h3, grpcudp, ...) run as the x86-64 core:
                           # x86-64 builds of its programs (QuickJS, CPython and libSQL through Zig), QEMU -M q35
guest/linux.sh             # a std program at EL0 through Linux-style syscalls
guest/web.sh               # a tokio + hyper server (HTTP/1.1, h2c) at EL0, attacked from the host
guest/procs.sh             # two such processes, isolated from each other, one attacked
python3 tests/mutants.py "$(tools/get-verus.sh)"
```

Ready-built images, from `main` every night: the
[`nightly` release](https://github.com/Crunchy000/Lab/releases/tag/nightly) has
the core for KVM/QEMU on any arm64 host and on any x86-64 host, with
checksums and deploy steps ([`images/README.md`](images/README.md)).

| Guest | Machine | Transport | Console / exit | Barriers |
|---|---|---|---|---|
| aarch64 | QEMU `-M virt,highmem-ecam=off` | virtio-pci on the PCI root bus, or virtio-mmio (32 slots at `0x0a00_0000`; `guest/mmio.sh`) | PL011, semihosting (PSCI `SYSTEM_OFF` under KVM: [`guest/kvm/`](guest/kvm/README.md)) | `dmb oshst` / `dmb oshld` |
| x86-64 (`main.rs`, `httpd.rs`, and `core.rs` with its native app or Linux programs) | QEMU `-M q35`, entered through PVH (`guest/qemu-x86_64.sh`) | virtio-pci on the PCI root bus, its configuration space through ECAM at `0xe000_0000`; linked at the aarch64 guests' addresses, above the machine's first gigabyte of RAM | COM1, `isa-debug-exit` | none needed for store-store and load-load (TSO); `mfence` for the full barrier |

`guest/` is a small `no_std` crate that includes `src/virtq.rs`, `src/blk.rs`
and `src/hw.rs` unchanged. Plain `rustc` compiles `verus!` code with every
spec, proof and ghost item erased (vstd with `default-features = false`), so
the guest runs exactly the exec code Verus verified. Everything that differs
the machine (boot, console, exit, clock) is outside the verified code:

* `guest/arch/aarch64.rs`: entry at EL1, FP enabled, MMU and caches on with an identity map before the first store (`asm/boot.S`), stack and BSS set up, PL011, exit by semihosting or (under KVM) PSCI, generic timer. Under KVM on a Raspberry Pi 5: [`guest/kvm/README.md`](guest/kvm/README.md).
* `guest/arch/x86_64.rs`: the PVH entry in 32-bit protected mode, an identity map of the first 4 GiB, long mode, stack and BSS, COM1, exit through `isa-debug-exit`, the TSC measured against the PIT. The driver guests leave interrupts off. For the isolation core it also copies what the loader described (the ACPI tables and the memory map, in the form the EFI loader leaves them on aarch64), and has each core's record and the local APIC's timer; `guest/arch/x86_64_user.rs` and `guest/asm/x86_user.S` are the core's way into ring 3 and back (GDT, TSS, IDT, `syscall`; a Linux program's call comes out of `Ctx::call` as the aarch64 call that does the same, `src/abi_x86.rs`, so the system call code is one for both architectures), and `guest/arch/x86_64_apic.rs` its interrupt controller: each core's local APIC, with a device's MSI-X vector sent straight to one core's. The other cores are started from `guest/arch/x86_64.rs` (`start_secondaries`: INIT and start-up messages, a real-mode page copied below 1 MiB at boot, then the boot core's control registers and the core's own tables).
* `src/hw.rs`: `dmb` barriers (`mfence` on x86-64), the machine's PCI host (from the device tree; on q35 the host bridge is told where to put the configuration space, and the BARs QEMU's firmware assigned are dropped), virtio-mmio window and DMA region, and the register layouts behind `Transport`.

**Transport.** `Transport` (in `hw.rs`) carries the ghost device-status state
machine and the specs that `blk.rs` and `net.rs` are verified against. Behind
it, `Regs` is a virtio-pci device's structures (§4.1) or a virtio-mmio
version 2 register block (§4.2.2); the specs are transport-neutral, so the
verified drivers and queue are the same over both. `Transport::find` looks
on bus 0 of the PCI host the device tree names first, then in the
virtio-mmio slots, as Linux finds both; `Transport::find_nth` takes the
nth of a type, those on the bus by device number before those in the slots
by slot. A device's stable name is its device number on the bus
(`Transport::pci_slot`, written 00:slot.0) or its slot
(`Transport::mmio_slot`). virtio-mmio is what Firecracker gives its guests
by default; its PCI mode (`--enable-pci`) gives MSI-X on Arm only through a
GICv3 ITS, which the core drives (below). A virtio-mmio device's queues
share the slot's level-triggered line (GIC 48 + slot), so per-queue
interrupts to separate cores need PCI. `guest/mmio.sh` runs guest tests
with the virtio-mmio devices (through `guest/qemu-mmio.sh`).
On PCI the core puts each device's BARs in its own 16 MiB of the 32-bit
memory window (there is no firmware to), checks that every structure a
capability names lies there, and points up to 32 MSI-X vectors at the
GICv2m frame (QEMU's has 64 interrupts, from 80): queue q gets vector
q mod the vectors it got, its own GIC interrupt (edge-triggered),
so each queue's interrupt can be sent to its own core
(`Transport::queue_interrupt`). The frame's interrupts are handed out by
device number, each MSI-X device counted for its table (up to 32), so a
device's numbers do not depend on which is switched on first; a device
for which too few are left, or without MSI-X, has its queues share the
INTx line. A GICv3 (QEMU's `gic-version=3`, Graviton) has no GICv2m
frame: there vector v of device number d writes event v to the ITS
(`GITS_TRANSLATER`), as ITS device d << 3 (its requester id), and raises
LPI 8192 + 32 d + v (`hw::its_lpi`), so no count is needed; `guest/gic.rs`
sets up the ITS's tables and command queue and each core's LPI tables,
maps the events when the core asks for the interrupt, and moves one to the
core that watches the card. The PCI part (`PciHost`, `PciDev`) knows nothing of virtio, so other
PCI devices can be built on it. QEMU must put ECAM below 1 GiB, where the
core maps devices: `-M virt,highmem-ecam=off`, which every guest test
passes. Multiqueue (one
receive/transmit pair per core) is not negotiated yet: 32 vectors cover
15 queue pairs and the control queue, one each. The driver polls (`VIRTQ_AVAIL_F_NO_INTERRUPT`); the core asks
the network card for an interrupt only while an idle core sleeps, so that a
frame wakes it.

Each guest runs `src/scenario.rs`:

1. finds the device on the PCI bus, initializes it, and
   checks the capacity
2. checks that out-of-range requests are refused before the device sees them
3. reads the whole 2 MiB disk with 5 requests in flight (5 × 3 descriptors in
   a 16-entry queue) and compares it byte for byte with the expected pattern
4. writes a new pattern over the whole disk and reads it back
5. plays a misbehaving device by writing bogus used-ring entries (an id of 999,
   a duplicate completion, a `used.idx` jump of 1000) and checks that each is
   detected, the queue is fenced off, and nothing panics
6. resets the device and checks that it works again

The guest then exits QEMU, and `guest/run.sh` checks from the host that the
disk image holds what the guest wrote:

```
guest: verified virtio-blk driver, running inside the VM
ok    device up: virtio-pci (MSI-X) block device, 4096 sectors, queue size 16
ok    out-of-range requests refused
ok    read all 4096 sectors, 5 requests in flight, matches image
ok    wrote all sectors and read them back
ok    misbehaving device detected, queue fenced off: used id 999 in a 16-entry queue
ok    misbehaving device detected, queue fenced off: same request completed twice
ok    misbehaving device detected, queue fenced off: used.idx jumps by 1000
ok    device reset and reused after the faults
guest: all tests passed
ok    host-side disk image matches what the guest wrote
```

### Host test over qtest

`./verify.sh --host` runs the same scenario from the host. It starts
`qemu-system-aarch64 -M virt` and drives the device through QEMU's **qtest**
port, so every guest-memory and MMIO access becomes a command on a socket. This
is the fastest way to iterate on the driver. It uses the qtest accelerator when
the QEMU build has one, and otherwise TCG with the CPU stopped (`-S`), which is
what Ubuntu's QEMU needs. `QEMU_ACCEL=tcg` forces the second.

CI is split while the foundations are still moving.
`.github/workflows/core.yml` runs on every pull request: the proofs, the
host test, the checks on the linked binary with the panic audit's ten
planted panics (twelve on the x86-64 core), and that every planted bug still has its place in the
source (`tests/mutants.py --places`; a few minutes in all).
`.github/workflows/core-nightly.yml` runs
nightly and on demand: the mutation check (every planted bug must still be
rejected; four jobs side by side, each with every fourth, `PART=i/4`), the
slower checks on the linked binary, every guest test under QEMU (a job of
its own, where one failing test does not stop the rest) and the fuzzing.
`./verify.sh` runs everything locally. It uses the same pinned Verus weekly
release as `verus-multicore`. A guest test that forwards a host port asks
the kernel for a free one (`guest/port.sh`).

## picoserve over the verified virtio-net driver

`guest/httpd.rs` is a second guest program: an HTTP server built from
picoserve 0.21 and smoltcp 0.14 on top of `src/net.rs`. It runs on `-M virt`
(`-device virtio-net-device`) with QEMU user networking, and `guest/httpd.sh`
reaches it through a host port forward.

```
  host: python http.client ──▶ QEMU user net (hostfwd) ──▶ virtio-net device
                                                                │ rings
  guest:  picoserve ◀── smoltcp TCP/IP ◀── phy.rs ◀── net.rs + virtq.rs (verified)
```

| Piece | Where | Verified? |
|---|---|---|
| Rings, virtio-net init, buffer formats | `src/virtq.rs`, `src/net.rs` | yes |
| smoltcp `Device` over `NetDev` (or `EnaDev` where there is no virtio-net card, as on AWS Nitro): a pool of 1536-byte DMA buffers, 64 posted for receive (128 on an ENA) and 32 for transmit, frames copied in and out | `guest/phy.rs` | no |
| Executor: one task per listening socket (8), all polled in turn after each `Interface::poll`; no wakers needed | `guest/httpd.rs` | no |
| picoserve `Socket` and `Timer` over smoltcp TCP sockets | `guest/httpd.rs` | no |
| Clock: `cntvct_el0` | `guest/arch/` | no |
| TCP/IP and HTTP | smoltcp, picoserve | no |

The verified driver's preconditions are erased in the guest build, so
`phy.rs` keeps them by construction: every buffer is big enough for a full
frame, transmit frames are at most 1514 bytes, and the device is used only
after `init` succeeded. The heap is now a size-class allocator
(`guest/rt.rs`) because a server allocates and frees for as long as it runs.

The guest takes a static address (10.0.2.15/24, gateway 10.0.2.2) and serves:

* `/`: a status page (arch, uptime, request count, frames in and out, device faults caught)
* `/big`: 256 KiB of a fixed pattern, so both rings wrap many times
* `/quit`: replies, then exits QEMU with success once that connection closes

`guest/httpd.sh` checks the page, 20 requests on one keep-alive connection, 8
parallel connections, that the 256 KiB download arrives intact, and that the
guest then shuts down cleanly:

```
ok    GET / from the host:
        Hello from picoserve on a Verus-verified virtio-net driver!
        arch: aarch64
        uptime: 21 ms
        requests: 1
        frames received: 4
        frames sent: 2
        device faults caught: 0
ok    20 requests on one keep-alive connection
ok    8 parallel connections
ok    256 KiB download intact (7803 KiB/s under TCG)
ok    device faults caught: 0
guest: picoserve on the verified virtio-net driver, running inside the VM
ok    clock: generic timer at 62 MHz
ok    device up: virtio-pci (MSI-X) network device, MAC 52-54-00-12-34-56
ok    listening on 10.0.2.15:80 (8 connections at a time)
guest: shutting down after 32 requests (283 frames in, 263 out, 0 device faults)
ok    picoserve served HTTP from the aarch64 guest, which then shut down cleanly
```

## Isolation core: the app at EL0

The web app above runs with the whole machine in its hands: a bug in
smoltcp, picoserve or the app can corrupt the driver's rings, reset the
device or hang the guest. `guest/core.rs` is a small EL1 kernel that takes
the machine back. It owns the virtio-net device, the page tables and the
interrupt controller, and runs the same `server.rs` as a separate program
(`guest/app.rs`) at EL0. The app shares **no** memory with the core: frames
cross on syscalls, and the core copies them.

```
  EL0   app.rs: picoserve + smoltcp + server.rs        0x4800_0000..0x4c00_0000 only
          │ svc: RECV / SEND / WRITE / INFO / EXIT         (mmu.rs: proven)
  ──────────────────────────────────────────────────────────────────────────
  EL1   core.rs ── sys.rs: every pointer + length checked (proven)
          ├── net.rs + virtq.rs: the device and its rings (proven)
          ├── MMU: tables from mmu.rs (proven), installed by trusted code
          └── GIC + virtual timer: 10 Hz watchdog tick
```

**What is proven**

* **Page tables (`mmu.rs`).** `walk` models the MMU: level-1, level-2 and
  level-3 descriptors, block, table and page formats, AP/UXN/PXN and the
  memory-type bits. Inside the app window each process has 4 KiB pages from
  its verified `PageMap` (unmapped, read-only, read-write or read-execute,
  never writable and executable); `lemma_page` proves each page is exactly
  what the map says. `lemma_isolated` proves, for **every** 32-bit virtual address, that
  the tables `build` makes:
  * map it to itself
  * give EL0 read, write or execute access only inside the app region
  * never let the core execute app memory
  * never expose device memory (virtio, GIC, UART) to the app or as code
  * keep the whole core region mapped for the core
  * never contain a table pointer to memory that was not built
* **Syscall boundary (`sys.rs`).** `read_user`, `write_user` and
  `load_segment` are the only ways the core touches app memory. Each checks
  `[addr, addr + len)` against the app region without overflow and against
  the page map (readable pages to read, read-write pages to write), and the
  copy is a trusted function that *requires* that check. With
  `mmu::lemma_range`, that means a syscall never makes the core read or
  write anything the app could not already read or write itself (no
  confused deputy), whatever the app passes. That includes lengths that wrap
  the address space, buffers that straddle the region's end, and pointers
  into the core, the DMA region or device memory.
* **Memory syscalls and syscall structures (`vmem.rs`, `abi.rs`).** The
  memory calls are verified whole and every structure an app passes in memory
  is decoded by verified code, so for any register values an app can pass
  they cannot overflow, wrap, index out of bounds or panic, which would stop
  every container. See [ASSURANCE.md](ASSURANCE.md).
* **No panics after boot (`tools/panic_audit.py`).** Checked on the linked
  binary on every pull request: every branch left to the panic handler is in
  verified code (with its preconditions met by the glue), inside the
  standard library's collections, or an allocation failure; none is open,
  and the boot-only stop is unreachable once the core runs. So no system
  call and no device answer can stop the machine. Heap included: each
  container has its own share of the core's heap; one that uses it up is
  restarted on its own (the verified reserve in `src/heap.rs` lets the call
  in progress finish), and `guest/heap.sh` shows another container serving
  throughout. See [ASSURANCE.md](ASSURANCE.md#no-panics-after-boot-toolspanic_auditpy-on-the-linked-binary).

**What the core does (unverified)**

* **Exception vectors and `run_user`.** These save and restore all 31
  general registers, SP_EL0, ELR, SPSR, FPCR/FPSR and all 32 SIMD registers,
  so an interrupted app resumes exactly.
* **Syscalls.** `RECV` and `SEND` move one frame each, `WRITE` goes to the
  console, `INFO` gives the MAC and the restart count, and `EXIT` ends the
  app.
* **Containment.** On a panic (`EXIT` with a nonzero code), a data or
  instruction abort, an undefined instruction, or 3 s without a syscall
  (watchdog on the virtual timer through the GICv2), the core logs the
  fault, reloads the app from a pristine ELF image that QEMU staged at
  `0x4700_0000` (core memory), and starts it again. The device, its rings
  and the posted buffers are the core's, so they carry on unharmed.

**The test (`guest/isolation.sh`)** attacks the running app from the host:

```
ok    app asked the core to touch memory it may not; every syscall refused:
        refused: SEND the core's own code
        refused: RECV into the core's DMA region
        refused: WRITE a buffer straddling the end of app memory
        refused: SEND with a length that wraps the address space
        refused: INFO into device memory
ok    GET /panic             contained: panicked (exit code 1); app restarted, server back
ok    GET /attack            contained: data abort at 0x40080000 (pc 0x480029d4); app restarted, server back
ok    GET /attack-device     contained: data abort at 0x3f010004 (pc 0x48002cf0); app restarted, server back
ok    GET /attack-privileged contained: undefined instruction at 0x48002f3c; app restarted, server back
ok    GET /hang              contained: hung: no syscall for 3 s; app restarted, server back
ok    256 KiB download intact after 5 restarts
...
core: app exited normally after 5 restarts; 268 frames in, 243 out; powering off
ok    the verified core contained every attack and powered off cleanly
```

`/attack` reads the core's code and then writes over the DMA region where
the virtio rings live. `/attack-device` writes the virtio-net status
register, which would reset the device. `/attack-privileged` reads a
register only the core's level may read (`SCTLR_EL1`; on x86-64 it runs
`cli`). Under `httpd.rs`, with no core, the first two succeed.

`guest/isolation.sh x86_64` runs the same attacks against the x86-64 core
with the app in ring 3: there the faults read `page fault at 0x40080000`
and `general protection fault`, and the watchdog is the local APIC's
timer.

**Trusted, in addition to the list below.** The hardware walk matches
`mmu::walk`, and `mmu_on` installs the built tables where TTBR0 points.
The trap and context-switch assembly, the GIC and timer setup, and the ELF
parser are unverified. A bad segment from the parser still cannot leave the
app region, because each one goes through the verified `load_segment`.
This is aarch64 only for now. TCG does not model caches, so cache
maintenance for the DMA buffers is not exercised.

### Linux-style syscalls: ordinary `std` programs at EL0

`guest/linux.rs` gives the core a Linux system-call layer (aarch64 numbering,
`svc #0`; the core's own five calls moved to `svc #1`). A plain Rust program
built for `aarch64-unknown-linux-musl` (`guest/linux/hello`, static, loaded at
`0x4800_0000`) then runs at EL0 unmodified: `std`, `HashMap`, the musl
allocator.

* **Supported:** `brk`, anonymous `mmap`/`munmap`/`mremap`/`mprotect`/`madvise`,
  `write`/`writev`/`read` on the std fds, `clock_gettime`, `gettimeofday`, `getrandom`, `futex`
  (single thread), `set_tid_address`, signals (accepted, never delivered),
  `ppoll` (std's startup check), `ioctl`/`fcntl`, `exit`/`exit_group`.
  Everything else returns `ENOSYS`, and the first use of each is logged.
* **Memory model.** Each process has a verified page map of 4 KiB pages. The
  loader maps each ELF segment with its own permission (text read-execute,
  data read-write, constants read-only) and a 1 MiB stack; `brk`, `mmap`,
  `munmap` (partial too), `mprotect`, `madvise(MADV_DONTNEED)` and `mremap`
  change pages through the map, new pages read as zero (`mprotect` and
  `madvise` are all or nothing: a range with a page the process does not
  have gets `ENOMEM` and changes nothing), and a request for a
  writable and executable page is refused with `EACCES`. Every pointer an
  app passes goes through `read_user`/`write_user`/`clear_user`, which check
  it against the map.
* **Clocks without a system call (vDSO).** Every process gets one more page
  (`guest/vdso.rs`), read-only and executable, at `0x4be4_0000`, alone in the
  gap between its mmap area and its stack, and its address as
  `AT_SYSINFO_EHDR`. It is a small ELF shared object with
  `__kernel_clock_gettime`, which musl (and Go's runtime and glibc) call
  instead of the system call. It answers the clocks Linux's own vDSO answers
  (realtime, monotonic, and their raw, coarse and boottime variants) from the
  generic timer at EL0, with the core's own arithmetic, so it and the system
  call agree to the microsecond. Under QEMU a read costs about 100 ns instead
  of about 1.8 µs (on x86-64, `__vdso_clock_gettime`: the TSC and
  `IA32_TSC_AUX` through `rdtscp`, `guest/asm/vdso_x86.S`; 84 ns against 2.3 µs), and clock reads had been a third of the system calls a web
  request cost. The CPU-time clocks are still the system call. So is any read
  once the thread has run 100 ms at EL0 since its last system call: before
  every turn the core puts that moment in `TPIDRRO_EL0` (on x86-64, the low
  32 bits in `IA32_TSC_AUX`, which `rdtscp` reads and no program can write), which EL0 can read
  and not write, so the watchdog (a system call every 3 s of CPU time) still
  sees a thread that reads the clock as alive. The page is the process's own:
  its code runs at EL0 with the process's permissions, and the two numbers in
  it (the timer's multiplier and the boot's wall-clock time) are ones the
  process could work out itself. `guest/clock.sh` checks that it is there,
  agrees with the system call for every clock it answers, and is cheaper;
  `guest/cpu.sh` runs programs that read only the clock for seconds of CPU
  time.
* **Test (`guest/linux.sh`).** The program builds a `HashMap` and a large
  `Vec`, then asks the core to touch memory it must not (the core's code,
  device registers, the DMA region, the core heap, a range past the end of app
  memory, a length that wraps): each is refused with `EFAULT`. The core logs a
  clean exit.
* **What this layer has gained since** has its own section below: files
  (the container filesystem), threads, sockets, and `getrandom` from the
  host's entropy device rather than a seeded generator (Entropy).

### Sockets, epoll and eventfd (`guest/netstack.rs`, `guest/sock.rs`)

The core owns the verified virtio-net driver and a smoltcp stack. The app
holds only file descriptors. Supported: TCP `socket`/`bind`/`listen`/`accept4`,
`recv`/`send`/`readv`/`writev`/`recvmsg`/`sendmsg`, `getsockname`/`getpeername`,
`shutdown`, `epoll_create1`/`epoll_ctl`/`epoll_pwait` (level and edge
triggered, approximated per descriptor), `eventfd2`, `dup`/`F_DUPFD`,
`O_NONBLOCK` through `fcntl`, `ioctl(FIONBIO)` and `accept4` flags.

* **Limits.** At most 1024 sockets on the machine (including ones still closing), 12 open connections per process unless its command line says `conns=N` (at most 480; the core says at boot when `conns=` could fill the process's heap share with socket buffers), and 1024
  descriptors per run; an app cannot use up the core's memory with them.
* **Pointers.** The whole buffer is range-checked before any socket byte is
  consumed, so a bad pointer never loses data.
* **Restart.** When the app is restarted, its sockets are given back to the
  stack before the new run starts.
* **Test (`guest/web.sh`).** An unmodified tokio + hyper current-thread server
  (`guest/linux/web`) runs at EL0 and speaks HTTP/1.1 and HTTP/2 (cleartext,
  prior knowledge) on one port. From the host (including `curl
  --http2-prior-knowledge`): pages are served over both protocols, bad
  pointers are refused, a 256 KiB download is intact, and after a panic, a read
  of core memory and a hang the core reports each fault, restarts the app and
  the server comes back.
* **Not verified.** This layer (and smoltcp) is unverified; the proofs cover
  the page tables and the pointer checks it relies on. Only TCP over IPv4 so
  far; IPv6 comes next. One process: a blocking call runs the stack in
  the core until it can return.

## Trust boundary and assumptions

Everything the proofs assume is in `src/hw.rs`, and each item there is a
`#[verifier::external_body]` function with a spec:

* **Typed accessors** (`VqMem`, `Transport`, `DmaBuf`) compute the address of each
  field (e.g. `desc + 16*i`) and encode it as little-endian. They are short and
  map one-to-one onto the virtio spec layouts.
* **`locked` / `reclaim`.** A chain is unlocked once the device has put its
  head in the used ring. That is the virtio contract. A device that keeps
  reading after reporting completion is out of spec, and the proofs do not
  cover it.
* **Ordering.** The proof guarantees that a chain is complete *in program
  order* before the `avail.idx` store. `Bus::wmb` (in `publish`) and `Bus::rmb`
  (between reading `used.idx` and the element) carry that order to the device:
  `dmb` on aarch64, and nothing over qtest, which
  is ordered already.
* **DMA buffer contents.** `DmaBuf::bytes` is the driver's view. It assumes the
  device writes only to buffers marked device-writable, while it holds them.
  The driver's memory safety does not depend on this, because bytes the driver
  reads back are only ever treated as data.
* **Avail-slot reuse.** The driver overwrites `avail.ring[idx % size]` when it
  wraps. With at most `size` chains in flight, a correct device has consumed
  that slot by then (the standard virtio argument). This is not modelled.
* **Raw access.** The `Bus` primitives (volatile MMIO in the guest, qtest on
  the host) are plain Rust outside `verus!`, so verified code cannot call them.
* **Erasure.** The guest build trusts Verus's ghost-code erasure under plain
  `rustc`, which is also how Verus itself compiles verified crates.

## Not done yet

* **PCIe.** `virt` has a PCIe host (ECAM), and so has q35 on x86-64. The
  archived x86 PCI transport for machines without one
  (`archive/x86_64/pci.rs`, configuration through ports) is not built.
* **Interrupts.** The drivers poll (`VIRTQ_AVAIL_F_NO_INTERRUPT`). The network
  card's interrupt only wakes a sleeping core; no handler runs for it, and
  the disk and the transmit queue never interrupt.
* **Verifying more of the network path.** `phy.rs` and the executor are
  small but unverified, and smoltcp and picoserve are trusted. A verified
  `phy.rs` would be the next step, since it is where the driver's erased
  preconditions are kept by hand.
* **DHCP.** The address is static (QEMU user networking's default), and so is the resolver (`/etc/resolv.conf`).
* **Verifying more of the context switch**, as Atmosphere does for its kernel (Isla
  with the Sail Arm model). A first attempt to check `mmu::walk` against Arm's
  `AArch64_TranslateAddress` showed the symbolic run forks into hundreds of
  paths per region, so it needs the model's configuration pinned down first
  (`tools/isla/walkcheck.rs`).
* **Zero-copy app I/O.** Frames are copied across syscalls. Sharing rings
  with the app (the verified SPSC ring from `verus-multicore`) would avoid
  the copies.
* **Multicore submission.** Several cores could feed one driver core through
  the verified SPSC rings from `verus-multicore`.

## The container filesystem (`guest/vfs.rs`)

A read-only base image with an ephemeral writable overlay, reached through
ordinary `std::fs` (`openat`, `read`, `write`, `pread`/`pwrite`, `lseek`,
`fstat`, `newfstatat`, `getdents64`, `unlinkat`, `mkdirat`, `ftruncate`).

* **Base.** A tar archive QEMU stages at `0x4600_0000`
  (`-device loader,file=base.tar,addr=0x46000000,force-raw=on`); the core only
  reads it. Built from `guest/linux/rootfs` by the test scripts.
* **Overlay.** Created and changed files live in the core's heap. Writing a
  base file copies it up; deleting one leaves a whiteout. The overlay belongs
  to the per-run state, so **a restart gives the app a pristine image again**.
* **Limits.** 128 files and directories, and in total three quarters of the
  container's share of the core's heap (where the files live), at most
  16 MiB; `disk=<KiB>` on the command line sets the total instead. Beyond
  that, `ENOSPC`/`EFBIG`, so a full disk never restarts the container.
* **A larger scratch disk (`scratch=<MiB>`, `guest/scratch.sh`).** The heap
  is 64 MiB for the whole machine, so a heap-backed overlay is a few MiB.
  `scratch=<MiB>` puts the files' bytes in the process's own memory instead:
  the top of its window (so `mem=256 scratch=128` leaves the program 128 MiB)
  becomes its scratch region, the overlay's 4 KiB blocks come from there
  (`pages::Backing`), and the disk is as large as the region, up to 832 MiB.
  Names, sizes and which block belongs to which file stay in the core's heap
  (about 6 KiB per MiB of file that has been written, in tables of at most
  12 KiB each; holes cost nothing), and so does the record of which blocks
  are in use. The region is the process's own memory, mapped read-write in its
  window above its mmap area, so the process can scribble on its own files'
  bytes and nothing else; the core never trusts what a block holds. The
  process cannot change the region's mapping, though (`mprotect` there is
  `ENOMEM`): the core writes file bytes into it. It is
  wiped with the rest of the process's memory on every restart, as the
  overlay always was. In a disk of more than 16 MiB a file may be up to 1 GiB (8 MiB otherwise,
  as before), and growing one with zeros (`ftruncate`, or a write past its
  end) adds holes a piece at a time, not bytes. `scratch.sh`
  writes 112 MiB of files into a 128 MiB region and reads every byte back,
  scribbles on the region, deletes and rewrites, while a process without one
  gets `ENOSPC` at 12 MiB as before.
* **Paths** are resolved lexically against `/` and cannot climb above it.
  Path strings are read through the verified `read_user`.
* **Tests.** `guest/linux.sh` (std::fs round trip, copy-up, whiteout, limits,
  `/../../etc/motd`) and `guest/web.sh` (a counter in `/tmp` resets after a
  panic, a core read and a hang).
* **Rename.** `rename`/`renameat`/`renameat2` (no flags) move a file and
  replace one at the target, so the write-a-temporary-then-rename pattern
  works. A directory is not moved (`EXDEV`, so `mv` copies instead).
* **Persistent volume (`guest/persist.sh`).** A process with `vol=<KiB>` gets
  its own region of a virtio-blk disk, through the verified driver, and its
  `/data` is loaded from it at every start. `fsync`, `fdatasync`, `sync` and
  `syncfs` save the whole of `/data` and return once the device has it; a
  crash loses only what was not synced. A save goes to the other of two
  halves, payload first and header last, and a copy is used only if its
  header is whole and its SHA-256 matches, so a torn or corrupt save falls
  back to the previous one. Verified (`src/volume.rs`): regions are disjoint
  and on the disk, halves stay inside their region and apart, and a header
  is believed only if its payload fits its half. A sync bigger than the
  volume is `ENOSPC`, and one whose copy of `/data` the process's heap share
  cannot hold is `ENOMEM`: nothing is written either way. A saved `/data` is
  mounted whole or not at all. A process whose copy cannot be read back at a
  start (the device failed, or its heap share is now too small for it), or
  cannot be used whole (it no longer fits the process's disk limit, or is
  not a snapshot this core reads), runs without `/data` and its syncs are
  `EIO`, so the copy is not written over (`guest/hostile.sh`). The virtio-blk
  driver negotiates FLUSH (verified: sent only when offered and accepted,
  as the header and status alone) and a save flushes after the payload and
  after the header, so the disk may be write-back (QEMU's default); on
  NVMe every write has Force Unit Access. A save
  rewrites all of `/data` and holds the core's lock while the device works,
  so keep volumes small (they also live in the process's heap share).
* **Raw disk region (`guest/region.sh`).** A process with `region=<MiB>`
  gets that much of the disk, after the volumes, as one file,
  `/dev/region`, of fixed size: `pread`/`pwrite`/`read`/`write`/`readv`/
  `writev` at any byte offset go to the disk in place, with no filesystem
  and no copy of the whole held in memory; `fsync`/`fdatasync` flush the
  device's cache. For SQLite (through its own VFS, `SQLITE.md`) and the object store (`OBJSTORE.md`),
  which lay out their own bytes. Only a number is the core's: an app's own
  `region=/dev/region` stays in its argv. Requests are 4 KiB blocks, sent as up to
  128 KiB each (on NVMe, as much of 128 KiB as its MDTS allows) with four in flight; a partial first or last
  block is read and written back whole; only 512-byte sectors are atomic.
  A write past the end is cut short there, one at the end is `ENOSPC`.
  Verified (`src/volume.rs`: `Layout`, `at`): every request's sectors lie in
  the process's own region, whatever offsets the app passes. Under QEMU's
  emulation (TCG): 4 KiB write+`fdatasync` about 3,400/s against 54/s for a
  4 KiB append and `fsync` in a 320 KiB `/data`; sequential writes about
  160 MiB/s, reads about 220 MiB/s.
* **Not done.** Symlinks, `mmap` of files, permissions, directory rename, a
  volume shared by a tenant's processes. Open files are
  tracked by path, so deleting or renaming a file under an open descriptor
  makes later reads fail rather than keeping the data.

## Several isolated processes (`guest/core.rs`, `src/mmu.rs`)

The core runs up to sixteen programs at EL0, each in its own address space.

* **Memory (verified).** A process has 1 to 14 *units* of 64 MiB (64 to
  896 MiB). Every process's window starts at `0x4800_0000` and is as long
  as its units; unit `u` of the window maps one 64 MiB-aligned unit of
  physical memory, `pbs[u]`. Each process has its own page tables built by
  the verified `mmu::build(l2_addr, l3_addr, n)`, with 32 level-3 tables
  per unit. `lemma_isolated` proves, for every one of the 2^32 virtual
  addresses, that a process reaches only its own units and nothing in the
  core, the device window or past the end of its window;
  `mmu::plan_units` gives each process its own range of the machine's units
  and `lemma_ranges_apart` proves two processes never share one;
  `lemma_no_cross_process` puts the two together: *with process p's tables,
  nothing EL0 can read, write or execute lies in any unit of another process
  q*. Planted bugs (a window that ignores its units, every page on the first
  unit, a window end that is the largest one, level-2 pointers past the
  process's tables, overlapping unit plans, a misaligned base) are
  rejected. The core reaches a process's memory through that process's own
  tables (`activate(k)` switches `TTBR0`), so `sys.rs` is unchanged.
* **Pinned, many per core (verified).** Each process is pinned to one core
  and its threads run there only, so several processes share each core one
  after another and no process runs on two cores at once (no multicore
  threading: a program scales out by running more copies). The verified
  thread table records which core each process is pinned to and which
  process's tables each core has installed; it lets a core switch tables
  only when no thread is on it, only to a process pinned to it, and puts a
  thread only on its process's core while that core holds its tables
  (`threads.rs`, invariants `pinned` and `own_space`). With `lemma_no_cross_process`,
  a process never reaches the memory of another one on the same core.
* **Between tenants on a core (speculation).** Each process runs under an
  ASID of its own, so with FEAT_CSV2 what it trains in the branch
  predictors cannot steer the next process; every entry from EL0 clears
  the branch history first (the sequence Arm lists for the core, chosen at
  boot and named in the `ok    speculation:` line); speculative store
  bypass is off at EL0 and in the core (SSBS). `clock_us=<N>` on a
  process's command line rounds every clock it can read to N µs,
  `mrs cntvct_el0` included (the read traps to the core): the fine clock
  cache-timing attacks need is gone, and its threads share one core, so a
  counting thread cannot stand in for it. What stays shared is the cache:
  see `tenant_cores=own` below and ASSURANCE.md, "Side channels".
* **Scheduling.** Round robin on a 100 Hz timer tick, plus a switch whenever a
  process would block (`epoll_wait` with nothing ready sleeps and is retried).
  Each process has its core, fixed at boot: the core its command line
  names (`core=N`, modulo the cores there are), else the next core in turn. It is pinned
  there in the verified table before its first thread starts, and every
  thread it starts runs there too (`threads::pin`, `dispatch`). A core runs
  only its own processes' threads and never another core's, even when it
  is idle (a futex round trip under QEMU takes about 8 µs on one core and
  about 100 µs across two). This is the first step to a core without a
  lock shared between cores (`PERCORE.md`).
  Each core has a scheduler of its own and takes no lock for it: its own
  verified thread table, which pins exactly the processes whose home it is
  (`ThreadTable::for_core`; two cores' tables never pin the same process,
  `lemma_tables_apart`), and its threads' timing (`percore::PerCore`: only the
  core itself reaches it). Choosing, entering, parking and preempting a
  thread, and futex waits and wakes, never wait for another core. Each
  core also does its own processes' lifecycle work (restarts, a new program
  from the control task); another core asks
  for it by setting the core's bit in `CHORES` and waking it. Tenant CPU caps
  span cores, so their counts are atomics. Progress on one core wakes a
  napping core only if that core has a thread parked until progress
  (`WANTS`) or lifecycle work waiting. Each process's record (descriptors,
  files, memory map) is its own core's too (`PROCS`), so the thread calls
  and the calls on its own memory, files and epoll lists take no lock. What
  is left under the one lock over the devices, the network stack and the
  processes' lifecycle (`BKL`) is the calls that reach the network, the
  entropy device or a volume (writes to stdout and the logs take none: each
  log is a lock-free ring): such a call takes it the first time
  it needs it and holds it to its end (`Big`; `PERCORE.md`, stage 3, takes
  the rest apart). An app's own TCP takes
  its waiting frames without it: its inbox is a
  ring its own core reads with no lock (`netstack::Inbox`; any core fills
  it, also with no lock: a network call looks at the card before it takes
  the lock and hands each TCP segment straight to the app it is for), and the frames
  it sends go to the card without it: the card is driven by one core at a
  time, and a core that finds it busy leaves its frame in its own ring for
  the core that has it (`guest/card.rs`); the frame is checked by the
  verified `app_frame_kind` against lock-free copies of the port table. A call that returns goes straight back to its
  thread: the thread stays on its core, as the table records, and is not
  parked, chosen and placed again unless another should now come first (its
  tenant has used its CPU). Under QEMU on four cores this serves 26% more
  requests a second than one lock did at 8 connections and 38% more at 16,
  and a `getpid` costs 15% less on one core.
  A turn starts with at least three quarters of a tick: when a core enters
  a thread other than the one it was running, it sets the timer a whole
  period ahead if a quarter of one has passed since it last did, and a tick
  that fell due in between is set again in full, so the time the core spent
  on another container (a restart wipes its memory) does not come out of
  the next thread's turn. The core keeps the tick's due time itself and
  reads its own pending-interrupt register, so a switch writes no timer and
  touches no interrupt controller unless one needs it (under QEMU each such
  access takes QEMU's one global lock).
  A blocked call is not retried in a loop: it waits until some other call
  finishes or the network does something (a frame arrives, a socket closes;
  whichever call's poll took it in, even one that then found nothing for
  itself), or its own timeout passes (`epoll_wait`'s, or the app's next TCP
  timer), with a 100 ms recheck as a safety net. An idle
  core polls the network itself, so
  many processes sleeping in `epoll_wait` cost nothing until traffic comes.
  Then it sleeps (WFI) until another core's progress gives it a thread to
  run, or a nap ends. Progress wakes the core of each thread it may have
  unblocked, if that core sleeps.
  The network card has a home core too, that of the first app that runs
  its own TCP. Only that core looks at the card when it has nothing to run,
  and when it sleeps it asks the card for an interrupt, so a frame wakes it
  at once (on a card with no interrupt it naps 0.5 ms instead). A core
  sleeps until the next timeout of its own threads (at most
  100 ms) with the scheduler tick off. Under QEMU's GICv2 an edge-triggered
  interrupt (the card's MSI) that arrives while the controller sends it to
  no core is lost, not kept pending, so the core turns the card's interrupt
  off without changing the core it goes to (`gic::watch`): before, a request
  on one connection could wait up to 100 ms for a sleeping core's timer.
  A thread whose core is busy when its timeout passes waits for that
  core's next turn. A nap that
  ended early leaves its timer running until the next nap or turn: a turn
  stops it, so it never cuts the turn short.
  The watchdog counts a process's own CPU time without a syscall (3 s), so a
  process that spins is restarted without the others noticing (a read of the
  vDSO's clock makes a system call at least every 100 ms of CPU time). A fault, panic
  or hang restarts only that process; the others keep their memory and their
  connections.
* **Network.** One TCP/IP stack in the core, one owner per TCP port: binding
  a port another process holds fails with `EADDRINUSE`. A process may be
  limited to certain ports (`net=8080` in its command line; anything else is
  `EACCES`), and each process has a cap on its open connections on top of the
  machine-wide cap.
* **Files.** Each process has its own overlay on the shared read-only base
  image; neither can name the other's files.
* **Setup.** Process `k`'s ELF is staged at `0x4700_0000 + k * 0x40_0000` and
  its command line (NUL-terminated text, optional leading `net=PORTS`) at
  `0x46ff_0000 + k * 0x1000`. The machine needs 128 MiB for the core plus
  each process's memory (128 MiB unless it asks for more or less,
  `## Memory sizes` below; `-m 512M` fits three of 128 MiB, `-m 2176M` all
  sixteen; with `mem=64`, `-m 512M` fits six). There are
  four image slots of 4 MiB (`0x4700_0000 + j * 4 MiB`); a process whose
  command line says `image=J` runs the program staged in slot `J`, so copies
  of one program (a lambda pool) share one image. `slot=OFF+SIZE` gives a
  process any part of the 16 MiB image area instead (`## Image slots`
  below). Each process gets an equal
  share of the core's heap, split among the processes actually running.
* **Test (`guest/procs.sh`).** Two copies of the tokio + hyper server. From
  the host: the same static variable at the same address holds different
  values in each; their `/tmp` overlays differ; each refuses the other's
  port; and after a panic, a read of core memory, a read of the other
  process's physical memory and a hang in one, only that one restarts
  while the other keeps answering and keeps its state.
* **Not done.** A blocking `accept`/`recv` on a blocking socket still runs the
  stack inside the core until it returns (tokio uses non-blocking sockets and
  `epoll`); processes share one IP address, so there is no per-process IP or
  NAT; processes share the read-only base image; the scheduler and the
  per-process tables' *installation* (the `TTBR0` write after the verified
  record, and saving and restoring registers) are unverified; which tables a
  core may run a thread under, and the tables themselves, are proven.

## Entropy: the verified virtio-rng driver (`src/rng.rs`)

`getrandom` for Linux programs now reads the host's entropy pool through a
verified virtio-rng driver on the same verified virtqueue. Proven for any
device behaviour: the init sequence is followed (VERSION_1 only, queue set up
before DRIVER_OK), every buffer the device can see is one device-writable
descriptor covering exactly the caller's buffer, and the length the device
reports is inside the buffer it came back in (a longer one is rejected). Three
planted bugs are rejected (a device-readable buffer, a trusted length, DRIVER_OK
before the queue).

The glue in `guest/entropy.rs` is unverified. It keeps the device's bytes in
a pool of 512, asks for more ahead of need, and gives each byte to one
caller. `getrandom` gives those bytes or none (`guest/entropy.sh`):

* If the device has not answered, a plain call waits, as Linux does until its
  pool is ready. The call is retried after the others have run, so only the
  caller waits; the core looks for the answer for at most a millisecond with
  its lock held, once per answer.
* `GRND_NONBLOCK` gets `EAGAIN` instead, and a device that breaks its
  protocol is `EIO`.
* `GRND_INSECURE` asks for bytes at once whether or not they are good (Rust's
  `HashMap` seeds): when the device has none ready it gets a seeded
  generator's.
* A process's 16 `AT_RANDOM` bytes (the C library's stack-protector seed)
  are needed at its start, which cannot wait that way. If the device has not
  answered within 20 ms the start goes ahead with the seeded generator's
  bytes and the core says so.

With no virtio-rng device (an AWS instance has none), `getrandom` comes
from the CPU's own generator if it has one: RNDR on Arm (FEAT_RNG,
Graviton3 and later), RDRAND on x86; each call's bytes are drawn for it,
and a generator that runs dry for 64 tries makes the call wait like a slow
device (`guest/entropy.sh` boots QEMU's `-cpu max`, which has RNDR). With
neither (Graviton2, or QEMU's older CPUs), `getrandom` is the seeded
generator and the core says it is **not cryptographically secure**, at boot
and when a process first asks.

The device is shared: where the host limits its rate (`max-bytes=`,
`period=`), one container that asks for a great deal makes the others wait.
They wait; they are not given weaker bytes. A generator in the core, seeded
from the device and stretched per container, would take that wait away and
is not built.

## Resource policy: caps, ports, descriptors, paths (`src/policy.rs`)

The decisions that keep a container inside its limits are verified, and the
unverified socket and filesystem code calls them:

* `normalize` turns any app-supplied path into an absolute one with no `.`,
  `..` or empty component, so it cannot name anything outside the root.
* `Budget` is the arithmetic behind every cap (overlay bytes and entries,
  descriptors, streams, sockets): it never goes over, never wraps, and gives
  back exactly what was taken.
* `PortTable` gives each TCP port one owner machine-wide, refuses ports outside
  a process's allow-list, lets a process release only its own ports, and
  `release_owner` frees everything a process held when it ends or restarts.
* `fd_index` and `first_free` make sure a descriptor number from the app can
  only ever name a slot inside the table.

What is proven is the policy; that the glue calls it for every change is
checked by the scripts and by planted bugs (see `ASSURANCE.md`).

## TLS and ALPN (`guest/tls.sh`)

The tokio + hyper server can also listen with TLS (rustls, pure-Rust crypto
provider, so no C cross-compiler is needed). The certificate and key are DER
files in the base image under `/etc/tls`; `tls.sh` generates a throwaway pair
per run, so no key lives in the repository. ALPN offers `h2` and `http/1.1` on
one port, which is what an AWS ALB needs to reach an HTTP/2 or gRPC target. TLS
runs inside the isolated process: the core only moves bytes, and a bug in TLS
harms only that process.

## Edge proxy: TLS passthrough by name and ECH (`src/edge.rs`, `guest/edge.sh`)

`edge` (`guest/linux/edge`) is an HAProxy-style TCP-mode front door: one
port, each TLS connection sent to a backend pool by its server name or by its
[Encrypted ClientHello](https://datatracker.ietf.org/doc/rfc9849/) `config_id`,
without decrypting anything. It is an ordinary tenant running its own TCP;
other tenants keep their own ports.

* **Routing.** It reads the outer ClientHello: the server name (with ECH,
  the outer name, i.e. the config's `public_name`) and, if present, the ECH
  extension's `config_id`, the one byte that says which ECH key the client
  used. Rules, in order: (outer name, `config_id`) -> pool, else name -> pool,
  else the default pool, else refuse. The backend that holds the ECH key
  decrypts the inner ClientHello and terminates TLS; the proxy holds no key.
  ECH has no "server id" field; `config_id` is the routable identifier, and a
  distinct one per backend lets an observer tell backends apart (RFC 9849
  §10.1), while names behind one backend still hide among each other.
* **Proven** (`src/edge.rs`, compiled into the proxy unchanged): the parse is
  total and in bounds on any bytes; what it reads is where TLS puts it; the
  pool depends only on the name and ECH fields read, and is unique.
* **Outgoing TCP.** The core now opens TCP connections for a process, but
  only to the destinations on its `out=IP:PORT,...` list (verified
  `policy::dest_allowed`), from an ephemeral port (verified
  `PortTable::claim_ephemeral`). `conns=N` raises a process's connection cap.
* **Pools and health checks.** A pool lists members, tried round robin; a
  TCP-connect health check marks members down and up again. Not verified.
* **Slow and idle clients.** `hello MS` is a deadline for the whole
  ClientHello (default 5000), so a client trickling bytes cannot hold a slot;
  `idle S` closes a spliced connection with nothing moving either way
  (default 300); `maxconn N` and `perclient N` cap clients at once, in all and
  per address, and close the rest at once (default no cap; keep `maxconn`
  under half the process's `conns=`, since each client also takes a backend
  connection).

```
listen 8443
pool a 10.0.2.2:9001 10.0.2.2:9011
pool b 10.0.2.2:9002
ech public.example 7 a
ech public.example 9 b
name plain.example b
check 1000
```

`guest/edge.sh` runs it with real ECH (Go's `crypto/tls` client and
backends on the host, `guest/edgetest`): two backends with different ECH keys
under one public name, a plain backend, a dead pool member, a stopped and
restarted backend, a member not on `out=`, 24 connections at once.

## UDP in the app (`guest/linux/apptcp`, `src/udp.rs`, `guest/udp.sh`)

The core contains no UDP sockets either. An app started with `tcp=own` gets
UDP from the same `apptcp` library as its TCP: smoltcp's UDP sockets in its
own process, behind the ordinary libc calls (`socket(SOCK_DGRAM)`, `bind`,
`connect`, `sendto`, `recvfrom`, `sendmsg`, `recvmsg`, `read`, `write`,
`poll`, `epoll`, `FIONREAD`, `MSG_TRUNC`). `guest/linux/udp` is a plain
`std::net::UdpSocket` echo server. A program that does not link `apptcp`
gets `EAFNOSUPPORT` from `socket`.

What the core keeps is small and verified. Each UDP port an app binds is
claimed through the verified `UdpTable` (`src/netown.rs`, own-call `0x1002`
with protocol 17; its `net=` allow-list applies, an ephemeral port from
49152 up is always granted, at most 4 ports a process and `tenant_udp=` a
tenant). `udp::parse` takes a frame straight off the device and either
refuses it or returns a datagram whose payload is provably inside the frame
(and inside the packet's own claimed length), with a valid IPv4 header
checksum, addressed to us; the datagram goes, whole, into the inbox of the
process holding its destination port and of no one else. A datagram for a
port nobody holds is answered with ICMP port unreachable (rate-limited).

On the way out the verified egress check (`netown::app_frame_kind`) lets a
UDP frame leave only from a port the app holds, with our addresses and an
unfragmented, exactly-sized IPv4 header. Datagrams larger than a frame (up
to 8184 bytes of payload, the largest the core reassembles) are handed to
the core as one whole packet, checked the same way, and the core fragments
them (`src/ip.rs`); fragments arriving from outside are reassembled in the
core and delivered whole. So an app never sends a fragment of its own, and
reassembly state never lives where one app could fill it for another.
`src/ip.rs` also answers ICMP echo. IPv4 only.

**Names.** The container image has `/etc/hosts` and an `/etc/resolv.conf`
naming QEMU's DNS forwarder (10.0.2.3), so a std program resolves names with
musl's own resolver over the app's UDP; nothing in the core knows DNS
(`guest/udp.sh` resolves `localhost` and, when the host itself can,
`example.com`).

Until December 2026 the core had UDP sockets of its own, with a ring
interface (`src/uring.rs`) for batches of datagrams. Both went when UDP
moved into the app: an app's sends now leave in batches through the same
own-call as its TCP frames (`0x1005`), and its datagrams arrive through the
same inbox.

**HTTP/3 (`guest/linux/h3`, `guest/h3.sh`).** quinn (QUIC) and h3, with
rustls on the `ring` provider, run inside the container on a tokio
`UdpSocket` over the app's own UDP; the core knows nothing about QUIC or
TLS. From the host, an aioquic client does the TLS 1.3 handshake with ALPN
`h3` against a certificate made per run, fetches `/` and a 256 KiB body byte
for byte, runs 8 requests on parallel streams of one connection and 4
connections at once, and is refused when it offers only `h2`. `ring` has
some C and assembly, built with clang (`.cargo/config.toml`).

**gRPC over UDP (`guest/linux/grpcudp`, `guest/grpcudp.sh`).** A library an
app links in: tonic (services from `.proto` files) over HTTP/3 (h3) over
QUIC (quinn), on the app's own UDP, so a gRPC call gets QUIC's ordered
streams, loss recovery, flow and congestion control and TLS 1.3 without any
of it in the core. Servers and channels pin each other's certificates; a
program on a `poll` loop uses it through a background runtime and an
eventfd inbox. In `guest/grpcudp.sh` the host and an app in the VM call
each other's echo servers (every kind of call, a 4 MiB message, an error
status, a deadline), and the VM's server answers HTTP on its own TCP from
the same runtime. A lambda pool cannot share a UDP port yet: port groups
are TCP only.

## Environment variables and tenant secrets (`guest/secrets.sh`)

* **Environment.** `env=PATH` on a process's command line (several may be
  given, applied in order; a later name replaces an earlier one) loads
  `KEY=VALUE` lines from a file in the base image into the program's
  `environ`. Blank lines and lines starting with `#` are skipped; values are
  taken as written (no quoting). At most 256 KiB in all, strings and pointers
  together, on the program's 1 MiB stack; a file over that, or one with a
  line without `=`, is not loaded and the core says why (never a value).
  The file is read through the process's own view of the base image, so a
  tenant can only name files it can see.
* **Secrets.** Everything under `/secrets/<T>/` in the base image belongs to
  tenant `T` (its number, `tenant=T`). Every other process sees no such
  directory: it is dropped from that process's view when the view is built,
  so `stat`, `open`, `readdir` and `env=` all agree it does not exist.
  Verified (`policy::visible`): a path is visible exactly when it is outside
  `/secrets/` or its next component is the tenant's own name, so two
  tenants never share one (`lemma_secrets_apart`), with three planted bugs.
  A tenant's own files are still plain files to it: a secret is as safe as
  the tenant's process.
* **Tenant numbers.** A process's tenant is the `tenant=T` on its command
  line, a number from 0 to 255. A process that names none is a tenant of
  its own, numbered as the process (process 3 is tenant 3). The machine
  does not start if another process names that number, or if a `tenant=`
  is not a number in range: in both cases a process would share a tenant's
  secrets, caps and control task without its own command line saying so.
  To put two processes in one tenant, write the same `tenant=T` on both.
* **Command lines** are read up to their whole 4 KiB slot (512 bytes before).
* **Not done.** Secrets are fixed when the base image is staged at boot
  (no rotation while running), and are not encrypted at rest in the image.

## Per-tenant caps (`guest/tenants.sh`)

Every per-process limit above also has a tenant-wide form, so a tenant
cannot multiply its share by running more processes (a lambda pool of 8
copies gets 8 of everything per process). The operator sets them on the
command lines of the tenant's processes; where several state one, the
smallest wins, so no process can raise its tenant's cap.

* `tenant_tcp=N`: TCP socket records in the core across the tenant
  (listeners' ready sockets, connections, and ones opening or closing; each
  takes one of the machine's 1024 slots). Past it, `accept`, `connect` and
  `listen` fail with `EMFILE`/`ENOMEM`.
* `tenant_udp=N`: UDP sockets across the tenant; past it, `EMFILE`.
* `tenant_cores=own`: none of the tenant's processes is at home on a core
  with another tenant's, or the boot stops (place them with `core=`). A
  core runs its processes one after another, and its caches keep what one
  tenant touched for the next to time. Without it the boot log says which
  cores are shared (`note  core N runs processes of tenants ...`).
* `tenant_heap=<KiB>`: split evenly among the tenant's processes, each
  getting the smaller of that part and its own share.
* `tenant_disk=<KiB>`: split evenly the same way; each process's overlay
  cap is the smaller of its part and its own cap.

Socket caps are counted from the core's verified socket tables each time
(nothing to drift), and the comparison is the verified `policy::Budget`. The
heap and disk parts are fixed at boot, like tenants themselves. Memory is
capped per tenant with `tenant_mem=` (below).

## Memory sizes (`guest/memory.sh`)

Each process has as much memory as it asks for, in units of 64 MiB, from
64 MiB up to 896 MiB (14 units), and 128 MiB if it asks for none:

* **Asking.** A signed bundle's manifest says how many units (`mem_units`,
  `bundle sign ... --mem-mib M`; the verified `bundle::admit` refuses more
  than 14, and 0 means the default). Otherwise `mem=<MiB>` on the command
  line, rounded up to whole units. Neither: 128 MiB (`DEFAULT_UNITS`),
  what a Cloudflare Workers isolate or the smallest AWS Lambda function
  has; it was 64 MiB until December 2026. A small program that wants to
  hold less can still say `mem=64`.
* **Tenants on a shared runtime.** A clone slot, a layer and a registry
  tenant have no units of their own: they address their template's window
  (so 128 MiB unless the runtime says `mem=`), read its pages, and hold
  only the pages they write, from the runtime's pool. A registry tenant's
  layer and each of its runs may hold up to 64 MiB of that pool each by
  default (`layer=` and `pool=` on its line of the tenants
  file, `CAPABI.md`), together the whole window. Those are caps, not
  reservations: an idle tenant holds only what its layer wrote, so a
  larger window costs the machine no memory per tenant. What it does cost
  is page-map room in the core's heap, 9 bytes a page: a loaded layer
  takes about 300 KiB of it for a 128 MiB window rather than 150 KiB
  (`LAYER_HEAP_UNIT`), and each slot's tables twice as many level-3
  tables.
* **Tenant cap.** `tenant_mem=<MiB>` on any of a tenant's command lines
  (the smallest wins, as for the other tenant caps) caps the sum of its
  processes' memory. A tenant over it stops the boot, saying what it asks
  for; memory is never overcommitted.
* **The machine.** The core reads the RAM from the device tree (every
  `/memory` range, merged where they touch) or the UEFI memory map (its
  usable memory), leaves out what firmware keeps, and hands every whole
  64 MiB unit of the rest to processes, in order, with the verified
  `mmu::plan_units`: each process inside one run of RAM, no two sharing a
  unit. RAM above 4 GiB is process memory like the rest: a unit is reached
  only through its process's level-3 page descriptors, whose output address
  holds any physical address below 2^40 (`mmu::PA_LIMIT`), so only the
  4 GiB of *virtual* addresses is fixed (`guest/bigmem.sh`: eight
  processes of 896 MiB on 8 GiB, five of them above 4 GiB;
  `guest/uefi-memory.sh`: through edk2, whose map has holes). The boot
  says what it found (`ok    resources: RAM ... MiB`). Asking for more
  than the RAM holds stops the boot and says what `-m` would fit. A
  process's page map keeps one byte per 4 KiB page (the descriptors are
  computed as they are installed), so the core's 64 MiB heap holds the
  page tables of about 12 GiB of process memory beside everything else;
  16 processes of 896 MiB (14 GiB) is the most the layout allows. The
  core's image moved to `0x4010_0000` so the device tree fits below it.
* **Inside a larger process.** The program, brk heap and stack stay in the
  first unit, where they always were; the mmap area goes on from
  `0x4c00_0000` to the end of the window (the verified `vmem::Mm` takes the
  area's end per process, and reserves the stack's pages so mmap never
  hands them out). So `malloc` of large blocks, and anything that maps
  memory, gets the rest: `memory.sh` maps 400 MiB in a 512 MiB process and
  writes every page, and has the core copy from its last unit; a 64 MiB
  process (`mem=64`) is refused the same 400 MiB (`ENOMEM`) and cannot have the core
  read past its window (`EFAULT`).
* **Restarts.** A process's units are wiped through the verified chunk table
  at boot and on every restart, as before; a larger process takes longer
  to wipe (a default process of 128 MiB about 18 ms on a Pi 5, twice what
  a 64 MiB one took). Clones are not wiped: their pages go back to the pool.
* **Not done.** Sizes are fixed at boot (no growing a running process).
  Programs larger than 16 MiB are not supported (the staged-image area is
  16 MiB, `## Image slots`; and a program must fit its first unit).

## Crash-loop backoff (`guest/backoff.sh`)

A process that crashes at start would otherwise be restarted as fast as the
core can wipe and load it, spending the machine on a program that cannot
run. So the core counts quick crashes: a run that ends (fault, panic, hang,
heap) within 2 s of its start.

* The first three quick crashes in a row restart at once, as before. After
  that the core waits before each restart, 1 s doubling to 60 s, and says so:
  `crash loop (4 quick crashes in a row): restart #4 in 1000 ms`.
* While it waits the process holds nothing: its memory is wiped and back in
  the chunk table and its heap share is free; the other processes run on.
* A run that lasts 2 s or more starts the count again. A new program from a
  control task does too.
* `backoff=off` on a process's command line restarts it at once, always (the
  fuzz build sets this for every process).
* `backoff.sh` checks the waits (1, 2 and 4 s after three free restarts), that
  a `backoff=off` process restarts at once hundreds of times, and that a
  process crashing after 2.5 s never waits. On one core it is also the check
  that a container restarting in a loop does not take the others' turns:
  the other two start, restart and wake on time beside it.

## Image slots (`guest/slots.sh`)

Programs are staged in the 16 MiB below the app regions
(`0x4700_0000..0x4800_0000`). By default that is four fixed slots of 4 MiB,
so a program could be at most 4 MiB and a machine could hold four different
programs (more processes had to share one with `image=J`).

`slot=OFF+SIZE` on a process's command line (whole MiB, inside the area)
gives it any part of the area as its slot, staged at `0x4700_0000 + OFF MiB`:

* **Bigger programs.** `slot=0+12` holds a program of up to 12 MiB; one
  slot can be the whole 16 MiB. A signed bundle may be as large as its slot.
* **More programs.** Sixteen processes with `slot=K+1` each run their own
  program (the process limit is still sixteen).
* **Sharing.** Processes that state the same slot share the program, as
  with `image=J`. Slots that overlap without being the same stop the boot:
  the verified LOAD gate lets a control task rewrite a slot only when no
  other process runs from it, and that is only sound if different slots
  never share bytes.
* **Updates.** LOAD takes a program up to the target's slot size, and keeps
  the previous one beside it for rollback when both fit, so a slot twice
  the program's size keeps rollback working.
* `slots.sh` runs a 9 MiB program from a 12 MiB slot (it reads all its data
  back) beside a small one in a 1 MiB slot, then sixteen marked copies of a
  program from sixteen 1 MiB slots, and checks that overlapping slots stop
  the boot.
* **Not done.** The area is still 16 MiB in all, inside the core's 128 MiB:
  a larger one means moving the boundary between the core and the app
  regions, which is in the verified page-table layout (`src/mmu.rs`). More
  than sixteen processes likewise (the verified tables are sized for 16).

## CPU accounting and caps (`guest/cpu.sh`, `guest/cpu-registry.sh`)

The scheduler counts the CPU each task uses, and charges it to the tenant
the task acts for at that moment (`guest/cpu.rs`). A registry runner or
builder acts for the registry tenant whose layer it runs, so a runtime
shared by many tenants charges each request to the tenant it serves, not
to the runtime's own tenant.

* **What counts.** Each turn a thread has at EL0, and each system call the
  core answers for it, from the trap to the answer, less any wait for the
  big lock (another core held it). Counted per task for this run and since
  boot (EL0 and core apart), and per tenant since boot (EL0 and core apart)
  with the runs of its clones and layers that ended (requests, for a
  registry tenant). Every count is a lock-free atomic.
* **Accounting.** `CLOCK_PROCESS_CPUTIME_ID` (and the thread clock, and
  WASI's CPU clocks) return the CPU this run of the task has used, so a
  program can measure itself. When a process exits the core prints its
  total over all runs. The **usage report** prints one line per tenant,
  cumulative since boot, every `cpu_report_s=` seconds (60 by default, for
  each tenant whose count moved; 0: only at power-off) and at power-off:

  ```text
  cpu: usage tenant 41 (capped) cpu_us 502113 user_us 498870 core_us 3243 runs 4 (cap 10% ran out in 47 windows)
  ```

  The lines are totals, so a missed line loses nothing: bill from the
  difference between two of them. A tenant's control task gets the same
  numbers for its own processes as metrics (`STAT`, below).
* **Caps.** All are percent of one core, counted in windows of 100 ms:
  * `tenant_cpu=<percent>` caps all of a tenant's tasks together: on any of
    its command lines (the smallest wins), or on a registry tenant's line in
    the tenants file, where it caps all its requests together.
  * `task_cpu=<percent>` caps one task on its own: on a command line (a
    clone slot without one takes its template's), or on a registry tenant's
    line, where it caps each request's run.
  * A task whose own cap, or whose tenant's, is used up for the window is
    not scheduled until the next one, and the core says so the first time.
    Its turn ends when the cap runs out, not at the next tick (no less than
    200 µs), so a cap holds to within a fraction of a millisecond a window
    even below one tick (`cpu.sh`: 5% of a core gives 0.51 s in 10 s).
  * A registry tenant with a `tenant_cpu=` cap is given no new run while it
    has used the window's share, nor more runs at once than its cap is
    worth in cores (one for 1 to 100%): its requests wait in the backlog
    and go on in the next window or when its run ends, and the shared
    runners stay free for the other tenants.
  * `run_cpu_ms=<ms>` is a limit, not a rate: a run that has used that much
    CPU ends (a request's run is discarded and the gateway answers 502; a
    process restarts, with its backoff). On a command line or a registry
    tenant's line.
  * No cap: round robin with everyone else, as before.
* `cpu.sh` runs four spinning processes on one core for 10 s: a tenant
  capped at 20% gets 2.0 s, two processes sharing another 20% cap with one
  of them at `task_cpu=5` get 1.5 s and 0.5 s, and the uncapped one gets the
  rest (6.0 s); the core's own count and its usage report agree with each
  process's clock to within a few ms. `cpu-registry.sh` runs four registry
  tenants on one runtime and two runners: 200 ms of CPU takes 0.2 s
  uncapped and 1.8 s at `tenant_cpu=10`; two of a `tenant_cpu=10` tenant's
  requests at once take 3 s between them while another tenant's request is
  answered in about 0.1 s on the other runner; two of a `task_cpu=10`
  tenant's at once take 1.4 s each; a request over `run_cpu_ms=100` gets a
  502; the usage report charges each tenant its own requests.
* **Not done.** A cap is a ceiling, not a reservation: there are no shares
  or priorities, and an uncapped tenant can still take what is free. The
  core's own work for nobody in particular (a restart's wipe and load, the
  network poll an idle core makes, the registry sweep) is charged to
  nobody, and a call that polls the network on its way in is charged for
  frames that may be another task's. A run of a capped registry tenant that
  is already under way keeps its runner while it waits for its next window.
  The usage report is on the console only: there is no machine-wide
  endpoint for the operator. This is scheduler code in `guest/cpu.rs` and
  `guest/core.rs`, not verified.

## Wall-clock time (`guest/clock.sh`)

QEMU's `-M virt` has a PL031 real-time clock at `0x0901_0000`, set from the
host's clock (UTC) unless `-rtc base=` says otherwise. The core reads it once
at boot (checking the peripheral ID, so a machine without one is not misread)
and keeps the epoch time of boot:

* `CLOCK_REALTIME` (and `_COARSE`) and `gettimeofday` are boot epoch plus the
  generic timer since boot, so `SystemTime::now()`, TLS certificate checks
  and log timestamps see real dates.
* `CLOCK_MONOTONIC` and every other clock still count from boot, and never
  jump.
* No real-time clock: the core says so at boot, and `CLOCK_REALTIME` counts
  from boot, as before.
* **Not done.** No NTP: the time is the host's at boot, and drifts with the
  generic timer. No `clock_settime`.

## Task classes: lambda and service (`guest/lambda.sh`)

A process is one of two classes, on the same task model (own page tables,
pinned to one core, its own TCP in its own memory):

* **Service** (the default): a long-running container, as above. It keeps
  its state, its sockets and its files until it exits or is restarted.
* **Lambda** (`lambda=PORT` on its command line): a copy of a lambda task.
  It runs its own TCP and listens on `PORT` like a service, and it keeps
  its memory and its files from one request to the next; only a crash
  restarts it, and then with its memory wiped (back to the verified chunk
  table) and its files dropped. Isolation is between tasks, not between
  the requests one task serves.
* **Lambda pool**: several lambda processes with the same `tenant=T` and
  the same `lambda=PORT` are the copies of one task, a port group. The
  core holds the port for the group and gives each connection to a copy
  that listens, by a hash of the client's address and port, so a
  connection stays with its copy. A group has the processes of one tenant
  only (verified `netown::Groups`; the tenant table is fixed at boot from
  the operator's configuration), and a copy may send only from its own
  ports or its group's (verified `may_use_port`). A copy is a whole process
  with its own memory (128 MiB unless `mem=`), so a pool of N copies needs N
  times that, and the machine holds up to 16 processes. `guest/pool.sh`
  (`POOL=N`, 1 to 16 copies): every copy answers and counts its own
  requests, slow requests (1.5 s each) at once are answered together by
  different copies, and a copy that crashes comes back wiped while the
  others go on serving.

`guest/lambda.sh` runs one of each: the lambda's request counter keeps
growing and it finds the file an earlier request wrote, for requests in a
row and at once, until a crash, after which its counter starts again at 1;
the service's counter keeps growing throughout.

## TCP in the app (`guest/linux/apptcp`, `guest/web.sh`)

The core contains no TCP stack. An app started with `tcp=own` runs
smoltcp in its own process: `apptcp`, linked in ahead of libc, answers the
libc socket calls (`socket`, `bind`, `listen`, `accept`, `connect`, `read`,
`write`, `poll`, `epoll`, ...) for TCP and passes everything else through.
Rust programs (`use apptcp as _;`), CPython and QuickJS (`guest/apptcp.sh`)
use it unchanged. The core claims each port for the app through the
verified port table (its `net=` allow-list applies), gives it the frames
for its ports (verified header parse, verified port table), and lets its
frames out only from its own ports, an opening segment only to a
destination on its `out=` list. A crash of one app's TCP is a crash of
that app: the core restarts it and no other container notices
(`containers.sh`). Until December 2026 TCP ran in `netd`, a separate
process per container; an app's own TCP serves about 1.6 times as many
requests on KVM.

The address is the machine's, set once at boot from the words of the
first process: `ip=A.B.C.D/N` (and `gw=G`, by default the subnet's first
address) for a fixed one, `ip=dhcp` to ask the network's DHCP server
(`guest/dhcp.rs`: DISCOVER, OFFER, REQUEST, ACK, eight tries a second
apart, and a failure ends the boot), and on QEMU without `ip=` QEMU's
10.0.2.15/24 via 10.0.2.2. On any other card, no `ip=` means DHCP: that
is how an AWS instance gets its private address. Every app's TCP reads
the result through its info call. `web.sh` boots with `ip=dhcp` and checks
QEMU's server gave 10.0.2.15; `images/graviton-test.sh` does the same on
aarch64, and `aws/lab-aws ami web` on an instance.

A listener's connections wait in its backlog. When a burst fills it, the
app's TCP leaves the next connection attempts unanswered instead of
answering them with a reset, as Linux does when an accept queue is full,
and each client sends its attempt again a moment later (`burst.sh`, on
one core or four: 300 at once, every one answered in full, none refused).
A port nobody listens on is still refused at once.

## Per-tenant control (`guest/linux/control`, `guest/control.sh`)

A tenant can update its own programs while the machine runs, without the
core checking anyone's signature after boot. Each tenant may have one
**control task** (`role=control` on its command line; the tenant is
`tenant=T` as for lambda pools). It is an ordinary EL0 process holding the
tenant's own public key (built in from `TENANT_KEY`), and it checks the
tenant's updates itself, with the same verified HSS/LMS check as the core's
boot check (`src/lms.rs`, compiled into the task), but inside the tenant's
envelope, so any bug in it, or in the tenant's key handling, is that
tenant's problem only. The core offers it one
call, **LOAD** (`0x1200`, `svc #0`: target process, image, length), and
checks only two things, both verified:

* the caller may load into the target (`src/envelope.rs`): the caller is its
  tenant's control task, the target is one of that tenant's workloads (not
  a control task), and the target runs from an image slot no
  other process shares. The table is fixed at boot.
* the image is a program that fits (`src/elf.rs`): every segment inside the
  bytes and inside the app window, none both writable and executable, the
  entry point in the window. The core copies the image out of the caller
  first and checks the copy.

The image then goes into the target's slot and the target restarts from it
(its memory wiped through the verified chunk table, as on any restart),
with the same envelope it booted with: its region, its ports (a signed
manifest's stay), its heap share. A later crash reloads the new program.
Creating tenants and changing envelopes stays at boot (signed bundles, above).

### Metrics and health

A third call, **STATS** (`0x1202`: target process, buffer, length), gives a
control task the state and counters of one of its tenant's processes, behind
the same verified gate as LOGS: state (running, waiting to restart after a
crash loop, waiting for heap, exited, stopped), restarts, quick
crashes in a row, rollbacks, uptime of this run, CPU time (this run and since
boot, and how much of it was in the core), memory, core heap in use and its share, log bytes, the tenant's CPU since boot, its CPU cap and how often it ran out, and the process's own cap (`task_cpu=`) and how often it ran out.

A connection to the control task that starts `STAT` is answered, after the
same nonce and tenant-signed request as for logs (`bundle statreq KEY NONCE
OUT`), with those numbers for every process of the tenant in the Prometheus
text format, plus `lab_process_up`:

```text
lab_process_up{process="1"} 1
lab_process_restarts_total{process="1"} 3
lab_process_rollbacks_total{process="1"} 1
lab_process_cpu_seconds_total{process="1"} 0.012
lab_process_memory_bytes{process="1"} 67108864
```

So a tenant's monitoring polls one port for health and usage, and sees only
its own processes. **Not done.** No unauthenticated scrape endpoint (a
Prometheus server needs a small signing sidecar), no request or latency
counters (the core does not parse HTTP), no machine-wide view for the
operator beyond the console.

### Deploy rollback

A program that came by LOAD is on trial. The core does not overwrite the
running program: the new one goes beside it in the target's image slot (the
slot is 4 MiB unless `slot=` says otherwise; a program is typically well
under 1 MiB), and the old one
stays there. If the new program ends (panic, fault, hang) within 10 s of its
start three times in a row, the core puts the previous program back on its
own, says so on the console and in the process's log
(`rolled back to the previous program`), and the process keeps its envelope.
A run that lasts 10 s ends the trial. One step back only: the bad program
is gone, and the next LOAD replaces what was kept.

If the slot has no room for both programs the update still loads, without a
rollback copy, and the core says so. A tenant can always go back by hand by
signing the old program as a new version.

`control.sh` loads a correctly signed program that panics at start: it runs
three times, the core rolls back, the old version ticks on, the other
tenant's process is never disturbed, and a later good update loads.

### Per-tenant logs

Everything a process writes to stdout and stderr still goes to the machine's
console, and the core now also keeps the last 32 KiB of it per process, with
its own lines about that process (`[core] data abort at ...; restarting it`).
The log survives the process's restarts, which is when it is wanted.

A tenant reads its logs through its control task. The core offers the task a
second call, **LOGS** (`0x1201`: target process, buffer, length, cursor), and
the verified gate (`envelope::may_read_log_exec`) answers yes exactly when
the caller is its tenant's control task and the target is a process of the
same tenant; so no process reads another tenant's output
(`lemma_other_tenant_logs_unreadable`). A cursor counts bytes since boot:
ask again from the one returned and you get only what is new, and what has
scrolled out is skipped, never repeated.

On the wire, a connection to the control task that starts `LOG?` gets a
fresh 16-byte nonce; the client answers with a request signed by the
tenant's key over that nonce (`bundle logreq KEY NONCE TARGET CURSOR OUT`),
so only the tenant reads its logs and a captured request cannot be replayed.
`control.sh` reads a workload's log across an update, then only the new
part, and checks that another tenant's process (refused by the core),
another key and a replayed request (refused by the task) give nothing.

**Registry tenants' logs** (`guest/tlog.rs`, `src/logauth.rs`,
`guest/logs-registry.sh`). A tenant of a shared runtime (a line of its
tenants file) has no process: its requests run in runner slots that every
tenant shares. So the core keeps a 64 KiB log per registry tenant, made at
boot and kept while the machine runs (dropping an idle layer keeps it).
Whatever a runner or builder writes while it runs for that tenant, and the
core's lines about those runs, go there and not into the slot's own log,
which the runtime's tenant can read. Each line carries the wall-clock time
and the run it came from, numbered per tenant from 1 (`build` for the run
that builds its layer):

```text
2026-12-13T15:36:33.123Z run 17: alpha says apple-1
2026-12-13T15:36:33.130Z run 18: [core] exited with code 101; the run is discarded
```

A slot gathers its output into lines (512 bytes at most) before they go to
the log, so two runs of one tenant on two cores never cut into each other's
lines, and a slot's line always goes to the tenant it was gathered for
before the slot gathers for another.

A registry tenant has no control task of its own, so a control task it
shares with others relays for it, and the core, not that task, checks that
the tenant asked. The tenant's public key goes on its line
(`key=` and 120 hex digits; `bundle keygen` makes one). A connection to the
control task that starts `TLOG` gets a nonce from the core (**TNONCE**,
`0x1203`); the client answers with a request signed by the tenant's key
(`bundle tlogreq KEY NONCE NAME CURSOR OUT`: `LABTLG01`, the nonce, a cursor
and the tenant's name), which the task hands to the core as it is
(**TLOGS**, `0x1204`). The core spends the nonce, whatever happens next,
checks the signature against the key on that tenant's line, and the verified
gate (`envelope::may_read_tenant_log_exec`) answers yes exactly when the
caller is a control task and either has the tenant's own number or relays a
request the tenant signed over a nonce the core gave that caller and nobody
has used. So the relaying task reads no tenant's log that has not just asked
for it (`lemma_tenant_log_unsigned_unreadable`), and a captured request is
good for nothing (`lemma_no_replay`). A control task built without a key
does only this: a shared log endpoint. The answer is as for `LOG?`
(`ok START NEXT` and the bytes); ask again from `NEXT` for what is new.

`logs-registry.sh` runs two registry tenants on one runtime, with tenant 6's
control task (the runtime's) as their endpoint: each tenant's log holds its
own lines, stamped, its layer's build and the core's line about a run that
crashed, and nothing of the other's; a request signed by the other tenant's
key, a replayed one and one for an unknown tenant are refused by the core;
and the runners' own logs, which tenant 6 may read, hold none of it.

**Shipping them to object storage** (`guest/linux/logship`,
`guest/logship.sh`). The core keeps the last 64 KiB of a tenant's log; the
log shipper keeps all of it, in S3-compatible object storage (our own
`objstore`, or S3):

```text
logship s3://BUCKET[/PREFIX]?endpoint=HOST:PORT [piece_kib=64] [flush_s=10] [poll_ms=500]
        role=logship tcp=own out=HOST:PORT env=/secrets/T/logship.env
```

It is the operator's process, named by `role=logship` on its command line,
and reads each registry tenant's log with one more call, **TSHIP**
(`0x1205`: tenant line, buffer, length, cursor). The verified gate lets the
shipper read every registry tenant's log and nothing else: it reads no
process's log and loads no program (`lemma_shipper_only_tenant_logs`). A
tenant's new lines are stored once there are `piece_kib` of them, cut after
a whole line, or once the first has waited `flush_s`:

```text
PREFIX/alpha/20261213T153000Z/0000000000000000-0000000000001010.log
PREFIX/alpha/20261213T153000Z/0000000000001010-0000000000002011.log
```

The middle part is when the machine started and the names are byte ranges
of the tenant's log since then, so a boot's pieces in name order are its
log, and a gap between one end and the next start is output that scrolled
out before it was shipped (the shipper says so on the console). A
restarted shipper lists what it stored for this boot and goes on from
there. A piece the store refuses is tried again at the next poll. The keys
come from `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, best in an
`env=` file under `/secrets/T/`, which only the shipper's tenant sees.

`logship.sh` runs the store on the host with signed requests on and the
shipper in the VM with 1 KiB pieces: alpha's 40 lines arrive in pieces in a
row from byte 0, each at most 1 KiB and ending with a whole line, every
line in order and stamped, nothing of beta's; beta's 3 lines arrive after
2 s, nothing of alpha's.

**Not done.** Tenants cannot read their stored logs from the store
themselves yet: `objstore` has one key, the operator's (per-tenant
credentials limited to a tenant's own prefix are operator work). A
restarted shipper's resume is not tested. Process logs are not shipped and
not timestamped line by line; there is no streaming, a client polls. The
relaying control task sees the logs it relays.

The channel is a first step in place of gRPC: one TCP connection per
update, a 4-byte length and a signed update (`LABUPD01`, version, target,
program, then an HSS/LMS signature by the tenant's stateful key; `bundle update`
makes one), answered with one line. The control task refuses a version that
is not newer than the last it loaded into that target (in memory only, so a
restarted control task forgets it).

`guest/control.sh` boots a control task for tenant 1, a workload of tenant 1
and one of tenant 2 (both `job v1`). From the host: an update to
`job v2` signed by tenant 1's key for its workload loads, and only that
workload changes; an update signed by another key is refused by the control
task; correctly signed updates aimed at tenant 2's workload and at the control
task itself are passed on by the control task and refused by
the core (EPERM); a correctly signed image with a segment below the window
is refused by the core (ENOEXEC); an older version is refused. Both
workloads keep running throughout.

## Fuzzing (`guest/fuzz.sh`, `fuzz/run.sh`)

Two kinds, both in CI (short on every PR, longer nightly); what they check
and what they found is in [ASSURANCE.md](ASSURANCE.md#fuzzed-guestfuzzsh-fuzzrunsh).

* **System calls, from inside a container.** `guest/fuzz.sh` boots the *fuzz
  build* of the core (`--features fuzz-cov`, `guest/fuzz.rs`; never
  production) with two containers: `guest/linux/fuzz`, a coverage-guided
  system-call fuzzer, and the tokio web app as a canary, running its own
  TCP. The fuzz build counts edges with SanitizerCoverage inline 8-bit
  counters and hands the fuzzer the edges each call reached (`FUZZ_COV`), and
  re-checks the proven invariants (page tables, W^X, chunk, core and port
  ownership) after every call. The host checks the canary answers throughout.
  `FUZZ_SECS`, `FUZZ_SEED`, `QEMU_SMP`, `FUZZ_CHECKS=0`, `FUZZ_COV=0`,
  `FUZZ_DUMP=file` / `FUZZ_REPLAY=file` (replay a corpus on a build without
  counters), `FUZZ_TRACE=1` (print each call), `FUZZ_PROBE=1` (the native-ABI
  probe).
* **The verified parsers and tables, on the host.** `fuzz/run.sh` builds the
  targets in `fuzz/fuzz_targets/` with libFuzzer (stable Rust, no
  `cargo fuzz` needed) and runs each for `FUZZ_SECS`. Each one compares the
  verified code with an independent reference, so a spec that says less than
  the claim fails too.

`guest/bench.sh` measures requests per second through the core
(`CORE_KERNEL=` picks a build), to compare the fuzz build with production.
