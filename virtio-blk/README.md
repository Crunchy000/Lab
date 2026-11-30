# virtio-blk (and virtio-net)

virtio-blk and virtio-net drivers written in safe Rust and formally verified
with [Verus](https://github.com/verus-lang/verus). They run **inside aarch64
and x86_64 virtual machines** and drive QEMU's real devices over either
**virtio-mmio** or **virtio-pci**. The same verified source is built once with
Verus for the proofs and once as a bare-metal guest for each architecture.
On top of the network driver, a [picoserve](https://github.com/sammhicks/picoserve)
web server runs inside the VM and the host fetches pages from it
([below](#picoserve-over-the-verified-virtio-net-driver)).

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
| `src/hw.rs` | ~1200 | **Trusted** boundary: typed access to shared memory and registers, with specs, plus the two `Bus` transports (guest MMIO and host qtest) |
| `src/scenario.rs` | ~170 | Unverified device test, shared by the host harness and the guests |
| `src/test.rs` | ~30 | Host harness: runs the scenario over QEMU's qtest port |
| `guest/` | ~950 | Bare-metal VM guests: per-arch boot, console, exit and clock, a heap, the blk test (`main.rs`) and the web server (`httpd.rs`, `phy.rs`) |
| `tests/mutants.py` | | Plants 22 bugs and requires Verus to reject each one |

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

Result: `verified: 54  errors: 0`.

## Proofs have teeth: mutation check

`tests/mutants.py` plants 22 realistic driver bugs, one at a time, and requires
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

## Running in VMs

```sh
./verify.sh                # proofs, host test, all guests (blk and web server)
./verify.sh --verify       # proofs only
guest/run.sh aarch64       # one blk guest
guest/run.sh x86_64        # microvm (virtio-mmio)
guest/run.sh x86_64 q35    # q35 (virtio-pci); also: pc
guest/httpd.sh aarch64     # picoserve guest; same machine options
python3 tests/mutants.py "$(tools/get-verus.sh)"
```

| Guest | Machine | Transport | Console / exit | Barriers |
|---|---|---|---|---|
| aarch64 | QEMU `-M virt` | virtio-mmio (32 slots at `0x0a00_0000`) | PL011, semihosting | `dmb oshst` / `dmb oshld` |
| x86_64 | QEMU `-M microvm` | virtio-mmio (24 slots at `0xfeb0_0000`) | COM1, `isa-debug-exit` | compiler fence (x86 is TSO) |
| x86_64 | QEMU `-M q35` | virtio-pci modern (`virtio-blk-pci,disable-legacy=on`) | COM1, `isa-debug-exit` | compiler fence |
| x86_64 | QEMU `-M pc` | virtio-pci modern | COM1, `isa-debug-exit` | compiler fence |

`guest/` is a small `no_std` crate that includes `src/virtq.rs`, `src/blk.rs`
and `src/hw.rs` unchanged. Plain `rustc` compiles `verus!` code with every
spec, proof and ghost item erased (vstd with `default-features = false`), so
the guest runs exactly the exec code Verus verified. Everything that differs
between the two architectures is outside the verified code:

* `guest/arch/aarch64.rs`: entry at EL1, FP enabled, stack and BSS set up, PL011, semihosting exit.
* `guest/arch/x86_64.rs`: a PVH ELF note so QEMU enters at `_start32`, identity-mapped 4 GiB with 2 MiB pages, a switch to long mode, COM1, and `isa-debug-exit`.
* `src/hw.rs`: `wmb`/`rmb` per architecture, each machine's virtio-mmio window and DMA region, and the two register layouts behind `Transport`.

**Transports.** `Transport` (in `hw.rs`) carries the ghost device-status state
machine and the specs that `blk.rs` is verified against. Behind it, `Regs` is
either a virtio-mmio v2 register block or the virtio-pci modern structures
(common config, notify, device config) found through the device's vendor
capabilities. The specs are identical, so the verified code and its proofs do
not know or care which one is in use. On PCI the x86_64 guest:

* scans bus 0 through the legacy `0xCF8`/`0xCFC` config ports (both `pc` and `q35` have them) for `1af4:1042`, a modern virtio block device
* sizes any BARs that firmware left unassigned and places them at `0xe000_0000` (QEMU's PVH boot path does not enumerate PCI)
* enables memory decoding and bus mastering, then walks the capability list for the common, notify and device-config structures

It uses polling, so MSI-X is left alone. Transitional and legacy virtio-pci
devices are not supported (`disable-legacy=on`).

Each guest runs `src/scenario.rs`:

1. finds the device by scanning the virtio-mmio slots, initializes it, and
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
ok    device up: virtio-mmio v2 block device, 4096 sectors, queue size 16
ok    out-of-range requests refused
ok    read all 4096 sectors, 5 requests in flight, matches image
ok    wrote all sectors and read them back
ok    misbehaving device detected, queue fenced off: used id 999 in a 16-entry queue
ok    misbehaving device detected, queue fenced off: same request completed twice
ok    misbehaving device detected, queue fenced off: used.idx jumps by 1000
ok    device reset and reused after the faults
guest: all tests passed
ok    host-side disk image matches what the x86_64 guest wrote
```

### Host test over qtest

`./verify.sh --host` runs the same scenario from the host. It starts
`qemu-system-aarch64 -M virt` and drives the device through QEMU's **qtest**
port, so every guest-memory and MMIO access becomes a command on a socket. This
is the fastest way to iterate on the driver. It uses the qtest accelerator when
the QEMU build has one, and otherwise TCG with the CPU stopped (`-S`), which is
what Ubuntu's QEMU needs. `QEMU_ACCEL=tcg` forces the second.

CI (`.github/workflows/virtio-blk.yml`) runs the proofs, the mutation check,
the host test, all four blk guests and all four web-server guests. It uses the same pinned Verus weekly release
as `verus-multicore`.

## picoserve over the verified virtio-net driver

`guest/httpd.rs` is a second guest program: an HTTP server built from
picoserve 0.21 and smoltcp 0.14 on top of `src/net.rs`. It runs on the same
four machines (`-device virtio-net-device` on virt and microvm,
`virtio-net-pci,disable-legacy=on` on q35 and pc) with QEMU user networking,
and `guest/httpd.sh` reaches it through a host port forward.

```
  host: python http.client ──▶ QEMU user net (hostfwd) ──▶ virtio-net device
                                                                │ rings
  guest:  picoserve ◀── smoltcp TCP/IP ◀── phy.rs ◀── net.rs + virtq.rs (verified)
```

| Piece | Where | Verified? |
|---|---|---|
| Rings, virtio-net init, buffer formats | `src/virtq.rs`, `src/net.rs` | yes |
| smoltcp `Device` over `NetDev`: a pool of 1536-byte DMA buffers, 64 posted for receive and 32 for transmit, frames copied in and out | `guest/phy.rs` | no |
| Executor: one task per listening socket (8), all polled in turn after each `Interface::poll`; no wakers needed | `guest/httpd.rs` | no |
| picoserve `Socket` and `Timer` over smoltcp TCP sockets | `guest/httpd.rs` | no |
| Clock: `cntvct_el0` on aarch64; on x86_64 the TSC, calibrated against PIT channel 0 (microvm has no port 0x61, so not channel 2) | `guest/arch/` | no |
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
ok    device up: virtio-mmio v2 network device, MAC 52-54-00-12-34-56
ok    listening on 10.0.2.15:80 (8 connections at a time)
guest: shutting down after 32 requests (283 frames in, 263 out, 0 device faults)
ok    picoserve served HTTP from the aarch64 guest, which then shut down cleanly
```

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
  `dmb` on aarch64, a compiler fence on x86_64, and nothing over qtest, which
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

* **PCI beyond bus 0, and aarch64 PCIe.** Discovery scans bus 0 with x86
  port I/O. aarch64 `virt` also has a PCIe host (ECAM), which would need an
  ECAM config accessor but no other change.
* **Interrupts.** The driver polls (`VIRTQ_AVAIL_F_NO_INTERRUPT`).
* **Verifying more of the network path.** `phy.rs` and the executor are
  small but unverified, and smoltcp and picoserve are trusted. A verified
  `phy.rs` would be the next step, since it is where the driver's erased
  preconditions are kept by hand.
* **DHCP.** The address is static (QEMU user networking's default).
* **Multicore submission.** Several cores could feed one driver core through
  the verified SPSC rings from `verus-multicore`.
