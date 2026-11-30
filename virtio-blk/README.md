# virtio-blk

A virtio-blk driver written in safe Rust and formally verified with
[Verus](https://github.com/verus-lang/verus). It is tested against QEMU's real
virtio-blk device.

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
| `src/hw.rs` | ~720 | **Trusted** boundary: typed access to shared memory and registers, with specs (the transport code is ~170 lines of it) |
| `src/test.rs` | ~180 | Unverified test harness that runs against QEMU |
| `tests/mutants.py` | | Plants 15 bugs and requires Verus to reject each one |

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

* **Initialization follows virtio 1.2 §3.1.1.** The `Mmio` ghost `Phase` only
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

Result: `verified: 37  errors: 0`.

## Proofs have teeth: mutation check

`tests/mutants.py` plants 15 realistic driver bugs, one at a time, and requires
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

## Testing in QEMU

```sh
./verify.sh            # verify, build, run against QEMU
./verify.sh --verify   # proofs only
python3 tests/mutants.py "$(tools/get-verus.sh)"
```

The test starts `qemu-system-aarch64 -M virt` with one `virtio-blk-device`
(virtio-mmio, modern) backed by a 2 MiB image, and drives it through QEMU's
**qtest** port. Every guest-memory and MMIO access the driver makes becomes a
command on that socket, so the driver runs as a normal host program while
QEMU's real device model does the I/O. It uses the qtest accelerator when the
QEMU build has one and otherwise TCG with the CPU stopped (`-S`), which is what
Ubuntu's QEMU needs; `QEMU_ACCEL=tcg` forces the second. The test:

1. finds the device by scanning the 32 virtio-mmio slots, initializes it, and
   checks the capacity
2. checks that out-of-range requests are refused before the device sees them
3. reads the whole disk with 5 requests in flight (5 × 3 descriptors in a
   16-entry queue) and compares it byte for byte with the image
4. writes a new pattern over the whole disk, reads it back, and checks the host
   image file too
5. plays a misbehaving device by writing bogus used-ring entries over qtest
   (an id of 999, a duplicate completion, a `used.idx` jump of 1000) and checks
   that each is detected, the queue is fenced off, and nothing panics
6. resets the device and checks that it works again

```
ok    device up: virtio-mmio v2 block device, 4096 sectors, queue size 16
ok    out-of-range requests refused
ok    read all 4096 sectors, 5 requests in flight, matches image
ok    wrote all sectors and read them back
ok    host-side disk image matches
ok    misbehaving device detected, queue fenced off: used id 999 in a 16-entry queue
ok    misbehaving device detected, queue fenced off: same request completed twice
ok    misbehaving device detected, queue fenced off: used.idx jumps by 1000
ok    device reset and reused after the faults
all QEMU tests passed
```

CI (`.github/workflows/virtio-blk.yml`) runs the proofs, the mutation check
and the QEMU test. It uses the same pinned Verus weekly release as
`verus-multicore`.

## Trust boundary and assumptions

Everything the proofs assume is in `src/hw.rs`, and each item there is a
`#[verifier::external_body]` function with a spec:

* **Typed accessors** (`VqMem`, `Mmio`, `DmaBuf`) compute the address of each
  field (e.g. `desc + 16*i`) and encode it as little-endian. They are short and
  map one-to-one onto the virtio spec layouts.
* **`locked` / `reclaim`.** A chain is unlocked once the device has put its
  head in the used ring. That is the virtio contract. A device that keeps
  reading after reporting completion is out of spec, and the proofs do not
  cover it.
* **Ordering.** qtest executes accesses in program order. On real hardware,
  `VqMem::publish` needs a write barrier (`dmb ishst` on AArch64) before the
  `avail.idx` store, and that is the only change needed there. The proof already
  guarantees that the chain is complete *in program order* before that store.
* **DMA buffer contents.** `DmaBuf::bytes` is the driver's view. It assumes the
  device writes only to buffers marked device-writable, while it holds them.
  The driver's memory safety does not depend on this, because bytes the driver
  reads back are only ever treated as data.
* **Avail-slot reuse.** The driver overwrites `avail.ring[idx % size]` when it
  wraps. With at most `size` chains in flight, a correct device has consumed
  that slot by then (the standard virtio argument). This is not modelled.
* **Raw access for tests.** The qtest plumbing is plain Rust outside `verus!`,
  so verified code cannot call it.

## Not done yet

* **Bare metal.** The driver runs on the host through qtest. Running it inside
  the `pi-boot` unikernel needs the `hw.rs` bodies as volatile MMIO plus a
  `no_std` build of the Verus-erased code.
* **Interrupts.** The driver polls (`VIRTQ_AVAIL_F_NO_INTERRUPT`).
* **virtio-net.** It would reuse `VirtQueue` as is: one receive queue and one
  transmit queue.
* **Multicore submission.** Several cores could feed one driver core through
  the verified SPSC rings from `verus-multicore`.
