//! TRUSTED hardware boundary. Everything the proofs assume lives in this file.
//!
//! The verified driver (`virtq.rs`, `blk.rs`) never touches raw addresses. It
//! only calls the typed operations below, and each one has a spec that says
//! what it does to a *ghost model* of the shared memory and device registers:
//!
//! * [`VqMem`]: the three split-virtqueue areas (virtio 1.2 §2.7). The
//!   descriptor table and available ring are written only by the driver and
//!   are **read-only for the device**; the used ring is written only by the
//!   device and is **read-only for the driver**. Its ghost state is the
//!   device-visible descriptor table, the available ring, the published
//!   `avail.idx`, and the set of descriptors the device may currently read.
//! * [`Transport`]: the virtio-mmio or virtio-pci registers, with the device-status state
//!   machine of virtio 1.2 §3.1.1 as a ghost `Phase`.
//! * [`DmaBuf`]: a buffer in device-visible memory with a ghost byte view.
//!   It is not `Clone`, so it has exactly one owner, and lending it to the
//!   device means moving it into the virtqueue.
//!
//! Values the device writes (used ring, status bytes, read data) come back
//! with **no spec at all**: the proofs hold for any device behaviour.
//!
//! Two transports implement `Bus`, and the bodies below are written once
//! against it:
//!
//! * **In a VM guest** (`target_os = "none"`, see `guest/`): volatile loads and
//!   stores to the virtio-mmio registers and guest RAM, with `dmb` barriers
//!   around the index accesses.
//! * **On the host** (tests): QEMU's qtest port, where every guest-memory and
//!   MMIO access is a command on a socket, executed in program order.

#![allow(unused_imports)]

use alloc::vec;
use alloc::vec::Vec;
#[cfg(not(target_os = "none"))]
use std::io::{BufRead, BufReader, Write};
#[cfg(not(target_os = "none"))]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(not(target_os = "none"))]
use std::process::{Child, Command, Stdio};
use vstd::prelude::*;

verus! {

// ---------------------------------------------------------------- specs ----

/// One split-virtqueue descriptor (virtio 1.2 §2.7.5) as the device sees it.
/// `write` is VIRTQ_DESC_F_WRITE (device writes this buffer), `has_next` is
/// VIRTQ_DESC_F_NEXT.
#[derive(Clone, Copy)]
pub struct Desc {
    pub addr: u64,
    pub len: u32,
    pub write: bool,
    pub has_next: bool,
    pub next: u16,
}

/// The descriptor chain the device would walk starting at `h`, or `None` if
/// the walk leaves the table or takes more than `fuel` steps (a cycle).
pub open spec fn chain(desc: Seq<Desc>, h: nat, fuel: nat) -> Option<Seq<nat>>
    decreases fuel,
{
    if fuel == 0 || h >= desc.len() {
        None
    } else if desc[h as int].has_next {
        match chain(desc, desc[h as int].next as nat, (fuel - 1) as nat) {
            Some(t) => Some(seq![h] + t),
            None => None,
        }
    } else {
        Some(seq![h])
    }
}

/// A chain the device can safely walk: in bounds, terminating, no repeats.
pub open spec fn chain_ok(desc: Seq<Desc>, h: nat) -> bool {
    &&& chain(desc, h, desc.len()) is Some
    &&& chain(desc, h, desc.len())->Some_0.no_duplicates()
}

pub open spec fn chain_set(desc: Seq<Desc>, h: nat) -> Set<nat> {
    chain(desc, h, desc.len())->Some_0.to_set()
}

pub open spec fn le32(v: u32) -> Seq<u8> {
    seq![(v & 0xff) as u8, ((v >> 8u32) & 0xff) as u8, ((v >> 16u32) & 0xff) as u8, ((v >> 24u32) & 0xff) as u8]
}

pub open spec fn le64(v: u64) -> Seq<u8> {
    le32(v as u32) + le32((v >> 32u64) as u32)
}

/// `s` with `t` written at offset `off`.
pub open spec fn splice(s: Seq<u8>, off: int, t: Seq<u8>) -> Seq<u8> {
    s.subrange(0, off) + t + s.subrange(off + t.len(), s.len() as int)
}

// ------------------------------------------------------------------ bus ----

/// Connection to the machine. Its raw accessors (in the plain-Rust `impl`s
/// below, outside `verus!`) cannot be called from verified code.
#[cfg(not(target_os = "none"))]
#[verifier::external_body]
pub struct Bus {
    r: BufReader<UnixStream>,
    w: UnixStream,
    child: Child,
    qtest_clock: bool,
}

/// Inside the guest the bus is the CPU's own load/store path.
#[cfg(target_os = "none")]
#[verifier::external_body]
pub struct Bus {
    _private: (),
}

// -------------------------------------------------------------- DMA bufs ---

/// A buffer in device-visible memory. Not `Clone`: one owner at a time.
#[verifier::external_body]
pub struct DmaBuf {
    addr: u64,
    len: u32,
}

impl DmaBuf {
    pub uninterp spec fn addr(&self) -> u64;

    pub uninterp spec fn len(&self) -> nat;

    /// What the driver last wrote or read; contents written by the device
    /// only show up through `read_all`.
    pub uninterp spec fn bytes(&self) -> Seq<u8>;

    /// Holds by construction (`DmaAlloc::alloc` is the only constructor).
    #[verifier::external_body]
    pub broadcast proof fn axiom_dmabuf(&self)
        ensures
            #[trigger] self.bytes().len() == self.len(),
            self.len() <= u32::MAX,
            self.addr() + self.len() <= u64::MAX,
    {
    }

    #[verifier::external_body]
    pub fn get_addr(&self) -> (r: u64)
        ensures
            r == self.addr(),
    {
        self.addr
    }

    #[verifier::external_body]
    pub fn get_len(&self) -> (r: u32)
        ensures
            r as nat == self.len(),
    {
        self.len
    }

    #[verifier::external_body]
    pub fn write_le32(&mut self, bus: &mut Bus, off: u32, v: u32)
        requires
            off as nat + 4 <= old(self).len(),
        ensures
            final(self).addr() == old(self).addr(),
            final(self).len() == old(self).len(),
            final(self).bytes() == splice(old(self).bytes(), off as int, le32(v)),
    {
        bus.write(self.addr + off as u64, &v.to_le_bytes());
    }

    #[verifier::external_body]
    pub fn write_le64(&mut self, bus: &mut Bus, off: u32, v: u64)
        requires
            off as nat + 8 <= old(self).len(),
        ensures
            final(self).addr() == old(self).addr(),
            final(self).len() == old(self).len(),
            final(self).bytes() == splice(old(self).bytes(), off as int, le64(v)),
    {
        bus.write(self.addr + off as u64, &v.to_le_bytes());
    }

    #[verifier::external_body]
    pub fn fill(&mut self, bus: &mut Bus, src: &Vec<u8>)
        requires
            src@.len() == old(self).len(),
        ensures
            final(self).addr() == old(self).addr(),
            final(self).len() == old(self).len(),
            final(self).bytes() == src@,
    {
        bus.write(self.addr, src);
    }

    /// Write `src` at offset `off`.
    #[verifier::external_body]
    pub fn write_at(&mut self, bus: &mut Bus, off: u32, src: &[u8])
        requires
            off as nat + src@.len() <= old(self).len(),
        ensures
            final(self).addr() == old(self).addr(),
            final(self).len() == old(self).len(),
            final(self).bytes() == splice(old(self).bytes(), off as int, src@),
    {
        bus.write(self.addr + off as u64, src);
    }

    /// Copy `n` bytes at offset `off` out of device memory: whatever is there.
    #[verifier::external_body]
    pub fn read_range(&mut self, bus: &mut Bus, off: u32, n: u32) -> (r: Vec<u8>)
        requires
            off as nat + n as nat <= old(self).len(),
        ensures
            r@.len() == n,
            final(self).addr() == old(self).addr(),
            final(self).len() == old(self).len(),
            final(self).bytes() == old(self).bytes(),
    {
        bus.read(self.addr + off as u64, n as usize)
    }

    /// Copy the buffer out of device memory. The result is whatever is there.
    #[verifier::external_body]
    pub fn read_all(&mut self, bus: &mut Bus) -> (r: Vec<u8>)
        ensures
            final(self).addr() == old(self).addr(),
            final(self).len() == old(self).len(),
            final(self).bytes() == r@,
    {
        bus.read(self.addr, self.len as usize)
    }
}

/// Bump allocator over a region of guest RAM reserved for DMA.
#[verifier::external_body]
pub struct DmaAlloc {
    next: u64,
    end: u64,
}

impl DmaAlloc {
    pub uninterp spec fn next(&self) -> nat;

    /// Every buffer it returns lies in `[old.next, new.next)`, so buffers from
    /// one allocator never overlap.
    #[verifier::external_body]
    pub fn alloc(&mut self, len: u32, align: u64) -> (r: Option<DmaBuf>)
        requires
            align > 0,
        ensures
            final(self).next() >= old(self).next(),
            r matches Some(b) ==> {
                &&& b.addr() >= old(self).next()
                &&& b.addr() + b.len() <= final(self).next()
                &&& b.len() == len
                &&& b.addr() % align == 0
            },
    {
        let a = (self.next + align - 1) / align * align;
        if a.checked_add(len as u64).map_or(true, |e| e > self.end) {
            return None;
        }
        self.next = a + len as u64;
        Some(DmaBuf { addr: a, len })
    }
}

// ------------------------------------------------------------ virtqueue ----

/// The memory of one split virtqueue (virtio 1.2 §2.7): descriptor table,
/// available ring (driver → device), used ring (device → driver).
#[verifier::external_body]
pub struct VqMem {
    desc: u64,
    avail: u64,
    used: u64,
    size: u16,
}

impl VqMem {
    pub uninterp spec fn size(&self) -> nat;

    /// Device-visible descriptor table.
    pub uninterp spec fn desc(&self) -> Seq<Desc>;

    /// Device-visible `avail.ring[]`.
    pub uninterp spec fn avail(&self) -> Seq<u16>;

    /// Device-visible `avail.idx`.
    pub uninterp spec fn avail_idx(&self) -> u16;

    /// Descriptors the device may read right now: those of every chain
    /// published and not yet reported back in the used ring.
    pub uninterp spec fn locked(&self) -> Set<nat>;

    /// Heads the device has reported in the used ring and the driver has not
    /// yet reclaimed.
    pub uninterp spec fn reported(&self) -> Set<nat>;

    /// Allocate and zero the three areas, with `avail.flags =
    /// VIRTQ_AVAIL_F_NO_INTERRUPT` because this driver polls.
    #[verifier::external_body]
    pub fn new(bus: &mut Bus, alloc: &mut DmaAlloc, size: u16) -> (r: Option<VqMem>)
        requires
            0 < size <= 32768,
        ensures
            r matches Some(m) ==> {
                &&& m.size() == size as nat
                &&& m.desc().len() == size as nat
                &&& m.avail().len() == size as nat
                &&& m.avail_idx() == 0
                &&& m.locked() == Set::<nat>::empty()
            },
    {
        let n = size as u32;
        let d = alloc.alloc(16 * n, 16)?;
        let a = alloc.alloc(6 + 2 * n, 2)?;
        let u = alloc.alloc(6 + 8 * n, 4)?;
        for b in [&d, &a, &u] {
            bus.write(b.addr, &vec![0u8; b.len as usize]);
        }
        bus.w16(a.addr, 1); // VIRTQ_AVAIL_F_NO_INTERRUPT
        Some(VqMem { desc: d.addr, avail: a.addr, used: u.addr, size })
    }

    /// Write descriptor `i`. Only allowed while the device cannot read it.
    #[verifier::external_body]
    pub fn write_desc(&mut self, bus: &mut Bus, i: u16, d: Desc)
        requires
            (i as nat) < old(self).size(),
            !old(self).locked().contains(i as nat),
        ensures
            final(self).desc() == old(self).desc().update(i as int, d),
            final(self).size() == old(self).size(),
            final(self).avail() == old(self).avail(),
            final(self).avail_idx() == old(self).avail_idx(),
            final(self).locked() == old(self).locked(),
            final(self).reported() == old(self).reported(),
    {
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&d.addr.to_le_bytes());
        b[8..12].copy_from_slice(&d.len.to_le_bytes());
        let flags: u16 = (d.has_next as u16) | ((d.write as u16) << 1);
        b[12..14].copy_from_slice(&flags.to_le_bytes());
        b[14..16].copy_from_slice(&d.next.to_le_bytes());
        bus.write(self.desc + 16 * i as u64, &b);
    }

    /// Write `avail.ring[slot]`. The device only looks at slots below
    /// `avail.idx`, so this alone changes nothing the device acts on.
    #[verifier::external_body]
    pub fn write_avail_slot(&mut self, bus: &mut Bus, slot: u16, head: u16)
        requires
            (slot as nat) < old(self).size(),
        ensures
            final(self).avail() == old(self).avail().update(slot as int, head),
            final(self).size() == old(self).size(),
            final(self).desc() == old(self).desc(),
            final(self).avail_idx() == old(self).avail_idx(),
            final(self).locked() == old(self).locked(),
            final(self).reported() == old(self).reported(),
    {
        bus.w16(self.avail + 4 + 2 * slot as u64, head);
    }

    /// Store `avail.idx + 1`: hands the chain at the next available slot to
    /// the device. From here the device may read that chain at any time, so
    /// the chain must already be complete, well formed, and not shared with
    /// any chain the device already owns.
    #[verifier::external_body]
    pub fn publish(&mut self, bus: &mut Bus)
        requires
            old(self).size() > 0,
            old(self).avail().len() == old(self).size(),
            ({
                let h = old(self).avail()[(old(self).avail_idx() as nat % old(self).size()) as int] as nat;
                &&& chain_ok(old(self).desc(), h)
                &&& chain_set(old(self).desc(), h).disjoint(old(self).locked())
            }),
        ensures
            final(self).avail_idx() == old(self).avail_idx().wrapping_add(1),
            final(self).locked() == old(self).locked().union(chain_set(
                old(self).desc(),
                old(self).avail()[(old(self).avail_idx() as nat % old(self).size()) as int] as nat,
            )),
            final(self).size() == old(self).size(),
            final(self).desc() == old(self).desc(),
            final(self).avail() == old(self).avail(),
            final(self).reported() == old(self).reported(),
    {
        // Descriptors and the ring slot must be visible before the index.
        bus.wmb();
        let idx = bus.r16(self.avail + 2);
        bus.w16(self.avail + 2, idx.wrapping_add(1));
    }

    /// Read `used.idx`. The device controls it: no spec on the value.
    #[verifier::external_body]
    pub fn used_idx(&mut self, bus: &mut Bus) -> (r: u16)
        ensures
            *final(self) == *old(self),
    {
        bus.r16(self.used + 2)
    }

    /// Read `used.ring[slot]` = (id, len). Any values at all; the only ghost
    /// effect is recording that the device reported `id` as done.
    #[verifier::external_body]
    pub fn used_elem(&mut self, bus: &mut Bus, slot: u16) -> (r: (u32, u32))
        requires
            (slot as nat) < old(self).size(),
        ensures
            final(self).reported() == old(self).reported().insert(r.0 as nat),
            final(self).size() == old(self).size(),
            final(self).desc() == old(self).desc(),
            final(self).avail() == old(self).avail(),
            final(self).avail_idx() == old(self).avail_idx(),
            final(self).locked() == old(self).locked(),
    {
        // Read the element only after the used.idx that covers it.
        bus.rmb();
        let b = bus.read(self.used + 4 + 8 * slot as u64, 8);
        (u32::from_le_bytes([b[0], b[1], b[2], b[3]]), u32::from_le_bytes([b[4], b[5], b[6], b[7]]))
    }

    /// Ghost-only (no code): the device has returned chain `h`, so it no
    /// longer reads those descriptors and the driver may reuse them.
    #[verifier::external_body]
    #[inline(always)]
    pub fn reclaim(&mut self, Ghost(h): Ghost<nat>)
        requires
            old(self).reported().contains(h),
            chain(old(self).desc(), h, old(self).desc().len()) is Some,
        ensures
            final(self).locked() == old(self).locked().difference(chain_set(old(self).desc(), h)),
            final(self).reported() == old(self).reported().remove(h),
            final(self).size() == old(self).size(),
            final(self).desc() == old(self).desc(),
            final(self).avail() == old(self).avail(),
            final(self).avail_idx() == old(self).avail_idx(),
    {
    }
}

// ----------------------------------------------------------- virtio-mmio ---

/// Device status bits (virtio 1.2 §2.1).
pub const ACKNOWLEDGE: u32 = 1;
pub const DRIVER: u32 = 2;
pub const DRIVER_OK: u32 = 4;
pub const FEATURES_OK: u32 = 8;
pub const FAILED: u32 = 128;

/// VIRTIO_F_VERSION_1 (feature bit 32).
pub const F_VERSION_1: u64 = 0x1_0000_0000;

pub ghost enum Phase {
    Unknown,
    Reset,
    Ack,
    Driver,
    FeaturesSent,
    FeaturesOk,
    Live,
    Failed,
}

/// The initialization sequence of virtio 1.2 §3.1.1, one status bit at a time:
/// reset → ACKNOWLEDGE → DRIVER → (negotiate) → FEATURES_OK → (re-read and
/// confirm) → (set up queues) → DRIVER_OK. FAILED is always allowed.
pub open spec fn next_phase(m: Transport, bit: u32) -> Option<Phase> {
    if bit == FAILED {
        Some(Phase::Failed)
    } else if m.phase() is Reset && bit == ACKNOWLEDGE {
        Some(Phase::Ack)
    } else if m.phase() is Ack && bit == DRIVER {
        Some(Phase::Driver)
    } else if m.phase() is Driver && bit == FEATURES_OK && m.features_written()
        && m.accepted() & F_VERSION_1 != 0 {
        Some(Phase::FeaturesSent)
    } else if m.phase() is FeaturesOk && bit == DRIVER_OK
        && forall|q: nat| q < queues_needed(m.device_id()) ==> #[trigger] m.ready().contains(q) {
        Some(Phase::Live)
    } else {
        None
    }
}

/// Device types this driver knows (virtio 1.2 §5).
pub const NET_DEVICE: u32 = 1;
pub const BLK_DEVICE: u32 = 2;

/// Queues the driver must set up before DRIVER_OK: virtio-net needs its
/// receiveq and transmitq (§5.1.2), virtio-blk its one requestq.
pub open spec fn queues_needed(device_id: u32) -> nat {
    if device_id == NET_DEVICE { 2 } else { 1 }
}

/// A virtio device's transport registers: virtio-mmio version 2 (virtio 1.2
/// §4.2.2) or virtio-pci modern (§4.1.4). The ghost state machine and every
/// spec below are the same for both; only the register layout (`Regs`,
/// outside `verus!`) differs.
#[verifier::external_body]
pub struct Transport {
    regs: Regs,
    status: u32,
    id: u32,
}

impl Transport {
    pub uninterp spec fn phase(&self) -> Phase;

    /// The virtio device type (fixed by the hardware).
    pub uninterp spec fn device_id(&self) -> u32;

    #[verifier::external_body]
    pub fn get_device_id(&self) -> (r: u32)
        ensures
            r == self.device_id(),
    {
        self.id
    }

    /// Feature bits the device offered.
    pub uninterp spec fn offered(&self) -> u64;

    /// Feature bits the driver wrote back.
    pub uninterp spec fn accepted(&self) -> u64;

    pub uninterp spec fn features_written(&self) -> bool;

    /// QueueNumMax of each queue the driver has read it for.
    pub uninterp spec fn queue_max(&self) -> Map<nat, nat>;

    /// Queues programmed and enabled since the last reset.
    pub uninterp spec fn ready(&self) -> Set<nat>;

    /// Reset (write 0, wait until status reads 0).
    #[verifier::external_body]
    pub fn reset(&mut self, bus: &mut Bus)
        ensures
            final(self).device_id() == old(self).device_id(),
            final(self).phase() is Reset,
            !final(self).features_written(),
            final(self).ready() == Set::<nat>::empty(),
    {
        self.regs.set_status(bus, 0);
        while self.regs.status(bus) != 0 {
            bus.step();
        }
        self.status = 0;
    }

    /// Set one more status bit.
    #[verifier::external_body]
    pub fn add_status(&mut self, bus: &mut Bus, bit: u32)
        requires
            next_phase(*old(self), bit) is Some,
        ensures
            final(self).device_id() == old(self).device_id(),
            final(self).phase() == next_phase(*old(self), bit)->Some_0,
            final(self).offered() == old(self).offered(),
            final(self).accepted() == old(self).accepted(),
            final(self).features_written() == old(self).features_written(),
            final(self).queue_max() == old(self).queue_max(),
            final(self).ready() == old(self).ready(),
    {
        self.status |= bit;
        self.regs.set_status(bus, self.status);
    }

    /// Re-read status after FEATURES_OK: the device clears the bit if it
    /// rejects the negotiated features.
    #[verifier::external_body]
    pub fn confirm_features(&mut self, bus: &mut Bus) -> (ok: bool)
        requires
            old(self).phase() is FeaturesSent,
        ensures
            final(self).device_id() == old(self).device_id(),
            ok ==> final(self).phase() is FeaturesOk,
            !ok ==> final(self).phase() == old(self).phase(),
            final(self).offered() == old(self).offered(),
            final(self).accepted() == old(self).accepted(),
            final(self).features_written() == old(self).features_written(),
            final(self).queue_max() == old(self).queue_max(),
            final(self).ready() == old(self).ready(),
    {
        self.regs.status(bus) & FEATURES_OK != 0
    }

    #[verifier::external_body]
    pub fn device_features(&mut self, bus: &mut Bus) -> (r: u64)
        requires
            old(self).phase() is Driver,
        ensures
            final(self).device_id() == old(self).device_id(),
            final(self).offered() == r,
            final(self).phase() == old(self).phase(),
            final(self).features_written() == old(self).features_written(),
            final(self).ready() == old(self).ready(),
    {
        let lo = self.regs.device_features(bus, 0) as u64;
        let hi = self.regs.device_features(bus, 1) as u64;
        lo | (hi << 32)
    }

    /// Accept a subset of the offered features.
    #[verifier::external_body]
    pub fn set_features(&mut self, bus: &mut Bus, f: u64)
        requires
            old(self).phase() is Driver,
            f & old(self).offered() == f,
        ensures
            final(self).device_id() == old(self).device_id(),
            final(self).accepted() == f,
            final(self).features_written(),
            final(self).phase() == old(self).phase(),
            final(self).offered() == old(self).offered(),
            final(self).ready() == old(self).ready(),
    {
        self.regs.driver_features(bus, 0, f as u32);
        self.regs.driver_features(bus, 1, (f >> 32) as u32);
    }

    /// QueueNumMax for queue `q`.
    #[verifier::external_body]
    pub fn read_queue_max(&mut self, bus: &mut Bus, q: u16) -> (r: u32)
        requires
            old(self).phase() is FeaturesOk,
        ensures
            final(self).device_id() == old(self).device_id(),
            final(self).queue_max() == old(self).queue_max().insert(q as nat, r as nat),
            final(self).phase() == old(self).phase(),
            final(self).accepted() == old(self).accepted(),
            final(self).ready() == old(self).ready(),
    {
        self.regs.queue_max(bus, q)
    }

    /// Program queue `q` with `mem`'s areas and size, then enable it.
    #[verifier::external_body]
    pub fn setup_queue(&mut self, bus: &mut Bus, q: u16, mem: &VqMem)
        requires
            old(self).phase() is FeaturesOk,
            old(self).queue_max().contains_key(q as nat),
            0 < mem.size() <= old(self).queue_max()[q as nat],
        ensures
            final(self).device_id() == old(self).device_id(),
            final(self).ready() == old(self).ready().insert(q as nat),
            final(self).phase() == old(self).phase(),
            final(self).accepted() == old(self).accepted(),
            final(self).queue_max() == old(self).queue_max(),
    {
        assert!(q < 2, "this driver uses at most two queues");
        self.regs.setup_queue(bus, q, mem.size, mem.desc, mem.avail, mem.used);
    }

    /// QueueNotify(q): tell the device there is new work on queue `q`.
    #[verifier::external_body]
    pub fn notify(&mut self, bus: &mut Bus, q: u16)
        requires
            old(self).phase() is Live,
        ensures
            *final(self) == *old(self),
    {
        self.regs.notify(bus, q);
    }

    /// virtio-net config `mac` (needs VIRTIO_NET_F_MAC). Device-controlled.
    #[verifier::external_body]
    pub fn net_mac(&mut self, bus: &mut Bus) -> (r: [u8; 6])
        ensures
            *final(self) == *old(self),
    {
        core::array::from_fn(|i| self.regs.config8(bus, i as u64))
    }

    /// virtio-blk config `capacity` (in 512-byte sectors). Device-controlled.
    #[verifier::external_body]
    pub fn blk_capacity(&mut self, bus: &mut Bus) -> (r: u64)
        ensures
            *final(self) == *old(self),
    {
        self.regs.config32(bus, 0) as u64 | ((self.regs.config32(bus, 4) as u64) << 32)
    }
}

} // verus!

// ------------------------------------------------- unverified plumbing ------
// Plain Rust: invisible to (and not callable from) verified code.

/// Guest transport: direct volatile access. Guest RAM and the virtio-mmio
/// window are identity-mapped (the guest runs with the MMU off, so every access
/// is Device-nGnRnE and strictly ordered; the barriers keep it correct with
/// the MMU on as well).
#[cfg(target_os = "none")]
impl Bus {
    /// Safety: only one `Bus` may exist, and only in a guest that owns the
    /// virtio-mmio window and the DMA region.
    pub unsafe fn guest() -> Bus {
        Bus { _private: () }
    }

    pub fn r32(&mut self, a: u64) -> u32 {
        unsafe { core::ptr::read_volatile(a as *const u32) }
    }

    pub fn w32(&mut self, a: u64, v: u32) {
        unsafe { core::ptr::write_volatile(a as *mut u32, v) }
    }

    pub fn r16(&mut self, a: u64) -> u16 {
        unsafe { core::ptr::read_volatile(a as *const u16) }
    }

    pub fn r8(&mut self, a: u64) -> u8 {
        unsafe { core::ptr::read_volatile(a as *const u8) }
    }

    pub fn w8(&mut self, a: u64, v: u8) {
        unsafe { core::ptr::write_volatile(a as *mut u8, v) }
    }

    pub fn w16(&mut self, a: u64, v: u16) {
        unsafe { core::ptr::write_volatile(a as *mut u16, v) }
    }

    pub fn write(&mut self, a: u64, data: &[u8]) {
        for (i, b) in data.iter().enumerate() {
            unsafe { core::ptr::write_volatile((a + i as u64) as *mut u8, *b) }
        }
    }

    pub fn read(&mut self, a: u64, n: usize) -> Vec<u8> {
        (0..n).map(|i| unsafe { core::ptr::read_volatile((a + i as u64) as *const u8) }).collect()
    }

    pub fn step(&mut self) {
        core::hint::spin_loop();
    }

    /// Order earlier stores before later ones (as seen by the device).
    pub fn wmb(&mut self) {
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!("dmb oshst")
        }
        // x86 is TSO: stores are not reordered with stores; stop the compiler.
        #[cfg(target_arch = "x86_64")]
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }

    /// Order earlier loads before later ones.
    pub fn rmb(&mut self) {
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!("dmb oshld")
        }
        #[cfg(target_arch = "x86_64")]
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

/// Host transport: QEMU's qtest port.
#[cfg(not(target_os = "none"))]
impl Bus {
    /// Start QEMU (`-M virt`) with one virtio-blk-device backed by `disk`,
    /// and connect to its qtest socket. Uses the qtest accelerator (virtual
    /// clock) when this QEMU build has it; otherwise TCG with the CPU stopped
    /// (`-S`), where the device runs on QEMU's real-time event loop. Distro
    /// builds such as Ubuntu's leave the qtest accelerator out.
    pub fn launch(qemu: &str, disk: &str, sock: &str) -> Bus {
        let accels = Command::new(qemu).args(["-accel", "help"]).output().expect("run qemu");
        let qtest_clock = std::env::var("QEMU_ACCEL").as_deref() != Ok("tcg")
            && String::from_utf8_lossy(&accels.stdout).lines().any(|l| l.trim() == "qtest");
        let accel: &[&str] = if qtest_clock { &["-accel", "qtest"] } else { &["-accel", "tcg", "-S"] };
        let _ = std::fs::remove_file(sock);
        let l = UnixListener::bind(sock).expect("bind qtest socket");
        let mut child = Command::new(qemu)
            .args(["-M", "virt"])
            .args(accel)
            .args(["-display", "none", "-nodefaults"])
            .args(["-qtest", &format!("unix:{sock}"), "-qtest-log", "/dev/null"])
            .args(["-drive", &format!("if=none,id=d0,file={disk},format=raw")])
            .args(["-device", "virtio-blk-device,drive=d0"])
            .args(["-global", "virtio-mmio.force-legacy=false"])
            .stdin(Stdio::null())
            .spawn()
            .expect("start qemu");
        // Do not wait forever if QEMU refuses its arguments.
        l.set_nonblocking(true).unwrap();
        let s = loop {
            match l.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if let Some(st) = child.try_wait().unwrap() {
                        panic!("qemu exited before connecting: {st}");
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(e) => panic!("accept: {e}"),
            }
        };
        s.set_nonblocking(false).unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(30))).unwrap();
        let _ = std::fs::remove_file(sock);
        Bus { r: BufReader::new(s.try_clone().unwrap()), w: s, child, qtest_clock }
    }

    fn cmd(&mut self, c: &str) -> String {
        self.w.write_all(c.as_bytes()).unwrap();
        self.w.write_all(b"\n").unwrap();
        loop {
            let mut line = String::new();
            self.r.read_line(&mut line).expect("qtest read");
            assert!(!line.is_empty(), "qemu closed the qtest socket");
            if line.starts_with("IRQ") {
                continue;
            }
            assert!(line.starts_with("OK"), "qtest `{c}` failed: {line}");
            return line[2..].trim().to_string();
        }
    }

    fn num(s: &str) -> u64 {
        u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
    }

    pub fn r32(&mut self, a: u64) -> u32 {
        Self::num(&self.cmd(&format!("readl {a:#x}"))) as u32
    }

    pub fn w32(&mut self, a: u64, v: u32) {
        self.cmd(&format!("writel {a:#x} {v:#x}"));
    }

    pub fn r16(&mut self, a: u64) -> u16 {
        Self::num(&self.cmd(&format!("readw {a:#x}"))) as u16
    }

    pub fn r8(&mut self, a: u64) -> u8 {
        Self::num(&self.cmd(&format!("readb {a:#x}"))) as u8
    }

    pub fn w8(&mut self, a: u64, v: u8) {
        self.cmd(&format!("writeb {a:#x} {v:#x}"));
    }

    pub fn w16(&mut self, a: u64, v: u16) {
        self.cmd(&format!("writew {a:#x} {v:#x}"));
    }

    pub fn write(&mut self, a: u64, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
        self.cmd(&format!("write {a:#x} {:#x} 0x{hex}", data.len()));
    }

    pub fn read(&mut self, a: u64, n: usize) -> Vec<u8> {
        if n == 0 {
            return Vec::new();
        }
        let r = self.cmd(&format!("read {a:#x} {n:#x}"));
        let h = r.trim_start_matches("0x");
        (0..n).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

    /// Let QEMU's event loop run (the device completes requests there).
    pub fn step(&mut self) {
        if self.qtest_clock {
            self.cmd("clock_step 1000");
        } else {
            std::thread::sleep(std::time::Duration::from_micros(20));
        }
    }

    /// qtest executes every access in order: nothing to do.
    pub fn wmb(&mut self) {}

    pub fn rmb(&mut self) {}

    pub fn quit(self) {}
}

#[cfg(not(target_os = "none"))]
impl Drop for Bus {
    /// Never leave QEMU running, including when a test panics.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Where the machine puts its virtio-mmio slots and which RAM this driver may
/// use for DMA. The host qtest harness drives an aarch64 `virt` machine.
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
mod platform {
    /// QEMU `-M virt` (aarch64): 32 slots; RAM starts at 0x4000_0000.
    pub const MMIO_BASE: u64 = 0x0a00_0000;
    pub const MMIO_SLOTS: u64 = 32;
    pub const DMA: (u64, u64) = (0x4100_0000, 0x4200_0000);
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod platform {
    /// QEMU `-M microvm` (x86_64): 24 slots; RAM starts at 0.
    pub const MMIO_BASE: u64 = 0xfeb0_0000;
    pub const MMIO_SLOTS: u64 = 24;
    pub const DMA: (u64, u64) = (0x0100_0000, 0x0200_0000);
}

impl DmaAlloc {
    /// The 16 MiB of guest RAM reserved for DMA buffers.
    pub fn guest_ram() -> DmaAlloc {
        DmaAlloc { next: platform::DMA.0, end: platform::DMA.1 }
    }
}

/// Register layout of one transport.
pub enum Regs {
    /// virtio-mmio v2: one register block.
    Mmio { base: u64 },
    /// virtio-pci modern: the common, notify and device-config structures
    /// that the device's vendor capabilities point at (virtio 1.2 §4.1.4).
    /// `notify` holds the resolved notify address of queues 0 and 1.
    Pci { common: u64, notify_base: u64, notify_mult: u64, notify: [u64; 2], device: u64 },
}

impl Regs {
    fn status(&self, bus: &mut Bus) -> u32 {
        match *self {
            Regs::Mmio { base } => bus.r32(base + 0x70),
            Regs::Pci { common, .. } => bus.r8(common + 0x14) as u32,
        }
    }

    fn set_status(&self, bus: &mut Bus, v: u32) {
        match *self {
            Regs::Mmio { base } => bus.w32(base + 0x70, v),
            Regs::Pci { common, .. } => bus.w8(common + 0x14, v as u8),
        }
    }

    fn device_features(&self, bus: &mut Bus, sel: u32) -> u32 {
        match *self {
            Regs::Mmio { base } => {
                bus.w32(base + 0x14, sel);
                bus.r32(base + 0x10)
            }
            Regs::Pci { common, .. } => {
                bus.w32(common, sel);
                bus.r32(common + 0x04)
            }
        }
    }

    fn driver_features(&self, bus: &mut Bus, sel: u32, v: u32) {
        match *self {
            Regs::Mmio { base } => {
                bus.w32(base + 0x24, sel);
                bus.w32(base + 0x20, v);
            }
            Regs::Pci { common, .. } => {
                bus.w32(common + 0x08, sel);
                bus.w32(common + 0x0c, v);
            }
        }
    }

    fn queue_max(&self, bus: &mut Bus, q: u16) -> u32 {
        match *self {
            Regs::Mmio { base } => {
                bus.w32(base + 0x30, q as u32);
                bus.r32(base + 0x34)
            }
            Regs::Pci { common, .. } => {
                bus.w16(common + 0x16, q);
                bus.r16(common + 0x18) as u32
            }
        }
    }

    fn setup_queue(&mut self, bus: &mut Bus, q: u16, size: u16, desc: u64, avail: u64, used: u64) {
        let w64 = |bus: &mut Bus, a: u64, v: u64| {
            bus.w32(a, v as u32);
            bus.w32(a + 4, (v >> 32) as u32);
        };
        match self {
            Regs::Mmio { base } => {
                let base = *base;
                bus.w32(base + 0x30, q as u32);
                bus.w32(base + 0x38, size as u32);
                w64(bus, base + 0x80, desc);
                w64(bus, base + 0x90, avail);
                w64(bus, base + 0xa0, used);
                bus.w32(base + 0x44, 1);
            }
            Regs::Pci { common, notify_base, notify_mult, notify, .. } => {
                let common = *common;
                bus.w16(common + 0x16, q);
                bus.w16(common + 0x18, size);
                w64(bus, common + 0x20, desc);
                w64(bus, common + 0x28, avail);
                w64(bus, common + 0x30, used);
                // This queue's notify address: base + queue_notify_off * multiplier.
                let off = bus.r16(common + 0x1e) as u64;
                notify[q as usize] = *notify_base + off * *notify_mult;
                bus.w16(common + 0x1c, 1);
            }
        }
    }

    fn notify(&self, bus: &mut Bus, q: u16) {
        match *self {
            Regs::Mmio { base } => bus.w32(base + 0x50, q as u32),
            Regs::Pci { notify, .. } => bus.w16(notify[q as usize], q),
        }
    }

    fn config8(&self, bus: &mut Bus, off: u64) -> u8 {
        match *self {
            Regs::Mmio { base } => bus.r8(base + 0x100 + off),
            Regs::Pci { device, .. } => bus.r8(device + off),
        }
    }

    fn config32(&self, bus: &mut Bus, off: u64) -> u32 {
        match *self {
            Regs::Mmio { base } => bus.r32(base + 0x100 + off),
            Regs::Pci { device, .. } => bus.r32(device + off),
        }
    }
}

impl Transport {
    pub fn find_blk(bus: &mut Bus) -> Option<Transport> {
        Self::find(bus, BLK_DEVICE)
    }

    pub fn find_net(bus: &mut Bus) -> Option<Transport> {
        Self::find(bus, NET_DEVICE)
    }

    /// Find a virtio device of type `device_id`: on PCI first (x86_64
    /// guests), then in the machine's virtio-mmio slots.
    pub fn find(bus: &mut Bus, device_id: u32) -> Option<Transport> {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        if let Some(regs) = pci::find(bus, device_id) {
            return Some(Transport { regs, status: 0, id: device_id });
        }
        (0..platform::MMIO_SLOTS).map(|i| platform::MMIO_BASE + i * 0x200).find_map(|b| {
            // magic "virt", version 2, device id
            let ok = bus.r32(b) == 0x7472_6976 && bus.r32(b + 4) == 2 && bus.r32(b + 8) == device_id;
            ok.then_some(Transport { regs: Regs::Mmio { base: b }, status: 0, id: device_id })
        })
    }

    pub fn describe(&self) -> &'static str {
        match self.regs {
            Regs::Mmio { .. } => "virtio-mmio v2",
            Regs::Pci { .. } => "virtio-pci modern",
        }
    }
}

/// virtio-pci discovery on x86 (legacy 0xCF8/0xCFC configuration access, which
/// both `pc` and `q35` provide). BARs firmware left unassigned are placed by
/// `assign_bars`.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod pci {
    use super::{Bus, Regs};

    fn cfg_addr(dev: u32, off: u32) -> u32 {
        0x8000_0000 | (dev << 11) | (off & 0xfc)
    }

    fn read32(dev: u32, off: u32) -> u32 {
        unsafe {
            core::arch::asm!("out dx, eax", in("dx") 0xcf8u16, in("eax") cfg_addr(dev, off), options(nomem, nostack));
            let v: u32;
            core::arch::asm!("in eax, dx", out("eax") v, in("dx") 0xcfcu16, options(nomem, nostack));
            v
        }
    }

    fn write32(dev: u32, off: u32, v: u32) {
        unsafe {
            core::arch::asm!("out dx, eax", in("dx") 0xcf8u16, in("eax") cfg_addr(dev, off), options(nomem, nostack));
            core::arch::asm!("out dx, eax", in("dx") 0xcfcu16, in("eax") v, options(nomem, nostack));
        }
    }

    fn bar(dev: u32, i: u32) -> u64 {
        let lo = read32(dev, 0x10 + 4 * i);
        assert!(lo & 1 == 0, "virtio-pci capability points at an I/O BAR");
        let mut a = (lo & !0xf) as u64;
        if (lo >> 1) & 3 == 2 {
            a |= (read32(dev, 0x14 + 4 * i) as u64) << 32;
        }
        a
    }

    /// Window for BARs that firmware left unassigned (QEMU's PVH boot path
    /// does not run PCI enumeration). Inside the 32-bit PCI hole of both `pc`
    /// and `q35`.
    const BAR_WINDOW: (u64, u64) = (0xe000_0000, 0xf000_0000);

    /// Size every unassigned memory BAR of `dev` and place it in the window.
    fn assign_bars(dev: u32) {
        let mut next = BAR_WINDOW.0;
        let mut i = 0;
        while i < 6 {
            let off = 0x10 + 4 * i;
            let lo = read32(dev, off);
            let is64 = lo & 1 == 0 && (lo >> 1) & 3 == 2;
            if lo & 1 == 0 && bar(dev, i) == 0 {
                write32(dev, off, 0xffff_ffff);
                let mut mask = (read32(dev, off) & !0xf) as u64;
                if is64 {
                    write32(dev, off + 4, 0xffff_ffff);
                    mask |= (read32(dev, off + 4) as u64) << 32;
                } else if mask != 0 {
                    mask |= 0xffff_ffff_0000_0000;
                }
                // A BAR that reads back all zero is not implemented.
                let size = (!mask).wrapping_add(1);
                if mask != 0 {
                    let a = (next + size - 1) & !(size - 1);
                    assert!(a + size <= BAR_WINDOW.1, "virtio-pci BARs do not fit the window");
                    write32(dev, off, a as u32 | (lo & 0xf));
                    if is64 {
                        write32(dev, off + 4, (a >> 32) as u32);
                    }
                    next = a + size;
                } else {
                    write32(dev, off, lo);
                }
            }
            i += if is64 { 2 } else { 1 };
        }
    }

    /// Bus 0 only: enough for QEMU's `pc` and `q35` machines.
    /// `device_id` is the virtio device type (1 = net, 2 = block).
    pub fn find(_bus: &mut Bus, device_id: u32) -> Option<Regs> {
        for dev in 0..32 {
            let id = read32(dev, 0);
            // 0x1af4:(0x1040 + type) is a modern (non-transitional) virtio device.
            if id != ((0x1040 + device_id) << 16) | 0x1af4 {
                continue;
            }
            // Decoding off while BARs are sized, then memory decoding and bus
            // mastering (DMA) on.
            let cmd = read32(dev, 0x04);
            write32(dev, 0x04, cmd & !0x7);
            assign_bars(dev);
            write32(dev, 0x04, cmd | 0x6);
            let (mut common, mut notify, mut device) = (None, None, None);
            let mut cap = read32(dev, 0x34) & 0xfc;
            while cap != 0 {
                let w0 = read32(dev, cap);
                if w0 & 0xff == 0x09 {
                    // virtio_pci_cap: cfg_type, bar, offset
                    let cfg_type = (w0 >> 24) & 0xff;
                    let b = read32(dev, cap + 4) & 0xff;
                    let addr = bar(dev, b) + read32(dev, cap + 8) as u64;
                    match cfg_type {
                        1 => common = Some(addr),
                        2 => notify = Some((addr, read32(dev, cap + 16))),
                        4 => device = Some(addr),
                        _ => {}
                    }
                }
                cap = (w0 >> 8) & 0xfc;
            }
            let (common, (notify_base, mult), device) = (common?, notify?, device?);
            // Per-queue notify addresses are resolved in `setup_queue`.
            return Some(Regs::Pci { common, notify_base, notify_mult: mult as u64, notify: [0; 2], device });
        }
        None
    }
}

/// Test-only raw access, used to play a misbehaving device.
impl VqMem {
    pub fn used_addr(&self) -> u64 {
        self.used
    }
}
