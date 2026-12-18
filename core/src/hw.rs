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
//! * [`Transport`]: a virtio device's registers, over virtio-pci or
//!   virtio-mmio, with the device-status state machine of virtio 1.2 §3.1.1
//!   as a ghost `Phase`. The specs do not depend on the transport.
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
//!   stores to the PCI configuration space, device registers (PCI BARs or
//!   virtio-mmio slots) and guest RAM, with `dmb` barriers
//!   around the index accesses.
//! * **On the host** (tests): QEMU's qtest port, where every guest-memory and
//!   MMIO access is a command on a socket, executed in program order.
//! * **In the unit tests** (`../unit`, compiled with `cfg(test)`): a model of
//!   the machine (`crate::device` there), with devices written from the
//!   virtio spec that a test can make misbehave. The host fuzz targets
//!   (`../fuzz`, whose build script sets `cfg(model)`) use the same model.
//!   No other build has it.
//!
//! Address arithmetic here is `wrapping_add`: every address is a physical
//! address in the low 4 GiB (guest RAM, a virtio-mmio slot, or the PCI
//! configuration space, memory window and MSI frame below 1 GiB), and every
//! offset added to one is below the size of the buffer, ring or register
//! block it points into, so no sum comes near 2^64. Nothing in this file
//! can panic (`tools/panic_audit.py`). The `DmaBuf` accessors also check
//! their own bounds precondition at run time and do nothing (or read
//! nothing) outside it, so unverified glue that misses one cannot reach
//! past the buffer.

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
#[cfg(all(not(target_os = "none"), not(any(test, model))))]
#[verifier::external_body]
pub struct Bus {
    r: BufReader<UnixStream>,
    w: UnixStream,
    child: Child,
    qtest_clock: bool,
}

/// In the unit tests the machine is a model of its own (`crate::device`).
#[cfg(all(not(target_os = "none"), any(test, model)))]
#[verifier::external_body]
pub struct Bus {
    _private: (),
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
        if (off as u64).saturating_add(4) > self.len as u64 {
            return;
        }
        bus.write(self.addr.wrapping_add(off as u64), &v.to_le_bytes());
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
        if (off as u64).saturating_add(8) > self.len as u64 {
            return;
        }
        bus.write(self.addr.wrapping_add(off as u64), &v.to_le_bytes());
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
        if src.len() != self.len as usize {
            return;
        }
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
        if (off as u64).saturating_add(src.len() as u64) > self.len as u64 {
            return;
        }
        bus.write(self.addr.wrapping_add(off as u64), src);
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
        if (off as u64).saturating_add(n as u64) > self.len as u64 {
            return Vec::new();
        }
        bus.read(self.addr.wrapping_add(off as u64), n as usize)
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

    /// Cut the buffer in two at `at`: the first `at` bytes and the rest,
    /// side by side, sharing no byte (so a request can use part of a
    /// buffer). `join` puts them back.
    #[verifier::external_body]
    pub fn split(self, at: u32) -> (r: (DmaBuf, DmaBuf))
        requires
            at <= self.len(),
        ensures
            r.0.addr() == self.addr(),
            r.0.len() == at,
            r.1.addr() == self.addr() + at,
            r.1.len() == self.len() - at,
    {
        let at = at.min(self.len);
        (DmaBuf { addr: self.addr, len: at }, DmaBuf { addr: self.addr.wrapping_add(at as u64), len: self.len - at })
    }

    /// The buffer `a` and `b` were cut from, if `b` starts where `a` ends;
    /// otherwise both back.
    #[verifier::external_body]
    pub fn join(a: DmaBuf, b: DmaBuf) -> (r: Result<DmaBuf, (DmaBuf, DmaBuf)>)
        ensures
            r matches Ok(j) ==> j.addr() == a.addr() && j.len() == a.len() + b.len() && b.addr() == a.addr() + a.len(),
            r matches Err((x, y)) ==> x.addr() == a.addr() && x.len() == a.len() && y.addr() == b.addr() && y.len() == b.len(),
    {
        match (a.len as u64).checked_add(b.len as u64) {
            Some(n) if a.addr.checked_add(a.len as u64) == Some(b.addr) && n <= u32::MAX as u64 => Ok(DmaBuf { addr: a.addr, len: n as u32 }),
            _ => Err((a, b)),
        }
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
        // Round up without wrapping: an alignment so large that the
        // rounded address would pass 2^64 gets no buffer.
        let a = match self.next.checked_add(align - 1) {
            Some(x) => x / align * align,
            None => return None,
        };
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
    /// VIRTQ_AVAIL_F_NO_INTERRUPT` because this driver polls (a core asks
    /// for an interrupt only while it sleeps: `set_interrupts`).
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
        bus.write(self.desc.wrapping_add(16 * i as u64), &b);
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
        bus.w16(self.avail.wrapping_add(4 + 2 * slot as u64), head);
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
        let idx = bus.r16(self.avail.wrapping_add(2));
        bus.w16(self.avail.wrapping_add(2), idx.wrapping_add(1));
    }

    /// Does the device want to be told of newly available buffers? It says
    /// not with VIRTQ_USED_F_NO_NOTIFY in `used.flags` (virtio 1.2 §2.7.10),
    /// as QEMU and vhost do while they are already working through the
    /// queue. Read after a full barrier, so the stores that made the buffers
    /// available come first. A hint: no proof depends on it, and the model
    /// of the queue is as it was.
    #[verifier::external_body]
    pub fn notify_wanted(&mut self, bus: &mut Bus) -> (r: bool)
        ensures
            *final(self) == *old(self),
    {
        bus.mb();
        bus.r16(self.used) & 1 == 0
    }

    /// Read `used.idx`. The device controls it: no spec on the value.
    #[verifier::external_body]
    pub fn used_idx(&mut self, bus: &mut Bus) -> (r: u16)
        ensures
            *final(self) == *old(self),
    {
        bus.r16(self.used.wrapping_add(2))
    }

    /// Write `avail.flags`: ask the device for an interrupt when it returns
    /// a buffer (`on`), or tell it none is needed (VIRTQ_AVAIL_F_NO_INTERRUPT,
    /// how every queue starts). The flag is a hint (virtio 1.2 §2.7.7): the
    /// device may interrupt or not whatever it says, no proof depends on it,
    /// and so the model of the queue is as it was. The store is ordered
    /// before any later load: a driver that turns interrupts on and then
    /// looks at the used ring once more cannot miss a buffer.
    #[verifier::external_body]
    pub fn set_interrupts(&mut self, bus: &mut Bus, on: bool)
        ensures
            *final(self) == *old(self),
    {
        bus.w16(self.avail, if on { 0 } else { 1 });
        bus.mb();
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
        let b = bus.read(self.used.wrapping_add(4 + 8 * slot as u64), 8);
        let w = |k: usize| u32::from_le_bytes(core::array::from_fn(|j| b.get(k + j).copied().unwrap_or(0)));
        (w(0), w(4))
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

// ------------------------------------------------------------- virtio ---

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
pub const RNG_DEVICE: u32 = 4;

/// Queues the driver must set up before DRIVER_OK: virtio-net needs its
/// receiveq and transmitq (§5.1.2), virtio-blk and virtio-rng their one
/// requestq.
pub open spec fn queues_needed(device_id: u32) -> nat {
    if device_id == NET_DEVICE { 2 } else { 1 }
}

/// A virtio device's transport registers: virtio-pci (virtio 1.2 §4.1) or
/// virtio-mmio version 2 (§4.2.2). The ghost state machine and the specs
/// are transport-neutral; the register layouts (`Regs`) are outside
/// `verus!`.
#[verifier::external_body]
pub struct Transport {
    regs: Regs,
    status: u32,
    id: u32,
    /// The last reset never finished (Status did not read 0 within
    /// `RESET_POLLS`): the device is left alone and offers nothing.
    stuck: bool,
}

/// Reads of Status a reset is waited for. A device that is still resetting
/// after this many is not used: its driver finds no features offered and
/// stops, rather than waiting forever.
pub const RESET_POLLS: u32 = 1 << 20;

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

    /// Reset (write 0, wait until status reads 0). A device still
    /// resetting after `RESET_POLLS` reads is left alone from then on: no
    /// more status is written to it and it offers no features, so every
    /// driver stops at `MissingFeatures` instead of waiting forever.
    #[verifier::external_body]
    pub fn reset(&mut self, bus: &mut Bus)
        ensures
            final(self).device_id() == old(self).device_id(),
            final(self).phase() is Reset,
            !final(self).features_written(),
            final(self).ready() == Set::<nat>::empty(),
    {
        self.regs.set_status(bus, 0);
        self.status = 0;
        self.stuck = true;
        for _ in 0..RESET_POLLS {
            if self.regs.status(bus) == 0 {
                self.stuck = false;
                return;
            }
            bus.step();
        }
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
        if !self.stuck {
            self.regs.set_status(bus, self.status);
        }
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
        if self.stuck {
            return 0;
        }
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

    /// InterruptACK: whatever the device raised its interrupt line for (a
    /// returned buffer, a changed configuration) has been seen, so the line
    /// is low until the next event.
    #[verifier::external_body]
    pub fn ack_interrupts(&mut self, bus: &mut Bus)
        requires
            old(self).phase() is Live,
        ensures
            *final(self) == *old(self),
    {
        self.regs.interrupt_ack(bus, 3);
    }

    /// The device's interrupt for its first queue (a network card's
    /// receiveq), as the machine's interrupt controller numbers it; 0 if it
    /// has none. Fixed by the machine: no spec on the value.
    #[verifier::external_body]
    pub fn interrupt_id(&self) -> (r: u32) {
        self.regs.queue_interrupt(0).0
    }

    /// Queue `q`'s interrupt, as the interrupt controller numbers it (0: it
    /// has none), and whether it is edge-triggered (a PCI MSI-X message
    /// through the GICv2m frame) rather than a level line (PCI INTx, or a
    /// virtio-mmio slot's line, which every queue of the device shares).
    /// With MSI-X each queue has its own vector, so each can be sent to its
    /// own core. No spec on the values.
    #[verifier::external_body]
    pub fn queue_interrupt(&self, q: u16) -> (r: (u32, bool)) {
        self.regs.queue_interrupt(q)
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

/// Device register access for a guest, one plain `ldr`/`str` each.
///
/// Under KVM an access to an emulated device traps to the host, which must
/// decode it from the syndrome register alone. That works only for a single
/// load or store of a general register with no writeback (ESR_EL2.ISV = 1).
/// A volatile access in Rust may compile to a post-indexed `strb w8, [x9],
/// #1` in a loop, or a pair, and KVM then stops the VM ("load/store
/// instruction decoding not implemented"); QEMU's own emulation (TCG)
/// decodes anything, so tests there never show it. Inline assembly fixes
/// the instruction form.
///
/// Safety: `a` is a device register (or RAM) the caller may access with that
/// width, naturally aligned.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
pub mod mmio {
    #[inline(always)]
    pub unsafe fn r32(a: usize) -> u32 {
        let v: u32;
        core::arch::asm!("ldr {v:w}, [{a}]", a = in(reg) a, v = out(reg) v, options(nostack, preserves_flags));
        v
    }
    #[inline(always)]
    pub unsafe fn r16(a: usize) -> u16 {
        let v: u32;
        core::arch::asm!("ldrh {v:w}, [{a}]", a = in(reg) a, v = out(reg) v, options(nostack, preserves_flags));
        v as u16
    }
    #[inline(always)]
    pub unsafe fn r8(a: usize) -> u8 {
        let v: u32;
        core::arch::asm!("ldrb {v:w}, [{a}]", a = in(reg) a, v = out(reg) v, options(nostack, preserves_flags));
        v as u8
    }
    #[inline(always)]
    pub unsafe fn w32(a: usize, v: u32) {
        core::arch::asm!("str {v:w}, [{a}]", a = in(reg) a, v = in(reg) v, options(nostack, preserves_flags));
    }
    #[inline(always)]
    pub unsafe fn w16(a: usize, v: u16) {
        core::arch::asm!("strh {v:w}, [{a}]", a = in(reg) a, v = in(reg) v as u32, options(nostack, preserves_flags));
    }
    #[inline(always)]
    pub unsafe fn w8(a: usize, v: u8) {
        core::arch::asm!("strb {v:w}, [{a}]", a = in(reg) a, v = in(reg) v as u32, options(nostack, preserves_flags));
    }
}

/// The same on x86-64: each access is one `mov` of that width from or to
/// the register, a form every hypervisor's MMIO emulation decodes.
///
/// Safety: as above.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub mod mmio {
    #[inline(always)]
    pub unsafe fn r32(a: usize) -> u32 {
        let v: u32;
        core::arch::asm!("mov {v:e}, dword ptr [{a}]", a = in(reg) a, v = out(reg) v, options(nostack, preserves_flags, readonly));
        v
    }
    #[inline(always)]
    pub unsafe fn r16(a: usize) -> u16 {
        let v: u16;
        core::arch::asm!("mov {v:x}, word ptr [{a}]", a = in(reg) a, v = out(reg) v, options(nostack, preserves_flags, readonly));
        v
    }
    #[inline(always)]
    pub unsafe fn r8(a: usize) -> u8 {
        let v: u8;
        core::arch::asm!("mov {v}, byte ptr [{a}]", a = in(reg) a, v = out(reg_byte) v, options(nostack, preserves_flags, readonly));
        v
    }
    #[inline(always)]
    pub unsafe fn w32(a: usize, v: u32) {
        core::arch::asm!("mov dword ptr [{a}], {v:e}", a = in(reg) a, v = in(reg) v, options(nostack, preserves_flags));
    }
    #[inline(always)]
    pub unsafe fn w16(a: usize, v: u16) {
        core::arch::asm!("mov word ptr [{a}], {v:x}", a = in(reg) a, v = in(reg) v, options(nostack, preserves_flags));
    }
    #[inline(always)]
    pub unsafe fn w8(a: usize, v: u8) {
        core::arch::asm!("mov byte ptr [{a}], {v}", a = in(reg) a, v = in(reg_byte) v, options(nostack, preserves_flags));
    }
}

/// Guest transport. Guest RAM and the device windows (PCI, virtio-mmio) are
/// identity-mapped: RAM as normal write-back memory, the registers as
/// Device-nGnRnE (`guest/asm/boot.S` turns the MMU on before any Rust runs).
/// Register accesses go through [`mmio`], so each is one plain load or store;
/// the barriers order them against the rings in RAM.
#[cfg(target_os = "none")]
impl Bus {
    /// Safety: only one `Bus` may exist, and only in a guest that owns the
    /// PCI devices, the virtio-mmio window and the DMA region.
    pub unsafe fn guest() -> Bus {
        Bus { _private: () }
    }

    pub fn r32(&mut self, a: u64) -> u32 {
        unsafe { mmio::r32(a as usize) }
    }

    pub fn w32(&mut self, a: u64, v: u32) {
        unsafe { mmio::w32(a as usize, v) }
    }

    pub fn r16(&mut self, a: u64) -> u16 {
        unsafe { mmio::r16(a as usize) }
    }

    pub fn r8(&mut self, a: u64) -> u8 {
        unsafe { mmio::r8(a as usize) }
    }

    pub fn w8(&mut self, a: u64, v: u8) {
        unsafe { mmio::w8(a as usize, v) }
    }

    pub fn w16(&mut self, a: u64, v: u16) {
        unsafe { mmio::w16(a as usize, v) }
    }

    pub fn write(&mut self, a: u64, data: &[u8]) {
        for (i, b) in data.iter().enumerate() {
            unsafe { mmio::w8(a.wrapping_add(i as u64) as usize, *b) }
        }
    }

    pub fn read(&mut self, a: u64, n: usize) -> Vec<u8> {
        (0..n).map(|i| unsafe { mmio::r8(a.wrapping_add(i as u64) as usize) }).collect()
    }

    pub fn step(&mut self) {
        core::hint::spin_loop();
    }

    /// Order earlier stores before later ones (as seen by the device).
    /// x86-64 keeps stores in order and loads in order by itself (TSO):
    /// there the two one-way barriers only stop the compiler moving an
    /// access across them.
    pub fn wmb(&mut self) {
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!("dmb oshst")
        }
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

    /// Order every earlier access before every later one (a store before a
    /// later load included: the one order x86-64 does not keep by itself).
    pub fn mb(&mut self) {
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!("dmb osh")
        }
        #[cfg(target_arch = "x86_64")]
        unsafe {
            core::arch::asm!("mfence", options(nostack, preserves_flags))
        }
    }
}

/// Host transport: QEMU's qtest port.
#[cfg(all(not(target_os = "none"), not(any(test, model))))]
impl Bus {
    /// Start QEMU (`-M virt`, ECAM below 1 GiB) with one virtio-blk-pci
    /// device backed by `disk`,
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
            .args(["-M", "virt,highmem-ecam=off"])
            .args(accel)
            .args(["-display", "none", "-nodefaults"])
            .args(["-qtest", &format!("unix:{sock}"), "-qtest-log", "/dev/null"])
            .args(["-drive", &format!("if=none,id=d0,file={disk},format=raw")])
            .args(["-device", "virtio-blk-pci,drive=d0"])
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

    pub fn mb(&mut self) {}

    pub fn quit(self) {}
}

#[cfg(all(not(target_os = "none"), not(any(test, model))))]
impl Drop for Bus {
    /// Never leave QEMU running, including when a test panics.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Unit-test transport (`../unit`): each access goes to the model machine of
/// the calling thread, which plays the devices and remembers every access
/// and barrier, so a test can check what the driver did as well as what it
/// got.
#[cfg(all(not(target_os = "none"), any(test, model)))]
impl Bus {
    pub fn model() -> Bus {
        Bus { _private: () }
    }

    /// What the guest's glue (`guest/vol.rs`, `guest/entropy.rs`) asks for;
    /// in the unit tests it is the same model machine.
    pub unsafe fn guest() -> Bus {
        Bus { _private: () }
    }

    pub fn r32(&mut self, a: u64) -> u32 {
        crate::device::r32(a)
    }

    pub fn w32(&mut self, a: u64, v: u32) {
        crate::device::w32(a, v)
    }

    pub fn r16(&mut self, a: u64) -> u16 {
        crate::device::r16(a)
    }

    pub fn r8(&mut self, a: u64) -> u8 {
        crate::device::r8(a)
    }

    pub fn w8(&mut self, a: u64, v: u8) {
        crate::device::w8(a, v)
    }

    pub fn w16(&mut self, a: u64, v: u16) {
        crate::device::w16(a, v)
    }

    pub fn write(&mut self, a: u64, data: &[u8]) {
        crate::device::write(a, data)
    }

    pub fn read(&mut self, a: u64, n: usize) -> Vec<u8> {
        crate::device::read(a, n)
    }

    pub fn step(&mut self) {
        crate::device::step()
    }

    pub fn wmb(&mut self) {
        crate::device::wmb()
    }

    pub fn rmb(&mut self) {
        crate::device::rmb()
    }

    pub fn mb(&mut self) {
        crate::device::mb()
    }

    pub fn quit(self) {}
}

/// QEMU `-M q35` (x86-64), as a guest sees it: RAM from 0, no virtio-mmio
/// slots, and a PCI host whose configuration space is reached through
/// memory (ECAM) once the host bridge is told where to put it.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
mod platform {
    /// No virtio-mmio slots on this machine.
    pub const MMIO_BASE: u64 = 0;
    pub fn mmio_slots() -> u64 {
        0
    }
    /// Not used: there are no slots, and PCI devices are polled or use
    /// MSI-X, never the legacy INTx pins.
    pub const IRQ_BASE: u32 = 0;
    pub const PCI_INTX: u32 = 0;
    /// 16 MiB of RAM for DMA buffers, where the aarch64 guests have theirs
    /// (the guest is linked at the same addresses on both).
    pub const DMA: (u64, u64) = (0x4100_0000, 0x4200_0000);
    /// Where this guest has the host bridge put the configuration space:
    /// 256 MiB (256 buses) at 0xe000_0000, above the memory window, so
    /// that every device register is in the one gigabyte from 0xc000_0000
    /// (`PCI_HIGH`, the core's second device gigabyte on aarch64 too). RAM
    /// below 4 GiB ends at 0xb000_0000 or lower on q35.
    pub const ECAM: u64 = 0xe000_0000;
    /// The memory window devices' BARs are put in: 32 slots of
    /// `PCI_SLOT_WINDOW`, below the configuration space.
    pub const PCI_MEM: (u64, u64) = (0xc000_0000, 0xe000_0000);

    unsafe fn outl(port: u16, v: u32) {
        core::arch::asm!("out dx, eax", in("dx") port, in("eax") v, options(nomem, nostack, preserves_flags));
    }

    unsafe fn inl(port: u16) -> u32 {
        let v: u32;
        core::arch::asm!("in eax, dx", in("dx") port, out("eax") v, options(nomem, nostack, preserves_flags));
        v
    }

    /// Whether `disown_firmware_bars` has run.
    static CLAIMED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

    // MSI-X on a PC: a message is a write to the local APICs' address
    // range, 0xfee0_0000 with the destination's APIC id in bits 12 to 19,
    // and its data is the vector that core then takes (Intel SDM vol. 3,
    // 11.11). There is no frame to find, so there is nothing in `PciHost`:
    // the isolation core says once, before it looks for devices, that it
    // takes interrupts (`msi_to_local_apics`); the driver guests, which
    // poll with interrupts off, never do, and their devices get no vector.

    /// Whether the guest takes MSI-X messages on its local APICs.
    static LAPIC_MSI: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    /// The vectors devices are given: above the processor's exceptions and
    /// the old PC interrupts, below the core's own (its timer and wake).
    pub const MSI_VECTORS: (u32, u32) = (0x40, 0xe0);
    /// Where each vector's entry is in its device's MSI-X table (0: the
    /// vector is not a device's).
    static MSI_ENTRY: [core::sync::atomic::AtomicUsize; 256] = [const { core::sync::atomic::AtomicUsize::new(0) }; 256];

    pub fn msi_to_local_apics() {
        LAPIC_MSI.store(true, core::sync::atomic::Ordering::Relaxed);
    }

    pub fn lapic_msi() -> bool {
        LAPIC_MSI.load(core::sync::atomic::Ordering::Relaxed)
    }

    /// `vector` is the MSI-X table entry at `entry`'s.
    pub fn msi_entry(vector: u32, entry: u64) {
        if let Some(e) = MSI_ENTRY.get(vector as usize) {
            e.store(entry as usize, core::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Send `vector` to the local APIC with id `apic` from now on, or
    /// (`None`) to no core: its table entry is masked, and a message the
    /// device has for it meanwhile is kept by the device (its pending
    /// bit) until the entry is unmasked. Nothing for a vector that is not
    /// a device's.
    pub fn msi_route(vector: u32, apic: Option<u32>) {
        let Some(e) = MSI_ENTRY.get(vector as usize).map(|e| e.load(core::sync::atomic::Ordering::Relaxed)).filter(|&e| e != 0) else { return };
        // SAFETY: `e` is an entry of a device's MSI-X table, in a BAR this
        // guest placed and mapped (`PciDev::msix`).
        unsafe {
            super::mmio::w32(e.wrapping_add(12), 1);
            if let Some(id) = apic {
                super::mmio::w32(e, 0xfee0_0000 | (id & 0xff) << 12);
                super::mmio::w32(e.wrapping_add(4), 0);
                super::mmio::w32(e.wrapping_add(8), vector & 0xff);
                super::mmio::w32(e.wrapping_add(12), 0);
            }
        }
    }

    /// QEMU's firmware runs before a PVH guest and leaves every device on
    /// bus 0 decoding BARs at addresses of its choosing. Turn memory
    /// decoding and bus mastering off on each endpoint, once, before any
    /// transport looks: `PciDev::enable` then puts the BARs of the devices
    /// the guest uses in its own window, as on a machine with no firmware.
    /// Bridges (the host bridge, the ISA bridge, root ports) are left as
    /// they are; a root port is set up again by `bridge_setup`.
    ///
    /// Safety: ECAM is enabled at `ECAM` and identity-mapped.
    unsafe fn disown_firmware_bars() {
        let mut slot = 1u64;
        while slot < 32 {
            let cfg = (ECAM.wrapping_add(slot << 15)) as usize;
            let id = super::mmio::r32(cfg);
            let class = super::mmio::r32(cfg.wrapping_add(8)) >> 24;
            if id as u16 != 0xffff && id != 0 && class != 0x06 {
                let cmd = super::mmio::r16(cfg.wrapping_add(4));
                super::mmio::w16(cfg.wrapping_add(4), cmd & !0x6);
            }
            slot = slot.wrapping_add(1);
        }
    }

    /// The machine's PCI host. q35's host bridge (00:00.0, 8086:29c0) maps
    /// the configuration space at the address in its PCIEXBAR register
    /// (offset 0x60), which is written here through the legacy
    /// configuration ports (0xcf8, 0xcfc): the only port I/O the PCI
    /// transport does. None on any other host bridge.
    pub fn pci_host() -> Option<super::PciHost> {
        // SAFETY: ports 0xcf8 and 0xcfc are the PCI configuration ports on
        // every PC; the guest owns the PCI host.
        unsafe {
            outl(0xcf8, 0x8000_0000);
            if inl(0xcfc) != 0x29c0_8086 {
                return None;
            }
            outl(0xcf8, 0x8000_0064);
            outl(0xcfc, 0);
            outl(0xcf8, 0x8000_0060);
            outl(0xcfc, ECAM as u32 | 1); // enabled, 256 MiB
            if !CLAIMED.swap(true, core::sync::atomic::Ordering::Relaxed) {
                disown_firmware_bars();
            }
        }
        Some(super::PciHost { ecam: ECAM, mem: PCI_MEM.0, mem_end: PCI_MEM.1, msi: None, its: None, its_ids: 0, buses: 256 })
    }
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub use platform::{msi_route, msi_to_local_apics};

/// Where the machine's PCI host and virtio-mmio slots are and which RAM
/// this driver may use for DMA. The host qtest harness drives an aarch64
/// `virt` machine.
#[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
mod platform {
    /// QEMU `-M virt` (aarch64): 32 virtio-mmio slots of 0x200 bytes; RAM
    /// starts at 0x4000_0000.
    pub const MMIO_BASE: u64 = 0x0a00_0000;
    pub const MMIO_SLOTS: u64 = 32;
    /// The slots to probe: none on a machine that is not QEMU's (AWS
    /// Graviton, booted through UEFI), where 0x0a00_0000 may hold nothing.
    #[cfg(target_os = "none")]
    pub fn mmio_slots() -> u64 {
        if super::on_qemu() { MMIO_SLOTS } else { 0 }
    }
    #[cfg(not(target_os = "none"))]
    pub fn mmio_slots() -> u64 {
        MMIO_SLOTS
    }
    /// Slot i's interrupt line is shared peripheral interrupt 16 + i, which
    /// the GIC numbers 48 + i (level-triggered).
    pub const IRQ_BASE: u32 = 48;
    pub const DMA: (u64, u64) = (0x4100_0000, 0x4200_0000);
    /// PCI INTA..INTD of the root bus's device 0 are shared peripheral
    /// interrupts 3..6 (GIC 35..38), rotated by one for each device number
    /// (`-M virt`'s `interrupt-map`): device d's pin p (1..4) is GIC
    /// 35 + (d + p - 1) % 4, level-triggered.
    pub const PCI_INTX: u32 = 35;

    /// The machine's PCI host, from the device tree QEMU puts at the start
    /// of RAM (at most 1 MiB, below every guest image here).
    #[cfg(target_os = "none")]
    pub fn pci_host() -> Option<super::PciHost> {
        // SAFETY: guest RAM from 0x4000_0000 is identity-mapped and readable
        // in every guest here, and nothing writes the device tree's MiB.
        let fdt: &[u8] = unsafe { core::slice::from_raw_parts(0x4000_0000 as *const u8, 0x10_0000) };
        super::PciHost::from_firmware(fdt)
    }

    /// The unit tests' model machine says whether it has a PCI host.
    #[cfg(all(not(target_os = "none"), any(test, model)))]
    pub fn pci_host() -> Option<super::PciHost> {
        crate::device::fdt().and_then(|f| super::PciHost::from_firmware(&f))
    }

    /// Under qtest QEMU puts no device tree in RAM: `-M
    /// virt,highmem-ecam=off`'s host, as its device tree says.
    #[cfg(all(not(target_os = "none"), not(any(test, model))))]
    pub fn pci_host() -> Option<super::PciHost> {
        Some(super::PciHost { ecam: 0x3f00_0000, mem: 0x1000_0000, mem_end: 0x3eff_0000, msi: Some(0x0802_0000), its: None, its_ids: 0, buses: 16 })
    }
}

impl DmaAlloc {
    /// The 16 MiB of guest RAM reserved for DMA buffers.
    pub fn guest_ram() -> DmaAlloc {
        DmaAlloc { next: platform::DMA.0, end: platform::DMA.1 }
    }

    /// Buffers from `[next, end)`, wherever that is: for the unit tests of
    /// what a driver does with a buffer its device cannot reach (no core
    /// build has it).
    #[cfg(test)]
    pub fn span(next: u64, end: u64) -> DmaAlloc {
        DmaAlloc { next, end }
    }
}

/// virtio-mmio v2 register block (virtio 1.2 §4.2.2).
pub struct Mmio {
    base: u64,
}

impl Mmio {
    fn status(&self, bus: &mut Bus) -> u32 {
        bus.r32(self.base.wrapping_add(0x70))
    }

    fn set_status(&self, bus: &mut Bus, v: u32) {
        bus.w32(self.base.wrapping_add(0x70), v)
    }

    fn device_features(&self, bus: &mut Bus, sel: u32) -> u32 {
        bus.w32(self.base.wrapping_add(0x14), sel);
        bus.r32(self.base.wrapping_add(0x10))
    }

    fn driver_features(&self, bus: &mut Bus, sel: u32, v: u32) {
        bus.w32(self.base.wrapping_add(0x24), sel);
        bus.w32(self.base.wrapping_add(0x20), v);
    }

    fn queue_max(&self, bus: &mut Bus, q: u16) -> u32 {
        bus.w32(self.base.wrapping_add(0x30), q as u32);
        bus.r32(self.base.wrapping_add(0x34))
    }

    fn setup_queue(&mut self, bus: &mut Bus, q: u16, size: u16, desc: u64, avail: u64, used: u64) {
        let base = self.base;
        let w64 = |bus: &mut Bus, a: u64, v: u64| {
            bus.w32(a, v as u32);
            bus.w32(a.wrapping_add(4), (v >> 32) as u32);
        };
        bus.w32(base.wrapping_add(0x30), q as u32);
        bus.w32(base.wrapping_add(0x38), size as u32);
        w64(bus, base.wrapping_add(0x80), desc);
        w64(bus, base.wrapping_add(0x90), avail);
        w64(bus, base.wrapping_add(0xa0), used);
        bus.w32(base.wrapping_add(0x44), 1);
    }

    fn notify(&self, bus: &mut Bus, q: u16) {
        bus.w32(self.base.wrapping_add(0x50), q as u32)
    }

    fn interrupt_ack(&self, bus: &mut Bus, bits: u32) {
        bus.w32(self.base.wrapping_add(0x64), bits)
    }

    fn config8(&self, bus: &mut Bus, off: u64) -> u8 {
        bus.r8(self.base.wrapping_add(0x100).wrapping_add(off))
    }

    fn config32(&self, bus: &mut Bus, off: u64) -> u32 {
        bus.r32(self.base.wrapping_add(0x100).wrapping_add(off))
    }

    fn queue_interrupt(&self, _q: u16) -> (u32, bool) {
        (platform::IRQ_BASE.wrapping_add((self.base.wrapping_sub(platform::MMIO_BASE) / 0x200) as u32), false)
    }
}

// ------------------------------------------------------------ virtio-pci ---

/// The machine's PCI Express host bridge (a `pci-host-ecam-generic` node),
/// as far as this driver uses it: the configuration space of bus 0 (ECAM),
/// the 32-bit memory window its devices' registers are put in, and where
/// MSI-X messages are written: a GICv2m frame (`arm,gic-v2m-frame`, a GICv2
/// machine's), or else a GICv3 ITS (`arm,gic-v3-its`: QEMU's `-M
/// virt,gic-version=3`, AWS Graviton).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciHost {
    pub ecam: u64,
    pub mem: u64,
    pub mem_end: u64,
    pub msi: Option<u64>,
    pub its: Option<u64>,
    /// The ITS device id of requester id 0 on bus 0: a device's is this
    /// plus its requester id. 0 from a device tree (QEMU's `msi-map` is
    /// the identity); from ACPI, what the IORT maps bus 0 to.
    pub its_ids: u32,
    /// How many buses' configuration space ECAM holds below `PCI_LIMIT`
    /// (1 MiB each, from bus 0): a root port at device `slot` of bus 0 is
    /// given bus `slot + 1` if that is one of them (`bridge_bus`).
    pub buses: u16,
}

/// Everything the PCI transport touches is below 1 GiB: the device window
/// every guest here maps (the isolation core maps it as Device memory, EL1
/// only), but for BARs, which may also be in `PCI_HIGH`. A host bridge
/// whose configuration space lies above it, or whose window reaches
/// neither (QEMU's default `highmem-ecam=on` puts ECAM above 256 GiB), is
/// not used.
pub const PCI_LIMIT: u64 = 0x4000_0000;
/// The one other place the core reaches devices: the second device
/// gigabyte, which it maps to itself (`mmu::DEV2_PA`), 3..4 GiB. A host
/// bridge's memory window may lie there instead, or reach into it: AWS
/// Graviton's is 0x8000_0000..0xffff_ffff (its RAM below it, from
/// 0x4000_0000, and above 4 GiB), and the core then puts BARs in the part
/// from 0xc000_0000. ECAM, the MSI frames and the interrupt controller
/// stay below `PCI_LIMIT`.
pub const PCI_HIGH: (u64, u64) = (0xc000_0000, 0x1_0000_0000);

/// The part of a memory window `[min, end)` the core can put BARs in: all
/// of it, if it is below `PCI_LIMIT`; else its part in `PCI_HIGH`, if it
/// has one. None if neither, or the window is empty.
pub fn pci_reachable(min: u64, end: u64) -> Option<(u64, u64)> {
    if min >= end {
        return None;
    }
    if end <= PCI_LIMIT {
        return Some((min, end));
    }
    let (lo, hi) = (min.max(PCI_HIGH.0), end.min(PCI_HIGH.1));
    (lo < hi).then_some((lo, hi))
}

/// Whether a host's window is one `pci_reachable` gives.
pub fn pci_window_ok(mem: u64, mem_end: u64) -> bool {
    mem < mem_end && (mem_end <= PCI_LIMIT || PCI_HIGH.0 <= mem && mem_end <= PCI_HIGH.1)
}
/// Each of the 32 device numbers on bus 0 gets this much of the memory
/// window (or 1/32 of the window, if that is less) for its BARs.
pub const PCI_SLOT_WINDOW: u64 = 0x0100_0000;
/// Queues a virtio-pci device may have set up here (virtio-net: up to 7
/// queue pairs and the control queue).
pub const PCI_QUEUES: usize = 16;
/// The most MSI-X vectors one device is given (a network card with 15
/// queue pairs and its control queue needs 31). The GICv2m frame's SPIs
/// (64 on QEMU) are handed out in order of device number: each device with
/// an MSI-X capability is counted for as many as its table holds, up to
/// this, whether or not it is used, so a device's numbers never depend on
/// which devices were switched on before it.
pub const PCI_VECTORS: u16 = 32;
/// Through an ITS, device `slot`'s MSI-X vector v is event v of ITS device
/// `slot << 3` (its requester id on bus 0: QEMU's `msi-map` is the
/// identity), and raises LPI `ITS_LPI_BASE + slot * PCI_VECTORS + v`: each
/// device number has its own `PCI_VECTORS` LPIs, so no count is needed and
/// the GIC side (guest/gic.rs) maps an LPI back with `its_event`.
pub const ITS_LPI_BASE: u32 = 8192;
/// The LPIs `its_lpi` hands out: below `ITS_LPI_BASE + 32 * PCI_VECTORS`.
pub const ITS_LPIS: u32 = 32 * PCI_VECTORS as u32;

/// The LPI device `slot`'s MSI-X vector `v` raises through an ITS.
pub fn its_lpi(slot: u8, v: u16) -> u32 {
    // At most 8192 + 31 * 32 + 31: no wrap (tools/panic_audit.py)
    ITS_LPI_BASE.wrapping_add((slot as u32 % 32).wrapping_mul(PCI_VECTORS as u32)).wrapping_add((v % PCI_VECTORS) as u32)
}

/// The (requester id, event id) behind an LPI `its_lpi` handed out: the
/// requester id of the endpoint the core knows as that device number
/// (`pci_rid`: on bus 0, or behind a root port).
pub fn its_event(lpi: u32) -> Option<(u32, u32)> {
    let i = lpi.checked_sub(ITS_LPI_BASE).filter(|&i| i < ITS_LPIS)?;
    Some((pci_rid((i / PCI_VECTORS as u32) as u8), i % PCI_VECTORS as u32))
}

/// The device number (of bus 0) an LPI `its_lpi` handed out belongs to.
pub fn its_slot(lpi: u32) -> Option<u8> {
    let i = lpi.checked_sub(ITS_LPI_BASE).filter(|&i| i < ITS_LPIS)?;
    Some((i / PCI_VECTORS as u32) as u8)
}
/// virtio-pci's "no vector" (§4.1.4.3).
pub const NO_VECTOR: u16 = 0xffff;

fn be32(b: &[u8], o: usize) -> Option<u32> {
    let w = b.get(o..o.checked_add(4)?)?;
    Some(u32::from_be_bytes([*w.first()?, *w.get(1)?, *w.get(2)?, *w.get(3)?]))
}

fn be64(b: &[u8], o: usize) -> Option<u64> {
    Some((be32(b, o)? as u64) << 32 | be32(b, o.checked_add(4)?)? as u64)
}

/// Does a `compatible` property (NUL-separated strings) name `what`?
fn compatible(p: &[u8], what: &[u8]) -> bool {
    p.split(|&c| c == 0).any(|s| s == what)
}

impl PciHost {
    /// The PCI host from what firmware left at the start of RAM: a
    /// flattened device tree (`from_fdt`) or ACPI tables (`from_acpi`).
    pub fn from_firmware(b: &[u8]) -> Option<PciHost> {
        match Acpi::from_blob(b) {
            Some(a) => PciHost::from_acpi(&a),
            None => PciHost::from_fdt(b),
        }
    }

    /// The PCI host bridge in a flattened device tree: its `reg` (ECAM, two
    /// address and two size cells), the first 32-bit memory range of its
    /// `ranges` (3 PCI address cells, 2 CPU address cells, 2 size cells),
    /// and the first GICv2m frame's `reg`. `None` if there is no such
    /// bridge or any of it lies above `PCI_LIMIT`. Reads nothing outside
    /// `fdt`, for any bytes.
    pub fn from_fdt(fdt: &[u8]) -> Option<PciHost> {
        if be32(fdt, 0)? != 0xd00d_feed {
            return None;
        }
        let total = be32(fdt, 4)? as usize;
        let fdt = fdt.get(..total)?;
        let (st, strs) = (be32(fdt, 8)? as usize, be32(fdt, 12)? as usize);
        let name_at = |o: usize| -> &[u8] {
            let t = fdt.get(o..).unwrap_or(&[]);
            t.get(..t.iter().position(|&c| c == 0).unwrap_or(t.len())).unwrap_or(&[])
        };
        // The properties of the node being read: (compatible, reg, ranges).
        // A node's properties come before its children, so they are all in
        // by the next BEGIN_NODE or END_NODE.
        let mut cur: Option<(&[u8], &[u8], &[u8])> = None;
        let (mut ecam, mut mem, mut msi, mut its) = (None, None, None, None);
        let mut o = st;
        loop {
            let tok = be32(fdt, o)?;
            if tok == 1 || tok == 2 || tok == 9 {
                if let Some((c, reg, ranges)) = cur.take() {
                    if compatible(c, b"pci-host-ecam-generic") && ecam.is_none() {
                        ecam = Some((be64(reg, 0)?, be64(reg, 8)?));
                        let mut i = 0usize;
                        while let Some(hi) = be32(ranges, i) {
                            if (hi >> 24) & 3 == 2 && mem.is_none() {
                                let cpu = be64(ranges, i.checked_add(12)?)?;
                                let len = be64(ranges, i.checked_add(20)?)?;
                                mem = Some((cpu, cpu.checked_add(len)?));
                            }
                            i = i.checked_add(28)?;
                        }
                    }
                    if compatible(c, b"arm,gic-v2m-frame") && msi.is_none() {
                        msi = be64(reg, 0);
                    }
                    if compatible(c, b"arm,gic-v3-its") && its.is_none() {
                        its = be64(reg, 0);
                    }
                }
            }
            match tok {
                1 => {
                    cur = Some((&[], &[], &[]));
                    let n = name_at(o.checked_add(4)?).len();
                    o = o.checked_add(4)?.checked_add(n.checked_add(4)? / 4 * 4)?;
                }
                2 | 4 => o = o.checked_add(4)?,
                3 => {
                    let (len, nameoff) = (be32(fdt, o.checked_add(4)?)? as usize, be32(fdt, o.checked_add(8)?)? as usize);
                    let at = o.checked_add(12)?;
                    let val = fdt.get(at..at.checked_add(len)?)?;
                    if let Some((c, reg, ranges)) = cur.as_mut() {
                        match name_at(strs.checked_add(nameoff)?) {
                            b"compatible" => *c = val,
                            b"reg" => *reg = val,
                            b"ranges" => *ranges = val,
                            _ => {}
                        }
                    }
                    o = at.checked_add(len.checked_add(3)? / 4 * 4)?;
                }
                _ => break,
            }
        }
        let (ecam, ecam_len) = ecam?;
        let (mem, mem_end) = mem?;
        // Bus 0 is the first MiB of ECAM.
        if ecam_len < 0x10_0000 || ecam.checked_add(0x10_0000)? > PCI_LIMIT || mem_end > PCI_LIMIT || mem >= mem_end {
            return None;
        }
        let msi = msi.filter(|&m| m.checked_add(0x1000).is_some_and(|e| e <= PCI_LIMIT));
        let its = its.filter(|&m| m.checked_add(0x2_0000).is_some_and(|e| e <= PCI_LIMIT));
        let buses = ecam_buses(ecam, ecam_len >> 20);
        Some(PciHost { ecam, mem, mem_end, msi, its, its_ids: 0, buses })
    }

    /// The configuration space of device `slot` (function 0) on bus 0.
    fn cfg(&self, slot: u8) -> u64 {
        self.ecam.wrapping_add(((slot & 31) as u64) << 15)
    }

    /// The configuration space of device 0, function 0 of bus `b` (`b` <
    /// `buses`, so inside ECAM and below `PCI_LIMIT`).
    fn cfg_bus(&self, b: u8) -> u64 {
        self.ecam.wrapping_add((b as u64) << 20)
    }

    /// The bus a PCI-to-PCI bridge (a PCIe root port) at device `slot` of
    /// bus 0 is given: `slot + 1`, so the numbers are the same however
    /// often, and in whatever order, the bus is walked. None if ECAM does
    /// not reach that bus.
    pub fn bridge_bus(&self, slot: u8) -> Option<u8> {
        let b = (slot & 31).wrapping_add(1);
        ((b as u16) < self.buses).then_some(b)
    }

    /// The endpoint the core knows as device `slot`: the function 0 of
    /// device `slot` on bus 0 if it is an endpoint (header type 0); or, if
    /// it is a PCI-to-PCI bridge (header type 1: a PCIe root port, as on a
    /// Graviton metal instance or QEMU's `pcie-root-port`), the endpoint
    /// at device 0 of the bus behind it, once the bridge forwards that bus
    /// (`bridge_bus`) and slot `slot`'s part of the memory window to it
    /// (`bridge_setup`). Either way the endpoint has slot `slot`'s part of
    /// the window, its MSI-X numbers and its INTx line (a device 0 behind
    /// a bridge raises the bridge's pin unchanged, PCI-to-PCI Bridge 1.2
    /// §9.1). Nothing behind a bridge behind a bridge is looked at.
    pub fn function(&self, bus: &mut Bus, slot: u8) -> Option<PciDev> {
        let slot = slot & 31;
        let cfg = self.cfg(slot);
        let id = bus.r32(cfg);
        if id as u16 == 0xffff || id == 0 {
            return None;
        }
        let (win, win_end) = self.slot_window(slot);
        match bus.r8(cfg.wrapping_add(PCI_HEADER)) & 0x7f {
            0 => {
                pci_bus_set(slot, 0);
                Some(PciDev { cfg, slot, bus: 0, vendor: id as u16, device: (id >> 16) as u16, win, win_end })
            }
            1 => {
                let b = self.bridge_bus(slot)?;
                let fresh = bridge_setup(bus, cfg, b, win, win_end)?;
                let e = self.cfg_bus(b);
                let eid = bus.r32(e);
                if eid as u16 == 0xffff || eid == 0 || bus.r8(e.wrapping_add(PCI_HEADER)) & 0x7f != 0 {
                    return None;
                }
                if fresh {
                    // Its BARs, if anything set them, were for another window.
                    bus.w16(e.wrapping_add(PCI_COMMAND), 0);
                }
                pci_bus_set(slot, b);
                Some(PciDev { cfg: e, slot, bus: b, vendor: eid as u16, device: (eid >> 16) as u16, win, win_end })
            }
            _ => None,
        }
    }

    /// What is at device `slot` of bus 0, for a report: (vendor, device,
    /// class code, header type), or None if nothing answers.
    pub fn bus0_id(&self, bus: &mut Bus, slot: u8) -> Option<(u16, u16, u32, u8)> {
        let cfg = self.cfg(slot & 31);
        let id = bus.r32(cfg);
        if id as u16 == 0xffff || id == 0 {
            return None;
        }
        Some((id as u16, (id >> 16) as u16, bus.r32(cfg.wrapping_add(PCI_CLASS)) >> 8, bus.r8(cfg.wrapping_add(PCI_HEADER)) & 0x7f))
    }

    /// The part of the memory window device `slot`'s BARs are put in:
    /// [start, end).
    pub fn slot_window(&self, slot: u8) -> (u64, u64) {
        let share = (self.mem_end.wrapping_sub(self.mem) / 32).min(PCI_SLOT_WINDOW);
        // A power of two, so that a BAR of up to `share` bytes aligned to its
        // size fits once anywhere it starts on a multiple of `share`.
        let share = if share == 0 { 0 } else { 1u64 << (63 - share.leading_zeros()) };
        let first = self.mem.wrapping_add(share.wrapping_sub(1)) & !share.wrapping_sub(1);
        let start = first.wrapping_add(share.wrapping_mul((slot & 31) as u64));
        let end = start.wrapping_add(share);
        if share == 0 || end > self.mem_end {
            (0, 0)
        } else {
            (start, end)
        }
    }
}

/// PCI configuration space (PCI Local Bus 3.0 §6.1, §6.7, §6.8.2).
const PCI_COMMAND: u64 = 0x04;
const PCI_STATUS: u64 = 0x06;
const PCI_HEADER: u64 = 0x0e;
/// Revision (byte 0), then the class code (bytes 1..4).
const PCI_CLASS: u64 = 0x08;
/// A PCI-to-PCI bridge's (header type 1) bus numbers (primary, secondary,
/// subordinate, latency), I/O base and limit, memory base and limit,
/// prefetchable base and limit and their upper halves, and I/O upper
/// halves (PCI-to-PCI Bridge 1.2 §3.2).
const BR_BUSES: u64 = 0x18;
const BR_IO: u64 = 0x1c;
const BR_MEM: u64 = 0x20;
const BR_PREF: u64 = 0x24;
const BR_PREF_BASE_HI: u64 = 0x28;
const BR_PREF_LIMIT_HI: u64 = 0x2c;
const BR_IO_HI: u64 = 0x30;
const PCI_BAR0: u64 = 0x10;
const PCI_SUBSYSTEM: u64 = 0x2e;
const PCI_CAPS: u64 = 0x34;
const PCI_PIN: u64 = 0x3d;
const CMD_MEM: u16 = 1 << 1;
const CMD_MASTER: u16 = 1 << 2;
const CMD_INTX_OFF: u16 = 1 << 10;
const CAP_VENDOR: u8 = 0x09;
const CAP_MSIX: u8 = 0x11;
/// virtio's vendor id, and its capability types (virtio 1.2 §4.1.2, §4.1.4).
const VIRTIO_VENDOR: u16 = 0x1af4;
const VIRTIO_COMMON: u8 = 1;
const VIRTIO_NOTIFY: u8 = 2;
const VIRTIO_ISR: u8 = 3;
const VIRTIO_DEVICE: u8 = 4;
/// GICv2m: MSI_TYPER (first SPI's interrupt number, and how many), and the
/// register an MSI writes its SPI's number to.
const V2M_TYPER: u64 = 0x8;
const V2M_SETSPI: u64 = 0x40;
/// GICv3 ITS: GITS_TRANSLATER, in its second 64 KiB frame, which an MSI
/// writes its event id to (IHI 0069 §12.19).
pub const GITS_TRANSLATER: u64 = 0x1_0040;

// ---------------------------------------------------------------- PCI ---
// Generic PCI: finding a function on bus 0, putting its BARs in the memory
// window, walking its capabilities and setting up its MSI-X vectors. Nothing
// in this part knows about virtio; `Pci` below builds virtio-pci on it, and
// another PCI device (NVMe, a network card) can be built on it the same way.

/// The bus behind the root port at each device number of bus 0 that has
/// an endpoint behind it (0: the endpoint is on bus 0 itself), for the
/// requester id an MSI through an ITS carries (`its_event`).
static PCI_BUS: [core::sync::atomic::AtomicU8; 32] = [const { core::sync::atomic::AtomicU8::new(0) }; 32];

fn pci_bus_set(slot: u8, b: u8) {
    if let Some(x) = PCI_BUS.get((slot & 31) as usize) {
        x.store(b, core::sync::atomic::Ordering::Relaxed);
    }
}

/// The requester id of the endpoint the core knows as device `slot`
/// (`PciHost::function`): device `slot` of bus 0, or device 0 of the bus
/// behind the root port there.
pub fn pci_rid(slot: u8) -> u32 {
    match PCI_BUS.get((slot & 31) as usize).map_or(0, |x| x.load(core::sync::atomic::Ordering::Relaxed)) {
        0 => ((slot & 31) as u32) << 3,
        b => (b as u32) << 8,
    }
}

/// How many buses ECAM at `ecam` holds, of `n`, before `PCI_LIMIT`, at
/// most 256.
fn ecam_buses(ecam: u64, n: u64) -> u16 {
    let room = PCI_LIMIT.saturating_sub(ecam) >> 20;
    n.min(room).min(256) as u16
}

/// Have the bridge at `cfg` forward bus `b` (and only it) and the memory
/// window `[win, win_end)` (1 MiB aligned, below 4 GiB) to its secondary
/// side, with no I/O or prefetchable window, and turn on its memory
/// decoding and bus mastering (it forwards the endpoint's DMA and MSI-X
/// writes up). Left as it is if it already does exactly that (false);
/// otherwise set up (true), and the caller turns the decoding of the
/// endpoint behind it off, so that `PciDev::enable` places its BARs in the
/// new window. None if the window cannot be a bridge's.
fn bridge_setup(bus: &mut Bus, cfg: u64, b: u8, win: u64, win_end: u64) -> Option<bool> {
    if win >= win_end || win & 0xf_ffff != 0 || win_end & 0xf_ffff != 0 || win_end > 0x1_0000_0000 {
        return None;
    }
    let buses = (b as u32) << 8 | (b as u32) << 16;
    // Base and limit, bits 31:20 of each in bits 15:4 of its half.
    let mem = ((win >> 16) as u32 & 0xfff0) | ((win_end.wrapping_sub(1) as u32) & 0xfff0_0000);
    let on = CMD_MEM | CMD_MASTER;
    if bus.r32(cfg.wrapping_add(BR_BUSES)) & 0xff_ffff == buses
        && bus.r32(cfg.wrapping_add(BR_MEM)) == mem
        && bus.r16(cfg.wrapping_add(PCI_COMMAND)) & on == on
    {
        return Some(false);
    }
    bus.w16(cfg.wrapping_add(PCI_COMMAND), 0);
    bus.w32(cfg.wrapping_add(BR_BUSES), buses);
    bus.w32(cfg.wrapping_add(BR_MEM), mem);
    bus.w32(cfg.wrapping_add(BR_PREF), 0x0000_fff0); // base above limit: closed
    bus.w32(cfg.wrapping_add(BR_PREF_BASE_HI), 0);
    bus.w32(cfg.wrapping_add(BR_PREF_LIMIT_HI), 0);
    bus.w16(cfg.wrapping_add(BR_IO), 0x00f0); // base above limit: closed
    bus.w32(cfg.wrapping_add(BR_IO_HI), 0);
    bus.w16(cfg.wrapping_add(PCI_COMMAND), on);
    Some(true)
}

/// A function the PCI host reaches (`PciHost::function`: function 0 of
/// device `slot` on bus 0, or device 0 of the bus behind the root port
/// there), and the part of the memory window its BARs may be in. Every
/// register address it hands out lies in that part (`region`), or in its
/// configuration space.
#[derive(Clone, Copy, Debug)]
pub struct PciDev {
    pub cfg: u64,
    pub slot: u8,
    /// The bus it is on: 0, or the bus behind its root port.
    pub bus: u8,
    pub vendor: u16,
    pub device: u16,
    win: u64,
    win_end: u64,
}

impl PciDev {
    /// Each endpoint (header type 0) on bus 0, function 0, in order of
    /// device number, until `pick` takes one. A device's number (it is
    /// 00:`slot`.0) is its stable name: QEMU gives each `-device` its own,
    /// in command-line order or as `addr=` says.
    pub fn find(bus: &mut Bus, host: &PciHost, mut pick: impl FnMut(&mut Bus, &PciDev) -> bool) -> Option<PciDev> {
        (0..32u8).find_map(|slot| {
            let d = host.function(bus, slot)?;
            pick(bus, &d).then_some(d)
        })
    }

    pub fn cfg_r8(&self, bus: &mut Bus, off: u8) -> u8 {
        bus.r8(self.cfg.wrapping_add(off as u64))
    }

    pub fn cfg_r16(&self, bus: &mut Bus, off: u8) -> u16 {
        bus.r16(self.cfg.wrapping_add((off & !1) as u64))
    }

    pub fn cfg_r32(&self, bus: &mut Bus, off: u8) -> u32 {
        bus.r32(self.cfg.wrapping_add((off & !3) as u64))
    }

    /// Turn on memory decoding and bus mastering (and INTx off, if
    /// `intx_off`), first putting the BARs in the window if decoding was
    /// off (nothing has placed them yet: there is no firmware here), or if
    /// firmware left a BAR outside the function's part of it (UEFI puts a
    /// 64-bit BAR in its 64-bit window, out of the core's reach: the NVMe
    /// disk it read the loader from, under QEMU's edk2).
    pub fn enable(&self, bus: &mut Bus, intx_off: bool) {
        let cmd = bus.r16(self.cfg.wrapping_add(PCI_COMMAND));
        if cmd & CMD_MEM == 0 || !self.bars_in_window(bus) {
            self.assign_bars(bus);
        }
        bus.w16(self.cfg.wrapping_add(PCI_COMMAND), CMD_MEM | CMD_MASTER | if intx_off { CMD_INTX_OFF } else { 0 });
    }

    /// Every memory BAR that decodes an address (not 0) decodes one in the
    /// function's part of the window. Read only: nothing is sized.
    fn bars_in_window(&self, bus: &mut Bus) -> bool {
        let mut i = 0u64;
        while i < 6 {
            let reg = self.cfg.wrapping_add(PCI_BAR0 + 4 * i);
            let lo = bus.r32(reg);
            let wide = lo & 1 == 0 && (lo >> 1) & 3 == 2 && i < 5;
            if lo & 1 == 0 {
                let hi = if wide { bus.r32(reg.wrapping_add(4)) } else { 0 };
                let at = (hi as u64) << 32 | (lo & !0xf) as u64;
                if at != 0 && (at < self.win || at >= self.win_end) {
                    return false;
                }
            }
            i += if wide { 2 } else { 1 };
        }
        true
    }

    /// Size each memory BAR and put it in the function's part of the
    /// window, aligned to its size, one after another; a BAR that does not
    /// fit (or an I/O BAR) is left at 0, and nothing there is used.
    /// Decoding is off while the BARs are sized (PCI 3.0 §6.2.5.1).
    fn assign_bars(&self, bus: &mut Bus) {
        bus.w16(self.cfg.wrapping_add(PCI_COMMAND), 0);
        let mut next = self.win;
        let mut i = 0u64;
        while i < 6 {
            let reg = self.cfg.wrapping_add(PCI_BAR0 + 4 * i);
            let orig = bus.r32(reg);
            let wide = orig & 1 == 0 && (orig >> 1) & 3 == 2;
            if orig & 1 != 0 || (wide && i == 5) {
                i += 1;
                continue;
            }
            bus.w32(reg, 0xffff_ffff);
            let lo = bus.r32(reg) & !0xf;
            let hi = if wide {
                bus.w32(reg.wrapping_add(4), 0xffff_ffff);
                bus.r32(reg.wrapping_add(4))
            } else {
                0xffff_ffff
            };
            let mask = (hi as u64) << 32 | lo as u64;
            let size = (!mask).wrapping_add(1);
            let at = next.wrapping_add(size.wrapping_sub(1)) & !size.wrapping_sub(1);
            let ok = lo != 0 && size.is_power_of_two() && at >= next && at.checked_add(size).is_some_and(|e| e <= self.win_end);
            bus.w32(reg, if ok { at as u32 } else { 0 });
            if wide {
                bus.w32(reg.wrapping_add(4), 0);
            }
            if ok {
                next = at.wrapping_add(size);
            }
            i += if wide { 2 } else { 1 };
        }
    }

    /// The address BAR `bar` decodes, if it is a memory BAR below 4 GiB.
    pub fn bar(&self, bus: &mut Bus, bar: u8) -> Option<u64> {
        if bar > 5 {
            return None;
        }
        let reg = self.cfg.wrapping_add(PCI_BAR0 + 4 * bar as u64);
        let lo = bus.r32(reg);
        if lo & 1 != 0 {
            return None;
        }
        let hi = if (lo >> 1) & 3 == 2 && bar < 5 { bus.r32(reg.wrapping_add(4)) } else { 0 };
        (hi == 0 && lo & !0xf != 0).then_some((lo & !0xf) as u64)
    }

    /// The address of `len` bytes at `off` into BAR `bar`, if they lie
    /// inside the function's part of the window: a device cannot point the
    /// driver anywhere else, whatever its BARs and capabilities say.
    pub fn region(&self, bus: &mut Bus, bar: u8, off: u32, len: u64) -> Option<u64> {
        let at = self.bar(bus, bar)?.checked_add(off as u64)?;
        (self.win < self.win_end && at >= self.win && at.checked_add(len)? <= self.win_end).then_some(at)
    }

    /// Each capability (PCI 3.0 §6.7) as (id, offset in configuration
    /// space), at most 48 (all the 192 bytes after the header hold; a longer
    /// list loops), until `f` returns false. Offsets are 4-byte aligned and
    /// at least 0x40.
    pub fn caps(&self, bus: &mut Bus, mut f: impl FnMut(&mut Bus, u8, u8) -> bool) {
        if bus.r16(self.cfg.wrapping_add(PCI_STATUS)) & (1 << 4) == 0 {
            return;
        }
        let mut at = bus.r8(self.cfg.wrapping_add(PCI_CAPS)) & 0xfc;
        for _ in 0..48 {
            if at < 0x40 {
                return;
            }
            let id = bus.r8(self.cfg.wrapping_add(at as u64));
            if !f(bus, id, at) {
                return;
            }
            at = bus.r8(self.cfg.wrapping_add(at as u64 + 1)) & 0xfc;
        }
    }

    /// Point up to `want` (at most `PCI_VECTORS`) of the function's MSI-X
    /// vectors at the host's GICv2m frame or, without one, its ITS,
    /// unmasked, and enable MSI-X (PCI 3.0 §6.8.2). Vector v raises GIC
    /// interrupt `first + v`, edge-triggered (an LPI through an ITS:
    /// `its_lpi`). Returns (first, how many); (0, 0) if the function or the
    /// host has no MSI-X, or its numbers are used up.
    pub fn msix(&self, bus: &mut Bus, host: &PciHost, want: u16) -> (u32, u16) {
        let Some((cap, n, table)) = self.msix_cap(bus) else { return (0, 0) };
        // A PC: the vectors go straight to a local APIC. Each is the entry's
        // data, numbered from `MSI_VECTORS.0` in order of device number
        // as below; every entry starts masked and aimed at no core, until
        // a core asks for it (`msi_route`).
        #[cfg(all(target_os = "none", target_arch = "x86_64"))]
        if platform::lapic_msi() {
            let mut first = platform::MSI_VECTORS.0;
            for slot in 0..self.slot {
                let Some(d) = host.function(bus, slot) else { continue };
                if let Some((_, k, _)) = d.msix_cap(bus) {
                    first = first.wrapping_add(k.min(PCI_VECTORS) as u32);
                }
            }
            let nvec = n.min(want).min(PCI_VECTORS);
            let fits = nvec > 0 && first.saturating_add(nvec as u32) <= platform::MSI_VECTORS.1;
            let Some(t) = self.region(bus, (table & 7) as u8, table & !7, nvec as u64 * 16).filter(|_| fits) else { return (0, 0) };
            for v in 0..nvec {
                let e = t.wrapping_add(v as u64 * 16);
                let vector = first.wrapping_add(v as u32);
                bus.w32(e, 0xfee0_0000);
                bus.w32(e.wrapping_add(4), 0);
                bus.w32(e.wrapping_add(8), vector);
                bus.w32(e.wrapping_add(12), 1); // masked
                platform::msi_entry(vector, e);
            }
            let ctl = bus.r16(cap.wrapping_add(2));
            bus.w16(cap.wrapping_add(2), (ctl | 0x8000) & !0x4000); // enable, no function mask
            return (first, nvec);
        }
        let Some(frame) = host.msi else {
            let Some(its) = host.its else { return (0, 0) };
            let nvec = n.min(want).min(PCI_VECTORS);
            let Some(t) = self.region(bus, (table & 7) as u8, table & !7, nvec as u64 * 16).filter(|_| nvec > 0) else { return (0, 0) };
            let at = its.wrapping_add(GITS_TRANSLATER);
            for v in 0..nvec {
                let e = t.wrapping_add(v as u64 * 16);
                bus.w32(e, at as u32);
                bus.w32(e.wrapping_add(4), (at >> 32) as u32);
                bus.w32(e.wrapping_add(8), v as u32); // the event id
                bus.w32(e.wrapping_add(12), 0); // unmasked
            }
            let ctl = bus.r16(cap.wrapping_add(2));
            bus.w16(cap.wrapping_add(2), (ctl | 0x8000) & !0x4000);
            return (its_lpi(self.slot, 0), nvec);
        };
        let typer = bus.r32(frame.wrapping_add(V2M_TYPER));
        let (base, count) = ((typer >> 16) & 0x3ff, typer & 0x3ff);
        // The frame's numbers before this device's: what the MSI-X devices
        // at lower device numbers are counted for (`PCI_VECTORS`).
        let mut before = 0u32;
        for slot in 0..self.slot {
            let Some(d) = host.function(bus, slot) else { continue };
            if let Some((_, k, _)) = d.msix_cap(bus) {
                before = before.wrapping_add(k.min(PCI_VECTORS) as u32);
            }
        }
        let nvec = n.min(want).min(PCI_VECTORS);
        let first = base.wrapping_add(before);
        let fits = nvec > 0 && before.saturating_add(nvec as u32) <= count && first.saturating_add(nvec as u32) <= 1020;
        let Some(t) = self.region(bus, (table & 7) as u8, table & !7, nvec as u64 * 16).filter(|_| fits) else { return (0, 0) };
        for v in 0..nvec {
            let e = t.wrapping_add(v as u64 * 16);
            bus.w32(e, frame.wrapping_add(V2M_SETSPI) as u32);
            bus.w32(e.wrapping_add(4), 0);
            bus.w32(e.wrapping_add(8), first.wrapping_add(v as u32));
            bus.w32(e.wrapping_add(12), 0); // unmasked
        }
        let ctl = bus.r16(cap.wrapping_add(2));
        bus.w16(cap.wrapping_add(2), (ctl | 0x8000) & !0x4000); // enable, no function mask
        (first, nvec)
    }

    /// The MSI-X capability: its address, how many vectors its table holds,
    /// and the table's BAR and offset (BIR in the low 3 bits).
    fn msix_cap(&self, bus: &mut Bus) -> Option<(u64, u16, u32)> {
        let mut cap = None;
        self.caps(bus, |bus, id, at| {
            if id == CAP_MSIX && at <= 0xf4 {
                let c = self.cfg.wrapping_add(at as u64);
                cap = Some((c, (bus.r16(c.wrapping_add(2)) & 0x7ff).wrapping_add(1), bus.r32(c.wrapping_add(4))));
                return false;
            }
            true
        });
        cap
    }

    /// The INTx line's interrupt number (level-triggered), 0 if none.
    pub fn intx(&self, bus: &mut Bus) -> u32 {
        let pin = self.cfg_r8(bus, PCI_PIN as u8);
        if (1..=4).contains(&pin) {
            // 1 <= pin <= 4 and slot < 32: no wrap; written so the compiler
            // need not see that (tools/panic_audit.py)
            platform::PCI_INTX.wrapping_add((self.slot as u32).wrapping_add(pin as u32).wrapping_sub(1) % 4)
        } else {
            0
        }
    }
}

// --------------------------------------------------------- virtio-pci ---

/// A virtio-pci device's registers (virtio 1.2 §4.1.4): the common, notify,
/// ISR and device-specific configuration structures, each found through
/// its capability and inside the device's own part of the memory window
/// (`PciDev::region`); and its MSI-X vectors, if it has them.
pub struct Pci {
    dev: PciDev,
    common: u64,
    notify: u64,
    notify_len: u64,
    notify_mult: u32,
    isr: u64,
    device: u64,
    device_len: u64,
    /// The interrupt number of MSI-X vector 0 and how many vectors are set
    /// up (0: none, the device's INTx line is used).
    msi: (u32, u16),
    /// The INTx line's interrupt number (0: none).
    intx: u32,
    /// Each queue's notification address (0: none), and the MSI-X vector the
    /// device took for it (`NO_VECTOR`: none).
    notify_at: [u64; PCI_QUEUES],
    vector: [u16; PCI_QUEUES],
}

/// virtio-pci common configuration (§4.1.4.3), by offset.
mod common {
    pub const DFSELECT: u64 = 0x00;
    pub const DF: u64 = 0x04;
    pub const GFSELECT: u64 = 0x08;
    pub const GF: u64 = 0x0c;
    pub const STATUS: u64 = 0x14;
    pub const Q_SELECT: u64 = 0x16;
    pub const Q_SIZE: u64 = 0x18;
    pub const Q_MSIX: u64 = 0x1a;
    pub const Q_ENABLE: u64 = 0x1c;
    pub const Q_NOFF: u64 = 0x1e;
    pub const Q_DESC: u64 = 0x20;
    pub const Q_DRIVER: u64 = 0x28;
    pub const Q_DEVICE: u64 = 0x30;
    /// The structure's length up to the last field used here.
    pub const LEN: u64 = 0x38;
}

impl Pci {
    /// The virtio device type of `d` (§4.1.2.1: device id 0x1040 + type, or
    /// a transitional 0x1000..0x103f whose subsystem device id is the
    /// type), if it is a virtio device.
    fn virtio_type(bus: &mut Bus, d: &PciDev) -> Option<u32> {
        if d.vendor != VIRTIO_VENDOR {
            return None;
        }
        match d.device {
            0x1040.. => Some(d.device.wrapping_sub(0x1040) as u32),
            0x1000.. => Some(d.cfg_r16(bus, PCI_SUBSYSTEM as u8) as u32),
            _ => None,
        }
    }

    /// How many virtio devices of type `device_id` are on bus 0 (nothing is
    /// switched on).
    fn count(bus: &mut Bus, host: &PciHost, device_id: u32) -> usize {
        let mut n = 0usize;
        PciDev::find(bus, host, |bus, d| {
            if Self::virtio_type(bus, d) == Some(device_id) {
                n = n.wrapping_add(1);
            }
            false
        });
        n
    }

    /// The `nth` (from 0) virtio device of type `device_id` on bus 0
    /// (§4.1.2.1: device id 0x1040 + type, or a transitional 0x1000..0x103f
    /// whose subsystem device id is the type), switched on, with its virtio
    /// structures found and its MSI-X vectors set up.
    fn find(bus: &mut Bus, host: &PciHost, device_id: u32, nth: usize) -> Option<Pci> {
        let mut seen = 0usize;
        let dev = PciDev::find(bus, host, |bus, d| {
            if Self::virtio_type(bus, d) != Some(device_id) {
                return false;
            }
            seen = seen.wrapping_add(1);
            seen > nth
        })?;
        // The BARs first: the MSI-X table is in one of them.
        dev.enable(bus, false);
        let msi = dev.msix(bus, host, PCI_VECTORS);
        if msi.1 > 0 {
            dev.enable(bus, true);
        }
        let (mut common, mut notify, mut isr, mut device) = (None, None, None, None);
        dev.caps(bus, |bus, id, at| {
            if id != CAP_VENDOR || at > 0xe8 {
                return true;
            }
            let c = dev.cfg.wrapping_add(at as u64);
            let (ty, bar) = (bus.r8(c.wrapping_add(3)), bus.r8(c.wrapping_add(4)));
            let (off, len) = (bus.r32(c.wrapping_add(8)), bus.r32(c.wrapping_add(12)) as u64);
            // §4.1.4: the first structure of each type the driver can use.
            match ty {
                VIRTIO_COMMON if common.is_none() && len >= common::LEN => common = dev.region(bus, bar, off, len),
                VIRTIO_NOTIFY if notify.is_none() && len >= 2 => {
                    let mult = bus.r32(c.wrapping_add(16));
                    notify = dev.region(bus, bar, off, len).map(|a| (a, len, mult));
                }
                VIRTIO_ISR if isr.is_none() && len >= 1 => isr = dev.region(bus, bar, off, len),
                VIRTIO_DEVICE if device.is_none() => device = dev.region(bus, bar, off, len).map(|a| (a, len)),
                _ => {}
            }
            true
        });
        let (common, (notify, notify_len, notify_mult), isr) = (common?, notify?, isr?);
        let (device, device_len) = device.unwrap_or((0, 0));
        let intx = dev.intx(bus);
        Some(Pci {
            dev,
            common,
            notify,
            notify_len,
            notify_mult,
            isr,
            device,
            device_len,
            msi,
            intx,
            notify_at: [0; PCI_QUEUES],
            vector: [NO_VECTOR; PCI_QUEUES],
        })
    }

    fn c(&self, off: u64) -> u64 {
        self.common.wrapping_add(off)
    }

    fn status(&self, bus: &mut Bus) -> u32 {
        bus.r8(self.c(common::STATUS)) as u32
    }

    fn set_status(&self, bus: &mut Bus, v: u32) {
        bus.w8(self.c(common::STATUS), v as u8)
    }

    fn device_features(&self, bus: &mut Bus, sel: u32) -> u32 {
        bus.w32(self.c(common::DFSELECT), sel);
        bus.r32(self.c(common::DF))
    }

    fn driver_features(&self, bus: &mut Bus, sel: u32, v: u32) {
        bus.w32(self.c(common::GFSELECT), sel);
        bus.w32(self.c(common::GF), v);
    }

    /// queue_size, which reads as the largest size the device allows until
    /// the driver writes one; 0 for a queue this driver keeps no room for.
    fn queue_max(&self, bus: &mut Bus, q: u16) -> u32 {
        if q as usize >= PCI_QUEUES {
            return 0;
        }
        bus.w16(self.c(common::Q_SELECT), q);
        bus.r16(self.c(common::Q_SIZE)) as u32
    }

    /// §4.1.5.1.3: select the queue, write its size, MSI-X vector and three
    /// areas, find its notification address, then enable it.
    fn setup_queue(&mut self, bus: &mut Bus, q: u16, size: u16, desc: u64, avail: u64, used: u64) {
        let (Some(at), Some(vec)) = (self.notify_at.get_mut(q as usize), self.vector.get_mut(q as usize)) else { return };
        let w64 = |bus: &mut Bus, a: u64, v: u64| {
            bus.w32(a, v as u32);
            bus.w32(a.wrapping_add(4), (v >> 32) as u32);
        };
        let c = self.common;
        bus.w16(c.wrapping_add(common::Q_SELECT), q);
        bus.w16(c.wrapping_add(common::Q_SIZE), size);
        if self.msi.1 > 0 {
            // §4.1.5.1.2: read it back; NO_VECTOR means the device has no
            // room for it, and the queue raises no interrupt.
            bus.w16(c.wrapping_add(common::Q_MSIX), q % self.msi.1);
            *vec = bus.r16(c.wrapping_add(common::Q_MSIX));
        }
        w64(bus, c.wrapping_add(common::Q_DESC), desc);
        w64(bus, c.wrapping_add(common::Q_DRIVER), avail);
        w64(bus, c.wrapping_add(common::Q_DEVICE), used);
        // §4.1.4.4: the queue's notification address is notify_off times the
        // multiplier into the notify structure; one outside it is not used.
        let off = (bus.r16(c.wrapping_add(common::Q_NOFF)) as u64).wrapping_mul(self.notify_mult as u64);
        *at = if off.checked_add(2).is_some_and(|e| e <= self.notify_len) { self.notify.wrapping_add(off) } else { 0 };
        bus.w16(c.wrapping_add(common::Q_ENABLE), 1);
    }

    /// §4.1.5.2: write the queue's index to its notification address.
    fn notify(&self, bus: &mut Bus, q: u16) {
        if let Some(&at) = self.notify_at.get(q as usize).filter(|&&a| a != 0) {
            bus.w16(at, q);
        }
    }

    /// Reading the ISR status clears it and lowers INTx (§4.1.4.5).
    fn interrupt_ack(&self, bus: &mut Bus) {
        bus.r8(self.isr);
    }

    fn config8(&self, bus: &mut Bus, off: u64) -> u8 {
        if off.checked_add(1).is_some_and(|e| e <= self.device_len) {
            bus.r8(self.device.wrapping_add(off))
        } else {
            0
        }
    }

    fn config32(&self, bus: &mut Bus, off: u64) -> u32 {
        if off.checked_add(4).is_some_and(|e| e <= self.device_len) {
            bus.r32(self.device.wrapping_add(off))
        } else {
            0
        }
    }

    fn queue_interrupt(&self, q: u16) -> (u32, bool) {
        if self.msi.1 == 0 {
            return (self.intx, false);
        }
        match self.vector.get(q as usize) {
            Some(&v) if v < self.msi.1 => (self.msi.0.wrapping_add(v as u32), true),
            _ => (0, true),
        }
    }
}

/// A virtio device's registers, on either transport.
pub enum Regs {
    Mmio(Mmio),
    Pci(Pci),
}

impl Regs {
    fn status(&self, bus: &mut Bus) -> u32 {
        match self {
            Regs::Mmio(r) => r.status(bus),
            Regs::Pci(r) => r.status(bus),
        }
    }

    fn set_status(&self, bus: &mut Bus, v: u32) {
        match self {
            Regs::Mmio(r) => r.set_status(bus, v),
            Regs::Pci(r) => r.set_status(bus, v),
        }
    }

    fn device_features(&self, bus: &mut Bus, sel: u32) -> u32 {
        match self {
            Regs::Mmio(r) => r.device_features(bus, sel),
            Regs::Pci(r) => r.device_features(bus, sel),
        }
    }

    fn driver_features(&self, bus: &mut Bus, sel: u32, v: u32) {
        match self {
            Regs::Mmio(r) => r.driver_features(bus, sel, v),
            Regs::Pci(r) => r.driver_features(bus, sel, v),
        }
    }

    fn queue_max(&self, bus: &mut Bus, q: u16) -> u32 {
        match self {
            Regs::Mmio(r) => r.queue_max(bus, q),
            Regs::Pci(r) => r.queue_max(bus, q),
        }
    }

    fn setup_queue(&mut self, bus: &mut Bus, q: u16, size: u16, desc: u64, avail: u64, used: u64) {
        match self {
            Regs::Mmio(r) => r.setup_queue(bus, q, size, desc, avail, used),
            Regs::Pci(r) => r.setup_queue(bus, q, size, desc, avail, used),
        }
    }

    fn notify(&self, bus: &mut Bus, q: u16) {
        match self {
            Regs::Mmio(r) => r.notify(bus, q),
            Regs::Pci(r) => r.notify(bus, q),
        }
    }

    fn interrupt_ack(&self, bus: &mut Bus, bits: u32) {
        match self {
            Regs::Mmio(r) => r.interrupt_ack(bus, bits),
            Regs::Pci(r) => r.interrupt_ack(bus),
        }
    }

    fn config8(&self, bus: &mut Bus, off: u64) -> u8 {
        match self {
            Regs::Mmio(r) => r.config8(bus, off),
            Regs::Pci(r) => r.config8(bus, off),
        }
    }

    fn config32(&self, bus: &mut Bus, off: u64) -> u32 {
        match self {
            Regs::Mmio(r) => r.config32(bus, off),
            Regs::Pci(r) => r.config32(bus, off),
        }
    }

    fn queue_interrupt(&self, q: u16) -> (u32, bool) {
        match self {
            Regs::Mmio(r) => r.queue_interrupt(q),
            Regs::Pci(r) => r.queue_interrupt(q),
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

    pub fn find_rng(bus: &mut Bus) -> Option<Transport> {
        Self::find(bus, RNG_DEVICE)
    }

    /// Find a virtio device of type `device_id`: on the machine's PCI bus
    /// first (the lowest device number), then in its virtio-mmio slots (the
    /// lowest slot), as Linux finds both.
    pub fn find(bus: &mut Bus, device_id: u32) -> Option<Transport> {
        Self::find_nth(bus, device_id, 0)
    }

    /// The `nth` (from 0) virtio device of type `device_id`: those on the
    /// PCI bus by device number, then those in the virtio-mmio slots by
    /// slot; `None` once there are no more. Only the one found is switched
    /// on. A PCI device of the type that cannot be used (its structures lie)
    /// still counts, so the numbering never shifts.
    pub fn find_nth(bus: &mut Bus, device_id: u32, nth: usize) -> Option<Transport> {
        let mut on_pci = 0usize;
        if let Some(host) = platform::pci_host() {
            if let Some(p) = Pci::find(bus, &host, device_id, nth) {
                return Some(Transport { regs: Regs::Pci(p), status: 0, id: device_id, stuck: false });
            }
            on_pci = Pci::count(bus, &host, device_id);
        }
        Self::find_mmio(bus, device_id, nth.checked_sub(on_pci)?)
    }

    /// The first virtio device of type `device_id` on bus 0 of `host`.
    pub fn find_pci(bus: &mut Bus, host: &PciHost, device_id: u32) -> Option<Transport> {
        Pci::find(bus, host, device_id, 0).map(|p| Transport { regs: Regs::Pci(p), status: 0, id: device_id, stuck: false })
    }

    /// The `nth` (from 0) virtio-mmio version 2 device of type `device_id`
    /// in the machine's slots (§4.2.3.1.1: magic "virt", version 2, a
    /// device id that is not 0; a slot is ruled out at the first register
    /// that does).
    pub fn find_mmio(bus: &mut Bus, device_id: u32, nth: usize) -> Option<Transport> {
        let mut seen = 0usize;
        (0..platform::mmio_slots()).map(|i| platform::MMIO_BASE.wrapping_add(i.wrapping_mul(0x200))).find_map(|b| {
            // magic "virt", version 2, device id
            let ok = bus.r32(b) == 0x7472_6976 && bus.r32(b + 4) == 2 && bus.r32(b + 8) == device_id;
            if !ok {
                return None;
            }
            seen = seen.wrapping_add(1);
            (seen > nth).then_some(Transport { regs: Regs::Mmio(Mmio { base: b }), status: 0, id: device_id, stuck: false })
        })
    }

    pub fn describe(&self) -> &'static str {
        match &self.regs {
            Regs::Mmio(_) => "virtio-mmio v2",
            Regs::Pci(p) if p.msi.1 > 0 => "virtio-pci (MSI-X)",
            Regs::Pci(_) => "virtio-pci (INTx)",
        }
    }

    /// The device's number on bus 0 (it is 00:`slot`.0): a stable name to
    /// give a device to a task by. `None` for a virtio-mmio device.
    pub fn pci_slot(&self) -> Option<u8> {
        match &self.regs {
            Regs::Mmio(_) => None,
            Regs::Pci(p) => Some(p.dev.slot),
        }
    }

    /// The virtio-mmio slot (0 to 31) of a virtio-mmio device: its stable
    /// name there. `None` for a PCI device.
    pub fn mmio_slot(&self) -> Option<u8> {
        match &self.regs {
            Regs::Mmio(m) => Some((m.base.wrapping_sub(platform::MMIO_BASE) / 0x200) as u8),
            Regs::Pci(_) => None,
        }
    }
}

/// Test-only raw access, used to play a misbehaving device.
impl VqMem {
    pub fn used_addr(&self) -> u64 {
        self.used
    }
}

// ------------------------------------------------------------------ NVMe ---
// An NVMe controller on bus 0 (NVM Express Base Specification 2.0, "NVMe"
// below): its registers in BAR0, and the memory of each submission and
// completion queue pair it shares with the driver. As for the virtqueue,
// the ghost state is what the device may read: the submission queue
// entries the driver has handed over and not yet seen completed are
// *locked*. The completion queue is the device's; what it says has no spec.

verus! {

/// One submission queue entry (NVMe §4.2), as the driver builds it. Its
/// command identifier is not here: the queue sets it to the entry's slot.
#[derive(Clone, Copy)]
pub struct Sqe {
    pub opcode: u8,
    pub nsid: u32,
    pub prp1: u64,
    pub prp2: u64,
    pub cdw10: u32,
    pub cdw11: u32,
    pub cdw12: u32,
}

/// One completion queue entry (NVMe §4.6), whatever the controller wrote:
/// dword 0, the submission queue head, the command identifier, and the
/// status field without its phase tag (bits 0..8 the status code, 8..11
/// its type).
#[derive(Clone, Copy)]
pub struct Cqe {
    pub dw0: u32,
    pub sqhd: u16,
    pub cid: u16,
    pub status: u16,
}

/// The controller's state as far as initialization goes (NVMe §3.5.1):
/// disabled, with the admin queue's addresses written, or enabled and
/// ready. Anything else (a failed enable, a fatal status) is `Unknown`.
pub ghost enum CtlPhase {
    Unknown,
    Off,
    AdminSet,
    On,
}

/// Entries in each queue this driver sets up: one 4 KiB page of submission
/// queue entries (64 bytes each), so a queue is one contiguous page and its
/// address is its only PRP (NVMe §4.1.3, physically contiguous).
pub const NVME_QMAX: u16 = 64;

/// An NVMe controller's registers (NVMe §3.1): capabilities, the
/// controller configuration and status, the admin queue's attributes and
/// addresses, and each queue's doorbells.
#[verifier::external_body]
pub struct NvmeRegs {
    pub dev: PciDev,
    base: u64,
    len: u64,
    dstrd: u32,
    mqes: u16,
    timeout: u64,
}

impl NvmeRegs {
    pub uninterp spec fn phase(&self) -> CtlPhase;

    /// Entries the controller allows in one queue (CAP.MQES + 1), and at
    /// most `NVME_QMAX`: at least 2.
    #[verifier::external_body]
    pub fn max_entries(&self) -> (r: u16)
        ensures
            2 <= r <= NVME_QMAX,
    {
        (self.mqes as u32).saturating_add(1).clamp(2, NVME_QMAX as u32) as u16
    }

    /// CC.EN = 0, then wait (bounded by CAP.TO) for CSTS.RDY = 0: the
    /// controller is reset and its queues are gone (NVMe §3.5.1).
    #[verifier::external_body]
    pub fn disable(&mut self, bus: &mut Bus) -> (ok: bool)
        ensures
            ok ==> final(self).phase() is Off,
            !ok ==> final(self).phase() is Unknown,
    {
        let cc = bus.r32(self.reg(nvme_reg::CC));
        bus.w32(self.reg(nvme_reg::CC), cc & !1);
        self.wait_ready(bus, false)
    }

    /// AQA, ASQ and ACQ: the admin queue `q` (NVMe §3.5.1 step 2). Only
    /// while the controller is off.
    #[verifier::external_body]
    pub fn set_admin(&mut self, bus: &mut Bus, q: &NvmeQ)
        requires
            old(self).phase() is Off,
            q.qid() == 0,
        ensures
            final(self).phase() is AdminSet,
    {
        let n = (q.size as u32).wrapping_sub(1) & 0xfff;
        bus.w32(self.reg(nvme_reg::AQA), n << 16 | n);
        w64(bus, self.reg(nvme_reg::ASQ), q.sq);
        w64(bus, self.reg(nvme_reg::ACQ), q.cq);
    }

    /// CC: the NVM command set, 4 KiB pages, round robin, 64-byte
    /// submission and 16-byte completion entries, enabled; then wait
    /// (bounded) for CSTS.RDY = 1. `false` if the controller does not get
    /// ready or reports a fatal status (CSTS.CFS).
    #[verifier::external_body]
    pub fn enable(&mut self, bus: &mut Bus) -> (ok: bool)
        requires
            old(self).phase() is AdminSet,
        ensures
            ok ==> final(self).phase() is On,
            !ok ==> final(self).phase() is Unknown,
    {
        bus.w32(self.reg(nvme_reg::INTMS), 0xffff_ffff); // polled: no interrupts
        bus.w32(self.reg(nvme_reg::CC), 4 << 20 | 6 << 16 | 1);
        self.wait_ready(bus, true)
    }

    /// Which PCI device the controller is.
    #[verifier::external_body]
    pub fn pci_slot(&self) -> (r: u8) {
        self.dev.slot
    }
}

/// The memory of one submission and completion queue pair (NVMe §3.3.1,
/// §4.1, §4.6), and its two doorbells. The submission queue is written only
/// by the driver and read by the device; the completion queue is written
/// only by the device. The driver's command identifier is the entry's slot
/// in the submission queue, so a completion names the slot it frees.
#[verifier::external_body]
pub struct NvmeQ {
    sq: u64,
    cq: u64,
    size: u16,
    qid: u16,
    sq_db: u64,
    cq_db: u64,
    tail: u16,
    head: u16,
    phase: bool,
}

impl NvmeQ {
    pub uninterp spec fn size(&self) -> nat;

    pub uninterp spec fn qid(&self) -> u16;

    /// The physical addresses of the two queues, for the commands that
    /// create an I/O queue pair.
    pub uninterp spec fn sq_addr(&self) -> u64;

    pub uninterp spec fn cq_addr(&self) -> u64;

    /// Device-visible submission queue entries, by slot.
    pub uninterp spec fn sq(&self) -> Seq<Sqe>;

    /// The slot the next published entry goes in (the driver's tail).
    pub uninterp spec fn tail(&self) -> nat;

    /// Slots the device may read right now: published, and their command
    /// not yet seen completed.
    pub uninterp spec fn locked(&self) -> Set<nat>;

    /// The command identifier of the completion the driver read last, until
    /// it is reclaimed.
    pub uninterp spec fn reported(&self) -> Option<nat>;

    /// Allocate and zero queue pair `qid` of `size` entries (one page
    /// each), with doorbells from `regs`. The completion queue's phase tags
    /// start at 0, so the first pass of new entries carries 1 (NVMe §4.6).
    #[verifier::external_body]
    pub fn new(bus: &mut Bus, alloc: &mut DmaAlloc, regs: &NvmeRegs, qid: u16, size: u16) -> (r: Option<NvmeQ>)
        requires
            2 <= size <= NVME_QMAX,
        ensures
            r matches Some(q) ==> {
                &&& q.size() == size as nat
                &&& q.qid() == qid
                &&& q.sq().len() == size as nat
                &&& q.tail() == 0
                &&& q.locked() == Set::<nat>::empty()
                &&& q.reported() is None
            },
    {
        let sq = alloc.alloc(4096, 4096)?;
        let cq = alloc.alloc(4096, 4096)?;
        bus.write(sq.addr, &vec![0u8; 4096]);
        bus.write(cq.addr, &vec![0u8; 4096]);
        let (sq_db, cq_db) = regs.doorbells(qid)?;
        Some(NvmeQ { sq: sq.addr, cq: cq.addr, size, qid, sq_db, cq_db, tail: 0, head: 0, phase: true })
    }

    #[verifier::external_body]
    pub fn get_size(&self) -> (r: u16)
        ensures
            r as nat == self.size(),
    {
        self.size
    }

    #[verifier::external_body]
    pub fn get_tail(&self) -> (r: u16)
        ensures
            r as nat == self.tail(),
    {
        self.tail
    }

    #[verifier::external_body]
    pub fn get_sq_addr(&self) -> (r: u64)
        ensures
            r == self.sq_addr(),
    {
        self.sq
    }

    #[verifier::external_body]
    pub fn get_cq_addr(&self) -> (r: u64)
        ensures
            r == self.cq_addr(),
    {
        self.cq
    }

    /// Write the entry in `slot`, with command identifier `slot`. Only
    /// while the device cannot read it.
    #[verifier::external_body]
    pub fn write_sqe(&mut self, bus: &mut Bus, slot: u16, e: Sqe)
        requires
            (slot as nat) < old(self).size(),
            !old(self).locked().contains(slot as nat),
        ensures
            final(self).sq() == old(self).sq().update(slot as int, e),
            final(self).size() == old(self).size(),
            final(self).qid() == old(self).qid(),
            final(self).sq_addr() == old(self).sq_addr(),
            final(self).cq_addr() == old(self).cq_addr(),
            final(self).tail() == old(self).tail(),
            final(self).locked() == old(self).locked(),
            final(self).reported() == old(self).reported(),
    {
        if slot >= self.size {
            return;
        }
        let mut b = [0u8; 64];
        let dw0 = e.opcode as u32 | (slot as u32) << 16;
        b[0..4].copy_from_slice(&dw0.to_le_bytes());
        b[4..8].copy_from_slice(&e.nsid.to_le_bytes());
        b[24..32].copy_from_slice(&e.prp1.to_le_bytes());
        b[32..40].copy_from_slice(&e.prp2.to_le_bytes());
        b[40..44].copy_from_slice(&e.cdw10.to_le_bytes());
        b[44..48].copy_from_slice(&e.cdw11.to_le_bytes());
        b[48..52].copy_from_slice(&e.cdw12.to_le_bytes());
        bus.write(self.sq.wrapping_add((slot as u64).wrapping_mul(64)), &b);
    }

    /// Move the tail past the entry at the tail and write the submission
    /// queue's tail doorbell: from here the device may read that entry at
    /// any time, until its completion is read. At most `size - 1` entries
    /// are ever the device's (NVMe §4.1.2: one more would read as an
    /// empty queue).
    #[verifier::external_body]
    pub fn publish(&mut self, bus: &mut Bus)
        requires
            !old(self).locked().contains(old(self).tail()),
            old(self).locked().len() + 2 <= old(self).size(),
        ensures
            final(self).locked() == old(self).locked().insert(old(self).tail()),
            final(self).tail() == (old(self).tail() + 1) % old(self).size(),
            final(self).sq() == old(self).sq(),
            final(self).size() == old(self).size(),
            final(self).qid() == old(self).qid(),
            final(self).sq_addr() == old(self).sq_addr(),
            final(self).cq_addr() == old(self).cq_addr(),
            final(self).reported() == old(self).reported(),
    {
        let t = self.tail.wrapping_add(1);
        self.tail = if t >= self.size { 0 } else { t };
        // The entry must be visible before the doorbell (NVMe §4.1).
        bus.wmb();
        bus.w32(self.sq_db, self.tail as u32);
    }

    /// The next completion, if the controller has posted one: the entry at
    /// the completion queue's head whose phase tag says it is new (NVMe
    /// §4.6). Its contents are whatever the device wrote; the only ghost
    /// effect is recording the command identifier it names. The head
    /// moves past it, and its doorbell is written, so the device may reuse
    /// the entry.
    #[verifier::external_body]
    pub fn next_cqe(&mut self, bus: &mut Bus) -> (r: Option<Cqe>)
        ensures
            match r {
                Some(c) => final(self).reported() == Some(c.cid as nat),
                None => final(self).reported() == old(self).reported(),
            },
            final(self).sq() == old(self).sq(),
            final(self).size() == old(self).size(),
            final(self).qid() == old(self).qid(),
            final(self).sq_addr() == old(self).sq_addr(),
            final(self).cq_addr() == old(self).cq_addr(),
            final(self).tail() == old(self).tail(),
            final(self).locked() == old(self).locked(),
    {
        let at = self.cq.wrapping_add((self.head as u64).wrapping_mul(16));
        let st = bus.r16(at.wrapping_add(14));
        if (st & 1 != 0) != self.phase {
            return None;
        }
        // The rest of the entry only after its phase tag.
        bus.rmb();
        let b = bus.read(at, 16);
        let w = |k: usize| u32::from_le_bytes(core::array::from_fn(|j| b.get(k + j).copied().unwrap_or(0)));
        let (dw0, dw2, dw3) = (w(0), w(8), w(12));
        let h = self.head.wrapping_add(1);
        if h >= self.size {
            self.head = 0;
            self.phase = !self.phase;
        } else {
            self.head = h;
        }
        bus.w32(self.cq_db, self.head as u32);
        Some(Cqe { dw0, sqhd: dw2 as u16, cid: dw3 as u16, status: (dw3 >> 17) as u16 })
    }

    /// Ghost-only (no code): the command in slot `c` is complete, so the
    /// device has fetched its entry and no longer reads it.
    #[verifier::external_body]
    #[inline(always)]
    pub fn reclaim(&mut self, Ghost(c): Ghost<nat>)
        requires
            old(self).reported() == Some(c),
        ensures
            final(self).locked() == old(self).locked().remove(c),
            final(self).reported() is None,
            final(self).sq() == old(self).sq(),
            final(self).size() == old(self).size(),
            final(self).qid() == old(self).qid(),
            final(self).sq_addr() == old(self).sq_addr(),
            final(self).cq_addr() == old(self).cq_addr(),
            final(self).tail() == old(self).tail(),
    {
    }
}

} // verus!

/// NVMe controller registers (NVMe §3.1.4), by offset.
mod nvme_reg {
    pub const CAP: u64 = 0x00;
    pub const INTMS: u64 = 0x0c;
    pub const CC: u64 = 0x14;
    pub const CSTS: u64 = 0x1c;
    pub const AQA: u64 = 0x24;
    pub const ASQ: u64 = 0x28;
    pub const ACQ: u64 = 0x30;
    pub const DOORBELLS: u64 = 0x1000;
}

/// PCI class code of an NVMe controller: mass storage, non-volatile
/// memory, NVM Express (PCI Code and ID Assignment §1.1).
const NVME_CLASS: u32 = 0x01_08_02;

fn w64(bus: &mut Bus, a: u64, v: u64) {
    bus.w32(a, v as u32);
    bus.w32(a.wrapping_add(4), (v >> 32) as u32);
}

impl NvmeRegs {
    /// The first NVMe controller on bus 0, its memory decoding and bus
    /// mastering on (INTx off: the driver polls), with its registers in
    /// BAR0 inside its part of the memory window.
    pub fn find(bus: &mut Bus) -> Option<NvmeRegs> {
        let host = platform::pci_host()?;
        Self::find_on(bus, &host)
    }

    pub fn find_on(bus: &mut Bus, host: &PciHost) -> Option<NvmeRegs> {
        Self::find_nth_on(bus, host, 0)
    }

    /// The `nth` (from 0) NVMe controller on bus 0, by device number, as
    /// `find`: an AWS instance has one per EBS volume, its boot disk first.
    /// Only the one found is switched on.
    pub fn find_nth(bus: &mut Bus, nth: usize) -> Option<NvmeRegs> {
        let host = platform::pci_host()?;
        Self::find_nth_on(bus, &host, nth)
    }

    pub fn find_nth_on(bus: &mut Bus, host: &PciHost, nth: usize) -> Option<NvmeRegs> {
        let mut seen = 0usize;
        let dev = PciDev::find(bus, host, |bus, d| {
            if d.cfg_r32(bus, 0x08) >> 8 != NVME_CLASS {
                return false;
            }
            seen = seen.wrapping_add(1);
            nth < seen
        })?;
        dev.enable(bus, true);
        // The registers up to the admin queue's doorbells at least.
        let base = dev.region(bus, 0, 0, nvme_reg::DOORBELLS + 8)?;
        // As much of the BAR as lies in the window, for the doorbells.
        let mut len = nvme_reg::DOORBELLS + 8;
        while len < 0x10_0000 && dev.region(bus, 0, 0, len.wrapping_mul(2)).is_some() {
            len = len.wrapping_mul(2);
        }
        let cap = bus.r32(base) as u64 | (bus.r32(base.wrapping_add(4)) as u64) << 32;
        // The NVM command set, and 4 KiB pages (CAP.CSS bit 0, CAP.MPSMIN).
        if cap >> 37 & 1 == 0 || cap >> 48 & 0xf != 0 {
            return None;
        }
        Some(NvmeRegs {
            dev,
            base,
            len,
            dstrd: (cap >> 32 & 0xf) as u32,
            mqes: cap as u16,
            // CAP.TO is in 500 ms units; the waits count register reads,
            // each well over 10 ns, so 2^26 per unit is ample.
            timeout: (cap >> 24 & 0xff).wrapping_add(1) << 26,
        })
    }

    fn reg(&self, off: u64) -> u64 {
        self.base.wrapping_add(off)
    }

    /// Queue `qid`'s submission tail and completion head doorbells, if both
    /// lie inside the registers.
    fn doorbells(&self, qid: u16) -> Option<(u64, u64)> {
        let stride = 4u64 << (self.dstrd & 0xf);
        let sq = nvme_reg::DOORBELLS.checked_add((qid as u64).wrapping_mul(2).checked_mul(stride)?)?;
        let cq = sq.checked_add(stride)?;
        (cq.checked_add(4)? <= self.len).then(|| (self.reg(sq), self.reg(cq)))
    }

    /// Wait for CSTS.RDY to read `rdy`; `false` on a fatal status or when
    /// the controller's own timeout has passed.
    fn wait_ready(&mut self, bus: &mut Bus, rdy: bool) -> bool {
        let mut n = 0u64;
        loop {
            let csts = bus.r32(self.reg(nvme_reg::CSTS));
            if csts == 0xffff_ffff || csts & 2 != 0 {
                return false;
            }
            if (csts & 1 != 0) == rdy {
                return true;
            }
            n = n.wrapping_add(1);
            if n > self.timeout {
                return false;
            }
            bus.step();
        }
    }

    pub fn describe(&self) -> &'static str {
        "NVMe over PCI (polled)"
    }

    /// Test-only: the base of the registers.
    pub fn base(&self) -> u64 {
        self.base
    }
}

// ------------------------------------------------------------------- ENA ---
// An Elastic Network Adapter on bus 0: the network card of an AWS Nitro
// instance. Its registers are in BAR0 (the layout of the Linux driver's
// `ena_regs_defs.h`, `ena_admin_defs.h` and `ena_eth_io_defs.h`, which are
// the interface's only public description: "ENA" below). Like the NVMe
// controller it shares rings with the driver: the admin queue and its
// completion queue, and for each I/O queue a submission queue of
// descriptors the driver writes and a completion queue the device writes.
// The ghost state is again what the device may read: the submission
// entries handed over whose completion the driver has not yet read are
// *locked*. Completions, and everything else the device writes, have no
// spec. The driver uses host memory for its descriptors (placement policy
// "host"), not the device's low-latency queue, and polls.

verus! {

/// Which ring an `EnaQ` is: the admin queue, or the submission queue of a
/// transmit or a receive queue.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EnaKind {
    Admin,
    Tx,
    Rx,
}

/// One submission queue entry, as the driver builds it: an admin command
/// (ENA `ena_admin_aq_entry`), or for a transmit or receive queue one
/// buffer that is a whole packet and asks for a completion (ENA
/// `ena_eth_io_tx_desc`, `ena_eth_io_rx_desc`). The command identifier or
/// request id is not here: the queue sets it to the entry's slot, and the
/// phase bit to the queue's pass.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EnaSqe {
    /// Get Feature (ENA_ADMIN_GET_FEATURE) `id`, its current value.
    GetFeature { id: u8 },
    /// Set Feature: the MTU (ENA_ADMIN_MTU), without the Ethernet header.
    SetMtu { mtu: u32 },
    /// Set Feature: host attributes (ENA_ADMIN_HOST_ATTR_CONFIG), the
    /// host information page at `addr` and no debug area. A card's
    /// firmware may refuse Create CQ (ENA_ADMIN_UNKNOWN_ERROR) until it
    /// has one: AWS Graviton's did.
    SetHostInfo { addr: u64 },
    /// Create a completion queue of `depth` entries of `words` 32-bit words
    /// at `addr`, physically contiguous, with no MSI-X vector.
    CreateCq { addr: u64, depth: u16, words: u8 },
    /// Create a transmit (`tx`) or receive submission queue of `depth`
    /// descriptors at `addr`, in host memory, physically contiguous, on
    /// completion queue `cq`, a completion for each descriptor.
    CreateSq { addr: u64, depth: u16, cq: u16, tx: bool },
    /// One buffer of `len` bytes at `addr` (a receive buffer's length 0
    /// would mean 64 KiB: never used).
    Buf { addr: u64, len: u16 },
}

/// Addresses the descriptors can hold: 48 bits (ENA `buff_addr_hi`).
pub const ENA_ADDR_LIMIT: u64 = 0x1_0000_0000_0000;

/// The entries a queue of kind `k` may hold.
pub open spec fn ena_sqe_ok(k: EnaKind, e: EnaSqe) -> bool {
    match e {
        EnaSqe::Buf { addr, len } => k != EnaKind::Admin && len > 0 && addr + len <= ENA_ADDR_LIMIT,
        EnaSqe::CreateCq { addr, .. } => k == EnaKind::Admin && addr < ENA_ADDR_LIMIT,
        EnaSqe::CreateSq { addr, .. } => k == EnaKind::Admin && addr < ENA_ADDR_LIMIT,
        EnaSqe::SetHostInfo { addr } => k == EnaKind::Admin && addr < ENA_ADDR_LIMIT,
        _ => k == EnaKind::Admin,
    }
}

/// One completion, whatever the device wrote: the command identifier or
/// request id it names, its status, and for a receive completion the
/// packet's length and whether this buffer is its first and its last; for
/// an admin completion the response's dwords 2 to 10.
#[derive(Clone, Copy)]
pub struct EnaCqe {
    pub id: u16,
    pub status: u8,
    pub len: u16,
    pub first: bool,
    pub last: bool,
    pub w: [u32; 9],
}

/// The device's state as far as initialization goes: reset (and ready),
/// or with its admin queues set. Anything else is `Unknown`.
pub ghost enum EnaPhase {
    Unknown,
    Reset,
    Up,
}

/// Entries in each queue: the admin queue (as the Linux driver), and each
/// I/O queue (a power of two; 256 descriptors of 16 bytes are one page).
pub const ENA_ADMIN_Q: u16 = 32;
pub const ENA_QMAX: u16 = 256;

/// An ENA's registers (ENA `ena_regs_defs.h`), and the memory the device
/// writes on its own: the readless register read responses and the
/// asynchronous event notification queue.
#[verifier::external_body]
pub struct EnaRegs {
    dev: PciDev,
    base: u64,
    len: u64,
    /// Where the device writes register values (0: read registers
    /// directly), and the last read's sequence number.
    resp: u64,
    seq: u16,
    aenq: u64,
    aenq_head: u16,
    aenq_phase: bool,
    timeout: u64,
    /// The host information page (`ena_admin_host_info`), filled in.
    host: u64,
}

impl EnaRegs {
    pub uninterp spec fn phase(&self) -> EnaPhase;

    /// Reset the device (ENA `ena_com_dev_reset`): it must be ready, then
    /// DEV_CTL.DEV_RESET until DEV_STS shows the reset in progress, then
    /// clear it until the reset is over, bounded by CAPS.RESET_TIMEOUT.
    /// Its queues are gone.
    #[verifier::external_body]
    pub fn reset(&mut self, bus: &mut Bus) -> (ok: bool)
        ensures
            ok ==> final(self).phase() is Reset,
            !ok ==> final(self).phase() is Unknown,
    {
        self.do_reset(bus)
    }

    /// Give the device the admin queue `q` and its completion queue, and
    /// the event queue (ENA `ena_com_admin_init`): bases, depths and entry
    /// sizes, then the event queue's head. Only after a reset, and with
    /// the device ready.
    #[verifier::external_body]
    pub fn set_admin(&mut self, bus: &mut Bus, q: &EnaQ) -> (ok: bool)
        requires
            old(self).phase() is Reset,
            q.kind() == EnaKind::Admin,
        ensures
            ok ==> final(self).phase() is Up,
            !ok ==> final(self).phase() is Unknown,
    {
        self.do_set_admin(bus, q)
    }

    /// Read and drop the events the device has posted (link changes, keep
    /// alives, warnings), and give it their entries back. How many.
    #[verifier::external_body]
    pub fn events(&mut self, bus: &mut Bus) -> (n: u32)
        ensures
            final(self).phase() == old(self).phase(),
    {
        self.aenq_drain(bus)
    }

    /// Which PCI device the card is.
    #[verifier::external_body]
    pub fn pci_slot(&self) -> (r: u8) {
        self.dev.slot
    }

    /// The host information page's address, for `EnaSqe::SetHostInfo`.
    #[verifier::external_body]
    pub fn get_host_info(&self) -> (r: u64) {
        self.host
    }
}

/// The memory of one submission queue and its completion queue, and the
/// submission queue's doorbell. The submission queue is written only by
/// the driver and read by the device; the completion queue is written only
/// by the device. The command identifier (admin) or request id (I/O) of
/// each entry is its slot, so a completion names the slot it frees.
#[verifier::external_body]
pub struct EnaQ {
    kind: EnaKind,
    sq: u64,
    cq: u64,
    size: u16,
    /// The slot of the next entry, the submissions so far (the doorbell
    /// takes this free-running count), and the submission queue's phase.
    tail: u16,
    count: u16,
    sq_phase: bool,
    head: u16,
    phase: bool,
    db: u64,
}

impl EnaQ {
    pub uninterp spec fn kind(&self) -> EnaKind;

    pub uninterp spec fn size(&self) -> nat;

    pub uninterp spec fn sq_addr(&self) -> u64;

    pub uninterp spec fn cq_addr(&self) -> u64;

    /// Device-visible submission queue entries, by slot.
    pub uninterp spec fn sq(&self) -> Seq<EnaSqe>;

    /// The slot the next published entry goes in.
    pub uninterp spec fn tail(&self) -> nat;

    /// Slots the device may read right now: published, and their command
    /// not yet seen completed.
    pub uninterp spec fn locked(&self) -> Set<nat>;

    /// The id of the completion the driver read last, until reclaimed.
    pub uninterp spec fn reported(&self) -> Option<nat>;

    /// Whether the queue has its doorbell: the admin queue from the start,
    /// an I/O queue once the device has created it.
    pub uninterp spec fn live(&self) -> bool;

    /// Allocate and zero a queue of kind `k` and `size` entries (a power of
    /// two, at most `ENA_QMAX`), one page for each ring. The completion
    /// queue's phase bits start at 0, so the first pass of new entries
    /// carries 1.
    #[verifier::external_body]
    pub fn new(bus: &mut Bus, alloc: &mut DmaAlloc, regs: &EnaRegs, k: EnaKind, size: u16) -> (r: Option<EnaQ>)
        requires
            2 <= size <= ENA_QMAX,
        ensures
            r matches Some(q) ==> {
                &&& q.kind() == k
                &&& q.size() == size as nat
                &&& q.sq().len() == size as nat
                &&& q.tail() == 0
                &&& q.locked() == Set::<nat>::empty()
                &&& q.reported() is None
                &&& q.live() == (k == EnaKind::Admin)
            },
    {
        if !size.is_power_of_two() || size > ENA_QMAX || (k == EnaKind::Admin && (size as u64).wrapping_mul(64) > 4096) {
            return None;
        }
        let sq = alloc.alloc(4096, 4096)?;
        let cq = alloc.alloc(4096, 4096)?;
        bus.write(sq.addr, &vec![0u8; 4096]);
        bus.write(cq.addr, &vec![0u8; 4096]);
        let db = if k == EnaKind::Admin { regs.base.wrapping_add(ena_reg::AQ_DB) } else { 0 };
        Some(EnaQ { kind: k, sq: sq.addr, cq: cq.addr, size, tail: 0, count: 0, sq_phase: true, head: 0, phase: true, db })
    }

    #[verifier::external_body]
    pub fn get_size(&self) -> (r: u16)
        ensures
            r as nat == self.size(),
    {
        self.size
    }

    #[verifier::external_body]
    pub fn get_tail(&self) -> (r: u16)
        ensures
            r as nat == self.tail(),
    {
        self.tail
    }

    #[verifier::external_body]
    pub fn get_sq_addr(&self) -> (r: u64)
        ensures
            r == self.sq_addr(),
    {
        self.sq
    }

    #[verifier::external_body]
    pub fn get_cq_addr(&self) -> (r: u64)
        ensures
            r == self.cq_addr(),
    {
        self.cq
    }

    /// The device has created this I/O queue and says its doorbell is at
    /// `off` in BAR0: the queue is live if that is inside the registers.
    #[verifier::external_body]
    pub fn set_doorbell(&mut self, regs: &EnaRegs, off: u32) -> (ok: bool)
        ensures
            ok ==> final(self).live(),
            final(self).kind() == old(self).kind(),
            final(self).size() == old(self).size(),
            final(self).sq() == old(self).sq(),
            final(self).sq_addr() == old(self).sq_addr(),
            final(self).cq_addr() == old(self).cq_addr(),
            final(self).tail() == old(self).tail(),
            final(self).locked() == old(self).locked(),
            final(self).reported() == old(self).reported(),
    {
        let off = off as u64;
        if self.kind == EnaKind::Admin || off % 4 != 0 || off.wrapping_add(4) > regs.len || off < ena_reg::FIRST_DB {
            return false;
        }
        self.db = regs.base.wrapping_add(off);
        true
    }

    /// Write the entry in `slot`, with id `slot` and the queue's phase.
    /// Only while the device cannot read it.
    #[verifier::external_body]
    pub fn write_sqe(&mut self, bus: &mut Bus, slot: u16, e: EnaSqe)
        requires
            (slot as nat) < old(self).size(),
            !old(self).locked().contains(slot as nat),
            ena_sqe_ok(old(self).kind(), e),
        ensures
            final(self).sq() == old(self).sq().update(slot as int, e),
            final(self).kind() == old(self).kind(),
            final(self).size() == old(self).size(),
            final(self).sq_addr() == old(self).sq_addr(),
            final(self).cq_addr() == old(self).cq_addr(),
            final(self).tail() == old(self).tail(),
            final(self).locked() == old(self).locked(),
            final(self).reported() == old(self).reported(),
            final(self).live() == old(self).live(),
    {
        if slot >= self.size {
            return;
        }
        // The phase this slot's entry carries: the pass the tail is on if
        // it is at or past the tail, else the next pass.
        let phase = (self.sq_phase == (slot >= self.tail)) as u8;
        let mut b = [0u8; 64];
        let n = match self.kind {
            EnaKind::Admin => {
                b[0..2].copy_from_slice(&(slot & 0xfff).to_le_bytes());
                b[3] = phase;
                match e {
                    EnaSqe::GetFeature { id } => {
                        b[2] = ena_admin::GET_FEATURE;
                        b[17] = id;
                    }
                    EnaSqe::SetMtu { mtu } => {
                        b[2] = ena_admin::SET_FEATURE;
                        b[17] = ena_admin::FEATURE_MTU;
                        b[20..24].copy_from_slice(&mtu.to_le_bytes());
                    }
                    EnaSqe::SetHostInfo { addr } => {
                        b[2] = ena_admin::SET_FEATURE;
                        b[17] = ena_admin::FEATURE_HOST_ATTR;
                        // os_info_ba; debug_ba and its size stay 0.
                        b[20..24].copy_from_slice(&(addr as u32).to_le_bytes());
                        b[24..26].copy_from_slice(&((addr >> 32) as u16).to_le_bytes());
                    }
                    EnaSqe::CreateCq { addr, depth, words } => {
                        b[2] = ena_admin::CREATE_CQ;
                        b[4] = 1 << 5; // interrupt mode, with no vector: polled
                        b[5] = words & 0x1f;
                        b[6..8].copy_from_slice(&depth.to_le_bytes());
                        b[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
                        b[12..16].copy_from_slice(&(addr as u32).to_le_bytes());
                        b[16..18].copy_from_slice(&((addr >> 32) as u16).to_le_bytes());
                    }
                    EnaSqe::CreateSq { addr, depth, cq, tx } => {
                        b[2] = ena_admin::CREATE_SQ;
                        b[4] = if tx { 1 << 5 } else { 2 << 5 };
                        b[6] = 1; // host placement, a completion for each descriptor
                        b[7] = 1; // physically contiguous
                        b[8..10].copy_from_slice(&cq.to_le_bytes());
                        b[10..12].copy_from_slice(&depth.to_le_bytes());
                        b[12..16].copy_from_slice(&(addr as u32).to_le_bytes());
                        b[16..18].copy_from_slice(&((addr >> 32) as u16).to_le_bytes());
                    }
                    EnaSqe::Buf { .. } => return,
                }
                64
            }
            EnaKind::Tx => {
                let (addr, len) = match e {
                    EnaSqe::Buf { addr, len } => (addr, len),
                    _ => return,
                };
                let id = slot as u32;
                let ctrl = len as u32 | (id >> 10 & 0x3f) << 16 | (phase as u32) << 24 | 1 << 26 | 1 << 27 | 1 << 28;
                b[0..4].copy_from_slice(&ctrl.to_le_bytes());
                b[4..8].copy_from_slice(&((id & 0x3ff) << 22).to_le_bytes());
                b[8..12].copy_from_slice(&(addr as u32).to_le_bytes());
                b[12..14].copy_from_slice(&((addr >> 32) as u16).to_le_bytes());
                16
            }
            EnaKind::Rx => {
                let (addr, len) = match e {
                    EnaSqe::Buf { addr, len } => (addr, len),
                    _ => return,
                };
                b[0..2].copy_from_slice(&len.to_le_bytes());
                b[3] = phase | 1 << 2 | 1 << 3 | 1 << 4 | 1 << 5;
                b[4..6].copy_from_slice(&slot.to_le_bytes());
                b[8..12].copy_from_slice(&(addr as u32).to_le_bytes());
                b[12..14].copy_from_slice(&((addr >> 32) as u16).to_le_bytes());
                16
            }
        };
        bus.write(self.sq.wrapping_add((slot as u64).wrapping_mul(n)), b.get(..n as usize).unwrap_or(&[]));
    }

    /// Move the tail past the entry at the tail and ring the doorbell with
    /// the count of entries submitted: from here the device may read that
    /// entry at any time, until its completion is read. At most `size - 1`
    /// entries are ever the device's.
    #[verifier::external_body]
    pub fn publish(&mut self, bus: &mut Bus)
        requires
            old(self).live(),
            !old(self).locked().contains(old(self).tail()),
            old(self).locked().len() + 2 <= old(self).size(),
        ensures
            final(self).locked() == old(self).locked().insert(old(self).tail()),
            final(self).tail() == (old(self).tail() + 1) % old(self).size(),
            final(self).sq() == old(self).sq(),
            final(self).kind() == old(self).kind(),
            final(self).size() == old(self).size(),
            final(self).sq_addr() == old(self).sq_addr(),
            final(self).cq_addr() == old(self).cq_addr(),
            final(self).reported() == old(self).reported(),
            final(self).live() == old(self).live(),
    {
        let t = self.tail.wrapping_add(1);
        if t >= self.size {
            self.tail = 0;
            self.sq_phase = !self.sq_phase;
        } else {
            self.tail = t;
        }
        self.count = self.count.wrapping_add(1);
        // The entry must be visible before the doorbell.
        bus.wmb();
        bus.w32(self.db, self.count as u32);
    }

    /// The next completion, if the device has posted one: the entry at the
    /// completion queue's head whose phase bit says it is new. Its contents
    /// are whatever the device wrote; the only ghost effect is recording the
    /// id it names. The head moves past it (the device needs no doorbell
    /// for it: it never has more completions to post than entries locked).
    #[verifier::external_body]
    pub fn next_cqe(&mut self, bus: &mut Bus) -> (r: Option<EnaCqe>)
        ensures
            match r {
                Some(c) => final(self).reported() == Some(c.id as nat),
                None => final(self).reported() == old(self).reported(),
            },
            final(self).sq() == old(self).sq(),
            final(self).kind() == old(self).kind(),
            final(self).size() == old(self).size(),
            final(self).sq_addr() == old(self).sq_addr(),
            final(self).cq_addr() == old(self).cq_addr(),
            final(self).tail() == old(self).tail(),
            final(self).locked() == old(self).locked(),
            final(self).live() == old(self).live(),
    {
        let n: u64 = match self.kind {
            EnaKind::Admin => 64,
            EnaKind::Tx => 8,
            EnaKind::Rx => 16,
        };
        let at = self.cq.wrapping_add((self.head as u64).wrapping_mul(n));
        // The phase bit is bit 0 of byte 3 in all three layouts.
        if (bus.r8(at.wrapping_add(3)) & 1 != 0) != self.phase {
            return None;
        }
        // The rest of the entry only after its phase bit.
        bus.rmb();
        let b = bus.read(at, n as usize);
        let byte = |k: usize| b.get(k).copied().unwrap_or(0);
        let h16 = |k: usize| u16::from_le_bytes([byte(k), byte(k + 1)]);
        let w32 = |k: usize| u32::from_le_bytes([byte(k), byte(k + 1), byte(k + 2), byte(k + 3)]);
        let c = match self.kind {
            EnaKind::Admin => EnaCqe { id: h16(0) & 0xfff, status: byte(2), len: 0, first: false, last: false, w: core::array::from_fn(|i| w32(8 + 4 * i)) },
            EnaKind::Tx => EnaCqe { id: h16(0), status: byte(2), len: 0, first: false, last: false, w: [0; 9] },
            EnaKind::Rx => {
                let st = w32(0);
                EnaCqe { id: h16(6), status: 0, len: h16(4), first: st >> 26 & 1 != 0, last: st >> 27 & 1 != 0, w: [0; 9] }
            }
        };
        let h = self.head.wrapping_add(1);
        if h >= self.size {
            self.head = 0;
            self.phase = !self.phase;
        } else {
            self.head = h;
        }
        Some(c)
    }

    /// Ghost-only (no code): the entry in slot `c` is complete, so the
    /// device has fetched it and no longer reads it.
    #[verifier::external_body]
    #[inline(always)]
    pub fn reclaim(&mut self, Ghost(c): Ghost<nat>)
        requires
            old(self).reported() == Some(c),
        ensures
            final(self).locked() == old(self).locked().remove(c),
            final(self).reported() is None,
            final(self).sq() == old(self).sq(),
            final(self).kind() == old(self).kind(),
            final(self).size() == old(self).size(),
            final(self).sq_addr() == old(self).sq_addr(),
            final(self).cq_addr() == old(self).cq_addr(),
            final(self).tail() == old(self).tail(),
            final(self).live() == old(self).live(),
    {
    }
}

} // verus!

/// ENA registers (ENA `ena_regs_defs.h`), by offset in BAR0.
mod ena_reg {
    pub const CAPS: u64 = 0x08;
    pub const AQ_BASE_LO: u64 = 0x10;
    pub const AQ_BASE_HI: u64 = 0x14;
    pub const AQ_CAPS: u64 = 0x18;
    pub const ACQ_BASE_LO: u64 = 0x20;
    pub const ACQ_BASE_HI: u64 = 0x24;
    pub const ACQ_CAPS: u64 = 0x28;
    pub const AQ_DB: u64 = 0x2c;
    pub const AENQ_CAPS: u64 = 0x34;
    pub const AENQ_BASE_LO: u64 = 0x38;
    pub const AENQ_BASE_HI: u64 = 0x3c;
    pub const AENQ_HEAD_DB: u64 = 0x40;
    pub const DEV_CTL: u64 = 0x54;
    pub const DEV_STS: u64 = 0x58;
    pub const MMIO_REG_READ: u64 = 0x5c;
    pub const MMIO_RESP_LO: u64 = 0x60;
    pub const MMIO_RESP_HI: u64 = 0x64;
    /// The registers end here; I/O doorbells the device names must lie
    /// past them.
    pub const FIRST_DB: u64 = 0x100;
    pub const STS_READY: u32 = 1;
    pub const STS_RESETTING: u32 = 1 << 3;
    pub const STS_FATAL: u32 = 1 << 5;
}

/// ENA admin opcodes and feature ids (ENA `ena_admin_defs.h`).
mod ena_admin {
    pub const CREATE_SQ: u8 = 1;
    pub const CREATE_CQ: u8 = 3;
    pub const GET_FEATURE: u8 = 8;
    pub const SET_FEATURE: u8 = 9;
    pub const FEATURE_MTU: u8 = 14;
    pub const FEATURE_HOST_ATTR: u8 = 28;
}

/// The host information page (ENA `ena_admin_host_info`, 4 KiB) the card
/// is given before its queues: AWS Graviton's firmware refuses Create CQ
/// (ENA_ADMIN_UNKNOWN_ERROR, 6) without one, as iPXE found on x86 too.
///
/// * The operating system type is Linux's (1). There is no type for this
///   core, and iPXE found firmware that refused Create CQ for a type it
///   did not expect; the strings say what it is.
/// * The driver version is 2: the firmware reads behaviour into this
///   field, and 2 is what iPXE settled on for it.
/// * The ENA specification version is 2.0.
/// * The bus, device and function, one CPU, and no optional features.
pub fn ena_host_info(bus: u8, slot: u8) -> Vec<u8> {
    let mut p = vec![0u8; 4096];
    let put = |p: &mut Vec<u8>, at: usize, v: &[u8]| p[at..at + v.len()].copy_from_slice(v);
    put(&mut p, 0, &1u32.to_le_bytes()); // os_type: Linux
    put(&mut p, 4, b"lab verified isolation core"); // os_dist_str[128]
    put(&mut p, 136, b"core"); // kernel_ver_str[32]
    put(&mut p, 172, &2u32.to_le_bytes()); // driver_version
    put(&mut p, 184, &0x0200u16.to_le_bytes()); // ena_spec_version 2.0
    put(&mut p, 186, &((bus as u16) << 8 | (slot as u16) << 3).to_le_bytes()); // bdf
    put(&mut p, 188, &1u16.to_le_bytes()); // num_cpus
    p
}

/// Amazon's PCI vendor id, and the ENA's device ids (physical and virtual
/// function, each with and without a low-latency queue BAR).
const ENA_VENDOR: u16 = 0x1d0f;
const ENA_DEVICES: [u16; 4] = [0x0ec2, 0x1ec2, 0xec20, 0xec21];
/// Asynchronous event queue entries (as the Linux driver), 64 bytes each.
const ENA_AENQ: u16 = 16;
/// Register reads before a readless read counts as lost.
const ENA_READ_POLLS: u32 = 1 << 20;

impl EnaRegs {
    /// The first ENA on bus 0, its memory decoding and bus mastering on
    /// (INTx off: the driver polls), its registers in BAR0 inside its part
    /// of the window, and the memory the device writes register values and
    /// events to.
    pub fn find(bus: &mut Bus, alloc: &mut DmaAlloc) -> Option<EnaRegs> {
        let host = platform::pci_host()?;
        Self::find_on(bus, &host, alloc)
    }

    pub fn find_on(bus: &mut Bus, host: &PciHost, alloc: &mut DmaAlloc) -> Option<EnaRegs> {
        let dev = PciDev::find(bus, host, |_, d| d.vendor == ENA_VENDOR && ENA_DEVICES.contains(&d.device))?;
        // Revision bit 0: registers read directly; else through memory
        // (ENA `ENA_MMIO_DISABLE_REG_READ`).
        let readless = dev.cfg_r8(bus, 0x08) & 1 == 0;
        dev.enable(bus, true);
        let base = dev.region(bus, 0, 0, ena_reg::FIRST_DB)?;
        let mut len = ena_reg::FIRST_DB;
        while len < 0x10_0000 && dev.region(bus, 0, 0, len.wrapping_mul(2)).is_some() {
            len = len.wrapping_mul(2);
        }
        let resp = if readless {
            let r = alloc.alloc(8, 8)?;
            bus.write(r.addr, &[0; 8]);
            r.addr
        } else {
            0
        };
        let aenq = alloc.alloc(ENA_AENQ as u32 * 64, 4096)?;
        bus.write(aenq.addr, &vec![0u8; ENA_AENQ as usize * 64]);
        let host = alloc.alloc(4096, 4096)?;
        bus.write(host.addr, &ena_host_info(dev.bus, dev.slot));
        Some(EnaRegs { dev, base, len, resp, seq: 0, aenq: aenq.addr, aenq_head: ENA_AENQ, aenq_phase: true, timeout: 1 << 24, host: host.addr })
    }

    fn reg(&self, off: u64) -> u64 {
        self.base.wrapping_add(off)
    }

    /// Tell the device where register values go (again after a reset).
    fn set_resp(&mut self, bus: &mut Bus) {
        if self.resp != 0 {
            bus.w32(self.reg(ena_reg::MMIO_RESP_LO), self.resp as u32);
            bus.w32(self.reg(ena_reg::MMIO_RESP_HI), (self.resp >> 32) as u32);
        }
    }

    /// A register's value (ENA `ena_com_reg_bar_read32`): read directly, or
    /// asked for by writing its offset and a sequence number and waiting
    /// for the device to write both back with the value. `None` if the
    /// answer never comes or names another register.
    fn r32(&mut self, bus: &mut Bus, off: u64) -> Option<u32> {
        if self.resp == 0 {
            return Some(bus.r32(self.reg(off)));
        }
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        bus.write(self.resp, &seq.wrapping_add(0xdead).to_le_bytes());
        bus.wmb();
        bus.w32(self.reg(ena_reg::MMIO_REG_READ), (off as u32) << 16 | seq as u32);
        for _ in 0..ENA_READ_POLLS {
            if bus.r16(self.resp) == seq {
                bus.rmb();
                let b = bus.read(self.resp, 8);
                let at = |k: usize| b.get(k).copied().unwrap_or(0);
                if u16::from_le_bytes([at(2), at(3)]) as u64 != off {
                    return None;
                }
                return Some(u32::from_le_bytes([at(4), at(5), at(6), at(7)]));
            }
            bus.step();
        }
        None
    }

    /// Wait (bounded) until DEV_STS shows a reset in progress (`on`) or
    /// not.
    fn wait_reset(&mut self, bus: &mut Bus, on: bool, limit: u64) -> bool {
        let mut n = 0u64;
        loop {
            let Some(s) = self.r32(bus, ena_reg::DEV_STS) else { return false };
            if (s & ena_reg::STS_RESETTING != 0) == on {
                return true;
            }
            n = n.wrapping_add(1);
            if n > limit {
                return false;
            }
            bus.step();
        }
    }

    fn do_reset(&mut self, bus: &mut Bus) -> bool {
        self.set_resp(bus);
        let (Some(sts), Some(caps)) = (self.r32(bus, ena_reg::DEV_STS), self.r32(bus, ena_reg::CAPS)) else { return false };
        // CAPS.RESET_TIMEOUT is in 100 ms units; the waits count register
        // reads, each well over 10 ns, so 2^24 per unit is ample.
        let units = (caps >> 1 & 0x1f) as u64;
        if sts & ena_reg::STS_READY == 0 || sts & ena_reg::STS_FATAL != 0 || units == 0 {
            return false;
        }
        let limit = units.wrapping_mul(self.timeout);
        bus.w32(self.reg(ena_reg::DEV_CTL), 1);
        self.set_resp(bus);
        if !self.wait_reset(bus, true, limit) {
            return false;
        }
        bus.w32(self.reg(ena_reg::DEV_CTL), 0);
        self.wait_reset(bus, false, limit)
    }

    fn do_set_admin(&mut self, bus: &mut Bus, q: &EnaQ) -> bool {
        match self.r32(bus, ena_reg::DEV_STS) {
            Some(s) if s & ena_reg::STS_READY != 0 && s & ena_reg::STS_FATAL == 0 => {}
            _ => return false,
        }
        let depth = q.size as u32;
        bus.w32(self.reg(ena_reg::AQ_BASE_LO), q.sq as u32);
        bus.w32(self.reg(ena_reg::AQ_BASE_HI), (q.sq >> 32) as u32);
        bus.w32(self.reg(ena_reg::ACQ_BASE_LO), q.cq as u32);
        bus.w32(self.reg(ena_reg::ACQ_BASE_HI), (q.cq >> 32) as u32);
        bus.w32(self.reg(ena_reg::AQ_CAPS), depth | 64 << 16);
        bus.w32(self.reg(ena_reg::ACQ_CAPS), depth | 64 << 16);
        bus.w32(self.reg(ena_reg::AENQ_BASE_LO), self.aenq as u32);
        bus.w32(self.reg(ena_reg::AENQ_BASE_HI), (self.aenq >> 32) as u32);
        bus.w32(self.reg(ena_reg::AENQ_CAPS), ENA_AENQ as u32 | 64 << 16);
        // Every event entry is the device's to fill.
        self.aenq_head = ENA_AENQ;
        self.aenq_phase = true;
        bus.w32(self.reg(ena_reg::AENQ_HEAD_DB), self.aenq_head as u32);
        true
    }

    fn aenq_drain(&mut self, bus: &mut Bus) -> u32 {
        let mut n = 0u32;
        while n < ENA_AENQ as u32 {
            let at = self.aenq.wrapping_add(((self.aenq_head % ENA_AENQ) as u64).wrapping_mul(64));
            if (bus.r8(at.wrapping_add(4)) & 1 != 0) != self.aenq_phase {
                break;
            }
            self.aenq_head = self.aenq_head.wrapping_add(1);
            if self.aenq_head % ENA_AENQ == 0 {
                self.aenq_phase = !self.aenq_phase;
            }
            n = n.wrapping_add(1);
        }
        if n != 0 {
            bus.w32(self.reg(ena_reg::AENQ_HEAD_DB), self.aenq_head as u32);
        }
        n
    }

    pub fn describe(&self) -> &'static str {
        if self.resp != 0 { "ENA over PCI (polled, readless register reads)" } else { "ENA over PCI (polled)" }
    }

    /// For the console when bringing the card up failed: its version,
    /// controller version, capabilities and device status registers, and
    /// its PCI ids and revision (`None`: a readless read went unanswered).
    pub fn report(&mut self, bus: &mut Bus) -> alloc::string::String {
        self.set_resp(bus);
        let mut r = |off: u64| match self.r32(bus, off) {
            Some(v) => alloc::format!("{v:#010x}"),
            None => alloc::string::String::from("no answer"),
        };
        let (ver, ctl, caps, sts) = (r(0x00), r(0x04), r(ena_reg::CAPS), r(ena_reg::DEV_STS));
        let rev = self.dev.cfg_r8(bus, 0x08);
        alloc::format!(
            "ENA {:04x}:{:04x} rev {rev:#04x} (registers at {:#x}, {} KiB{}): version {ver}, controller {ctl}, caps {caps}, status {sts}",
            self.dev.vendor, self.dev.device, self.base, self.len >> 10, if self.resp != 0 { ", readless" } else { "" }
        )
    }

    /// Test-only: the base of the registers.
    pub fn base(&self) -> u64 {
        self.base
    }
}

// ------------------------------------------------------------------ GIC ---

/// The machine's interrupt controller, from its device tree: a GICv2
/// (`arm,cortex-a15-gic`, `arm,gic-400`: distributor and CPU interface) or
/// a GICv3 (`arm,gic-v3`: distributor and the first redistributor region,
/// and its ITS, `arm,gic-v3-its`, if it has one). Every address below
/// `PCI_LIMIT`, or the controller is not used (`None`). Reads nothing
/// outside `fdt`, for any bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GicInfo {
    pub v3: bool,
    pub dist: u64,
    /// GICv2: the CPU interface. GICv3: the redistributors, and their size.
    pub cpu: u64,
    pub cpu_len: u64,
    pub its: Option<u64>,
}

impl GicInfo {
    /// The controller from what firmware left at the start of RAM: a
    /// flattened device tree or ACPI tables (`from_acpi`).
    pub fn from_firmware(b: &[u8]) -> Option<GicInfo> {
        match Acpi::from_blob(b) {
            Some(a) => GicInfo::from_acpi(&a),
            None => GicInfo::from_fdt(b),
        }
    }

    pub fn from_fdt(fdt: &[u8]) -> Option<GicInfo> {
        let mut gic: Option<GicInfo> = None;
        let mut its = None;
        fdt_each(fdt, |compat, reg| {
            let v3 = compatible(compat, b"arm,gic-v3");
            let v2 = compatible(compat, b"arm,cortex-a15-gic") || compatible(compat, b"arm,gic-400");
            if (v2 || v3) && gic.is_none() {
                if let (Some(d), Some(dl), Some(c), Some(cl)) = (be64(reg, 0), be64(reg, 8), be64(reg, 16), be64(reg, 24)) {
                    let below = |a: u64, l: u64| a.checked_add(l).is_some_and(|e| e <= PCI_LIMIT);
                    if dl >= 0x1_0000 && below(d, dl) && cl >= 0x2000 && below(c, cl) {
                        gic = Some(GicInfo { v3, dist: d, cpu: c, cpu_len: cl, its: None });
                    }
                }
            }
            if compatible(compat, b"arm,gic-v3-its") && its.is_none() {
                its = be64(reg, 0).filter(|&a| a.checked_add(0x2_0000).is_some_and(|e| e <= PCI_LIMIT));
            }
        })?;
        let mut g = gic?;
        if g.v3 {
            g.its = its;
        }
        Some(g)
    }
}

/// Call `f(compatible, reg)` for each node of a flattened device tree, in
/// order. `None` if the tree is malformed before its end.
fn fdt_each(fdt: &[u8], mut f: impl FnMut(&[u8], &[u8])) -> Option<()> {
    if be32(fdt, 0)? != 0xd00d_feed {
        return None;
    }
    let total = be32(fdt, 4)? as usize;
    let fdt = fdt.get(..total)?;
    let (st, strs) = (be32(fdt, 8)? as usize, be32(fdt, 12)? as usize);
    let name_at = |o: usize| -> &[u8] {
        let t = fdt.get(o..).unwrap_or(&[]);
        t.get(..t.iter().position(|&c| c == 0).unwrap_or(t.len())).unwrap_or(&[])
    };
    let mut cur: Option<(&[u8], &[u8])> = None;
    let mut o = st;
    loop {
        let tok = be32(fdt, o)?;
        if tok == 1 || tok == 2 || tok == 9 {
            if let Some((c, reg)) = cur.take() {
                f(c, reg);
            }
        }
        match tok {
            1 => {
                cur = Some((&[], &[]));
                let n = name_at(o.checked_add(4)?).len();
                o = o.checked_add(4)?.checked_add(n.checked_add(4)? / 4 * 4)?;
            }
            2 | 4 => o = o.checked_add(4)?,
            3 => {
                let (len, nameoff) = (be32(fdt, o.checked_add(4)?)? as usize, be32(fdt, o.checked_add(8)?)? as usize);
                let at = o.checked_add(12)?;
                let val = fdt.get(at..at.checked_add(len)?)?;
                if let Some((c, reg)) = cur.as_mut() {
                    match name_at(strs.checked_add(nameoff)?) {
                        b"compatible" => *c = val,
                        b"reg" => *reg = val,
                        _ => {}
                    }
                }
                o = at.checked_add(len.checked_add(3)? / 4 * 4)?;
            }
            9 => return Some(()),
            _ => return None,
        }
    }
}

/// The machine's interrupt controller (see `GicInfo`), from the device
/// tree QEMU puts at the start of RAM.
#[cfg(target_os = "none")]
pub fn gic_info() -> Option<GicInfo> {
    // SAFETY: as for `platform::pci_host`.
    let fdt: &[u8] = unsafe { core::slice::from_raw_parts(0x4000_0000 as *const u8, 0x10_0000) };
    GicInfo::from_firmware(fdt)
}


/// What firmware left at the start of RAM: a device tree, or the blob of
/// ACPI tables (and the UEFI memory map) the EFI loader leaves there.
#[cfg(target_os = "none")]
pub fn boot_blob() -> &'static [u8] {
    // SAFETY: as for `platform::pci_host`.
    unsafe { core::slice::from_raw_parts(0x4000_0000 as *const u8, 0x10_0000) }
}

/// What described the machine at boot, for the console.
#[cfg(target_os = "none")]
pub fn firmware() -> &'static str {
    let b = boot_blob();
    if Acpi::from_blob(b).is_some() {
        if cfg!(target_arch = "x86_64") {
            "ACPI tables (from the PVH loader, with its memory map)"
        } else {
            "ACPI tables (booted through UEFI)"
        }
    } else if be32(b, 0) == Some(0xd00d_feed) {
        "a device tree"
    } else {
        "nothing (no device tree or ACPI tables at 0x4000_0000)"
    }
}

/// Whether the machine is QEMU's `-M virt` (`firmware_is_qemu`), worked
/// out once: 0 not yet, 1 yes, 2 no.
#[cfg(target_os = "none")]
static ON_QEMU: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

/// Whether this is QEMU's `-M virt`, whose fixed devices (the virtio-mmio
/// slots, the PL031 clock, fw_cfg) the core may probe at their fixed
/// addresses. Anywhere else (AWS Graviton) something else may be there, or
/// nothing, and a read of nothing can stop the machine with an external
/// abort. See `firmware_is_qemu`.
#[cfg(target_os = "none")]
pub fn on_qemu() -> bool {
    use core::sync::atomic::Ordering::Relaxed;
    match ON_QEMU.load(Relaxed) {
        1 => true,
        2 => false,
        _ => {
            let q = firmware_is_qemu(boot_blob());
            ON_QEMU.store(if q { 1 } else { 2 }, Relaxed);
            q
        }
    }
}

/// QEMU's own description of a machine: its device tree, or ACPI tables
/// QEMU made (their OEM id is "BOCHS "). AWS Graviton's say "AMAZON".
pub fn firmware_is_qemu(b: &[u8]) -> bool {
    match Acpi::from_blob(b) {
        Some(a) => a.oem() == Some(*b"BOCHS "),
        None => be32(b, 0) == Some(0xd00d_feed),
    }
}

/// The machine's PCI host (see `PciHost`), as the transports find it.
pub fn pci_host() -> Option<PciHost> {
    platform::pci_host()
}

// ----------------------------------------------------------------- ACPI ---
//
// A machine booted through UEFI (AWS Graviton) describes itself in ACPI
// tables, not a device tree. The UEFI entry copies the tables the core
// reads into the core's own memory, where QEMU puts a device tree: the
// blob below. Each is read here as untrusted bytes: every offset is
// checked, nothing outside the blob is read, and a table whose checksum
// does not add up is not used. ACPI 6.5: MADT §5.2.12, MCFG (PCI Firmware
// 3.3 §4.1.2), the DSDT's PCI host bridge `_CRS` (§6.2.2, §6.4); the IORT
// (Arm DEN 0049).

/// The blob: `ACPI_MAGIC`, its length (u32, little-endian, the 16-byte
/// header included), 4 bytes reserved, then whole ACPI tables back to back.
pub const ACPI_MAGIC: [u8; 8] = *b"LABACPI1";
const ACPI_HDR: usize = 16;

fn rd16(b: &[u8], o: usize) -> Option<u16> {
    let w = b.get(o..o.checked_add(2)?)?;
    Some(u16::from_le_bytes([*w.first()?, *w.get(1)?]))
}
fn rd32(b: &[u8], o: usize) -> Option<u32> {
    Some(rd16(b, o)? as u32 | (rd16(b, o.checked_add(2)?)? as u32) << 16)
}
fn rd64(b: &[u8], o: usize) -> Option<u64> {
    Some(rd32(b, o)? as u64 | (rd32(b, o.checked_add(4)?)? as u64) << 32)
}

/// The ACPI tables in a blob.
#[derive(Clone, Copy)]
pub struct Acpi<'a> {
    tables: &'a [u8],
}

impl<'a> Acpi<'a> {
    /// The tables, if `b` starts with a blob (whose length fits in `b`).
    pub fn from_blob(b: &'a [u8]) -> Option<Acpi<'a>> {
        if b.get(..8)? != ACPI_MAGIC {
            return None;
        }
        let len = rd32(b, 8)? as usize;
        Some(Acpi { tables: b.get(ACPI_HDR..len)? })
    }

    /// The first table with this signature whose length fits in the blob
    /// and whose bytes sum to 0 (mod 256).
    pub fn table(&self, sig: &[u8; 4]) -> Option<&'a [u8]> {
        let mut o = 0usize;
        while let Some(len) = rd32(self.tables, o.checked_add(4)?) {
            let len = len as usize;
            if len < 36 {
                return None;
            }
            let t = self.tables.get(o..o.checked_add(len)?)?;
            if t.get(..4)? == sig && t.iter().fold(0u8, |a, &x| a.wrapping_add(x)) == 0 {
                return Some(t);
            }
            o = o.checked_add(len)?;
        }
        None
    }

    /// Call `f(type, entry)` for each interrupt controller structure of the
    /// MADT (`APIC`), each whole.
    fn madt_each(&self, mut f: impl FnMut(u8, &'a [u8])) -> Option<()> {
        let t = self.table(b"APIC")?;
        let mut o = 44usize;
        while o < t.len() {
            let (ty, len) = (*t.get(o)?, *t.get(o.checked_add(1)?)? as usize);
            if len < 2 {
                return None;
            }
            f(ty, t.get(o..o.checked_add(len)?)?);
            o = o.checked_add(len)?;
        }
        Some(())
    }

    /// Each enabled core's MPIDR affinity, from the MADT's GICC structures,
    /// in their order (the boot core's first, as the specification asks).
    pub fn cpus(&self, mut f: impl FnMut(u64)) {
        let _ = self.madt_each(|ty, e| {
            if ty == 0xb {
                if let (Some(flags), Some(mpidr)) = (rd32(e, 12), rd64(e, 68)) {
                    if flags & 1 != 0 {
                        f(mpidr & 0xff_00ff_ffff);
                    }
                }
            }
        });
    }

    /// Each enabled core's local APIC id on a PC, from the MADT's
    /// processor structures (type 0, an 8-bit id; type 9, an x2APIC's
    /// 32-bit id), in their order. A core that is merely "online capable"
    /// (flags bit 1 without bit 0) is not enabled.
    pub fn lapics(&self, mut f: impl FnMut(u32)) {
        let _ = self.madt_each(|ty, e| {
            let (id, flags) = match ty {
                0 => (e.get(3).map(|&b| b as u32), rd32(e, 4)),
                9 => (rd32(e, 4), rd32(e, 8)),
                _ => (None, None),
            };
            if let (Some(id), Some(flags)) = (id, flags) {
                if flags & 1 != 0 {
                    f(id);
                }
            }
        });
    }

    /// The ECAM of PCI segment 0's bus 0 (MCFG): (base, buses).
    fn ecam(&self) -> Option<(u64, u64)> {
        let t = self.table(b"MCFG")?;
        let mut o = 44usize;
        while let Some(base) = rd64(t, o) {
            let seg = rd16(t, o.checked_add(8)?)?;
            let (start, end) = (*t.get(o.checked_add(10)?)?, *t.get(o.checked_add(11)?)?);
            if seg == 0 && start == 0 && end >= start {
                return Some((base, end as u64 + 1));
            }
            o = o.checked_add(16)?;
        }
        None
    }

    /// The 32-bit memory window of the PCI host bridge: the first memory
    /// range of the first `_CRS` in the DSDT that names a bus number range
    /// and is a static buffer, either named (`Name (_CRS, ResourceTemplate
    /// () {...})`, as QEMU writes it) or returned by a method of no
    /// arguments whose body is that one `Return` (`Method (_CRS) { Return
    /// (ResourceTemplate () {...}) }`, as AWS Graviton's DSDT has it). Any
    /// other method is not read: that would take an AML interpreter.
    fn pci_window(&self) -> Option<(u64, u64)> {
        let t = self.table(b"DSDT")?;
        let mut o = 36usize;
        while o < t.len() {
            if t.get(o..o.checked_add(4)?)? == b"_CRS" {
                if let Some(w) = crs_at(t, o).and_then(|b| crs_window(t, b)) {
                    return Some(w);
                }
            }
            o = o.checked_add(1)?;
        }
        None
    }

    /// The ITS device id that requester id 0 of segment 0 maps to (IORT):
    /// the root complex node of segment 0, its mapping that holds requester
    /// ids 0 to 255, followed (through at most four nodes, an SMMU's
    /// included) until it names an ITS group.
    fn its_ids(&self) -> Option<u32> {
        let t = self.table(b"IORT")?;
        let (n, first) = (rd32(t, 36)?, rd32(t, 40)? as usize);
        let mut o = first;
        let mut rc = None;
        for _ in 0..n.min(256) {
            let (ty, len) = (*t.get(o)?, rd16(t, o.checked_add(1)?)? as usize);
            if ty == 2 && rd32(t, o.checked_add(28)?)? == 0 {
                rc = Some(o);
                break;
            }
            o = o.checked_add(len.max(1))?;
        }
        let (mut node, mut id, mut span) = (rc?, 0u32, 256u32);
        for _ in 0..4 {
            let (count, at) = (rd32(t, node.checked_add(8)?)?, rd32(t, node.checked_add(12)?)? as usize);
            let mut next = None;
            for i in 0..count.min(256) {
                let m = node.checked_add(at)?.checked_add(i as usize * 20)?;
                let (inp, num, out, to) = (rd32(t, m)?, rd32(t, m.checked_add(4)?)?, rd32(t, m.checked_add(8)?)?, rd32(t, m.checked_add(12)?)?);
                let flags = rd32(t, m.checked_add(16)?)?;
                // Single mappings (bit 0) are for the node itself, not its devices.
                if flags & 1 == 0 && id >= inp && (id - inp) as u64 + span as u64 - 1 <= num as u64 {
                    next = Some((to as usize, out.checked_add(id - inp)?));
                    break;
                }
            }
            let (to, out) = next?;
            if *t.get(to)? == 0 {
                return Some(out); // an ITS group
            }
            (node, id, span) = (to, out, span);
        }
        None
    }
}

impl<'a> Acpi<'a> {
    /// The OEM id (6 bytes) of the first table: who made the tables.
    pub fn oem(&self) -> Option<[u8; 6]> {
        self.tables.get(10..16)?.try_into().ok()
    }

    /// Call `f(signature, length, OEM table id)` for each table in the blob,
    /// for the console at boot; `f` is told whether its checksum adds up.
    pub fn each(&self, mut f: impl FnMut(&'a [u8], usize, &'a [u8], bool)) {
        let mut o = 0usize;
        while let Some(len) = rd32(self.tables, o.saturating_add(4)) {
            let len = len as usize;
            let Some(t) = o.checked_add(len).and_then(|e| self.tables.get(o..e)) else { return };
            if len < 36 {
                return;
            }
            let ok = t.iter().fold(0u8, |a, &x| a.wrapping_add(x)) == 0;
            f(t.get(..4).unwrap_or(&[]), len, t.get(16..24).unwrap_or(&[]), ok);
            match o.checked_add(len) {
                Some(n) => o = n,
                None => return,
            }
        }
    }

    /// The console the SPCR names (Microsoft's Serial Port Console
    /// Redirection table, revision 2 and later; its interface types are
    /// DBG2's): an Arm PL011 (3) or SBSA generic UART (0xd, 0xe), or a
    /// 16550 (0: the full one, 1: its subset, 0x12: one described by the
    /// address structure). Its registers must be in system memory below
    /// `PCI_LIMIT`, where the core maps devices. An access size of 32 bits
    /// means 32-bit registers 4 bytes apart (Linux's `mmio32`); otherwise a
    /// 16550's are bytes, one apart (`mmio`, as on AWS Graviton: a 16550 at
    /// 0x90a_0000). None if there is no SPCR, or it names anything else.
    pub fn console(&self) -> Option<Uart> {
        let t = self.table(b"SPCR")?;
        let ty = *t.get(36)?;
        // Generic Address Structure at 40: space id, bit width, bit
        // offset, access size (1 byte, 2 word, 3 dword, 4 qword; 0 says
        // nothing, and the bit width counts), address.
        let (space, width, access, base) = (*t.get(40)?, *t.get(41)?, *t.get(43)?, rd64(t, 44)?);
        if space != 0 || base == 0 || base.checked_add(0x1000)? > PCI_LIMIT {
            return None;
        }
        let wide = match access {
            0 => width == 32,
            a => a == 3,
        };
        let kind = match ty {
            0x3 | 0xd | 0xe => UartKind::Pl011,
            0x0 | 0x1 | 0x12 => UartKind::Ns16550,
            _ => return None,
        };
        let baud = match t.get(58).copied() {
            Some(3) => 9600,
            Some(4) => 19200,
            Some(6) => 57600,
            Some(7) => 115200,
            _ => 0,
        };
        Some(Uart { kind, base, wide, baud })
    }
}

/// A UART for the console (`Acpi::console`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Uart {
    pub kind: UartKind,
    pub base: u64,
    /// 32-bit registers; for a 16550, 4 bytes apart.
    pub wide: bool,
    /// The speed the firmware set, if it says (0: as it was left).
    pub baud: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UartKind {
    Pl011,
    Ns16550,
}

// --------------------------------------------------- UEFI memory map ---
//
// The EFI loader also leaves the firmware's memory map, as it stood when
// boot services ended, after the ACPI tables: the blob header's bytes
// 12..16 give its offset (0: none). At that offset: `EFI_MAP_MAGIC`, the
// size of one descriptor (u32), how many (u32), then the descriptors as
// the firmware wrote them (UEFI 2.10 §7.2.3: type u32, pad, physical
// start u64, virtual start u64, pages u64, attributes u64). Untrusted
// bytes like the tables: every offset checked.

pub const EFI_MAP_MAGIC: [u8; 8] = *b"LABEMAP1";

/// The firmware's clock as the EFI loader read it (UEFI GetTime), for a
/// machine with no real-time clock the core reads itself (an AWS Graviton
/// instance), in the 32 bytes before the memory map: `EFI_TIME_MAGIC`,
/// seconds since the Unix epoch (u64), nanoseconds (u64), and the virtual
/// counter (CNTVCT_EL0) just after (u64).
pub const EFI_TIME_MAGIC: [u8; 8] = *b"LABTIME1";

/// The firmware's clock in a blob, if the loader left it: (seconds since
/// the epoch, nanoseconds, the counter then).
pub fn efi_time(b: &[u8]) -> Option<(u64, u64, u64)> {
    Acpi::from_blob(b)?;
    let at = (rd32(b, 12)? as usize).checked_sub(32)?;
    if b.get(at..at.checked_add(8)?)? != EFI_TIME_MAGIC {
        return None;
    }
    let (secs, ns, cnt) = (rd64(b, at + 8)?, rd64(b, at + 16)?, rd64(b, at + 24)?);
    (secs > 0 && ns < 1_000_000_000).then_some((secs, ns, cnt))
}

/// The memory map in a blob.
#[derive(Clone, Copy)]
pub struct EfiMap<'a> {
    descs: &'a [u8],
    size: usize,
}

/// Memory the core may use once boot services have ended: the loader's
/// code and data (1, 2), boot services' code and data (3, 4), and free
/// memory (7). Everything else stays the firmware's: runtime services
/// (5, 6), ACPI (9, 10), reserved, unusable, memory-mapped I/O, persistent.
pub fn efi_usable(ty: u32) -> bool {
    matches!(ty, 1 | 2 | 3 | 4 | 7)
}

impl<'a> EfiMap<'a> {
    /// The map in a blob, if the loader left one: at least 40 bytes per
    /// descriptor (and a multiple of 8), at most 4096 of them, all inside
    /// the blob.
    pub fn from_blob(b: &'a [u8]) -> Option<EfiMap<'a>> {
        Acpi::from_blob(b)?;
        let at = rd32(b, 12)? as usize;
        if at == 0 || b.get(at..at.checked_add(8)?)? != EFI_MAP_MAGIC {
            return None;
        }
        let (size, n) = (rd32(b, at.checked_add(8)?)? as usize, rd32(b, at.checked_add(12)?)? as usize);
        if size < 40 || size % 8 != 0 || n == 0 || n > 4096 {
            return None;
        }
        let start = at.checked_add(16)?;
        let descs = b.get(start..start.checked_add(size.checked_mul(n)?)?)?;
        Some(EfiMap { descs, size })
    }

    /// Call `f(type, start, end)` for each descriptor (end exclusive,
    /// saturated at 2^64).
    pub fn each(&self, mut f: impl FnMut(u32, u64, u64)) {
        // At most 4096 descriptors (`from_blob`); each read is checked.
        let mut o = 0usize;
        while let Some(d) = o.checked_add(self.size).and_then(|e| self.descs.get(o..e)) {
            if let (Some(ty), Some(start), Some(pages)) = (rd32(d, 0), rd64(d, 8), rd64(d, 24)) {
                f(ty, start, start.saturating_add(pages.saturating_mul(4096)));
            }
            o = o.saturating_add(self.size.max(1));
        }
    }

    /// The end of the run of usable memory (`efi_usable`) that holds `at`:
    /// descriptors that touch end to start, in any order, make one run.
    /// None if `at` is in no usable descriptor. Bounded: one pass per
    /// descriptor at most.
    pub fn run_end(&self, at: u64) -> Option<u64> {
        let mut end = None;
        self.each(|ty, s, e| {
            if efi_usable(ty) && s <= at && at < e && end.is_none() {
                end = Some(e);
            }
        });
        let mut end = end?;
        for _ in 0..self.descs.len().checked_div(self.size).unwrap_or(0) {
            let mut grew = false;
            self.each(|ty, s, e| {
                if efi_usable(ty) && s <= end && end < e {
                    end = e;
                    grew = true;
                }
            });
            if !grew {
                break;
            }
        }
        Some(end)
    }

    /// Usable bytes below and from `limit`: (below, from).
    pub fn usable_split(&self, limit: u64) -> (u64, u64) {
        let (mut lo, mut hi) = (0u64, 0u64);
        self.each(|ty, s, e| {
            if efi_usable(ty) && s < e {
                lo = lo.saturating_add(e.min(limit).saturating_sub(s));
                hi = hi.saturating_add(e.saturating_sub(s.max(limit)));
            }
        });
        (lo, hi)
    }
}

// ------------------------------------------------ RAM as runs of units ---

/// `ranges` (start, end) sorted and merged where they touch or overlap,
/// empty ones left out: the runs of RAM firmware describes, however it
/// splits them (a device tree with 0x4000_0000..4 GiB and 4..8 GiB: one run;
/// edk2: many descriptors of free and boot-services memory, end to end).
pub fn merge_runs(ranges: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut v: Vec<(u64, u64)> = ranges.iter().copied().filter(|&(s, e)| s < e).collect();
    // Insertion sort, by start: the library's sorts can panic on an order
    // that is not total (tools/panic_audit.py), this cannot. A firmware
    // map has at most 4096 ranges, and this runs once, at boot.
    for i in 1..v.len() {
        let mut j = i;
        while j > 0 {
            match v.get_mut(j.wrapping_sub(1)..=j) {
                Some(w) if w.len() == 2 && w.first() > w.last() => w.swap(0, 1),
                _ => break,
            }
            j = j.wrapping_sub(1);
        }
    }
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (s, e) in v {
        match out.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => out.push((s, e)),
        }
    }
    out
}

/// The machine's process-memory units that are RAM the core may use, as
/// runs of unit numbers `[lo, hi)` (unit `u` is the `size` bytes at
/// `phys0 + u * size`), at most `total` of them: whole units inside one of
/// `ram`'s runs (merged first), none touching any of `reserved` (start,
/// end). Sorted, apart, none empty.
pub fn unit_runs(ram: &[(u64, u64)], reserved: &[(u64, u64)], phys0: u64, size: u64, total: u64) -> Vec<(u64, u64)> {
    let mut out: Vec<(u64, u64)> = Vec::new();
    if size == 0 {
        return out;
    }
    let held = merge_runs(reserved);
    for (s, e) in merge_runs(ram) {
        // Whole units only: round the start up and the end down.
        let lo = s.max(phys0).saturating_sub(phys0).div_ceil(size);
        let hi = (e.saturating_sub(phys0) / size).min(total);
        let mut u = lo;
        while u < hi {
            // The first reserved range that touches unit u, if any.
            let (us, ue) = (phys0.saturating_add(u.saturating_mul(size)), phys0.saturating_add(u.saturating_add(1).saturating_mul(size)));
            match held.iter().find(|&&(rs, re)| rs < ue && re > us) {
                Some(&(_, re)) => {
                    // Skip every unit up to the end of that reserved range.
                    u = u.saturating_add(1).max(re.saturating_sub(phys0).div_ceil(size));
                }
                None => {
                    // Up to the next unit a reserved range touches.
                    let mut v = u.saturating_add(1);
                    while v < hi {
                        let (vs, ve) = (phys0.saturating_add(v.saturating_mul(size)), phys0.saturating_add(v.saturating_add(1).saturating_mul(size)));
                        if held.iter().any(|&(rs, re)| rs < ve && re > vs) {
                            break;
                        }
                        v = v.saturating_add(1);
                    }
                    out.push((u, v));
                    u = v;
                }
            }
        }
    }
    out
}

/// Where the buffer's PkgLength starts, when the name `_CRS` at `o` is
/// that of `Name (_CRS, Buffer)` (DefName 0x08, then BufferOp 0x11), or of
/// a `Method (_CRS)` of no arguments whose body starts `Return (Buffer)`
/// (MethodOp 0x14, its PkgLength of 1 to 4 bytes, the name, MethodFlags,
/// ReturnOp 0xa4, BufferOp 0x11; ACPI 6.5 §20.2.5).
fn crs_at(t: &[u8], o: usize) -> Option<usize> {
    let after = o.checked_add(4)?;
    if o >= 1 && *t.get(o - 1)? == 0x08 && *t.get(after)? == 0x11 {
        return after.checked_add(1);
    }
    let method = (1..=4usize).any(|k| {
        o > k && t.get(o - k - 1) == Some(&0x14) && t.get(o - k).is_some_and(|&lead| (lead >> 6) as usize == k - 1)
    });
    let (flags, ret, buf) = (*t.get(after)?, *t.get(after.checked_add(1)?)?, *t.get(after.checked_add(2)?)?);
    (method && flags & 7 == 0 && ret == 0xa4 && buf == 0x11).then_some(after.checked_add(3)?)
}

/// The first memory range of a `_CRS` buffer at `o` (just past BufferOp)
/// that also names a bus number range and that the core can reach
/// (`pci_reachable`: below `PCI_LIMIT`, or its part in `PCI_HIGH`):
/// (start, end), with no translation.
fn crs_window(t: &[u8], o: usize) -> Option<(u64, u64)> {
    // PkgLength (§20.2.4): the top two bits of the first byte say how many
    // bytes follow it.
    let lead = *t.get(o)?;
    let follow = (lead >> 6) as usize;
    let mut len = if follow == 0 { (lead & 0x3f) as usize } else { (lead & 0xf) as usize };
    for i in 0..follow {
        len |= (*t.get(o.checked_add(1 + i)?)? as usize) << (4 + 8 * i);
    }
    let body = t.get(o.checked_add(1 + follow)?..o.checked_add(len)?)?;
    // BufferSize: a ByteConst, WordConst or DWordConst, then the bytes.
    let (size, mut p) = match *body.first()? {
        0x0a => (*body.get(1)? as usize, 2usize),
        0x0b => (rd16(body, 1)? as usize, 3),
        0x0c => (rd32(body, 1)? as usize, 5),
        _ => return None,
    };
    let rt = body.get(p..p.checked_add(size)?.min(body.len()))?;
    p = 0;
    let (mut bus, mut mem) = (false, None);
    while p < rt.len() {
        let tag = *rt.get(p)?;
        if tag & 0x80 == 0 {
            if tag >> 3 == 0xf {
                break; // End Tag
            }
            p = p.checked_add(1 + (tag & 7) as usize)?;
            continue;
        }
        let len = rd16(rt, p.checked_add(1)?)? as usize;
        let d = rt.get(p..p.checked_add(3 + len)?)?;
        let field = |w: usize, i: usize| -> Option<u64> {
            let at = 6usize.checked_add(w.checked_mul(i)?)?;
            match w {
                2 => rd16(d, at).map(u64::from),
                4 => rd32(d, at).map(u64::from),
                _ => rd64(d, at),
            }
        };
        let w = match tag {
            0x88 => Some(2), // Word Address Space
            0x87 => Some(4), // DWord
            0x8a => Some(8), // QWord
            _ => None,
        };
        if let Some(w) = w {
            // granularity, minimum, maximum, translation offset, length
            let (kind, min, max, tra) = (*d.get(3)?, field(w, 1)?, field(w, 2)?, field(w, 3)?);
            if kind == 2 {
                bus = true;
            }
            if kind == 0 && mem.is_none() && tra == 0 {
                mem = max.checked_add(1).and_then(|end| pci_reachable(min, end));
            }
        }
        p = p.checked_add(3 + len)?;
    }
    if bus { mem } else { None }
}

impl GicInfo {
    /// The controller in the MADT: its distributor (GICD, with the version
    /// it states, or a GICv3 if it states none and there are
    /// redistributors), the first GICR region or else the first enabled
    /// core's redistributor (GICC.GICR base), the first ITS; on a GICv2 the
    /// first enabled core's CPU interface. Every address below `PCI_LIMIT`,
    /// as from a device tree.
    pub fn from_acpi(a: &Acpi) -> Option<GicInfo> {
        let (mut dist, mut ver, mut gicr, mut gicc_r, mut gicc_c, mut its) = (None, 0u8, None, None, None, None);
        a.madt_each(|ty, e| match ty {
            0xc if dist.is_none() => {
                dist = rd64(e, 8);
                ver = e.get(20).copied().unwrap_or(0);
            }
            0xe if gicr.is_none() => gicr = rd64(e, 4).zip(rd32(e, 12)),
            0xb if gicc_c.is_none() && rd32(e, 12).is_some_and(|f| f & 1 != 0) => {
                gicc_c = rd64(e, 32);
                gicc_r = rd64(e, 60).filter(|&r| r != 0);
            }
            0xf if its.is_none() => its = rd64(e, 8),
            _ => {}
        })?;
        let below = |a: u64, l: u64| a.checked_add(l).is_some_and(|e| e <= PCI_LIMIT);
        let dist = dist.filter(|&d| below(d, 0x1_0000))?;
        let v3 = match ver {
            0 => gicr.is_some() || gicc_r.is_some(),
            v => v >= 3,
        };
        let (cpu, cpu_len) = if v3 {
            gicr.map(|(b, l)| (b, l as u64)).or(gicc_r.map(|r| (r, 0x2_0000)))?
        } else {
            (gicc_c?, 0x2000)
        };
        if cpu_len < 0x2000 || !below(cpu, cpu_len) {
            return None;
        }
        let its = its.filter(|&i| v3 && below(i, 0x2_0000));
        Some(GicInfo { v3, dist, cpu, cpu_len, its })
    }
}

impl PciHost {
    /// The PCI host in ACPI: segment 0's ECAM (MCFG), its host bridge's
    /// 32-bit memory window (the DSDT's `_CRS`), the MADT's first GICv2m
    /// frame and ITS, and the ITS device ids its requester ids map to
    /// (IORT; without an ITS, 0). The same limits as from a device tree.
    pub fn from_acpi(a: &Acpi) -> Option<PciHost> {
        let (ecam, buses) = a.ecam()?;
        let (mem, mem_end) = a.pci_window()?;
        if buses == 0 || ecam.checked_add(0x10_0000)? > PCI_LIMIT || !pci_window_ok(mem, mem_end) {
            return None;
        }
        let (mut msi, mut its) = (None, None);
        a.madt_each(|ty, e| match ty {
            0xd if msi.is_none() => msi = rd64(e, 8),
            0xf if its.is_none() => its = rd64(e, 8),
            _ => {}
        });
        let msi = msi.filter(|&m| m.checked_add(0x1000).is_some_and(|e| e <= PCI_LIMIT));
        let its = its.filter(|&m| m.checked_add(0x2_0000).is_some_and(|e| e <= PCI_LIMIT));
        // An ITS whose mapping for bus 0 is not in the IORT is not used.
        let ids = its.and_then(|_| a.its_ids());
        let its = its.filter(|_| ids.is_some());
        Some(PciHost { ecam, mem, mem_end, msi, its, its_ids: ids.unwrap_or(0), buses: ecam_buses(ecam, buses as u64) })
    }
}
