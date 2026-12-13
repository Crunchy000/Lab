//! Verified NVMe driver (NVM Express Base Specification 2.0, "NVMe", and
//! the NVM Command Set Specification 1.0, "NVM") over the generic PCI layer:
//! the disk of an AWS Nitro instance (EBS and instance storage), and QEMU's
//! `-device nvme`.
//!
//! The submission and completion queues are a pair of rings shared with the
//! device, like the virtqueue (`virtq.rs`), and they are proven the same
//! way:
//!
//! * **No writes to memory the device is reading.** A submission queue
//!   entry is *locked* from the doorbell write that hands it over until the
//!   driver reads its command's completion (`NvmeQ::locked`), and
//!   `NvmeQ::write_sqe` requires an unlocked slot. The command identifier is
//!   the entry's slot, so a completion names the slot it frees.
//! * **The device never sees a full queue as empty.** At most `size - 1`
//!   entries are the device's at a time (NVMe §4.1.2): `publish` requires it,
//!   and the queue keeps count (`busy`, the size of the locked set).
//! * **Exactly-once completion.** `pending()` maps each slot to the caller's
//!   token. `submit` adds exactly one, `poll` removes exactly the one the
//!   device names and returns the token submitted with it.
//! * **Untrusted completions.** A completion naming a slot out of range or
//!   not in flight (a duplicate) is reported as `DeviceBug`; the queue then
//!   refuses further work and its invariant still holds.
//! * **Every I/O command the device can see is well formed** (`io_ok`): a
//!   Read or Write of the namespace, its data pointers (PRP1, PRP2, and for
//!   more than two pages the PRP list PRP2 points to) covering exactly the
//!   caller's buffer and nothing else, its LBA range inside the namespace,
//!   writes with Force Unit Access. While the device holds a buffer (and its
//!   PRP list) the driver cannot touch it: it is moved into the queue.
//! * **Initialization in order** (NVMe §3.5.1): the controller is disabled
//!   before the admin queue is set, and enabled only after
//!   (`NvmeRegs::phase`).
//!
//! What the controller reports (the namespace's size and block format, the
//! status of a command, the data it reads) has no spec: the proofs hold for
//! any device behaviour. The driver polls; it asks for no interrupt.

#![allow(unused_imports)]

use crate::hw::*;
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

broadcast use {DmaBuf::axiom_dmabuf, vstd::set::group_set_lemmas};

/// NVM command set opcodes (NVM §3.2) and admin opcodes (NVMe §5).
pub const OP_WRITE: u8 = 0x01;
pub const OP_READ: u8 = 0x02;
pub const ADMIN_CREATE_SQ: u8 = 0x01;
pub const ADMIN_CREATE_CQ: u8 = 0x05;
pub const ADMIN_IDENTIFY: u8 = 0x06;
/// Command dword 12, Force Unit Access: the write is on non-volatile media
/// before it completes (NVM §3.2.6), so a completed write is durable
/// whether or not the controller has a volatile write cache.
pub const FUA: u32 = 0x4000_0000;
/// Memory page size (CC.MPS = 0) and the largest transfer this driver
/// asks for: 32 pages, PRP1 the first and a list of the rest at PRP2 (NVMe
/// §4.1.1), when the controller's MDTS allows that much (`max_io`).
pub const PAGE: u64 = 4096;
pub const MAX_IO: u32 = 128 * 1024;
/// Admin queue entries.
pub const ADMIN_Q: u16 = 8;
/// The namespace this driver uses.
pub const NSID: u32 = 1;

// ---------------------------------------------------------------- queue ----

pub enum Bug {
    /// A completion names a command identifier outside the queue.
    CidOutOfRange,
    /// A completion names a command that is not in flight (e.g. a duplicate).
    NotInFlight,
}

pub enum QPoll<T> {
    Empty,
    Done { cid: u16, token: T, status: u16, dw0: u32 },
    DeviceBug(Bug),
    /// A device bug was seen earlier; the queue refuses further work.
    Broken,
}

/// One submission and completion queue pair, with a caller's token for
/// each command in flight.
pub struct Queue<T> {
    mem: NvmeQ,
    size: u16,
    busy: u16,
    slots: Vec<Option<T>>,
    broken: bool,
}

impl<T> Queue<T> {
    pub closed spec fn wf(&self) -> bool {
        &&& self.mem.size() == self.size as nat
        &&& 2 <= self.size <= NVME_QMAX
        &&& self.slots@.len() == self.size as nat
        &&& self.mem.sq().len() == self.size as nat
        &&& self.mem.tail() < self.size as nat
        &&& self.mem.locked().len() == self.busy as nat
        &&& self.busy < self.size
        &&& forall|i: nat| #[trigger] self.mem.locked().contains(i) ==> i < self.size as nat
        &&& forall|i: nat|
            i < self.size ==> (#[trigger] self.mem.locked().contains(i) <==> self.slots@[i as int] is Some)
    }

    /// The caller's token for each slot's command in flight.
    pub closed spec fn pending(&self) -> Seq<Option<T>> {
        self.slots@
    }

    /// The submission queue entry the device sees in slot `c`.
    pub closed spec fn device_view(&self, c: nat) -> Sqe {
        self.mem.sq()[c as int]
    }

    pub closed spec fn qid(&self) -> u16 {
        self.mem.qid()
    }

    pub proof fn lemma_pending_len(&self)
        requires
            self.wf(),
        ensures
            self.pending().len() <= NVME_QMAX,
    {
    }

    pub fn new(mem: NvmeQ) -> (r: Self)
        requires
            mem.size() == mem.sq().len(),
            2 <= mem.size() <= NVME_QMAX,
            mem.tail() == 0,
            mem.locked() == Set::<nat>::empty(),
        ensures
            r.wf(),
            r.qid() == mem.qid(),
            r.pending().len() == mem.size(),
            forall|i: int| 0 <= i < r.pending().len() ==> r.pending()[i] is None,
    {
        let size = mem.get_size();
        let mut slots: Vec<Option<T>> = Vec::new();
        let mut i: u16 = 0;
        while i < size
            invariant
                i <= size,
                slots@.len() == i as nat,
                forall|j: int| 0 <= j < i ==> slots@[j] is None,
            decreases size - i,
        {
            slots.push(None);
            i = i + 1;
        }
        Queue { mem, size, busy: 0, slots, broken: false }
    }

    /// Hand entry `e` to the device with `tok` as its token. `Err(tok)` if
    /// the queue is full or broken.
    pub fn submit(&mut self, bus: &mut Bus, e: Sqe, tok: T) -> (r: Result<u16, T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).qid() == old(self).qid(),
            final(self).pending().len() == old(self).pending().len(),
            match r {
                Ok(c) => {
                    &&& (c as nat) < old(self).pending().len()
                    &&& old(self).pending()[c as int] is None
                    &&& final(self).pending() == old(self).pending().update(c as int, Some(tok))
                    &&& final(self).device_view(c as nat) == e
                },
                Err(t) => final(self).pending() == old(self).pending() && t == tok,
            },
    {
        if self.broken || self.busy + 2 > self.size {
            return Err(tok);
        }
        let t = self.mem.get_tail();
        let free = match &self.slots[t as usize] {
            Some(_) => false,
            None => true,
        };
        if !free {
            return Err(tok);
        }
        let ghost old_locked = self.mem.locked();
        self.mem.write_sqe(bus, t, e);
        self.mem.publish(bus);
        self.slots.set(t as usize, Some(tok));
        self.busy = self.busy + 1;
        proof {
            assert(!old_locked.contains(t as nat));
            assert(self.mem.locked() == old_locked.insert(t as nat));
            assert(self.mem.locked().len() == old_locked.len() + 1);
            assert forall|i: nat| i < self.size implies (#[trigger] self.mem.locked().contains(i)
                <==> self.slots@[i as int] is Some) by {
                if i != t as nat {
                    assert(self.slots@[i as int] == old(self).slots@[i as int]);
                }
            }
        }
        Ok(t)
    }

    /// Check for one completed command and give its token back.
    pub fn poll(&mut self, bus: &mut Bus) -> (r: QPoll<T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).qid() == old(self).qid(),
            final(self).pending().len() == old(self).pending().len(),
            forall|c: nat| c < old(self).pending().len() && #[trigger] final(self).pending()[c as int] is Some
                ==> final(self).device_view(c) == old(self).device_view(c),
            match r {
                QPoll::Done { cid, token, .. } => {
                    &&& (cid as nat) < old(self).pending().len()
                    &&& old(self).pending()[cid as int] == Some(token)
                    &&& final(self).pending() == old(self).pending().update(cid as int, None)
                },
                _ => final(self).pending() == old(self).pending(),
            },
    {
        if self.broken {
            return QPoll::Broken;
        }
        let c = match self.mem.next_cqe(bus) {
            None => return QPoll::Empty,
            Some(c) => c,
        };
        if c.cid >= self.size {
            self.broken = true;
            return QPoll::DeviceBug(Bug::CidOutOfRange);
        }
        let ghost old_slots = self.slots@;
        let ghost old_locked = self.mem.locked();
        assert(old_locked.contains(c.cid as nat) <==> old_slots[c.cid as int] is Some);
        let taken = self.slots[c.cid as usize].take();
        match taken {
            None => {
                assert(self.slots@ =~= old_slots);
                self.broken = true;
                QPoll::DeviceBug(Bug::NotInFlight)
            },
            Some(token) => {
                // The device has completed the command in slot `cid`: it no
                // longer reads that entry.
                assert(old_locked.contains(c.cid as nat));
                assert(old_locked.len() != 0);
                self.mem.reclaim(Ghost(c.cid as nat));
                self.busy = self.busy - 1;
                proof {
                    assert(self.mem.locked() == old_locked.remove(c.cid as nat));
                    assert(old_locked.len() == self.mem.locked().len() + 1);
                    assert(self.slots@ =~= old_slots.update(c.cid as int, None));
                    assert forall|i: nat| i < self.size implies (#[trigger] self.mem.locked().contains(i)
                        <==> self.slots@[i as int] is Some) by {
                        if i != c.cid as nat {
                            assert(self.slots@[i as int] == old_slots[i as int]);
                        }
                    }
                }
                QPoll::Done { cid: c.cid, token, status: c.status, dw0: c.dw0 }
            },
        }
    }
}

// ------------------------------------------------------------ the disk -----

#[derive(Clone, Copy)]
pub enum Kind {
    Read,
    Write,
}

pub open spec fn opcode_of(k: Kind) -> u8 {
    match k {
        Kind::Read => OP_READ,
        Kind::Write => OP_WRITE,
    }
}

/// What the I/O queue holds for a command in flight: the caller's buffer,
/// and what was asked of it (`sector` in 512-byte units).
pub struct Ticket {
    pub data: DmaBuf,
    /// The page holding its PRP list (a request of more than two pages).
    pub list: Option<DmaBuf>,
    pub kind: Kind,
    pub sector: u64,
}

/// The first LBA and the number of LBAs of a request of `len` bytes at
/// 512-byte sector `sector`, with `per` sectors to an LBA.
pub open spec fn slba(sector: u64, per: u64) -> int {
    sector as int / per as int
}

pub open spec fn lbas(len: nat, per: u64) -> int {
    len as int / 512 / per as int
}

/// The data pointers of a buffer of `len` bytes at `addr` (page-aligned):
/// PRP1 its first page; PRP2 0 for one page, its second for two, and for
/// more (whole pages) a page-aligned PRP list holding the address of each
/// page after the first, in order (NVMe §4.1.1). The device may reach
/// exactly the buffer.
pub open spec fn prp_ok(e: Sqe, addr: u64, len: nat, list: Option<DmaBuf>) -> bool {
    &&& e.prp1 == addr
    &&& if len <= PAGE {
        e.prp2 == 0
    } else if len <= 2 * PAGE {
        e.prp2 == addr + PAGE
    } else {
        &&& len % (PAGE as nat) == 0
        &&& list is Some
        &&& e.prp2 == list->Some_0.addr()
        &&& list->Some_0.addr() % PAGE == 0
        &&& list->Some_0.len() >= 8 * (len / (PAGE as nat) - 1)
        &&& forall|i: int|
            0 <= i < len / (PAGE as nat) - 1 ==> #[trigger] list->Some_0.bytes().subrange(8 * i, 8 * i + 8) == crate::hw::le64(
                (addr + PAGE * (i + 1)) as u64,
            )
    }
}

/// The command a request is allowed to be, whatever the device: NVM §3.2.4
/// (Read) and §3.2.6 (Write).
///
/// * the right opcode, for namespace `nsid`;
/// * a page-aligned buffer of at most `MAX_IO` bytes holding a whole number
///   of the namespace's blocks, its data pointers as `prp_ok` has them;
/// * the starting LBA (dwords 10 and 11) and the 0-based number of blocks
///   (dword 12 bits 0..16) of exactly the sectors asked for, all inside the
///   namespace's `nsze` blocks;
/// * Force Unit Access on writes and nothing else in dword 12.
pub open spec fn io_ok(e: Sqe, t: Ticket, nsid: u32, per: u64, nsze: u64) -> bool {
    let len = t.data.len();
    &&& e.opcode == opcode_of(t.kind)
    &&& e.nsid == nsid
    &&& t.data.addr() % PAGE == 0
    &&& 0 < len <= MAX_IO
    &&& len % 512 == 0
    &&& (len as int / 512) % (per as int) == 0
    &&& t.sector as int % (per as int) == 0
    &&& prp_ok(e, t.data.addr(), len, t.list)
    &&& e.cdw10 as int == slba(t.sector, per) % 0x1_0000_0000
    &&& e.cdw11 as int == slba(t.sector, per) / 0x1_0000_0000
    &&& e.cdw12 as int == lbas(len, per) - 1 + (if t.kind is Write { FUA as int } else { 0 })
    &&& lbas(len, per) >= 1
    &&& slba(t.sector, per) + lbas(len, per) <= nsze
}

pub enum Completion {
    Empty,
    /// The command in slot `cid` is done: its buffer back, and its status
    /// (0: success; else the status code type << 8 | the status code).
    Done { cid: u16, ticket: Ticket, status: u16 },
    DeviceBug(Bug),
    Broken,
}

pub enum InitErr {
    /// The controller did not reset, or did not come up.
    NotReady,
    /// An admin command failed, timed out or the queue broke.
    AdminFailed,
    /// Namespace 1 is missing, or its blocks are not 512 bytes to 4 KiB
    /// without metadata.
    BadNamespace,
    OutOfDmaMemory,
}

/// What the admin queue holds for a command in flight: the buffer the
/// device writes an Identify structure to, if any.
pub type AdminTok = Option<DmaBuf>;

pub struct NvmeDev {
    regs: NvmeRegs,
    admin: Queue<AdminTok>,
    io: Queue<Ticket>,
    /// 512-byte sectors per logical block: 1, 2, 4 or 8.
    per: u64,
    /// The namespace's size in logical blocks.
    nsze: u64,
    /// The largest transfer: `MAX_IO`, or less if the controller's MDTS
    /// says so (Identify Controller byte 77).
    max_io: u32,
}

/// Polls of the admin queue before an admin command counts as lost.
pub const ADMIN_POLLS: u64 = 1 << 28;

/// Run one admin command to completion: its status (0: success) and its
/// token back, or `None` if the queue is full or broken, the device
/// misbehaved, or no completion came.
fn admin_run(bus: &mut Bus, admin: &mut Queue<AdminTok>, e: Sqe, tok: AdminTok) -> (r: Option<(u16, AdminTok)>)
    requires
        old(admin).wf(),
    ensures
        final(admin).wf(),
        final(admin).qid() == old(admin).qid(),
{
    let cid = match admin.submit(bus, e, tok) {
        Ok(c) => c,
        Err(_) => return None,
    };
    let mut n: u64 = 0;
    while n < ADMIN_POLLS
        invariant
            admin.wf(),
            admin.qid() == old(admin).qid(),
        decreases ADMIN_POLLS - n,
    {
        match admin.poll(bus) {
            QPoll::Empty => {},
            QPoll::Done { cid: done, token, status, .. } => {
                if done == cid {
                    return Some((status, token));
                }
                // Another command's late completion: not this one.
            },
            _ => return None,
        }
        n = n + 1;
    }
    None
}

fn le16(b: &Vec<u8>, at: usize) -> (r: u64)
    requires
        at < 4096,
        at + 2 <= b@.len(),
{
    let lo: u8 = b[at];
    let hi: u8 = b[at + 1];
    lo as u64 + hi as u64 * 256
}

/// The little-endian u64 in the first 8 bytes.
fn le64(b: &Vec<u8>) -> (r: u64)
    requires
        8 <= b@.len(),
{
    let mut v: u64 = 0;
    let mut i: usize = 8;
    while i > 0
        invariant
            i <= 8,
            8 <= b@.len(),
        decreases i,
    {
        i = i - 1;
        let x: u8 = b[i];
        v = (v << 8u64) | x as u64;
    }
    v
}

impl NvmeDev {
    pub closed spec fn wf(&self) -> bool {
        &&& self.admin.wf()
        &&& self.io.wf()
        &&& self.admin.qid() == 0
        &&& self.io.qid() == 1
        &&& self.regs.phase() is On
        &&& self.per == 1 || self.per == 2 || self.per == 4 || self.per == 8
        &&& 2 * PAGE <= self.max_io <= MAX_IO
        &&& self.max_io as u64 % PAGE == 0
    }

    pub closed spec fn max_io_spec(&self) -> u32 {
        self.max_io
    }

    pub closed spec fn pending(&self) -> Seq<Option<Ticket>> {
        self.io.pending()
    }

    pub closed spec fn device_view(&self, c: nat) -> Sqe {
        self.io.device_view(c)
    }

    pub closed spec fn per_spec(&self) -> u64 {
        self.per
    }

    pub closed spec fn nsze_spec(&self) -> u64 {
        self.nsze
    }

    /// The namespace's size in 512-byte sectors.
    pub fn capacity(&self) -> (r: u64)
        requires
            self.wf(),
    {
        self.nsze.saturating_mul(self.per)
    }

    /// The largest request `submit` takes, in bytes: a multiple of 4 KiB,
    /// from 8 KiB to `MAX_IO`.
    pub fn max_io(&self) -> (r: u32)
        requires
            self.wf(),
        ensures
            r == self.max_io_spec(),
            2 * PAGE <= r <= MAX_IO,
            r as u64 % PAGE == 0,
    {
        self.max_io
    }

    /// Bytes in one of the namespace's logical blocks.
    pub fn block_size(&self) -> (r: u64)
        requires
            self.wf(),
    {
        self.per * 512
    }

    pub fn pci_slot(&self) -> u8 {
        self.regs.pci_slot()
    }

    /// Bring the controller up (NVMe §3.5.1): reset it, give it the admin
    /// queue, enable it; read namespace 1's size and block format
    /// (Identify, CNS 0) and the controller's largest transfer (CNS 1, MDTS);
    /// then create one I/O queue pair, completions first.
    pub fn init(bus: &mut Bus, regs: NvmeRegs, alloc: &mut DmaAlloc) -> (r: Result<NvmeDev, InitErr>)
        ensures
            r matches Ok(d) ==> d.wf() && forall|i: int| 0 <= i < d.pending().len() ==> d.pending()[i] is None,
    {
        let mut regs = regs;
        if !regs.disable(bus) {
            return Err(InitErr::NotReady);
        }
        let amem = match NvmeQ::new(bus, alloc, &regs, 0, ADMIN_Q) {
            Some(q) => q,
            None => return Err(InitErr::OutOfDmaMemory),
        };
        regs.set_admin(bus, &amem);
        if !regs.enable(bus) {
            return Err(InitErr::NotReady);
        }
        let mut admin: Queue<AdminTok> = Queue::new(amem);

        // Identify namespace 1.
        let buf = match alloc.alloc(PAGE as u32, PAGE) {
            Some(b) => b,
            None => return Err(InitErr::OutOfDmaMemory),
        };
        let id = Sqe { opcode: ADMIN_IDENTIFY, nsid: NSID, prp1: buf.get_addr(), prp2: 0, cdw10: 0, cdw11: 0, cdw12: 0 };
        let mut buf = match admin_run(bus, &mut admin, id, Some(buf)) {
            Some((0, Some(b))) => b,
            _ => return Err(InitErr::AdminFailed),
        };
        let ns = buf.read_all(bus);
        if ns.len() < 4096 {
            return Err(InitErr::BadNamespace);
        }
        // NSZE (bytes 0..8), FLBAS (byte 26: bits 0..4 the format in use),
        // and that format (bytes 128 + 4 * i: metadata size, LBA data size
        // as a power of two).
        let nsze = le64(&ns);
        let fmt = (ns[26] & 0xf) as usize;
        let ms = le16(&ns, 128 + 4 * fmt);
        let lbads = ns[128 + 4 * fmt + 2];
        if nsze == 0 || ms != 0 || lbads < 9 || lbads > 12 {
            return Err(InitErr::BadNamespace);
        }
        let per: u64 = if lbads == 9 {
            1
        } else if lbads == 10 {
            2
        } else if lbads == 11 {
            4
        } else {
            8
        };

        // Identify the controller: MDTS (byte 77), the largest transfer as
        // a power of two of the smallest page (4 KiB, CAP.MPSMIN as
        // `NvmeRegs` requires), 0 for no limit.
        let id = Sqe { opcode: ADMIN_IDENTIFY, nsid: 0, prp1: buf.get_addr(), prp2: 0, cdw10: 1, cdw11: 0, cdw12: 0 };
        let mut buf = match admin_run(bus, &mut admin, id, Some(buf)) {
            Some((0, Some(b))) => b,
            _ => return Err(InitErr::AdminFailed),
        };
        let ctrl = buf.read_all(bus);
        if ctrl.len() < 4096 {
            return Err(InitErr::AdminFailed);
        }
        let mdts = ctrl[77];
        let max_io: u32 = if mdts == 0 || mdts >= 5 {
            MAX_IO
        } else if mdts == 4 {
            65536
        } else if mdts == 3 {
            32768
        } else if mdts == 2 {
            16384
        } else {
            8192
        };

        // One I/O queue pair: its completion queue, then its submission
        // queue on it. Physically contiguous (one page each), no interrupt.
        let n = regs.max_entries();
        let iomem = match NvmeQ::new(bus, alloc, &regs, 1, n) {
            Some(q) => q,
            None => return Err(InitErr::OutOfDmaMemory),
        };
        let qsize = (n - 1) as u32 * 0x1_0000 + 1;
        let cq = Sqe { opcode: ADMIN_CREATE_CQ, nsid: 0, prp1: iomem.get_cq_addr(), prp2: 0, cdw10: qsize, cdw11: 1, cdw12: 0 };
        match admin_run(bus, &mut admin, cq, None) {
            Some((0, _)) => {},
            _ => return Err(InitErr::AdminFailed),
        }
        let sq = Sqe {
            opcode: ADMIN_CREATE_SQ,
            nsid: 0,
            prp1: iomem.get_sq_addr(),
            prp2: 0,
            cdw10: qsize,
            cdw11: 0x1_0000 + 1,
            cdw12: 0,
        };
        match admin_run(bus, &mut admin, sq, None) {
            Some((0, _)) => {},
            _ => return Err(InitErr::AdminFailed),
        }
        let io: Queue<Ticket> = Queue::new(iomem);
        Ok(NvmeDev { regs, admin, io, per, nsze, max_io })
    }

    /// Queue a read or write of `data.len() / 512` sectors at `sector`. For
    /// a write, fill `data` first. A request of more than two pages takes
    /// `list`, a page of its own for the PRP list (written here); any list
    /// given is held with the buffer until the command completes (and
    /// unused by a smaller one). `Err` gives both back if the
    /// request is malformed (see `io_ok`), over `max_io`, or the queue is
    /// full.
    pub fn submit(&mut self, bus: &mut Bus, kind: Kind, sector: u64, data: DmaBuf, list: Option<DmaBuf>) -> (r: Result<u16, (DmaBuf, Option<DmaBuf>)>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).per_spec() == old(self).per_spec(),
            final(self).nsze_spec() == old(self).nsze_spec(),
            final(self).max_io_spec() == old(self).max_io_spec(),
            final(self).pending().len() == old(self).pending().len(),
            match r {
                Ok(c) => {
                    let t = final(self).pending()[c as int]->Some_0;
                    &&& (c as nat) < old(self).pending().len()
                    &&& old(self).pending()[c as int] is None
                    &&& final(self).pending() == old(self).pending().update(c as int, Some(t))
                    &&& t.kind == kind
                    &&& t.sector == sector
                    &&& t.data.addr() == data.addr()
                    &&& t.data.bytes() == data.bytes()
                    &&& t.data.len() <= old(self).max_io_spec()
                    &&& io_ok(final(self).device_view(c as nat), t, NSID, final(self).per_spec(), final(self).nsze_spec())
                },
                Err(back) => final(self).pending() == old(self).pending(),
            },
    {
        let addr = data.get_addr();
        let len = data.get_len();
        let per = self.per;
        if addr % PAGE != 0 || len == 0 || len > self.max_io || len % 512 != 0 || (len as u64 / 512) % per != 0
            || sector % per != 0 || (len as u64 > 2 * PAGE && len as u64 % PAGE != 0) {
            return Err((data, list));
        }
        let first = sector / per;
        let count = len as u64 / 512 / per;
        if count == 0 || first > self.nsze || count > self.nsze - first {
            return Err((data, list));
        }
        assert(data.bytes().len() == data.len());
        let (prp2, list) = if len as u64 > 2 * PAGE {
            let mut l = match list {
                Some(l) => l,
                None => return Err((data, None)),
            };
            // The address of each page after the first, in order.
            let rest = len as u64 / PAGE - 1;
            if l.get_addr() % PAGE != 0 || (l.get_len() as u64) < 8 * rest {
                return Err((data, Some(l)));
            }
            let ghost la = l.addr();
            let ghost ln = l.len();
            let mut i: u64 = 0;
            while i < rest
                invariant
                    i <= rest,
                    rest == len as u64 / PAGE - 1,
                    len as u64 > 2 * PAGE,
                    len as u64 % PAGE == 0,
                    len <= MAX_IO,
                    addr + len <= u64::MAX,
                    l.addr() == la,
                    l.len() == ln,
                    ln >= 8 * rest,
                    forall|j: int| 0 <= j < i ==> #[trigger] l.bytes().subrange(8 * j, 8 * j + 8) == crate::hw::le64(
                        (addr + PAGE * (j + 1)) as u64,
                    ),
                decreases rest - i,
            {
                let ghost before = l.bytes();
                assert(PAGE * (i + 1) <= PAGE * rest) by (nonlinear_arith)
                    requires i < rest;
                assert(PAGE * rest < len as u64) by (nonlinear_arith)
                    requires rest == len as u64 / PAGE - 1, len as u64 % PAGE == 0, len as u64 > 2 * PAGE;
                let v = addr + PAGE * (i + 1);
                l.write_le64(bus, (8 * i) as u32, v);
                proof {
                    let after = l.bytes();
                    assert(before.len() == ln);
                    assert forall|j: int| 0 <= j < i + 1 implies #[trigger] after.subrange(8 * j, 8 * j + 8) == crate::hw::le64(
                        (addr + PAGE * (j + 1)) as u64,
                    ) by {
                        if j < i {
                            assert(after.subrange(8 * j, 8 * j + 8) =~= before.subrange(8 * j, 8 * j + 8));
                        } else {
                            assert(after.subrange(8 * j, 8 * j + 8) =~= crate::hw::le64(v));
                        }
                    }
                }
                i = i + 1;
            }
            (l.get_addr(), Some(l))
        } else if len as u64 > PAGE {
            (addr + PAGE, list)
        } else {
            (0, list)
        };
        let opcode = match kind {
            Kind::Read => OP_READ,
            Kind::Write => OP_WRITE,
        };
        let fua = match kind {
            Kind::Read => 0u32,
            Kind::Write => FUA,
        };
        let e = Sqe {
            opcode,
            nsid: NSID,
            prp1: addr,
            prp2,
            cdw10: (first % 0x1_0000_0000) as u32,
            cdw11: (first / 0x1_0000_0000) as u32,
            cdw12: (count - 1) as u32 + fua,
        };
        let ticket = Ticket { data, list, kind, sector };
        let ghost t = ticket;
        match self.io.submit(bus, e, ticket) {
            Ok(c) => {
                assert(io_ok(self.device_view(c as nat), t, NSID, self.per, self.nsze));
                Ok(c)
            },
            Err(t) => Err((t.data, t.list)),
        }
    }

    /// Check for one completed command and give its buffer back.
    pub fn poll(&mut self, bus: &mut Bus) -> (r: Completion)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).per_spec() == old(self).per_spec(),
            final(self).nsze_spec() == old(self).nsze_spec(),
            final(self).pending().len() == old(self).pending().len(),
            match r {
                Completion::Done { cid, ticket, .. } => {
                    &&& (cid as nat) < old(self).pending().len()
                    &&& old(self).pending()[cid as int] == Some(ticket)
                    &&& final(self).pending() == old(self).pending().update(cid as int, None)
                },
                _ => final(self).pending() == old(self).pending(),
            },
    {
        match self.io.poll(bus) {
            QPoll::Empty => Completion::Empty,
            QPoll::Broken => Completion::Broken,
            QPoll::DeviceBug(b) => Completion::DeviceBug(b),
            QPoll::Done { cid, token, status, .. } => Completion::Done { cid, ticket: token, status },
        }
    }
}

} // verus!
