//! Verified driver for the Elastic Network Adapter ("ENA"), the network
//! card of an AWS Nitro instance, over the generic PCI layer. The device's
//! interface is the layout the Linux driver publishes (`ena_regs_defs.h`,
//! `ena_admin_defs.h`, `ena_eth_io_defs.h`); `hw.rs` encodes it.
//!
//! An admin queue sets the device up; then one transmit and one receive
//! queue, each a ring of descriptors the driver writes and a ring of
//! completions the device writes. They are proven the way the NVMe queues
//! are (`nvme.rs`):
//!
//! * **No writes to memory the device is reading.** A descriptor is
//!   *locked* from the doorbell that hands it over until the driver reads
//!   its completion (`EnaQ::locked`), and `EnaQ::write_sqe` requires an
//!   unlocked slot. The request id (or command identifier) is the slot, so
//!   a completion names the slot it frees.
//! * **The device never sees a full ring as empty**: at most `size - 1`
//!   entries are the device's at a time.
//! * **Exactly-once completion.** `pending()` maps each slot to the
//!   caller's buffer; a send or a posted receive buffer adds exactly one,
//!   a completion removes exactly the one the device names and gives that
//!   buffer back.
//! * **Untrusted completions.** A completion naming a slot out of range or
//!   not in flight is reported as `DeviceBug`; the queue then refuses
//!   further work, and its invariant still holds.
//! * **Every descriptor the device can see is well formed**: a frame being
//!   sent is one descriptor covering exactly the frame, inside its buffer
//!   (`tx_ok`); a receive buffer is one descriptor covering exactly the
//!   buffer, big enough for a whole frame (`rx_ok`). While the device holds
//!   a buffer the driver cannot touch it: it is moved into the queue.
//! * **A received length is checked**: a frame the device says is longer
//!   than its buffer, empty, or spread over several buffers is not
//!   returned as a frame.
//! * **Initialization in order**: the device is reset before the admin
//!   queue is given to it (`EnaRegs::phase`), and the I/O queues get
//!   descriptors only once the device has created them and named their
//!   doorbells (`EnaQ::live`).
//!
//! What the device reports (its MAC address and largest MTU, the status of
//! a command, a frame's bytes) has no spec: the proofs hold for any device
//! behaviour. The driver polls; it asks for no interrupt.

#![allow(unused_imports)]

use crate::hw::*;
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

broadcast use {DmaBuf::axiom_dmabuf, vstd::set::group_set_lemmas};

/// The MTU the driver asks for, and the longest Ethernet frame it gives:
/// no FCS, no VLAN tag.
pub const MTU: u32 = 1500;
pub const FRAME_MAX: u32 = 1514;
/// The smallest receive buffer: a whole frame, with room for a VLAN tag.
pub const RX_MIN: u32 = 1536;
/// Get Feature ids (ENA `ena_admin_aq_feature_id`).
pub const FEATURE_DEVICE_ATTRIBUTES: u8 = 1;
pub const FEATURE_MTU_BIT: u32 = 0x4000;  // 1 << ENA_ADMIN_MTU
/// Completion queue entries, in 32-bit words: a transmit completion is 8
/// bytes, a receive completion 16 (ENA `ena_eth_io_tx_cdesc`,
/// `ena_eth_io_rx_cdesc_base`).
pub const TX_CQ_WORDS: u8 = 2;
pub const RX_CQ_WORDS: u8 = 4;

// ---------------------------------------------------------------- queue ----

pub enum Bug {
    /// A completion names an id outside the queue.
    IdOutOfRange,
    /// A completion names an entry that is not in flight (e.g. a duplicate).
    NotInFlight,
}

pub enum QPoll<T> {
    Empty,
    Done { id: u16, token: T, cqe: EnaCqe },
    DeviceBug(Bug),
    /// A device bug was seen earlier; the queue refuses further work.
    Broken,
}

/// One submission ring and its completions, with a caller's token for each
/// entry in flight.
pub struct Queue<T> {
    mem: EnaQ,
    size: u16,
    busy: u16,
    slots: Vec<Option<T>>,
    broken: bool,
}

impl<T> Queue<T> {
    pub closed spec fn wf(&self) -> bool {
        &&& self.mem.size() == self.size as nat
        &&& 2 <= self.size <= ENA_QMAX
        &&& self.mem.live()
        &&& self.slots@.len() == self.size as nat
        &&& self.mem.sq().len() == self.size as nat
        &&& self.mem.tail() < self.size as nat
        &&& self.mem.locked().len() == self.busy as nat
        &&& self.busy < self.size
        &&& forall|i: nat| #[trigger] self.mem.locked().contains(i) ==> i < self.size as nat
        &&& forall|i: nat|
            i < self.size ==> (#[trigger] self.mem.locked().contains(i) <==> self.slots@[i as int] is Some)
    }

    /// The caller's token for each slot's entry in flight.
    pub closed spec fn pending(&self) -> Seq<Option<T>> {
        self.slots@
    }

    /// The entry the device sees in slot `c`.
    pub closed spec fn device_view(&self, c: nat) -> EnaSqe {
        self.mem.sq()[c as int]
    }

    pub closed spec fn kind(&self) -> EnaKind {
        self.mem.kind()
    }

    pub fn new(mem: EnaQ) -> (r: Self)
        requires
            mem.size() == mem.sq().len(),
            2 <= mem.size() <= ENA_QMAX,
            mem.tail() == 0,
            mem.locked() == Set::<nat>::empty(),
            mem.live(),
        ensures
            r.wf(),
            r.kind() == mem.kind(),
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
    pub fn submit(&mut self, bus: &mut Bus, e: EnaSqe, tok: T) -> (r: Result<u16, T>)
        requires
            old(self).wf(),
            ena_sqe_ok(old(self).kind(), e),
        ensures
            final(self).wf(),
            final(self).kind() == old(self).kind(),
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

    /// Check for one completed entry and give its token back.
    pub fn poll(&mut self, bus: &mut Bus) -> (r: QPoll<T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).kind() == old(self).kind(),
            final(self).pending().len() == old(self).pending().len(),
            forall|c: nat| c < old(self).pending().len() && #[trigger] final(self).pending()[c as int] is Some
                ==> final(self).device_view(c) == old(self).device_view(c),
            match r {
                QPoll::Done { id, token, .. } => {
                    &&& (id as nat) < old(self).pending().len()
                    &&& old(self).pending()[id as int] == Some(token)
                    &&& final(self).pending() == old(self).pending().update(id as int, None)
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
        if c.id >= self.size {
            self.broken = true;
            return QPoll::DeviceBug(Bug::IdOutOfRange);
        }
        let ghost old_slots = self.slots@;
        let ghost old_locked = self.mem.locked();
        assert(old_locked.contains(c.id as nat) <==> old_slots[c.id as int] is Some);
        let taken = self.slots[c.id as usize].take();
        match taken {
            None => {
                assert(self.slots@ =~= old_slots);
                self.broken = true;
                QPoll::DeviceBug(Bug::NotInFlight)
            },
            Some(token) => {
                // The device has completed the entry in slot `id`: it no
                // longer reads it.
                assert(old_locked.contains(c.id as nat));
                assert(old_locked.len() != 0);
                self.mem.reclaim(Ghost(c.id as nat));
                self.busy = self.busy - 1;
                proof {
                    assert(self.mem.locked() == old_locked.remove(c.id as nat));
                    assert(old_locked.len() == self.mem.locked().len() + 1);
                    assert(self.slots@ =~= old_slots.update(c.id as int, None));
                    assert forall|i: nat| i < self.size implies (#[trigger] self.mem.locked().contains(i)
                        <==> self.slots@[i as int] is Some) by {
                        if i != c.id as nat {
                            assert(self.slots@[i as int] == old_slots[i as int]);
                        }
                    }
                }
                QPoll::Done { id: c.id, token, cqe: c }
            },
        }
    }
}

// --------------------------------------------------------------- the card --

/// What the device sees for a frame of `n` bytes being sent from `b`: one
/// descriptor, the frame at the start of the buffer, no longer than it.
pub open spec fn tx_ok(b: DmaBuf, n: nat, e: EnaSqe) -> bool {
    &&& e == EnaSqe::Buf { addr: b.addr(), len: n as u16 }
    &&& 0 < n <= FRAME_MAX
    &&& n <= b.len()
}

/// What the device sees for a posted receive buffer `b`: one descriptor
/// covering exactly the buffer, big enough for a whole frame.
pub open spec fn rx_ok(b: DmaBuf, e: EnaSqe) -> bool {
    &&& e == EnaSqe::Buf { addr: b.addr(), len: b.len() as u16 }
    &&& RX_MIN <= b.len() <= 0xffff
}

/// `InitErr::AdminFailed`'s status when no completion came.
pub const ADMIN_NO_COMPLETION: u16 = 0x100;

pub enum InitErr {
    /// The device did not reset, or did not take its admin queue.
    NotReady,
    /// An admin command failed, timed out or the queue broke: which
    /// (`cmd`: 1 Get Feature device attributes; 2 and 3 Create CQ and
    /// Create SQ for transmit, 4 and 5 for receive) and the status its
    /// completion gave (`ADMIN_NO_COMPLETION`: none came, or the queue
    /// broke).
    AdminFailed { cmd: u8, status: u16 },
    /// The device's largest MTU is below 1500 bytes.
    MtuTooSmall,
    /// The device named a doorbell outside its registers.
    BadDoorbell,
    OutOfDmaMemory,
}

pub enum Rx {
    Empty,
    /// A frame of `len` bytes at the start of `buf`.
    Frame { buf: DmaBuf, len: u32 },
    /// The device returned `buf` with a length that does not fit it, or as
    /// one piece of a frame spread over several buffers (dropped).
    BadLength { buf: DmaBuf },
    DeviceBug,
    Broken,
}

/// Polls of the admin queue before an admin command counts as lost.
pub const ADMIN_POLLS: u64 = 1 << 28;

/// Run one admin command to completion: its status (0: success) and the
/// response's dwords 2 to 10, or `None` if the queue is full or broken, the
/// device misbehaved, or no completion came.
fn admin_run(bus: &mut Bus, admin: &mut Queue<()>, e: EnaSqe) -> (r: Option<(u8, [u32; 9])>)
    requires
        old(admin).wf(),
        old(admin).kind() == EnaKind::Admin,
        ena_sqe_ok(EnaKind::Admin, e),
    ensures
        final(admin).wf(),
        final(admin).kind() == EnaKind::Admin,
{
    let id = match admin.submit(bus, e, ()) {
        Ok(c) => c,
        Err(_) => return None,
    };
    let mut n: u64 = 0;
    while n < ADMIN_POLLS
        invariant
            admin.wf(),
            admin.kind() == EnaKind::Admin,
        decreases ADMIN_POLLS - n,
    {
        match admin.poll(bus) {
            QPoll::Empty => {},
            QPoll::Done { id: done, cqe, .. } => {
                if done == id {
                    return Some((cqe.status, cqe.w));
                }
                // Another command's late completion: not this one.
            },
            _ => return None,
        }
        n = n + 1;
    }
    None
}

/// Create an I/O queue on the device (its completion queue, then the
/// submission queue on it) and take the doorbell it names.
fn create_io(bus: &mut Bus, admin: &mut Queue<()>, regs: &EnaRegs, q: &mut EnaQ, tx: bool) -> (r: Result<(), InitErr>)
    requires
        old(admin).wf(),
        old(admin).kind() == EnaKind::Admin,
        old(q).kind() != EnaKind::Admin,
    ensures
        final(admin).wf(),
        final(admin).kind() == EnaKind::Admin,
        final(q).kind() == old(q).kind(),
        final(q).size() == old(q).size(),
        final(q).sq() == old(q).sq(),
        final(q).tail() == old(q).tail(),
        final(q).locked() == old(q).locked(),
        r is Ok ==> final(q).live(),
{
    let depth = q.get_size();
    let cq_addr = q.get_cq_addr();
    let sq_addr = q.get_sq_addr();
    if cq_addr >= ENA_ADDR_LIMIT || sq_addr >= ENA_ADDR_LIMIT {
        return Err(InitErr::OutOfDmaMemory);
    }
    let words = if tx { TX_CQ_WORDS } else { RX_CQ_WORDS };
    let at: u8 = if tx { 2 } else { 4 };
    let cq = match admin_run(bus, admin, EnaSqe::CreateCq { addr: cq_addr, depth, words }) {
        Some((0, w)) => (w[0] & 0xffff) as u16,
        Some((s, _)) => return Err(InitErr::AdminFailed { cmd: at, status: s as u16 }),
        None => return Err(InitErr::AdminFailed { cmd: at, status: ADMIN_NO_COMPLETION }),
    };
    let db = match admin_run(bus, admin, EnaSqe::CreateSq { addr: sq_addr, depth, cq, tx }) {
        Some((0, w)) => w[1],
        Some((s, _)) => return Err(InitErr::AdminFailed { cmd: at + 1, status: s as u16 }),
        None => return Err(InitErr::AdminFailed { cmd: at + 1, status: ADMIN_NO_COMPLETION }),
    };
    if q.set_doorbell(regs, db) {
        Ok(())
    } else {
        Err(InitErr::BadDoorbell)
    }
}

pub struct EnaDev {
    regs: EnaRegs,
    /// Kept for the device's lifetime: the device owns its memory.
    #[allow(dead_code)]
    admin: Queue<()>,
    tx: Queue<DmaBuf>,
    rx: Queue<DmaBuf>,
    mac: [u8; 6],
}

impl EnaDev {
    pub closed spec fn wf(&self) -> bool {
        &&& self.admin.wf()
        &&& self.tx.wf()
        &&& self.rx.wf()
        &&& self.admin.kind() == EnaKind::Admin
        &&& self.tx.kind() == EnaKind::Tx
        &&& self.rx.kind() == EnaKind::Rx
        &&& self.regs.phase() is Up
    }

    pub closed spec fn tx_pending(&self) -> Seq<Option<DmaBuf>> {
        self.tx.pending()
    }

    pub closed spec fn rx_pending(&self) -> Seq<Option<DmaBuf>> {
        self.rx.pending()
    }

    pub closed spec fn tx_view(&self, c: nat) -> EnaSqe {
        self.tx.device_view(c)
    }

    pub closed spec fn rx_view(&self, c: nat) -> EnaSqe {
        self.rx.device_view(c)
    }

    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    pub fn pci_slot(&self) -> u8 {
        self.regs.pci_slot()
    }

    /// Bring the device up: reset it, give it the admin queue, read its
    /// MAC address and largest MTU (Get Feature, device attributes), ask
    /// for a 1500-byte MTU if it can be set, then create one transmit and
    /// one receive queue of `depth` entries.
    pub fn init(bus: &mut Bus, regs: EnaRegs, alloc: &mut DmaAlloc, depth: u16) -> (r: Result<EnaDev, InitErr>)
        requires
            2 <= depth <= ENA_QMAX,
        ensures
            r matches Ok(d) ==> {
                &&& d.wf()
                &&& forall|i: int| 0 <= i < d.tx_pending().len() ==> d.tx_pending()[i] is None
                &&& forall|i: int| 0 <= i < d.rx_pending().len() ==> d.rx_pending()[i] is None
            },
    {
        let mut regs = regs;
        if !regs.reset(bus) {
            return Err(InitErr::NotReady);
        }
        let amem = match EnaQ::new(bus, alloc, &regs, EnaKind::Admin, ENA_ADMIN_Q) {
            Some(q) => q,
            None => return Err(InitErr::OutOfDmaMemory),
        };
        if !regs.set_admin(bus, &amem) {
            return Err(InitErr::NotReady);
        }
        let mut admin: Queue<()> = Queue::new(amem);

        // The host information page, before anything else (as Linux and
        // iPXE): firmware may refuse to create queues without it. A card
        // that does not take it is not refused for that.
        let host = regs.get_host_info();
        if host < ENA_ADDR_LIMIT {
            let _ = admin_run(bus, &mut admin, EnaSqe::SetHostInfo { addr: host });
        }

        // Device attributes (ENA `ena_admin_device_attr_feature_desc`):
        // the supported features (dword 4), the MAC address (dwords 8, 9)
        // and the largest MTU (dword 10).
        let w = match admin_run(bus, &mut admin, EnaSqe::GetFeature { id: FEATURE_DEVICE_ATTRIBUTES }) {
            Some((0, w)) => w,
            Some((s, _)) => return Err(InitErr::AdminFailed { cmd: 1, status: s as u16 }),
            None => return Err(InitErr::AdminFailed { cmd: 1, status: ADMIN_NO_COMPLETION }),
        };
        let (features, m0, m1, max_mtu) = (w[2], w[6], w[7], w[8]);
        if max_mtu < MTU {
            return Err(InitErr::MtuTooSmall);
        }
        let mac: [u8; 6] = [
            (m0 & 0xff) as u8,
            (m0 >> 8 & 0xff) as u8,
            (m0 >> 16 & 0xff) as u8,
            (m0 >> 24 & 0xff) as u8,
            (m1 & 0xff) as u8,
            (m1 >> 8 & 0xff) as u8,
        ];
        // Receive buffers hold a 1500-byte MTU's frames whole; a device
        // that keeps a larger MTU may split longer frames, which are then
        // dropped (`Rx::BadLength`).
        if features & FEATURE_MTU_BIT != 0 {
            let _ = admin_run(bus, &mut admin, EnaSqe::SetMtu { mtu: MTU });
        }

        let mut tmem = match EnaQ::new(bus, alloc, &regs, EnaKind::Tx, depth) {
            Some(q) => q,
            None => return Err(InitErr::OutOfDmaMemory),
        };
        create_io(bus, &mut admin, &regs, &mut tmem, true)?;
        let mut rmem = match EnaQ::new(bus, alloc, &regs, EnaKind::Rx, depth) {
            Some(q) => q,
            None => return Err(InitErr::OutOfDmaMemory),
        };
        create_io(bus, &mut admin, &regs, &mut rmem, false)?;
        let tx: Queue<DmaBuf> = Queue::new(tmem);
        let rx: Queue<DmaBuf> = Queue::new(rmem);
        Ok(EnaDev { regs, admin, tx, rx, mac })
    }

    /// Send the first `n` bytes of `buf` as one frame. `Err(buf)` gives the
    /// buffer back if the frame is empty, too long, past the buffer's end
    /// or out of the device's reach, or the queue is full.
    pub fn tx_send(&mut self, bus: &mut Bus, buf: DmaBuf, n: u32) -> (r: Result<u16, DmaBuf>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).rx_pending() == old(self).rx_pending(),
            final(self).tx_pending().len() == old(self).tx_pending().len(),
            match r {
                Ok(c) => {
                    let b = final(self).tx_pending()[c as int]->Some_0;
                    &&& (c as nat) < old(self).tx_pending().len()
                    &&& old(self).tx_pending()[c as int] is None
                    &&& final(self).tx_pending() == old(self).tx_pending().update(c as int, Some(b))
                    &&& b.addr() == buf.addr()
                    &&& b.bytes() == buf.bytes()
                    &&& tx_ok(b, n as nat, final(self).tx_view(c as nat))
                },
                Err(back) => final(self).tx_pending() == old(self).tx_pending(),
            },
    {
        let addr = buf.get_addr();
        let len = buf.get_len();
        if n == 0 || n > FRAME_MAX || n > len || addr >= ENA_ADDR_LIMIT - n as u64 {
            return Err(buf);
        }
        let e = EnaSqe::Buf { addr, len: n as u16 };
        let ghost b = buf;
        match self.tx.submit(bus, e, buf) {
            Ok(c) => {
                assert(tx_ok(b, n as nat, self.tx_view(c as nat)));
                Ok(c)
            },
            Err(b) => Err(b),
        }
    }

    /// A transmit buffer the device is done with, if any. A transmit error
    /// the device reports gives the buffer back all the same.
    pub fn tx_poll(&mut self, bus: &mut Bus) -> (r: Option<DmaBuf>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).rx_pending() == old(self).rx_pending(),
            final(self).tx_pending().len() == old(self).tx_pending().len(),
            match r {
                Some(b) => exists|c: nat| #![trigger old(self).tx_pending()[c as int]]
                    c < old(self).tx_pending().len()
                    && old(self).tx_pending()[c as int] == Some(b)
                    && final(self).tx_pending() == old(self).tx_pending().update(c as int, None),
                None => final(self).tx_pending() == old(self).tx_pending(),
            },
    {
        match self.tx.poll(bus) {
            QPoll::Done { id, token, .. } => {
                let _ = id;
                assert(old(self).tx_pending()[id as nat as int] == Some(token));
                Some(token)
            },
            _ => None,
        }
    }

    /// Give the device `buf` to receive a frame into. `Err(buf)` if it is
    /// too small, too large for one descriptor or out of the device's
    /// reach, or the queue is full.
    pub fn rx_post(&mut self, bus: &mut Bus, buf: DmaBuf) -> (r: Result<u16, DmaBuf>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).tx_pending() == old(self).tx_pending(),
            final(self).rx_pending().len() == old(self).rx_pending().len(),
            match r {
                Ok(c) => {
                    let b = final(self).rx_pending()[c as int]->Some_0;
                    &&& (c as nat) < old(self).rx_pending().len()
                    &&& old(self).rx_pending()[c as int] is None
                    &&& final(self).rx_pending() == old(self).rx_pending().update(c as int, Some(b))
                    &&& b.addr() == buf.addr()
                    &&& rx_ok(b, final(self).rx_view(c as nat))
                },
                Err(back) => final(self).rx_pending() == old(self).rx_pending(),
            },
    {
        let addr = buf.get_addr();
        let len = buf.get_len();
        if len < RX_MIN || len > 0xffff || addr >= ENA_ADDR_LIMIT - len as u64 {
            return Err(buf);
        }
        let e = EnaSqe::Buf { addr, len: len as u16 };
        let ghost b = buf;
        match self.rx.submit(bus, e, buf) {
            Ok(c) => {
                assert(rx_ok(b, self.rx_view(c as nat)));
                Ok(c)
            },
            Err(b) => Err(b),
        }
    }

    /// A received frame, if the device has one: its buffer back, and the
    /// frame's length, which lies inside the buffer.
    pub fn rx_poll(&mut self, bus: &mut Bus) -> (r: Rx)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).tx_pending() == old(self).tx_pending(),
            final(self).rx_pending().len() == old(self).rx_pending().len(),
            match r {
                Rx::Frame { buf, len } => {
                    &&& 0 < len <= buf.len()
                    &&& exists|c: nat| #![trigger old(self).rx_pending()[c as int]]
                        c < old(self).rx_pending().len()
                        && old(self).rx_pending()[c as int] == Some(buf)
                        && final(self).rx_pending() == old(self).rx_pending().update(c as int, None)
                },
                Rx::BadLength { buf } => exists|c: nat| #![trigger old(self).rx_pending()[c as int]]
                    c < old(self).rx_pending().len()
                    && old(self).rx_pending()[c as int] == Some(buf)
                    && final(self).rx_pending() == old(self).rx_pending().update(c as int, None),
                _ => final(self).rx_pending() == old(self).rx_pending(),
            },
    {
        match self.rx.poll(bus) {
            QPoll::Empty => Rx::Empty,
            QPoll::Broken => Rx::Broken,
            QPoll::DeviceBug(_) => Rx::DeviceBug,
            QPoll::Done { id, token, cqe } => {
                let _ = id;
                assert(old(self).rx_pending()[id as nat as int] == Some(token));
                let len = cqe.len as u32;
                if len == 0 || len > token.get_len() || !cqe.first || !cqe.last {
                    Rx::BadLength { buf: token }
                } else {
                    Rx::Frame { buf: token, len }
                }
            },
        }
    }

    /// Drop the device's asynchronous events (link changes, keep-alives),
    /// so its event queue never fills. How many there were.
    pub fn events(&mut self, bus: &mut Bus) -> (n: u32)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).tx_pending() == old(self).tx_pending(),
            final(self).rx_pending() == old(self).rx_pending(),
    {
        self.regs.events(bus)
    }
}

} // verus!
