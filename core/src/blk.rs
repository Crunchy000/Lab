//! Verified virtio-blk driver (virtio 1.2 §5.2) on top of the verified virtqueue.
//!
//! Proven here:
//! * Device initialization follows §3.1.1 step by step (the `Transport` phase
//!   preconditions), the driver accepts only features the device offered,
//!   and it does not touch the queue until the device confirms FEATURES_OK.
//! * Every request the device can see is well formed per §5.2.6
//!   (`request_ok`): a 16-byte device-readable header that encodes the right
//!   type and sector, a data buffer whose direction matches the request
//!   (device-writable for reads, device-readable for writes), a 1-byte
//!   device-writable status, and a sector range inside the disk. A cache
//!   flush (§5.2.6, VIRTIO_BLK_T_FLUSH) is sent only when the device offered
//!   FLUSH and the driver accepted it, as the header and the status alone.
//! * Ownership: a request's buffers move into the queue on `submit` and come
//!   back, unchanged, exactly once, from `poll`. While the device holds them
//!   the driver cannot touch them.

#![allow(unused_imports)]

use crate::hw::*;
use crate::virtq::*;
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

broadcast use DmaBuf::axiom_dmabuf;

pub const SECTOR: u32 = 512;
pub const VIRTIO_BLK_T_IN: u32 = 0;
pub const VIRTIO_BLK_T_OUT: u32 = 1;
pub const VIRTIO_BLK_T_FLUSH: u32 = 4;
/// VIRTIO_BLK_F_FLUSH (feature bit 9): the device has a cache that
/// VIRTIO_BLK_T_FLUSH writes out (§5.2.3, §5.2.6.2).
pub const F_BLK_FLUSH: u64 = 0x200;
pub const QSIZE: u16 = 16;

#[derive(Clone, Copy)]
pub enum Kind {
    Read,
    Write,
    /// Write the device's cache out (`req.data` stays with the request but
    /// is not shown to the device; `sector` must be 0).
    Flush,
}

pub open spec fn type_of(k: Kind) -> u32 {
    match k {
        Kind::Read => VIRTIO_BLK_T_IN,
        Kind::Write => VIRTIO_BLK_T_OUT,
        Kind::Flush => VIRTIO_BLK_T_FLUSH,
    }
}

/// The caller's buffers for one request.
pub struct Req {
    pub hdr: DmaBuf,
    pub data: DmaBuf,
    pub status: DmaBuf,
}

/// What the queue holds for an in-flight request.
pub struct Ticket {
    pub req: Req,
    pub kind: Kind,
    pub sector: u64,
}

/// struct virtio_blk_req header: le32 type, le32 reserved, le64 sector.
pub open spec fn hdr_ok(b: Seq<u8>, kind: Kind, sector: u64) -> bool {
    &&& b.len() >= 16
    &&& b.subrange(0, 4) == le32(type_of(kind))
    &&& b.subrange(4, 8) == le32(0)
    &&& b.subrange(8, 16) == le64(sector)
}

/// virtio 1.2 §5.2.6: the request the device sees is well formed. A flush
/// is the header and the status, with no data, and only with FLUSH
/// negotiated (`flush`).
pub open spec fn request_ok(t: Ticket, view: Seq<Buf>, capacity: nat, flush: bool) -> bool {
    if t.kind is Flush {
        &&& flush
        &&& view.len() == 2
        &&& view[0] == Buf { addr: t.req.hdr.addr(), len: 16, write: false }
        &&& view[1] == Buf { addr: t.req.status.addr(), len: 1, write: true }
        &&& hdr_ok(t.req.hdr.bytes(), t.kind, 0)
        &&& t.sector == 0
    } else {
        rw_ok(t, view, capacity)
    }
}

/// A read or a write the device sees is well formed.
pub open spec fn rw_ok(t: Ticket, view: Seq<Buf>, capacity: nat) -> bool {
    &&& view.len() == 3
    &&& view[0] == Buf { addr: t.req.hdr.addr(), len: 16, write: false }
    &&& view[1] == Buf { addr: t.req.data.addr(), len: t.req.data.len() as u32, write: t.kind is Read }
    &&& view[2] == Buf { addr: t.req.status.addr(), len: 1, write: true }
    &&& hdr_ok(t.req.hdr.bytes(), t.kind, t.sector)
    &&& t.req.data.len() > 0
    &&& t.req.data.len() % 512 == 0
    &&& t.sector + t.req.data.len() / 512 <= capacity
}

/// Same request, same buffers (contents of device-written buffers may differ).
pub open spec fn same_request(a: Ticket, b: Ticket) -> bool {
    &&& a.kind == b.kind
    &&& a.sector == b.sector
    &&& a.req.hdr.addr() == b.req.hdr.addr()
    &&& a.req.data.addr() == b.req.data.addr()
    &&& a.req.data.len() == b.req.data.len()
    &&& a.req.status.addr() == b.req.status.addr()
}

pub enum Status {
    Ok,
    IoErr,
    Unsupported,
    /// The device wrote a status byte the spec does not define.
    Bogus(u8),
}

pub enum Completion {
    Empty,
    Done { head: u16, ticket: Ticket, status: Status },
    DeviceBug(Bug),
    Broken,
}

pub enum InitErr {
    NotABlockDevice,
    NoVersion1,
    FeaturesRejected,
    QueueTooSmall,
    OutOfDmaMemory,
}

pub struct BlkDev {
    transport: Transport,
    vq: VirtQueue<Ticket>,
    capacity: u64,
    /// FLUSH was offered and accepted.
    flush: bool,
}

impl BlkDev {
    pub closed spec fn wf(&self) -> bool {
        &&& self.vq.wf()
        &&& self.transport.phase() is Live
    }

    pub closed spec fn pending(&self) -> Seq<Option<Ticket>> {
        self.vq.pending()
    }

    pub closed spec fn device_view(&self, h: nat) -> Seq<Buf> {
        self.vq.device_view(h)
    }

    pub closed spec fn capacity_spec(&self) -> nat {
        self.capacity as nat
    }

    pub fn queue_mem(&self) -> &VqMem {
        self.vq.mem()
    }

    pub fn capacity(&self) -> (r: u64)
        ensures
            r == self.capacity_spec(),
    {
        self.capacity
    }

    pub closed spec fn flush_spec(&self) -> bool {
        self.flush
    }

    /// The device has a write cache and takes flushes: a completed write is
    /// stable only after a flush that completes after it (§5.2.6.2). False:
    /// every completed write is already stable (case 1 of §5.2.6.2, the
    /// device did not offer FLUSH), or the device is trusted to be.
    pub fn can_flush(&self) -> (r: bool)
        ensures
            r == self.flush_spec(),
    {
        self.flush
    }

    /// Bring the device up (virtio 1.2 §3.1.1).
    pub fn init(bus: &mut Bus, transport: Transport, alloc: &mut DmaAlloc) -> (r: Result<BlkDev, InitErr>)
        ensures
            r matches Ok(d) ==> d.wf() && forall|i: int| 0 <= i < d.pending().len() ==> d.pending()[i] is None,
    {
        let mut transport = transport;
        if transport.get_device_id() != BLK_DEVICE {
            return Err(InitErr::NotABlockDevice);
        }
        transport.reset(bus);
        transport.add_status(bus, ACKNOWLEDGE);
        transport.add_status(bus, DRIVER);
        let offered = transport.device_features(bus);
        if offered & F_VERSION_1 == 0 {
            transport.add_status(bus, FAILED);
            return Err(InitErr::NoVersion1);
        }
        // Accept VERSION_1, and FLUSH if offered; nothing else.
        let want = offered & (F_VERSION_1 | F_BLK_FLUSH);
        assert(want & offered == want) by (bit_vector)
            requires
                want == offered & (0x1_0000_0000u64 | 0x200u64),
        ;
        assert(want & 0x1_0000_0000u64 != 0) by (bit_vector)
            requires
                want == offered & (0x1_0000_0000u64 | 0x200u64),
                offered & 0x1_0000_0000u64 != 0,
        ;
        let flush = want & F_BLK_FLUSH != 0;
        transport.set_features(bus, want);
        transport.add_status(bus, FEATURES_OK);
        if !transport.confirm_features(bus) {
            transport.add_status(bus, FAILED);
            return Err(InitErr::FeaturesRejected);
        }
        let qmax = transport.read_queue_max(bus, 0);
        if qmax < QSIZE as u32 {
            transport.add_status(bus, FAILED);
            return Err(InitErr::QueueTooSmall);
        }
        let mem = match VqMem::new(bus, alloc, QSIZE) {
            Some(m) => m,
            None => {
                transport.add_status(bus, FAILED);
                return Err(InitErr::OutOfDmaMemory);
            },
        };
        transport.setup_queue(bus, 0, &mem);
        let vq = VirtQueue::new(mem, QSIZE);
        transport.add_status(bus, DRIVER_OK);
        let capacity = transport.blk_capacity(bus);
        Ok(BlkDev { transport, vq, capacity, flush })
    }

    /// Queue a read or write of `req.data.len() / 512` sectors at `sector`,
    /// or a flush (sector 0; refused unless `can_flush`). For a write, fill
    /// `req.data` first. `Err(req)` gives the buffers back if the request
    /// is malformed or the queue is full.
    pub fn submit(&mut self, bus: &mut Bus, kind: Kind, sector: u64, req: Req) -> (r: Result<u16, Req>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).capacity_spec() == old(self).capacity_spec(),
            final(self).flush_spec() == old(self).flush_spec(),
            match r {
                Ok(h) => {
                    let t = final(self).pending()[h as int]->Some_0;
                    &&& 0 <= h < old(self).pending().len()
                    &&& old(self).pending()[h as int] is None
                    &&& final(self).pending() == old(self).pending().update(h as int, Some(t))
                    &&& t.kind == kind
                    &&& t.sector == sector
                    &&& t.req.data.addr() == req.data.addr()
                    &&& t.req.data.bytes() == req.data.bytes()
                    &&& request_ok(t, final(self).device_view(h as nat), final(self).capacity_spec(), final(self).flush_spec())
                },
                Err(back) => final(self).pending() == old(self).pending(),
            },
    {
        proof {
            self.vq.lemma_pending_len();
        }
        let mut req = req;
        if let Kind::Flush = kind {
            return self.submit_flush(bus, sector, req);
        }
        let dlen = req.data.get_len();
        if req.hdr.get_len() < 16 || req.status.get_len() < 1 || dlen == 0 || dlen % SECTOR != 0 {
            return Err(req);
        }
        let nsec = (dlen / SECTOR) as u64;
        if sector > self.capacity || nsec > self.capacity - sector {
            return Err(req);
        }
        // Build the header while we still own it.
        req.hdr.write_le32(bus, 0, match kind {
            Kind::Read => VIRTIO_BLK_T_IN,
            Kind::Write => VIRTIO_BLK_T_OUT,
            Kind::Flush => VIRTIO_BLK_T_FLUSH,
        });
        req.hdr.write_le32(bus, 4, 0);
        req.hdr.write_le64(bus, 8, sector);
        proof {
            let b = req.hdr.bytes();
            assert(b.subrange(0, 4) =~= le32(type_of(kind)));
            assert(b.subrange(4, 8) =~= le32(0));
            assert(b.subrange(8, 16) =~= le64(sector));
        }
        let device_writes_data = match kind {
            Kind::Read => true,
            Kind::Write => false,
            Kind::Flush => false,
        };
        let mut bufs: Vec<Buf> = Vec::new();
        bufs.push(Buf { addr: req.hdr.get_addr(), len: 16, write: false });
        bufs.push(Buf { addr: req.data.get_addr(), len: dlen, write: device_writes_data });
        bufs.push(Buf { addr: req.status.get_addr(), len: 1, write: true });
        let ticket = Ticket { req, kind, sector };
        let ghost t = ticket;
        match self.vq.submit(bus, &bufs, ticket) {
            Ok(h) => {
                self.transport.notify(bus, 0);
                assert(request_ok(t, self.device_view(h as nat), self.capacity as nat, self.flush)) by {
                    assert(self.device_view(h as nat) == bufs@);
                }
                Ok(h)
            },
            Err(t) => Err(t.req),
        }
    }

    /// A flush: the header (type FLUSH, sector 0) and the status, only if
    /// FLUSH was negotiated.
    fn submit_flush(&mut self, bus: &mut Bus, sector: u64, req: Req) -> (r: Result<u16, Req>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).capacity_spec() == old(self).capacity_spec(),
            final(self).flush_spec() == old(self).flush_spec(),
            match r {
                Ok(h) => {
                    let t = final(self).pending()[h as int]->Some_0;
                    &&& 0 <= h < old(self).pending().len()
                    &&& old(self).pending()[h as int] is None
                    &&& final(self).pending() == old(self).pending().update(h as int, Some(t))
                    &&& t.kind is Flush
                    &&& t.sector == sector
                    &&& t.req.data.addr() == req.data.addr()
                    &&& t.req.data.bytes() == req.data.bytes()
                    &&& request_ok(t, final(self).device_view(h as nat), final(self).capacity_spec(), final(self).flush_spec())
                },
                Err(back) => final(self).pending() == old(self).pending(),
            },
    {
        proof {
            self.vq.lemma_pending_len();
        }
        let mut req = req;
        if !self.flush || sector != 0 || req.hdr.get_len() < 16 || req.status.get_len() < 1 {
            return Err(req);
        }
        req.hdr.write_le32(bus, 0, VIRTIO_BLK_T_FLUSH);
        req.hdr.write_le32(bus, 4, 0);
        req.hdr.write_le64(bus, 8, 0);
        proof {
            let b = req.hdr.bytes();
            assert(b.subrange(0, 4) =~= le32(type_of(Kind::Flush)));
            assert(b.subrange(4, 8) =~= le32(0));
            assert(b.subrange(8, 16) =~= le64(0));
        }
        let mut bufs: Vec<Buf> = Vec::new();
        bufs.push(Buf { addr: req.hdr.get_addr(), len: 16, write: false });
        bufs.push(Buf { addr: req.status.get_addr(), len: 1, write: true });
        let ticket = Ticket { req, kind: Kind::Flush, sector: 0 };
        let ghost t = ticket;
        match self.vq.submit(bus, &bufs, ticket) {
            Ok(h) => {
                self.transport.notify(bus, 0);
                assert(request_ok(t, self.device_view(h as nat), self.capacity as nat, self.flush)) by {
                    assert(self.device_view(h as nat) == bufs@);
                }
                Ok(h)
            },
            Err(t) => Err(t.req),
        }
    }

    /// Check for one completed request and give its buffers back.
    pub fn poll(&mut self, bus: &mut Bus) -> (r: Completion)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).capacity_spec() == old(self).capacity_spec(),
            final(self).flush_spec() == old(self).flush_spec(),
            match r {
                Completion::Done { head, ticket, status } => {
                    &&& 0 <= head < old(self).pending().len()
                    &&& old(self).pending()[head as int] is Some
                    &&& same_request(ticket, old(self).pending()[head as int]->Some_0)
                    &&& final(self).pending() == old(self).pending().update(head as int, None)
                },
                _ => final(self).pending() == old(self).pending(),
            },
    {
        proof {
            self.vq.lemma_pending_len();
        }
        match self.vq.poll(bus) {
            Poll::Empty => Completion::Empty,
            Poll::Broken => Completion::Broken,
            Poll::DeviceBug(b) => Completion::DeviceBug(b),
            Poll::Done { head, token, len } => {
                let mut ticket = token;
                let st = ticket.req.status.read_all(bus);
                let status = if st.len() == 0 {
                    Status::Bogus(0xff)
                } else if st[0] == 0 {
                    Status::Ok
                } else if st[0] == 1 {
                    Status::IoErr
                } else if st[0] == 2 {
                    Status::Unsupported
                } else {
                    Status::Bogus(st[0])
                };
                Completion::Done { head, ticket, status }
            },
        }
    }
}

} // verus!
