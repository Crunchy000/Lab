//! Verified virtio-rng driver (virtio 1.2 §5.4): the machine's entropy source.
//!
//! One queue. The driver posts an empty device-writable buffer; the device
//! fills some or all of it with random bytes and returns it.
//!
//! Proven here, for any device behaviour:
//! * Initialization follows §3.1.1, accepts only VERSION_1, and sets up the
//!   queue before DRIVER_OK.
//! * Every buffer the device can see is one device-writable descriptor
//!   covering exactly the buffer the caller gave (§5.4.6).
//! * The number of random bytes taken from the used ring always lies inside
//!   the buffer it came back in; a length the device made up is rejected.
//! * Buffers go back to the caller exactly once.

#![allow(unused_imports)]

use crate::hw::*;
use crate::virtq::*;
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

broadcast use DmaBuf::axiom_dmabuf;

pub const RNG_QSIZE: u16 = 8;
pub const REQUESTQ: u16 = 0;

/// §5.4.6: what the device sees for a posted buffer.
pub open spec fn rng_ok(b: DmaBuf, view: Seq<Buf>) -> bool {
    &&& view.len() == 1
    &&& view[0] == Buf { addr: b.addr(), len: b.len() as u32, write: true }
    &&& b.len() > 0
}

pub enum InitErr {
    NotAnRngDevice,
    MissingFeatures,
    FeaturesRejected,
    QueueTooSmall,
    OutOfDmaMemory,
}

pub enum Entropy {
    Empty,
    /// `len` random bytes at the start of `buf`.
    Bytes { buf: DmaBuf, len: u32 },
    /// The device returned `buf` with a length that does not fit it.
    BadLength { buf: DmaBuf },
    DeviceBug,
    Broken,
}

pub struct RngDev {
    transport: Transport,
    q: VirtQueue<DmaBuf>,
}

impl RngDev {
    pub closed spec fn wf(&self) -> bool {
        &&& self.q.wf()
        &&& self.transport.phase() is Live
    }

    pub closed spec fn pending(&self) -> Seq<Option<DmaBuf>> {
        self.q.pending()
    }

    pub closed spec fn view(&self, h: nat) -> Seq<Buf> {
        self.q.device_view(h)
    }

    /// Bring the device up (virtio 1.2 §3.1.1, §5.4.5).
    pub fn init(bus: &mut Bus, transport: Transport, alloc: &mut DmaAlloc) -> (r: Result<RngDev, InitErr>)
        ensures
            r matches Ok(d) ==> d.wf(),
    {
        let mut transport = transport;
        if transport.get_device_id() != RNG_DEVICE {
            return Err(InitErr::NotAnRngDevice);
        }
        transport.reset(bus);
        transport.add_status(bus, ACKNOWLEDGE);
        transport.add_status(bus, DRIVER);
        let offered = transport.device_features(bus);
        if offered & F_VERSION_1 == 0 {
            transport.add_status(bus, FAILED);
            return Err(InitErr::MissingFeatures);
        }
        // VERSION_1 and nothing else: the device has no other features.
        let want = offered & 0x1_0000_0000u64;
        assert(want & offered == want) by (bit_vector)
            requires
                want == offered & 0x1_0000_0000u64,
        ;
        assert(want & 0x1_0000_0000u64 != 0) by (bit_vector)
            requires
                want == offered & 0x1_0000_0000u64,
                offered & 0x1_0000_0000u64 != 0,
        ;
        transport.set_features(bus, want);
        transport.add_status(bus, FEATURES_OK);
        if !transport.confirm_features(bus) {
            transport.add_status(bus, FAILED);
            return Err(InitErr::FeaturesRejected);
        }
        let max = transport.read_queue_max(bus, REQUESTQ);
        if max < RNG_QSIZE as u32 {
            transport.add_status(bus, FAILED);
            return Err(InitErr::QueueTooSmall);
        }
        let mem = match VqMem::new(bus, alloc, RNG_QSIZE) {
            Some(m) => m,
            None => {
                transport.add_status(bus, FAILED);
                return Err(InitErr::OutOfDmaMemory);
            },
        };
        transport.setup_queue(bus, REQUESTQ, &mem);
        let q = VirtQueue::new(mem, RNG_QSIZE);
        transport.add_status(bus, DRIVER_OK);
        Ok(RngDev { transport, q })
    }

    /// Ask the device to fill `buf` with random bytes. `Err(buf)` if the
    /// buffer is empty or the queue is full.
    pub fn request(&mut self, bus: &mut Bus, buf: DmaBuf) -> (r: Result<u16, DmaBuf>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            match r {
                Ok(h) => {
                    &&& 0 <= h < old(self).pending().len()
                    &&& old(self).pending()[h as int] is None
                    &&& final(self).pending() == old(self).pending().update(h as int, Some(buf))
                    &&& rng_ok(buf, final(self).view(h as nat))
                },
                Err(b) => b == buf && final(self).pending() == old(self).pending(),
            },
    {
        proof {
            self.q.lemma_pending_len();
        }
        let len = buf.get_len();
        if len == 0 {
            return Err(buf);
        }
        let mut bufs: Vec<Buf> = Vec::new();
        bufs.push(Buf { addr: buf.get_addr(), len, write: true });
        match self.q.submit(bus, &bufs, buf) {
            Ok(h) => {
                self.transport.notify(bus, REQUESTQ);
                Ok(h)
            },
            Err(b) => Err(b),
        }
    }

    /// Take one filled buffer, if the device has returned one.
    pub fn poll(&mut self, bus: &mut Bus) -> (r: Entropy)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            match r {
                Entropy::Bytes { buf, len } => {
                    &&& len <= buf.len()
                    &&& exists|h: int|
                        0 <= h < old(self).pending().len() && old(self).pending()[h] == Some(buf)
                            && final(self).pending() == old(self).pending().update(h, None)
                },
                Entropy::BadLength { buf } => exists|h: int|
                    0 <= h < old(self).pending().len() && old(self).pending()[h] == Some(buf)
                        && final(self).pending() == old(self).pending().update(h, None),
                _ => final(self).pending() == old(self).pending(),
            },
    {
        proof {
            self.q.lemma_pending_len();
        }
        match self.q.poll(bus) {
            Poll::Empty => Entropy::Empty,
            Poll::Broken => Entropy::Broken,
            Poll::DeviceBug(_) => Entropy::DeviceBug,
            Poll::Done { head, token, len } => {
                assert(old(self).pending()[head as int] == Some(token));
                // `len` is what the device says it wrote.
                if len > token.get_len() {
                    return Entropy::BadLength { buf: token };
                }
                Entropy::Bytes { buf: token, len }
            },
        }
    }
}

} // verus!
