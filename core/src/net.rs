//! Verified virtio-net driver (virtio 1.2 §5.1) on the same verified virtqueue.
//!
//! Two queues: receiveq (0) and transmitq (1). Every buffer carries a 12-byte
//! `struct virtio_net_hdr` in front of the Ethernet frame (VERSION_1 layout).
//!
//! Proven here, for any device behaviour:
//! * Initialization follows §3.1.1, accepts only offered features, needs
//!   VERSION_1 and MAC, and sets up both queues before DRIVER_OK.
//! * Every receive buffer the device can see is one device-writable descriptor
//!   big enough for a full frame (§5.1.6.3).
//! * Every transmit buffer the device can see is one device-readable
//!   descriptor covering exactly the header plus the frame, with the header
//!   zeroed (no checksum offload, no GSO; §5.1.6.2).
//! * A received frame length taken from the used ring always lies inside the
//!   buffer it came back in; a length the device made up is rejected.
//! * Buffers go back to the caller exactly once, from the queue they were
//!   posted on.

#![allow(unused_imports)]

use crate::hw::*;
use crate::virtq::*;
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

broadcast use DmaBuf::axiom_dmabuf;

pub const NET_HDR: u32 = 12;
/// Largest Ethernet frame without FCS (1500-byte MTU).
pub const FRAME_MAX: u32 = 1514;
pub const RX_MIN: u32 = 1526;  // NET_HDR + FRAME_MAX
/// VIRTIO_NET_F_MAC (feature bit 5).
pub const F_MAC: u64 = 0x20;
pub const NET_QSIZE: u16 = 64;
pub const RXQ: u16 = 0;
pub const TXQ: u16 = 1;

pub open spec fn zero_hdr() -> Seq<u8> {
    le32(0) + le32(0) + le32(0)
}

/// §5.1.6.3: what the device sees for a posted receive buffer.
pub open spec fn rx_ok(b: DmaBuf, view: Seq<Buf>) -> bool {
    &&& view.len() == 1
    &&& view[0] == Buf { addr: b.addr(), len: b.len() as u32, write: true }
    &&& b.len() >= RX_MIN
}

/// §5.1.6.2: what the device sees for a frame of `n` bytes being sent.
pub open spec fn tx_ok(b: DmaBuf, n: nat, view: Seq<Buf>) -> bool {
    &&& view.len() == 1
    &&& view[0] == Buf { addr: b.addr(), len: (NET_HDR + n) as u32, write: false }
    &&& 0 < n <= FRAME_MAX
    &&& NET_HDR + n <= b.len()
    &&& b.bytes().subrange(0, 12) == zero_hdr()
}

pub enum InitErr {
    NotANetDevice,
    MissingFeatures,
    FeaturesRejected,
    QueueTooSmall,
    OutOfDmaMemory,
}

pub enum Rx {
    Empty,
    /// A frame of `len` bytes at offset NET_HDR of `buf`.
    Frame { buf: DmaBuf, len: u32 },
    /// The device returned `buf` with a length that does not fit it.
    BadLength { buf: DmaBuf },
    DeviceBug,
    Broken,
}

pub struct NetDev {
    transport: Transport,
    rx: VirtQueue<DmaBuf>,
    tx: VirtQueue<DmaBuf>,
    mac: [u8; 6],
}

impl NetDev {
    pub closed spec fn wf(&self) -> bool {
        &&& self.rx.wf()
        &&& self.tx.wf()
        &&& self.transport.phase() is Live
    }

    pub closed spec fn rx_pending(&self) -> Seq<Option<DmaBuf>> {
        self.rx.pending()
    }

    pub closed spec fn tx_pending(&self) -> Seq<Option<DmaBuf>> {
        self.tx.pending()
    }

    pub closed spec fn rx_view(&self, h: nat) -> Seq<Buf> {
        self.rx.device_view(h)
    }

    pub closed spec fn tx_view(&self, h: nat) -> Seq<Buf> {
        self.tx.device_view(h)
    }

    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// Bring the device up with both queues (virtio 1.2 §3.1.1, §5.1.5).
    pub fn init(bus: &mut Bus, transport: Transport, alloc: &mut DmaAlloc) -> (r: Result<NetDev, InitErr>)
        ensures
            r matches Ok(d) ==> d.wf(),
    {
        let mut transport = transport;
        if transport.get_device_id() != NET_DEVICE {
            return Err(InitErr::NotANetDevice);
        }
        transport.reset(bus);
        transport.add_status(bus, ACKNOWLEDGE);
        transport.add_status(bus, DRIVER);
        let offered = transport.device_features(bus);
        if offered & F_VERSION_1 == 0 || offered & F_MAC == 0 {
            transport.add_status(bus, FAILED);
            return Err(InitErr::MissingFeatures);
        }
        // Accept VERSION_1 and MAC, nothing else (no offloads, no merged buffers).
        let want = offered & 0x1_0000_0020u64;  // F_VERSION_1 | F_MAC
        assert(want & offered == want) by (bit_vector)
            requires
                want == offered & 0x1_0000_0020u64,
        ;
        assert(want & 0x1_0000_0000u64 != 0) by (bit_vector)
            requires
                want == offered & 0x1_0000_0020u64,
                offered & 0x1_0000_0000u64 != 0,
        ;
        transport.set_features(bus, want);
        transport.add_status(bus, FEATURES_OK);
        if !transport.confirm_features(bus) {
            transport.add_status(bus, FAILED);
            return Err(InitErr::FeaturesRejected);
        }
        let rmax = transport.read_queue_max(bus, RXQ);
        let tmax = transport.read_queue_max(bus, TXQ);
        if rmax < NET_QSIZE as u32 || tmax < NET_QSIZE as u32 {
            transport.add_status(bus, FAILED);
            return Err(InitErr::QueueTooSmall);
        }
        let rmem = match VqMem::new(bus, alloc, NET_QSIZE) {
            Some(m) => m,
            None => {
                transport.add_status(bus, FAILED);
                return Err(InitErr::OutOfDmaMemory);
            },
        };
        let tmem = match VqMem::new(bus, alloc, NET_QSIZE) {
            Some(m) => m,
            None => {
                transport.add_status(bus, FAILED);
                return Err(InitErr::OutOfDmaMemory);
            },
        };
        transport.setup_queue(bus, RXQ, &rmem);
        transport.setup_queue(bus, TXQ, &tmem);
        let rx = VirtQueue::new(rmem, NET_QSIZE);
        let tx = VirtQueue::new(tmem, NET_QSIZE);
        transport.add_status(bus, DRIVER_OK);
        let mac = transport.net_mac(bus);
        Ok(NetDev { transport, rx, tx, mac })
    }

    /// Give the device an empty buffer to receive into. `Err(buf)` if it is
    /// too small or the queue is full. The device is not told: `kick_rx`
    /// once after a batch (each notification is a write to the device, a VM
    /// exit under KVM).
    pub fn rx_post(&mut self, bus: &mut Bus, buf: DmaBuf) -> (r: Result<u16, DmaBuf>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).tx_pending() == old(self).tx_pending(),
            match r {
                Ok(h) => {
                    &&& 0 <= h < old(self).rx_pending().len()
                    &&& old(self).rx_pending()[h as int] is None
                    &&& final(self).rx_pending() == old(self).rx_pending().update(h as int, Some(buf))
                    &&& rx_ok(buf, final(self).rx_view(h as nat))
                },
                Err(b) => b == buf && final(self).rx_pending() == old(self).rx_pending(),
            },
    {
        proof {
            self.rx.lemma_pending_len();
        }
        let len = buf.get_len();
        if len < RX_MIN {
            return Err(buf);
        }
        let mut bufs: Vec<Buf> = Vec::new();
        bufs.push(Buf { addr: buf.get_addr(), len, write: true });
        self.rx.submit(bus, &bufs, buf)
    }

    /// Take one received frame, if any.
    pub fn rx_poll(&mut self, bus: &mut Bus) -> (r: Rx)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).tx_pending() == old(self).tx_pending(),
            match r {
                Rx::Frame { buf, len } => {
                    &&& NET_HDR + len <= buf.len()
                    &&& exists|h: int|
                        0 <= h < old(self).rx_pending().len() && old(self).rx_pending()[h] == Some(buf)
                            && final(self).rx_pending() == old(self).rx_pending().update(h, None)
                },
                Rx::BadLength { buf } => exists|h: int|
                    0 <= h < old(self).rx_pending().len() && old(self).rx_pending()[h] == Some(buf)
                        && final(self).rx_pending() == old(self).rx_pending().update(h, None),
                _ => final(self).rx_pending() == old(self).rx_pending(),
            },
    {
        proof {
            self.rx.lemma_pending_len();
        }
        match self.rx.poll(bus) {
            Poll::Empty => Rx::Empty,
            Poll::Broken => Rx::Broken,
            Poll::DeviceBug(_) => Rx::DeviceBug,
            Poll::Done { head, token, len } => {
                assert(old(self).rx_pending()[head as int] == Some(token));
                // `len` is what the device says it wrote: header plus frame.
                if len < NET_HDR || len > token.get_len() {
                    return Rx::BadLength { buf: token };
                }
                Rx::Frame { buf: token, len: len - NET_HDR }
            },
        }
    }

    /// Send the frame of `n` bytes that the caller wrote at offset NET_HDR of
    /// `buf`. `Err(buf)` if it does not fit or the queue is full. The device
    /// is not told: `kick_tx` once after a batch.
    pub fn tx_send(&mut self, bus: &mut Bus, buf: DmaBuf, n: u32) -> (r: Result<u16, DmaBuf>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).rx_pending() == old(self).rx_pending(),
            match r {
                Ok(h) => {
                    let b = final(self).tx_pending()[h as int]->Some_0;
                    &&& 0 <= h < old(self).tx_pending().len()
                    &&& old(self).tx_pending()[h as int] is None
                    &&& final(self).tx_pending() == old(self).tx_pending().update(h as int, Some(b))
                    &&& b.addr() == buf.addr()
                    &&& tx_ok(b, n as nat, final(self).tx_view(h as nat))
                },
                Err(b) => b.addr() == buf.addr() && final(self).tx_pending() == old(self).tx_pending(),
            },
    {
        proof {
            self.tx.lemma_pending_len();
        }
        let mut buf = buf;
        let len = buf.get_len();
        if n == 0 || n > FRAME_MAX || len < NET_HDR || n > len - NET_HDR {
            return Err(buf);
        }
        // virtio_net_hdr: no checksum offload, no GSO.
        buf.write_le32(bus, 0, 0);
        buf.write_le32(bus, 4, 0);
        buf.write_le32(bus, 8, 0);
        assert(buf.bytes().subrange(0, 12) =~= zero_hdr());
        let mut bufs: Vec<Buf> = Vec::new();
        bufs.push(Buf { addr: buf.get_addr(), len: NET_HDR + n, write: false });
        let ghost b = buf;
        match self.tx.submit(bus, &bufs, buf) {
            Ok(h) => {
                assert(tx_ok(b, n as nat, self.tx_view(h as nat)));
                Ok(h)
            },
            Err(b) => Err(b),
        }
    }

    /// Reclaim one sent buffer, if the device is done with it.
    pub fn tx_poll(&mut self, bus: &mut Bus) -> (r: Option<DmaBuf>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).rx_pending() == old(self).rx_pending(),
            match r {
                Some(buf) => exists|h: int|
                    0 <= h < old(self).tx_pending().len() && old(self).tx_pending()[h] == Some(buf)
                        && final(self).tx_pending() == old(self).tx_pending().update(h, None),
                None => final(self).tx_pending() == old(self).tx_pending(),
            },
    {
        proof {
            self.tx.lemma_pending_len();
        }
        match self.tx.poll(bus) {
            Poll::Done { head, token, len } => {
                assert(old(self).tx_pending()[head as int] == Some(token));
                Some(token)
            },
            _ => None,
        }
    }

    /// Ask the device to raise its interrupt when a frame arrives (`on`), or
    /// not (how it starts). A hint to the device: what is pending, and what
    /// the device sees of it, is as it was.
    pub fn rx_interrupts(&mut self, bus: &mut Bus, on: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).rx_pending() == old(self).rx_pending(),
            final(self).tx_pending() == old(self).tx_pending(),
            forall|h: nat| #[trigger] final(self).rx_view(h) == old(self).rx_view(h),
            forall|h: nat| #[trigger] final(self).tx_view(h) == old(self).tx_view(h),
    {
        self.rx.set_interrupts(bus, on);
    }

    /// Tell the device of the receive buffers posted since the last time,
    /// unless it said it needs no telling (`VirtQueue::notify_wanted`). What
    /// is pending, and what the device sees of it, is as it was.
    pub fn kick_rx(&mut self, bus: &mut Bus)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).rx_pending() == old(self).rx_pending(),
            final(self).tx_pending() == old(self).tx_pending(),
            forall|h: nat| #[trigger] final(self).rx_view(h) == old(self).rx_view(h),
            forall|h: nat| #[trigger] final(self).tx_view(h) == old(self).tx_view(h),
    {
        if self.rx.notify_wanted(bus) {
            self.transport.notify(bus, RXQ);
        }
    }

    /// Tell the device of the frames queued to send since the last time,
    /// unless it said it needs no telling. As `kick_rx`.
    pub fn kick_tx(&mut self, bus: &mut Bus)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).rx_pending() == old(self).rx_pending(),
            final(self).tx_pending() == old(self).tx_pending(),
            forall|h: nat| #[trigger] final(self).rx_view(h) == old(self).rx_view(h),
            forall|h: nat| #[trigger] final(self).tx_view(h) == old(self).tx_view(h),
    {
        if self.tx.notify_wanted(bus) {
            self.transport.notify(bus, TXQ);
        }
    }

    /// Tell the device its interrupt has been seen: the line stays low until
    /// its next event.
    pub fn ack_interrupts(&mut self, bus: &mut Bus)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).rx_pending() == old(self).rx_pending(),
            final(self).tx_pending() == old(self).tx_pending(),
            forall|h: nat| #[trigger] final(self).rx_view(h) == old(self).rx_view(h),
            forall|h: nat| #[trigger] final(self).tx_view(h) == old(self).tx_view(h),
    {
        self.transport.ack_interrupts(bus);
    }

    /// The interrupt controller's number for the device's interrupt line.
    pub fn interrupt_id(&self) -> u32 {
        self.transport.interrupt_id()
    }

    /// Queue `q`'s interrupt (0: none) and whether it is edge-triggered (an
    /// MSI-X vector of its own on virtio-pci) or a level line shared by the
    /// device's queues (PCI INTx).
    pub fn queue_interrupt(&self, q: u16) -> (u32, bool) {
        self.transport.queue_interrupt(q)
    }
}

} // verus!
