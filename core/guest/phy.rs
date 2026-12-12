//! Unverified glue: the network card as a plain frame interface
//! (`recv_frame`, `send_frame`), on the verified virtio-net driver
//! (`../src/net.rs`) or, where there is no virtio-net card (AWS Nitro), the
//! verified ENA driver (`../src/ena.rs`), which is polled: it has no
//! interrupt to wake an idle core, so the core naps on a short timer. No TCP/IP code here;
//! `phy_smoltcp.rs` adapts it to smoltcp for the standalone picoserve build.
//!
//! The driver's preconditions are erased in this plain-Rust build, so this
//! file keeps them by construction: every buffer is `BUF_LEN` bytes (enough
//! for header + full frame, and an ENA's smallest receive buffer), frames handed to `tx_send` are at most
//! FRAME_MAX bytes, and the device is only used after `init` succeeded.

use alloc::vec;
use alloc::vec::Vec;

use crate::ena::{self, EnaDev};
use crate::hw::{Bus, DmaAlloc, DmaBuf, EnaRegs, Transport};
use crate::net::{self, NetDev, Rx, FRAME_MAX, NET_HDR, NET_QSIZE, RX_MIN};

const BUF_LEN: u32 = 1536;
/// Transmit buffers: one per entry of the transmit queue, so a burst the
/// size of the queue never finds them all in flight.
const TX_BUFS: usize = NET_QSIZE as usize;
/// How long `send_frame` waits for the card to give a transmit buffer back
/// when every one is in flight. A frame refused here is lost, and a TCP
/// segment lost here costs its sender a retransmission timeout: smoltcp's
/// (in the app) is at least a second. The card returns buffers within
/// microseconds (vhost-net on another core, or QEMU's I/O thread), so a
/// short wait almost always gets one.
const TX_WAIT_US: u64 = 2_000;
/// Entries in each of an ENA's rings, and the receive buffers kept posted:
/// the whole ring (an ENA is polled, `core.rs` `POLL_US`; what arrives
/// while the ring is full is dropped).
const ENA_RING: u16 = 256;
const ENA_RX_BUFS: usize = ENA_RING as usize;

#[derive(Default, Clone, Copy)]
pub struct Stats {
    pub rx_frames: u64,
    pub tx_frames: u64,
    /// Used-ring entries the verified queue refused (bad id, bad length...).
    pub device_faults: u64,
    /// Frames dropped because no transmit buffer came back in time.
    pub tx_dropped: u64,
}

/// The card under the frame interface.
enum Card {
    Virtio(NetDev),
    Ena(EnaDev),
}

/// The network card, virtio-net or ENA (the name is from when it was only
/// virtio-net).
pub struct VirtioNet {
    bus: Bus,
    dev: Card,
    /// Transmit buffers the device has given back.
    tx_free: Vec<DmaBuf>,
    pub stats: Stats,
    broken: bool,
}

pub enum Err {
    NoDevice,
    Init(net::InitErr),
    EnaInit(ena::InitErr),
    OutOfDmaMemory,
}

impl Err {
    /// What went wrong, for the console: the step and, for an ENA admin
    /// command, the status its completion gave.
    pub fn describe(&self) -> alloc::string::String {
        use alloc::format;
        match self {
            Err::NoDevice => "no network device".into(),
            Err::OutOfDmaMemory => "out of DMA memory for its buffers".into(),
            Err::Init(e) => format!(
                "virtio-net: {}",
                match e {
                    net::InitErr::NotANetDevice => "not a network device",
                    net::InitErr::MissingFeatures => "a feature it needs is missing",
                    net::InitErr::FeaturesRejected => "the features were refused",
                    net::InitErr::QueueTooSmall => "a queue is too small",
                    net::InitErr::OutOfDmaMemory => "out of DMA memory",
                }
            ),
            Err::EnaInit(e) => match e {
                ena::InitErr::NotReady => "ENA: the device did not reset, or did not take its admin queue (not ready, or a fatal error)".into(),
                ena::InitErr::AdminFailed { cmd, status } => {
                    let what = match cmd {
                        1 => "Get Feature (device attributes)",
                        2 => "Create CQ (transmit)",
                        3 => "Create SQ (transmit)",
                        4 => "Create CQ (receive)",
                        5 => "Create SQ (receive)",
                        _ => "an admin command",
                    };
                    if *status == ena::ADMIN_NO_COMPLETION {
                        format!("ENA: admin command {what}: no completion (timed out, or the admin queue broke)")
                    } else {
                        format!("ENA: admin command {what} failed with status {status}")
                    }
                }
                ena::InitErr::MtuTooSmall => "ENA: its largest MTU is below 1500".into(),
                ena::InitErr::BadDoorbell => "ENA: it named a doorbell outside its registers".into(),
                ena::InitErr::OutOfDmaMemory => "ENA: out of DMA memory (or a queue out of its reach)".into(),
            },
        }
    }
}

/// The ENA's registers, read again, for the console after bringing it up
/// failed (`EnaRegs::report`).
pub fn ena_report(mut bus: Bus, alloc: &mut DmaAlloc) -> Option<alloc::string::String> {
    EnaRegs::find(&mut bus, alloc).map(|mut r| r.report(&mut bus))
}

impl VirtioNet {
    pub fn new(mut bus: Bus, alloc: &mut DmaAlloc) -> Result<(VirtioNet, &'static str), Err> {
        let (dev, what) = match Transport::find_net(&mut bus) {
            Some(t) => {
                let what = t.describe();
                let mut dev = NetDev::init(&mut bus, t, alloc).map_err(Err::Init)?;
                // Fill the receive queue; keep the rest of the buffers for sending.
                for _ in 0..NET_QSIZE {
                    let b = alloc.alloc(BUF_LEN, 64).ok_or(Err::OutOfDmaMemory)?;
                    if dev.rx_post(&mut bus, b).is_err() {
                        break;
                    }
                }
                dev.kick_rx(&mut bus);
                (Card::Virtio(dev), what)
            }
            None => {
                let regs = EnaRegs::find(&mut bus, alloc).ok_or(Err::NoDevice)?;
                let what = regs.describe();
                let mut dev = EnaDev::init(&mut bus, regs, alloc, ENA_RING).map_err(Err::EnaInit)?;
                for _ in 0..ENA_RX_BUFS {
                    let b = alloc.alloc(BUF_LEN, 64).ok_or(Err::OutOfDmaMemory)?;
                    if dev.rx_post(&mut bus, b).is_err() {
                        break;
                    }
                }
                (Card::Ena(dev), what)
            }
        };
        let mut tx_free = Vec::new();
        for _ in 0..TX_BUFS {
            tx_free.push(alloc.alloc(BUF_LEN, 64).ok_or(Err::OutOfDmaMemory)?);
        }
        let stats = Stats::default();
        Ok((VirtioNet { bus, dev, tx_free, stats, broken: false }, what))
    }

    pub fn mac(&self) -> [u8; 6] {
        match &self.dev {
            Card::Virtio(d) => d.mac(),
            Card::Ena(d) => d.mac(),
        }
    }

    /// Where a frame starts in a buffer: after virtio-net's header, or at
    /// the start for an ENA.
    fn hdr(&self) -> u32 {
        match self.dev {
            Card::Virtio(_) => NET_HDR,
            Card::Ena(_) => 0,
        }
    }

    pub fn tx_room(&mut self) -> usize {
        self.reclaim_tx();
        self.tx_free.len()
    }

    pub fn reclaim_tx(&mut self) {
        loop {
            let b = match &mut self.dev {
                Card::Virtio(d) => d.tx_poll(&mut self.bus),
                Card::Ena(d) => d.tx_poll(&mut self.bus),
            };
            let Some(b) = b else { break };
            self.tx_free.push(b);
        }
        // An ENA's events (link changes, keep-alives) are dropped here, so
        // its event queue never fills.
        if let Card::Ena(d) = &mut self.dev {
            d.events(&mut self.bus);
        }
    }

    /// Ask the device to interrupt when a frame arrives (`on`), or not (how
    /// it starts). Never once its receive queue is fenced off.
    pub fn rx_interrupts(&mut self, on: bool) {
        if let Card::Virtio(d) = &mut self.dev {
            if !self.broken || !on {
                d.rx_interrupts(&mut self.bus, on);
            }
        }
    }

    /// The device's interrupt has been seen: its line goes low.
    pub fn ack_interrupts(&mut self) {
        if let Card::Virtio(d) = &mut self.dev {
            d.ack_interrupts(&mut self.bus);
        }
    }

    /// The GIC's number for the device's interrupt line.
    /// (0: none, an ENA, which is polled.)
    pub fn interrupt_id(&self) -> u32 {
        match &self.dev {
            Card::Virtio(d) => d.interrupt_id(),
            Card::Ena(_) => 0,
        }
    }

    /// The GIC's number for queue `q`'s interrupt (0: none), and whether it
    /// is edge-triggered (an MSI-X vector: virtio-pci gives each queue its
    /// own, which a core can be sent alone) or a level line.
    pub fn queue_interrupt(&self, q: u16) -> (u32, bool) {
        match &self.dev {
            Card::Virtio(d) => d.queue_interrupt(q),
            Card::Ena(_) => (0, false),
        }
    }

    /// One received frame, copied out of its DMA buffer; the buffer goes
    /// straight back to the device.
    pub fn recv_frame(&mut self) -> Option<Vec<u8>> {
        loop {
            if self.broken {
                return None;
            }
            let hdr = self.hdr();
            let r = match &mut self.dev {
                Card::Virtio(d) => d.rx_poll(&mut self.bus),
                Card::Ena(d) => match d.rx_poll(&mut self.bus) {
                    ena::Rx::Empty => Rx::Empty,
                    ena::Rx::Frame { buf, len } => Rx::Frame { buf, len },
                    ena::Rx::BadLength { buf } => Rx::BadLength { buf },
                    ena::Rx::DeviceBug => Rx::DeviceBug,
                    ena::Rx::Broken => Rx::Broken,
                },
            };
            match r {
                Rx::Empty => return None,
                Rx::Frame { mut buf, len } => {
                    let frame = buf.read_range(&mut self.bus, hdr, len);
                    self.rx_post(buf);
                    self.stats.rx_frames = self.stats.rx_frames.wrapping_add(1);
                    return Some(frame);
                }
                Rx::BadLength { buf } => {
                    self.stats.device_faults = self.stats.device_faults.wrapping_add(1);
                    self.rx_post(buf);
                }
                Rx::DeviceBug | Rx::Broken => {
                    self.stats.device_faults = self.stats.device_faults.wrapping_add(1);
                    self.broken = true;
                    crate::println!("net: device misbehaved, receive queue fenced off");
                }
            }
        }
    }

    /// Give a receive buffer back to the card, and tell it unless it needs
    /// no telling (`VIRTQ_USED_F_NO_NOTIFY`: it is already working through
    /// the queue, and a notification would be a VM exit under KVM for
    /// nothing). Holding the notification back to the end of a batch as
    /// well gained nothing on the Pi with keep-alive load and cost 11% with a
    /// new connection per request, so each buffer and frame is told at once.
    fn rx_post(&mut self, buf: DmaBuf) {
        let _ = match &mut self.dev {
            Card::Virtio(d) => {
                let r = d.rx_post(&mut self.bus, buf).map(|_| ());
                d.kick_rx(&mut self.bus);
                r
            }
            Card::Ena(d) => d.rx_post(&mut self.bus, buf).map(|_| ()),
        };
    }

    /// Send one frame; false if no transmit buffer is free or it is too long.
    pub fn send_frame(&mut self, frame: &[u8]) -> bool {
        self.reclaim_tx();
        if frame.is_empty() || frame.len() > FRAME_MAX as usize {
            return false;
        }
        let mut buf = match self.tx_free.pop() {
            Some(b) => b,
            None => {
                let t0 = crate::arch::now_us();
                loop {
                    core::hint::spin_loop();
                    self.reclaim_tx();
                    if let Some(b) = self.tx_free.pop() {
                        break b;
                    }
                    if crate::arch::now_us().saturating_sub(t0) > TX_WAIT_US {
                        self.stats.tx_dropped = self.stats.tx_dropped.wrapping_add(1);
                        return false;
                    }
                }
            }
        };
        // `write_at`'s precondition, checked rather than assumed: the frame
        // fits after the header (every buffer here is BUF_LEN >= RX_MIN).
        let hdr = self.hdr();
        if (hdr as usize).saturating_add(frame.len()) > buf.get_len() as usize {
            self.tx_free.push(buf);
            return false;
        }
        buf.write_at(&mut self.bus, hdr, frame);
        let sent = match &mut self.dev {
            Card::Virtio(d) => d.tx_send(&mut self.bus, buf, frame.len() as u32),
            Card::Ena(d) => d.tx_send(&mut self.bus, buf, frame.len() as u32),
        };
        match sent {
            Ok(_) => {
                self.stats.tx_frames = self.stats.tx_frames.wrapping_add(1);
                if let Card::Virtio(d) = &mut self.dev {
                    // As `rx_post`: at once, unless the device needs no telling.
                    d.kick_tx(&mut self.bus);
                }
                true
            }
            Err(b) => {
                self.tx_free.push(b);
                false
            }
        }
    }
}

/// The device the web app (`server.rs`) runs on.
pub type Phy = VirtioNet;

impl VirtioNet {
    /// With no core, there is no one to refuse anything.
    pub fn attack_syscalls(&mut self) -> alloc::string::String {
        "no syscalls here: the app drives the device itself\n".into()
    }

    /// Extra lines for the status page.
    pub fn status(&mut self) -> alloc::string::String {
        "isolation: none (app and driver share the machine)\n".into()
    }
}

