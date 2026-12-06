//! Unverified glue: the verified virtio-net driver (`../src/net.rs`) as a
//! plain frame interface (`recv_frame`, `send_frame`). No TCP/IP code here;
//! `phy_smoltcp.rs` adapts it to smoltcp for the standalone picoserve build.
//!
//! The driver's preconditions are erased in this plain-Rust build, so this
//! file keeps them by construction: every buffer is `BUF_LEN` bytes (enough
//! for header + full frame), frames handed to `tx_send` are at most
//! FRAME_MAX bytes, and the device is only used after `init` succeeded.

use alloc::vec;
use alloc::vec::Vec;

use crate::hw::{Bus, DmaAlloc, DmaBuf, Transport};
use crate::net::{self, NetDev, Rx, FRAME_MAX, NET_HDR, NET_QSIZE, RX_MIN};

const BUF_LEN: u32 = 1536;
const TX_BUFS: usize = 32;

#[derive(Default, Clone, Copy)]
pub struct Stats {
    pub rx_frames: u64,
    pub tx_frames: u64,
    /// Used-ring entries the verified queue refused (bad id, bad length...).
    pub device_faults: u64,
}

pub struct VirtioNet {
    bus: Bus,
    dev: NetDev,
    /// Transmit buffers the device has given back.
    tx_free: Vec<DmaBuf>,
    pub stats: Stats,
    broken: bool,
}

pub enum Err {
    NoDevice,
    Init(net::InitErr),
    OutOfDmaMemory,
}

impl VirtioNet {
    pub fn new(mut bus: Bus, alloc: &mut DmaAlloc) -> Result<(VirtioNet, &'static str), Err> {
        let t = Transport::find_net(&mut bus).ok_or(Err::NoDevice)?;
        let what = t.describe();
        let mut dev = NetDev::init(&mut bus, t, alloc).map_err(Err::Init)?;
        // Fill the receive queue; keep the rest of the buffers for sending.
        for _ in 0..NET_QSIZE {
            let b = alloc.alloc(BUF_LEN, 64).ok_or(Err::OutOfDmaMemory)?;
            if dev.rx_post(&mut bus, b).is_err() {
                break;
            }
        }
        let mut tx_free = Vec::new();
        for _ in 0..TX_BUFS {
            tx_free.push(alloc.alloc(BUF_LEN, 64).ok_or(Err::OutOfDmaMemory)?);
        }
        let stats = Stats::default();
        Ok((VirtioNet { bus, dev, tx_free, stats, broken: false }, what))
    }

    pub fn mac(&self) -> [u8; 6] {
        self.dev.mac()
    }

    pub fn tx_room(&mut self) -> usize {
        self.reclaim_tx();
        self.tx_free.len()
    }

    pub fn reclaim_tx(&mut self) {
        while let Some(b) = self.dev.tx_poll(&mut self.bus) {
            self.tx_free.push(b);
        }
    }

    /// Ask the device to interrupt when a frame arrives (`on`), or not (how
    /// it starts). Never once its receive queue is fenced off.
    pub fn rx_interrupts(&mut self, on: bool) {
        if !self.broken || !on {
            self.dev.rx_interrupts(&mut self.bus, on);
        }
    }

    /// The device's interrupt has been seen: its line goes low.
    pub fn ack_interrupts(&mut self) {
        self.dev.ack_interrupts(&mut self.bus);
    }

    /// The GIC's number for the device's interrupt line.
    pub fn interrupt_id(&self) -> u32 {
        self.dev.interrupt_id()
    }

    /// The GIC's number for queue `q`'s interrupt (0: none), and whether it
    /// is edge-triggered (an MSI-X vector: virtio-pci gives each queue its
    /// own, which a core can be sent alone) or a level line.
    pub fn queue_interrupt(&self, q: u16) -> (u32, bool) {
        self.dev.queue_interrupt(q)
    }

    /// One received frame, copied out of its DMA buffer; the buffer goes
    /// straight back to the device.
    pub fn recv_frame(&mut self) -> Option<Vec<u8>> {
        loop {
            if self.broken {
                return None;
            }
            match self.dev.rx_poll(&mut self.bus) {
                Rx::Empty => return None,
                Rx::Frame { mut buf, len } => {
                    let frame = buf.read_range(&mut self.bus, NET_HDR, len);
                    let _ = self.dev.rx_post(&mut self.bus, buf);
                    self.stats.rx_frames = self.stats.rx_frames.wrapping_add(1);
                    return Some(frame);
                }
                Rx::BadLength { buf } => {
                    self.stats.device_faults = self.stats.device_faults.wrapping_add(1);
                    let _ = self.dev.rx_post(&mut self.bus, buf);
                }
                Rx::DeviceBug | Rx::Broken => {
                    self.stats.device_faults = self.stats.device_faults.wrapping_add(1);
                    self.broken = true;
                    crate::println!("net: device misbehaved, receive queue fenced off");
                }
            }
        }
    }

    /// Send one frame; false if no transmit buffer is free or it is too long.
    pub fn send_frame(&mut self, frame: &[u8]) -> bool {
        self.reclaim_tx();
        if frame.is_empty() || frame.len() > FRAME_MAX as usize {
            return false;
        }
        let Some(mut buf) = self.tx_free.pop() else { return false };
        // `write_at`'s precondition, checked rather than assumed: the frame
        // fits after the header (every buffer here is BUF_LEN >= RX_MIN).
        if (NET_HDR as usize).saturating_add(frame.len()) > buf.get_len() as usize {
            self.tx_free.push(buf);
            return false;
        }
        buf.write_at(&mut self.bus, NET_HDR, frame);
        match self.dev.tx_send(&mut self.bus, buf, frame.len() as u32) {
            Ok(_) => {
                self.stats.tx_frames = self.stats.tx_frames.wrapping_add(1);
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

