//! Unverified glue: the verified virtio-net driver (`../src/net.rs`) as a
//! smoltcp `Device`.
//!
//! The driver's preconditions are erased in this plain-Rust build, so this
//! file keeps them by construction: every buffer is `BUF_LEN` bytes (enough
//! for header + full frame), frames handed to `tx_send` are at most
//! FRAME_MAX bytes, and the device is only used after `init` succeeded.

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;

use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::time::Instant;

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
    /// If set, UDP datagrams for this address are taken off the wire by the
    /// verified parser (`udp::parse`) and queued here, not given to smoltcp.
    pub udp_ip: Option<[u8; 4]>,
    pub udp_in: VecDeque<(crate::udp::Datagram, Vec<u8>)>,
    pub udp_flood_dropped: u64,
}

/// Most datagrams waiting between the wire and the sockets' own queues.
const UDP_IN_MAX: usize = 64;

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
        Ok((VirtioNet { bus, dev, tx_free, stats, broken: false, udp_ip: None, udp_in: VecDeque::new(), udp_flood_dropped: 0 }, what))
    }

    pub fn mac(&self) -> [u8; 6] {
        self.dev.mac()
    }

    pub fn reclaim_tx(&mut self) {
        while let Some(b) = self.dev.tx_poll(&mut self.bus) {
            self.tx_free.push(b);
        }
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
                    self.stats.rx_frames += 1;
                    return Some(frame);
                }
                Rx::BadLength { buf } => {
                    self.stats.device_faults += 1;
                    let _ = self.dev.rx_post(&mut self.bus, buf);
                }
                Rx::DeviceBug | Rx::Broken => {
                    self.stats.device_faults += 1;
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
        debug_assert!(frame.len() <= FRAME_MAX as usize && buf.get_len() >= RX_MIN);
        buf.write_at(&mut self.bus, NET_HDR, frame);
        match self.dev.tx_send(&mut self.bus, buf, frame.len() as u32) {
            Ok(_) => {
                self.stats.tx_frames += 1;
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

pub struct RxToken(Vec<u8>);
pub struct TxToken<'a>(&'a mut VirtioNet);

impl phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = vec![0u8; len];
        let r = f(&mut frame);
        self.0.send_frame(&frame);
        r
    }
}

impl phy::Device for VirtioNet {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;

    fn receive(&mut self, _now: Instant) -> Option<(RxToken, TxToken<'_>)> {
        self.reclaim_tx();
        if self.tx_free.is_empty() {
            return None;
        }
        loop {
            let frame = self.recv_frame()?;
            if let Some(ip) = self.udp_ip {
                if let Some(d) = crate::udp::parse(&frame, ip) {
                    if self.udp_in.len() < UDP_IN_MAX {
                        self.udp_in.push_back((d, frame));
                    } else {
                        self.udp_flood_dropped += 1;
                    }
                    continue;
                }
            }
            return Some((RxToken(frame), TxToken(self)));
        }
    }

    fn transmit(&mut self, _now: Instant) -> Option<TxToken<'_>> {
        self.reclaim_tx();
        (!self.tx_free.is_empty()).then(|| TxToken(self))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = FRAME_MAX as usize; // Ethernet header included
        caps.max_burst_size = Some(NET_QSIZE as usize / 2);
        caps
    }
}
