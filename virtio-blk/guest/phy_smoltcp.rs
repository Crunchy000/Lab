//! The verified virtio-net driver as a smoltcp `Device`, for the standalone
//! picoserve build (`httpd.rs`). The isolation core does not use this: it has
//! no TCP stack of its own (see `netstack.rs`).

use alloc::vec;
use alloc::vec::Vec;

use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::time::Instant;

use crate::net::{FRAME_MAX, NET_QSIZE};
use crate::phy::VirtioNet;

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
        if self.tx_room() == 0 {
            return None;
        }
        let frame = self.recv_frame()?;
        Some((RxToken(frame), TxToken(self)))
    }

    fn transmit(&mut self, _now: Instant) -> Option<TxToken<'_>> {
        (self.tx_room() > 0).then(|| TxToken(self))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = FRAME_MAX as usize; // Ethernet header included
        caps.max_burst_size = Some(NET_QSIZE as usize / 2);
        caps
    }
}
