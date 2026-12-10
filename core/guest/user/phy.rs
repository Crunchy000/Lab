//! The app's network device: frames go through the verified core's RECV
//! and SEND syscalls. The app never sees a ring, a register or a DMA buffer.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::time::Instant;

use crate::arch::{nr, syscall, EFAULT};

const FRAME_MAX: usize = 1514;

#[derive(Default, Clone, Copy)]
pub struct Stats {
    pub rx_frames: u64,
    pub tx_frames: u64,
    pub device_faults: u64,
}

/// What INFO fills in.
#[repr(C)]
struct Info {
    mac: [u8; 8],
    restarts: u64,
    device_faults: u64,
    last_fault: [u8; 64],
}

pub struct Phy {
    pub stats: Stats,
    mac: [u8; 6],
}

impl Phy {
    pub fn new() -> Phy {
        let info = info();
        Phy { stats: Stats::default(), mac: info.mac[..6].try_into().unwrap() }
    }

    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    pub fn status(&mut self) -> String {
        let i = info();
        self.stats.device_faults = i.device_faults;
        let n = i.last_fault.iter().position(|&b| b == 0).unwrap_or(64);
        let last = core::str::from_utf8(&i.last_fault[..n]).unwrap_or("?");
        format!(
            "isolation: app at {}, verified core owns the device\n\
             app restarts: {}\n\
             last app fault: {}\n",
            crate::arch::LEVEL,
            i.restarts,
            if last.is_empty() { "none" } else { last }
        )
    }
}

impl Phy {
    /// Ask the core to read and write memory the app cannot: each must come
    /// back EFAULT, with nothing touched.
    pub fn attack_syscalls(&mut self) -> String {
        let tries = [
            ("SEND the core's own code", syscall(nr::SEND, 0x4008_0000, 64, 0)),
            ("RECV into the core's DMA region", syscall(nr::RECV, 0x4100_0000, 1514, 0)),
            ("WRITE a buffer straddling the end of app memory", syscall(nr::WRITE, 0x4bff_fff0, 0x20, 0)),
            ("SEND with a length that wraps the address space", syscall(nr::SEND, 0x4800_0000, u64::MAX - 0xf, 0)),
            ("INFO into device memory", syscall(nr::INFO, 0x0a00_3e00, 88, 0)),
        ];
        let mut out = String::new();
        for (what, r) in tries {
            let verdict = if r == EFAULT { "refused" } else { "ALLOWED" };
            out += &format!("{verdict}: {what}\n");
        }
        out
    }
}

fn info() -> Info {
    let mut i = Info { mac: [0; 8], restarts: 0, device_faults: 0, last_fault: [0; 64] };
    let r = syscall(nr::INFO, &mut i as *mut Info as u64, core::mem::size_of::<Info>() as u64, 0);
    assert!(r != EFAULT, "INFO refused");
    i
}

pub struct RxToken(Vec<u8>);
pub struct TxToken<'a>(&'a mut Phy);

impl phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = vec![0u8; len];
        let r = f(&mut frame);
        if syscall(nr::SEND, frame.as_ptr() as u64, len as u64, 0) == 0 {
            self.0.stats.tx_frames += 1;
        }
        r
    }
}

impl phy::Device for Phy {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;

    fn receive(&mut self, _now: Instant) -> Option<(RxToken, TxToken<'_>)> {
        let mut buf = vec![0u8; FRAME_MAX];
        let n = syscall(nr::RECV, buf.as_mut_ptr() as u64, FRAME_MAX as u64, 0);
        if n == 0 || n == EFAULT {
            return None;
        }
        buf.truncate(n as usize);
        self.stats.rx_frames += 1;
        Some((RxToken(buf), TxToken(self)))
    }

    fn transmit(&mut self, _now: Instant) -> Option<TxToken<'_>> {
        Some(TxToken(self))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = FRAME_MAX;
        caps.max_burst_size = Some(32);
        caps
    }
}
