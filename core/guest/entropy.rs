//! The core's entropy source: the verified virtio-rng driver (`../src/rng.rs`)
//! behind `getrandom` for the Linux programs. Unverified glue: it only copies
//! bytes out of a buffer the driver has proven the device filled within bounds.
//!
//! Without a virtio-rng device `fill` returns false and the caller falls back
//! to its (insecure) generator and says so.

use alloc::vec::Vec;

use crate::hw::{Bus, DmaAlloc, DmaBuf, Transport};
use crate::rng::{Entropy, RngDev};
use crate::arch;

const BUF_LEN: u32 = 256;
/// Give up on the device after this long (it is QEMU's host entropy: fast).
const TIMEOUT_US: u64 = 1_000_000;

pub struct Rng {
    bus: Bus,
    dev: RngDev,
    buf: Option<DmaBuf>,
}

static mut RNG: Option<Rng> = None;

/// Bring up the device if QEMU gave us one. True if entropy is available.
pub fn init(alloc: &mut DmaAlloc) -> bool {
    // SAFETY: this bus touches only the rng device's own registers, and the
    // core is single-threaded with no interrupt handler using any bus.
    let mut bus = unsafe { Bus::guest() };
    let Some(t) = Transport::find_rng(&mut bus) else { return false };
    let Ok(dev) = RngDev::init(&mut bus, t, alloc) else { return false };
    let Some(buf) = alloc.alloc(BUF_LEN, 64) else { return false };
    unsafe { *core::ptr::addr_of_mut!(RNG) = Some(Rng { bus, dev, buf: Some(buf) }) };
    true
}

pub fn available() -> bool {
    unsafe { (*core::ptr::addr_of!(RNG)).is_some() }
}

/// Fill `out` with bytes from the host's entropy pool. False if there is no
/// device or it did not answer in time (`out` is then partly or not filled).
pub fn fill(out: &mut [u8]) -> bool {
    let Some(r) = (unsafe { (*core::ptr::addr_of_mut!(RNG)).as_mut() }) else { return false };
    let mut done = 0;
    while done < out.len() {
        let Some(buf) = r.buf.take() else { return false };
        if let Err(b) = r.dev.request(&mut r.bus, buf) {
            r.buf = Some(b);
            return false;
        }
        let start = arch::now_us();
        let got = loop {
            match r.dev.poll(&mut r.bus) {
                Entropy::Bytes { mut buf, len } => {
                    let bytes: Vec<u8> = buf.read_range(&mut r.bus, 0, len);
                    r.buf = Some(buf);
                    break bytes;
                }
                Entropy::BadLength { buf } => {
                    r.buf = Some(buf);
                    break Vec::new();
                }
                Entropy::Empty => {
                    if arch::now_us().saturating_sub(start) > TIMEOUT_US {
                        return false; // the buffer stays with the device; later fills fail
                    }
                    core::hint::spin_loop();
                }
                Entropy::DeviceBug | Entropy::Broken => return false,
            }
        };
        let mut n = 0;
        for (d, s) in out.iter_mut().skip(done).zip(&got) {
            *d = *s;
            n += 1;
        }
        done = done.saturating_add(n);
        if got.is_empty() {
            return false;
        }
    }
    true
}
