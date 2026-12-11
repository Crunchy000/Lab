//! The core's entropy source: the verified virtio-rng driver (`../src/rng.rs`)
//! behind `getrandom` for the Linux programs. Unverified glue: it copies
//! bytes out of a buffer the driver has proven the device filled within
//! bounds into a small pool, and gives each byte to one caller.
//!
//! It never waits long and never makes bytes up. If the device has not
//! answered, `fill` says so (`NotYet`) and writes nothing; `getrandom` then
//! waits by being retried, like any call that would block, so a slow device
//! costs the caller time and nobody else. (It used to wait up to a second
//! with the core's lock held and then, for good, hand every process bytes
//! from a seeded generator.) A machine with no virtio-rng device (an AWS
//! instance) uses the CPU's own generator instead, RNDR on Graviton3 and
//! later or RDRAND on x86, each call's bytes drawn fresh. Only a machine with
//! neither has the seeded generator, and the core says so at boot.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::arch;
use crate::hw::{Bus, DmaAlloc, DmaBuf, Transport};
use crate::rng::{Entropy, RngDev};

/// The buffer the device fills: one request.
const BUF_LEN: u32 = 256;
/// Bytes the device has returned and no caller has had yet. Twice a request,
/// so that the device can be asked again while a full request's worth is
/// still there, and its answer always fits.
const POOL: usize = 2 * BUF_LEN as usize;
/// The most bytes one `fill` gives.
pub const MAX_FILL: usize = BUF_LEN as usize;
/// How long `getrandom` looks for the device's answer to a request before
/// the others get their turn (the core's lock is held meanwhile). The device
/// is asked ahead of need (`ask`), so usually the bytes are there already;
/// when they are not, QEMU answers in well under this.
pub const CALL_WAIT_US: u64 = 1_000;
/// How long a process's start waits for its `AT_RANDOM` bytes. A start is
/// not a call that can be retried, so it waits a little longer.
pub const START_WAIT_US: u64 = 20_000;
/// A caller waiting on a request this young is tried again after
/// `RETRY_US`; on an older one, at the scheduler's usual pace.
const FRESH_US: u64 = 10_000;
const RETRY_US: u64 = 200;
/// A request the device has left unanswered this long is reported (once).
const SILENT_US: u64 = 5_000_000;

/// What `fill` did.
pub enum Fill {
    /// `out` holds bytes from the device, given to no one else.
    Done,
    /// The device has not answered yet. Nothing was written; ask again.
    NotYet,
    /// The device broke its protocol. Nothing was written.
    Failed,
    /// The machine has no entropy device.
    NoDevice,
}

pub struct Rng {
    bus: Bus,
    dev: RngDev,
    /// The buffer, while the device does not have it.
    buf: Option<DmaBuf>,
    /// `pool[..have]`: bytes from the device that no caller has had.
    pool: [u8; POOL],
    have: usize,
    /// When the request the device now has was made.
    asked_at: u64,
    /// The device broke the queue's protocol: nothing more comes from it.
    broken: bool,
    said_silent: bool,
}

static mut RNG: Option<Rng> = None;
/// No entropy device, but the CPU has its own generator (RNDR, RDRAND): an
/// AWS instance has no virtio-rng. Set once, at boot.
static CPU: AtomicBool = AtomicBool::new(false);
/// How many times a fill asks the CPU for 64 bits that it did not have, in
/// all, before it says `NotYet` (each try is a few hundred cycles).
pub const CPU_TRIES: usize = 64;

/// Where `getrandom`'s bytes come from.
pub enum Source {
    /// The host's, through virtio-rng.
    Device,
    /// The CPU's own generator, named.
    Cpu(&'static str),
    /// None: the seeded generator, which is not cryptographically secure.
    None,
}

/// Bring up the device if QEMU gave us one, and ask it for the first bytes;
/// else use the CPU's generator, if it has one.
pub fn init(alloc: &mut DmaAlloc) -> Source {
    CPU.store(false, Ordering::Relaxed);
    if init_device(alloc) {
        return Source::Device;
    }
    match arch::cpu_rng() {
        // One draw first: a generator that never gives a number is none.
        Some(name) if (0..CPU_TRIES).any(|_| arch::cpu_random().is_some()) => {
            CPU.store(true, Ordering::Relaxed);
            Source::Cpu(name)
        }
        _ => Source::None,
    }
}

fn init_device(alloc: &mut DmaAlloc) -> bool {
    unsafe { *core::ptr::addr_of_mut!(RNG) = None };
    // SAFETY: this bus touches only the rng device's own registers, and
    // everything here runs with the core's lock held (or before the other
    // cores start); no interrupt handler uses any bus.
    let mut bus = unsafe { Bus::guest() };
    let Some(t) = Transport::find_rng(&mut bus) else { return false };
    let Ok(dev) = RngDev::init(&mut bus, t, alloc) else { return false };
    let Some(buf) = alloc.alloc(BUF_LEN, 64) else { return false };
    let mut r = Rng { bus, dev, buf: Some(buf), pool: [0; POOL], have: 0, asked_at: 0, broken: false, said_silent: false };
    r.ask();
    unsafe { *core::ptr::addr_of_mut!(RNG) = Some(r) };
    true
}

/// Fill `out` from the CPU's generator: all of it, or `NotYet` with `out`
/// as it was if the generator ran dry for `CPU_TRIES` tries.
fn fill_cpu(out: &mut [u8]) -> Fill {
    let mut got: Vec<u8> = Vec::with_capacity(out.len().saturating_add(8));
    let mut misses = 0usize;
    while got.len() < out.len() {
        match arch::cpu_random() {
            Some(v) => got.extend_from_slice(&v.to_le_bytes()),
            None => {
                misses = misses.saturating_add(1);
                if misses >= CPU_TRIES {
                    return Fill::NotYet;
                }
                core::hint::spin_loop();
            }
        }
    }
    for (d, s) in out.iter_mut().zip(got.iter_mut()) {
        *d = *s;
    }
    for s in got.iter_mut() {
        *s = 0;
    }
    Fill::Done
}

impl Rng {
    /// Give the device the buffer to fill, if it does not have it already and
    /// its answer would fit in the pool. Does not wait for the answer.
    fn ask(&mut self) {
        if self.broken || POOL.saturating_sub(self.have) < BUF_LEN as usize {
            return;
        }
        let Some(buf) = self.buf.take() else { return };
        match self.dev.request(&mut self.bus, buf) {
            Ok(_) => self.asked_at = arch::now_us(),
            // An empty buffer or a full queue: neither can be, with one
            // 256-byte buffer on a queue of 8.
            Err(b) => {
                self.buf = Some(b);
                self.broken = true;
            }
        }
    }

    /// Take the device's answer into the pool, if it has answered. False if
    /// the device returned the buffer with a length it made up.
    fn collect(&mut self) -> bool {
        match self.dev.poll(&mut self.bus) {
            Entropy::Bytes { mut buf, len } => {
                let mut bytes: Vec<u8> = buf.read_range(&mut self.bus, 0, len);
                self.buf = Some(buf);
                for b in bytes.iter_mut() {
                    // (Always room: the device is asked only when a whole
                    // buffer fits, and the pool only shrinks meanwhile.)
                    if let Some(p) = self.pool.get_mut(self.have) {
                        *p = *b;
                        self.have = self.have.saturating_add(1);
                    }
                    *b = 0;
                }
                true
            }
            Entropy::BadLength { buf } => {
                self.buf = Some(buf);
                false
            }
            Entropy::Empty => true,
            Entropy::DeviceBug | Entropy::Broken => {
                self.broken = true;
                true
            }
        }
    }

    /// Move `out.len()` bytes out of the pool (the caller checked they are
    /// there). Each leaves the pool as it is given.
    fn take(&mut self, out: &mut [u8]) {
        for d in out.iter_mut() {
            self.have = self.have.saturating_sub(1);
            if let Some(p) = self.pool.get_mut(self.have) {
                *d = *p;
                *p = 0;
            }
        }
    }
}

/// How soon a caller that got `NotYet` should ask again, if sooner than the
/// scheduler would retry it anyway: soon, while the device has had its
/// request only for a moment.
pub fn retry_us() -> Option<u64> {
    let r = unsafe { (*core::ptr::addr_of!(RNG)).as_ref() }?;
    (!r.broken && r.buf.is_none() && arch::now_us().saturating_sub(r.asked_at) < FRESH_US).then_some(RETRY_US)
}

/// Fill `out` (at most `MAX_FILL` bytes) with bytes from the host's entropy
/// pool. All of `out` or nothing: unless the result is `Done`, `out` is as
/// it was, and the bytes the device has given so far stay in the pool for
/// the next call.
///
/// It looks for the device's answer for at most `wait_us`, and not at all
/// once the device has had a request for that long. So a device that is
/// slow costs the machine one short wait for each answer it does give, not
/// one for each call made (or retried) while it is silent.
pub fn fill(out: &mut [u8], wait_us: u64) -> Fill {
    if out.len() > MAX_FILL {
        return Fill::Failed;
    }
    let Some(r) = (unsafe { (*core::ptr::addr_of_mut!(RNG)).as_mut() }) else {
        return if CPU.load(Ordering::Relaxed) { fill_cpu(out) } else { Fill::NoDevice };
    };
    let start = arch::now_us();
    loop {
        if r.have >= out.len() {
            r.take(out);
            r.ask(); // ahead of the next call
            return Fill::Done;
        }
        if r.broken {
            return Fill::Failed;
        }
        r.ask();
        if !r.collect() {
            return Fill::Failed;
        }
        if r.have >= out.len() {
            continue;
        }
        // Every turn that did not finish ends here, so the loop ends within
        // `wait_us` whatever the device does (answers of no bytes included).
        let now = arch::now_us();
        let silent_for = if r.buf.is_none() { now.saturating_sub(r.asked_at) } else { 0 };
        if now.saturating_sub(start) >= wait_us || silent_for >= wait_us {
            if !r.said_silent && !r.broken && silent_for > SILENT_US {
                r.said_silent = true;
                crate::println!(
                    "core: the entropy device has not answered for {} s; getrandom waits for it (no weaker bytes are given instead)",
                    SILENT_US / 1_000_000
                );
            }
            return if r.broken { Fill::Failed } else { Fill::NotYet };
        }
        core::hint::spin_loop();
    }
}
