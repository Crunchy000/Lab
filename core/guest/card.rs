//! The network card with no lock shared between the cores (`PERCORE.md`,
//! stage 4). Unverified; the `unsafe` lines here are trusted.
//!
//! A card with one queue pair can only be driven by one core at a time, so
//! the cores take turns, but none waits for another:
//!
//! * **Sending.** A core that finds the card free (`busy`, taken with one
//!   swap) empties every core's ring onto it, puts its own frame on (no
//!   copy) and lets it go. A core that finds it taken copies the frame into
//!   a ring of its own (single producer: that core) and leaves it for the
//!   core that has the card (`kick`). The one that
//!   has it looks at the rings again after letting it go, so no frame is
//!   left behind: a frame is published before its core looks at `busy`, and
//!   the card is let go before the holder looks at the rings, with a
//!   sequentially consistent fence between each pair (the same argument as
//!   the scheduler's `WANTS`), so at least one of the two sees the other.
//! * **Everything else** (taking frames in, the interrupt switches, the
//!   counters) goes through `with`, which runs only if the card is free
//!   and says `None` otherwise: the caller tries again later (a poll is
//!   made on every call that takes the big lock, and by idle cores).
//!
//! Only frames wait: a core never spins on `busy`. When its own ring is full
//! (the card is slower than it), a core drains what it can and, if the card
//! stays taken, waits up to `FULL_WAIT_US` for room, then drops the frame
//! (counted), as the driver does when the card keeps its buffers.

use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{fence, AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::arch;
use crate::percore::Padded;
use crate::phy::VirtioNet;

/// Frames a core may have waiting for the card.
const TXQ: usize = 64;
/// How long a core waits for room in its full ring before dropping a frame.
const FULL_WAIT_US: u64 = 2_000;

/// One core's frames to send: single producer (the core), single consumer
/// (whoever has the card, one at a time: `busy`).
struct TxRing {
    head: Padded<AtomicUsize>,
    tail: Padded<AtomicUsize>,
    slots: [UnsafeCell<Option<Vec<u8>>>; TXQ],
}

impl TxRing {
    const fn new() -> TxRing {
        TxRing { head: Padded(AtomicUsize::new(0)), tail: Padded(AtomicUsize::new(0)), slots: [const { UnsafeCell::new(None) }; TXQ] }
    }

    fn len(&self) -> usize {
        self.tail.load(Ordering::Acquire).wrapping_sub(self.head.load(Ordering::Acquire))
    }

    /// The producer (this ring's core) adds a frame, if there is room.
    fn push(&self, f: Vec<u8>) -> Result<(), Vec<u8>> {
        let t = self.tail.load(Ordering::Relaxed);
        if t.wrapping_sub(self.head.load(Ordering::Acquire)) >= TXQ {
            return Err(f);
        }
        let Some(c) = self.slots.get(t % TXQ) else { return Err(f) };
        // SAFETY: the slot is not between head and tail: the producer's.
        unsafe { *c.get() = Some(f) };
        self.tail.store(t.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    /// The consumer (the card's holder) takes the oldest frame.
    fn pop(&self) -> Option<Vec<u8>> {
        let h = self.head.load(Ordering::Relaxed);
        if h == self.tail.load(Ordering::Acquire) {
            return None;
        }
        // SAFETY: the slot is between head and tail: the consumer's, and the
        // card's holder is the only consumer.
        let f = self.slots.get(h % TXQ).and_then(|c| unsafe { (*c.get()).take() });
        self.head.store(h.wrapping_add(1), Ordering::Release);
        f
    }
}

struct Card {
    busy: AtomicBool,
    dev: UnsafeCell<Option<VirtioNet>>,
    tx: [TxRing; arch::MAX_CORES],
}

// SAFETY: `dev` and the rings' consumer side are reached only by the holder
// of `busy` (acquired with a swap, given back with a release store); each
// ring's producer side only by its own core.
unsafe impl Sync for Card {}

static CARD: Card = Card { busy: AtomicBool::new(false), dev: UnsafeCell::new(None), tx: [const { TxRing::new() }; arch::MAX_CORES] };
/// The card's MAC address (fixed), as a number: 0 if there is no card.
static MAC: AtomicU64 = AtomicU64::new(0);
/// The card's receive interrupts are to go off (`quiet`), by whoever has
/// the card next.
static QUIET: AtomicBool = AtomicBool::new(false);
/// The cores whose rings may hold frames: bit `c` set by core `c` after
/// each push, cleared by the card's holder before it empties that ring. A
/// frame is always behind a set bit or already taken, so the holder looks
/// only at the rings named here, and finds there is nothing to do with one
/// load (a scan of all 64 rings on every send cost about 7% of a web
/// server's requests a second).
static PENDING: AtomicU64 = AtomicU64::new(0);
const _: () = assert!(arch::MAX_CORES <= 64);
/// Frames dropped because a core's ring stayed full.
static DROPPED: AtomicU64 = AtomicU64::new(0);

/// Hand the card over, at boot (before any other core runs).
pub fn install(dev: VirtioNet) {
    let m = dev.mac();
    let mut v = [0u8; 8];
    for (d, s) in v.iter_mut().zip(m.iter()) {
        *d = *s;
    }
    if CARD.busy.swap(true, Ordering::Acquire) {
        return;
    }
    // SAFETY: `busy` is ours.
    unsafe { *CARD.dev.get() = Some(dev) };
    MAC.store(u64::from_le_bytes(v) | 1 << 63, Ordering::Release);
    CARD.busy.store(false, Ordering::Release);
}

/// Is there a card?
pub fn present() -> bool {
    MAC.load(Ordering::Acquire) != 0
}

/// The card's MAC address.
pub fn mac() -> [u8; 6] {
    let v = MAC.load(Ordering::Acquire).to_le_bytes();
    [v[0], v[1], v[2], v[3], v[4], v[5]]
}

/// Frames dropped because a core's ring stayed full.
pub fn dropped() -> u64 {
    DROPPED.load(Ordering::Relaxed)
}

/// Room in this core's ring.
pub fn room() -> usize {
    CARD.tx.get(arch::core_id()).map_or(0, |r| TXQ.saturating_sub(r.len()))
}

/// Send `frame` (it goes out now, or when the core that has the card next
/// empties the rings). False if there is no card, or it was dropped. When
/// the card is free it goes straight on it (after every frame waiting in
/// the rings, so this core's frames keep their order), with no copy.
pub fn send(frame: &[u8]) -> bool {
    if !present() {
        return false;
    }
    let me = arch::core_id();
    let Some(ring) = CARD.tx.get(me) else { return false };
    if !CARD.busy.swap(true, Ordering::Acquire) {
        // SAFETY: `busy` is ours.
        let sent = match unsafe { (*CARD.dev.get()).as_mut() } {
            Some(d) => {
                drain(d);
                d.send_frame(frame)
            }
            None => false,
        };
        CARD.busy.store(false, Ordering::Release);
        kick();
        return sent;
    }
    // It outlives the call: the core's own arena, not the container's.
    let mut f = crate::rt::as_core(|| frame.to_vec());
    let mut since = None;
    loop {
        match ring.push(f) {
            Ok(()) => {
                PENDING.fetch_or(1u64 << (me % 64), Ordering::SeqCst);
                kick();
                return true;
            }
            Err(back) => f = back,
        }
        // Full: send for everyone if the card is free, else wait for room.
        kick();
        let now = arch::now_us();
        let t0 = *since.get_or_insert(now);
        if now.saturating_sub(t0) > FULL_WAIT_US {
            DROPPED.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        core::hint::spin_loop();
    }
}

/// Send every core's waiting frames, if the card is free (else its holder
/// will). See the module comment for why no frame is left behind.
pub fn kick() {
    fence(Ordering::SeqCst);
    loop {
        if CARD.busy.swap(true, Ordering::Acquire) {
            return;
        }
        // SAFETY: `busy` is ours.
        if let Some(d) = unsafe { (*CARD.dev.get()).as_mut() } {
            drain(d);
        }
        CARD.busy.store(false, Ordering::Release);
        fence(Ordering::SeqCst);
        if PENDING.load(Ordering::SeqCst) == 0 && !QUIET.load(Ordering::SeqCst) {
            return;
        }
    }
}

/// The holder's work for everyone: interrupts off if asked, then every
/// core's waiting frames.
fn drain(d: &mut VirtioNet) {
    if QUIET.swap(false, Ordering::SeqCst) {
        d.rx_interrupts(false);
        d.ack_interrupts();
    }
    let mut m = PENDING.swap(0, Ordering::AcqRel);
    while m != 0 {
        let c = m.trailing_zeros() as usize;
        m &= m - 1;
        let Some(r) = CARD.tx.get(c) else { continue };
        while let Some(f) = r.pop() {
            d.send_frame(&f);
        }
    }
}

/// The card's receive interrupts off, and its line low: now if the card
/// is free, else by the core that has it, before it lets it go.
pub fn quiet() {
    QUIET.store(true, Ordering::SeqCst);
    kick();
}

/// Run `f` on the card if it is free now (the waiting frames go first, and
/// any it sends after): `None` if another core has it, or there is none.
pub fn with<R>(f: impl FnOnce(&mut VirtioNet) -> R) -> Option<R> {
    if CARD.busy.swap(true, Ordering::Acquire) {
        return None;
    }
    // SAFETY: `busy` is ours.
    let r = match unsafe { (*CARD.dev.get()).as_mut() } {
        Some(d) => {
            drain(d);
            Some(f(d))
        }
        None => None,
    };
    CARD.busy.store(false, Ordering::Release);
    kick();
    r
}
