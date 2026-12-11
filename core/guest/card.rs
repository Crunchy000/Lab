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
use crate::spsc;
use crate::percore::Padded;
use crate::phy::VirtioNet;

/// Frames a core may have waiting for the card.
const TXQ: usize = 64;
/// How long a core waits for room in its full ring before dropping a frame.
const FULL_WAIT_US: u64 = 2_000;

/// One core's frames to send: the verified single-producer,
/// single-consumer ring (`spsc.rs`: no slot is read before it is written or
/// reused while unread, and what comes out is a prefix of what went in, in
/// order). The producer end is its core's; the consumer end is the card
/// holder's (`busy`).
type Frame = Vec<u8>;

/// Each core's producer end, reached only by that core (`send`). Set once,
/// at `install`, before the card is said to be present.
struct Producers([Padded<UnsafeCell<Option<spsc::Producer<Frame>>>>; arch::MAX_CORES]);
// SAFETY: slot `c` is reached only by core `c`, after `install` wrote it
// (published by the release store of `MAC`).
unsafe impl Sync for Producers {}
static PRODUCERS: Producers = Producers([const { Padded(UnsafeCell::new(None)) }; arch::MAX_CORES]);
/// Frames in each core's ring (pushed, not yet taken), for `room`.
static QUEUED: [Padded<AtomicUsize>; arch::MAX_CORES] = [const { Padded(AtomicUsize::new(0)) }; arch::MAX_CORES];

struct Card {
    busy: AtomicBool,
    dev: UnsafeCell<Option<VirtioNet>>,
    /// Each core's ring, consumer end.
    rx: UnsafeCell<Vec<Option<spsc::Consumer<Frame>>>>,
}

// SAFETY: `dev` and the rings' consumer ends are reached only by the holder
// of `busy` (acquired with a swap, given back with a release store).
unsafe impl Sync for Card {}

static CARD: Card = Card { busy: AtomicBool::new(false), dev: UnsafeCell::new(None), rx: UnsafeCell::new(Vec::new()) };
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
    // SAFETY: `busy` is ours; boot, before any other core sends.
    unsafe {
        *CARD.dev.get() = Some(dev);
        let rx = &mut *CARD.rx.get();
        for p in PRODUCERS.0.iter() {
            let (tx, c) = crate::rt::as_core(|| spsc::channel::<Frame>(TXQ, 1));
            *p.0.get() = Some(tx);
            rx.push(Some(c));
        }
    }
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
    QUEUED.get(arch::core_id()).map_or(0, |q| (TXQ - 1).saturating_sub(q.0.load(Ordering::Relaxed)))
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
    // SAFETY: this core's own producer end (`Producers`).
    let Some(ring) = PRODUCERS.0.get(me).and_then(|p| unsafe { (*p.0.get()).as_mut() }) else { return false };
    if !CARD.busy.swap(true, Ordering::Acquire) {
        // SAFETY: `busy` is ours.
        let sent = match unsafe { (*CARD.dev.get()).as_mut() } {
            Some(d) => {
                d.batch();
                drain(d);
                let sent = d.send_frame(frame);
                d.flush();
                sent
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
        match ring.try_push(f) {
            Ok(()) => {
                ring.flush();
                if let Some(q) = QUEUED.get(me) {
                    q.0.fetch_add(1, Ordering::Relaxed);
                }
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

/// Send `frames`, in order, as `send` does each, but under one hold of the
/// card when it is free (one look at the other cores' rings, one telling
/// of the receive buffers). The count that went out or waits in this
/// core's ring.
pub fn send_all(frames: &[&[u8]]) -> usize {
    if !present() || frames.is_empty() {
        return 0;
    }
    if !CARD.busy.swap(true, Ordering::Acquire) {
        // SAFETY: `busy` is ours.
        let n = match unsafe { (*CARD.dev.get()).as_mut() } {
            Some(d) => {
                d.batch();
                drain(d);
                let mut n = 0usize;
                for f in frames {
                    if d.send_frame(f) {
                        n = n.saturating_add(1);
                    }
                }
                d.flush();
                n
            }
            None => 0,
        };
        CARD.busy.store(false, Ordering::Release);
        kick();
        return n;
    }
    let mut n = 0usize;
    for f in frames {
        if send(f) {
            n = n.saturating_add(1);
        }
    }
    n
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
            d.batch();
            drain(d);
            d.flush();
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
        // SAFETY: `busy` is ours (the caller's).
        let Some(r) = (unsafe { (&mut *CARD.rx.get()).get_mut(c) }).and_then(|r| r.as_mut()) else { continue };
        while let Some(f) = r.try_pop() {
            if let Some(q) = QUEUED.get(c) {
                q.0.fetch_sub(1, Ordering::Relaxed);
            }
            d.send_frame(&f);
        }
        r.release();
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
            d.batch();
            drain(d);
            let r = f(d);
            d.flush();
            Some(r)
        }
        None => None,
    };
    CARD.busy.store(false, Ordering::Release);
    kick();
    r
}
