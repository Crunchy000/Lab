//! The core's network: the verified UDP/IP layer, and the frames of the
//! apps that run their own TCP and UDP.
//!
//! The core owns the device and handles what it can afford to verify (ICMP
//! echo and port unreachable, IP fragments, ARP, the UDP/IP header:
//! `../src/udp.rs`, `../src/ip.rs`). It contains no TCP code and no UDP
//! sockets: every app that speaks TCP or UDP runs it itself (`tcp=own`,
//! smoltcp linked into the app, `linux/apptcp`). The core hands each app
//! the frames for the ports it holds (verified `netown::tcp_target`: its
//! own ports, its block of outgoing ports, or its port group's; verified
//! `UdpTable::target` for UDP, with fragments reassembled first) and puts
//! an app's frames on the wire only if they are our ARP, TCP from a port it
//! may use, or UDP from a UDP port it holds (verified
//! `netown::app_frame_kind`, `netown::may_use_port`); a whole datagram
//! larger than a frame it fragments itself. Connections open only to where
//! its `out=` list allows. Policy stays in the core: which process may use
//! which port is decided by the verified `PortTable` and `UdpTable`. A bug
//! in an app's TCP or UDP can harm its own traffic, not the core, another
//! app, or anyone's memory.
//!
//! Messages to an app are a kind byte and a frame: 2 Frame{bytes}.

use alloc::collections::VecDeque;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use alloc::vec;
use alloc::vec::Vec;

use crate::arch;
use crate::card;
use crate::percore::Padded;
use crate::netown::{self, Groups, Tenants, UdpTable};
use crate::policy::{Budget, Grant, PortTable};
use crate::ip;
use crate::udp;

/// Frames waiting for an app.
const INBOX_FRAMES: usize = 256;
/// QEMU user networking: this guest is 10.0.2.15/24, the gateway 10.0.2.2.
/// The address the core starts with; `set_address` (DHCP on AWS, or `ip=`
/// and `gw=`) replaces it before the network is used.
pub const QEMU_IP: [u8; 4] = [10, 0, 2, 15];

static ADDR: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(u32::from_be_bytes(QEMU_IP));
static GATEWAY: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(u32::from_be_bytes(QEMU_GATEWAY));
static PREFIX: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(24);

/// This machine's IPv4 address.
pub fn our_ip() -> [u8; 4] {
    ADDR.load(core::sync::atomic::Ordering::Relaxed).to_be_bytes()
}

/// The gateway the apps send off-subnet traffic to.
pub fn gateway_ip() -> [u8; 4] {
    GATEWAY.load(core::sync::atomic::Ordering::Relaxed).to_be_bytes()
}

/// The subnet's prefix length.
pub fn prefix() -> u8 {
    PREFIX.load(core::sync::atomic::Ordering::Relaxed)
}

/// Set the address, prefix and gateway: once, at boot, before any frame
/// is handled or any app runs.
pub fn set_address(ip: [u8; 4], prefix: u8, gw: [u8; 4]) {
    use core::sync::atomic::Ordering::Relaxed;
    ADDR.store(u32::from_be_bytes(ip), Relaxed);
    PREFIX.store(prefix.min(32), Relaxed);
    GATEWAY.store(u32::from_be_bytes(gw), Relaxed);
}

/// Most UDP ports the apps hold for their own UDP, on the machine and per
/// process.
pub const MAX_UDP: usize = 64;
pub const MAX_UDP_PER_PROC: usize = 4;
/// QEMU user networking's gateway (and the host's side of the tap the
/// benchmarks use).
pub const QEMU_GATEWAY: [u8; 4] = [10, 0, 2, 2];
/// QEMU user networking's gateway's MAC (the self-tests' peer).
const GATEWAY_MAC: [u8; 6] = [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02];

/// A datagram being reassembled from IP fragments.
struct FragSlot {
    src: [u8; 4],
    id: u16,
    mac: [u8; 6],
    r: ip::Reasm,
    born: u64,
}

const FRAG_SLOTS: usize = 4;
const FRAG_TIMEOUT_US: u64 = 30_000_000;

/// Slots in an app's ring (a power of two).
const RING: usize = 256;

/// An app's inbox: a bounded ring with many producers and one consumer
/// (the design of Dmitry Vyukov's bounded queue, each slot with a
/// sequence number).
///
/// * The producers are any core, with or without `BKL`: a core that took
///   frames from the card (`poll_card`, with no lock), or the stack under
///   `BKL` (ARP replies, and what a core's stash held).
/// * The consumer is the app itself, taking its frames (`0x1004`). The
///   process is pinned to its core and a core runs one call at a time, so
///   it is one. `own_reset`, which empties it, runs on the same core with
///   no thread of the process running (a restart happens where its last
///   thread ended; at boot, no core runs threads yet).
/// * A producer claims position `p` by a compare-and-swap of `tail` from
///   `p` to `p + 1`, but only once slot `p % RING` says it is free for that
///   lap (its sequence is `p`); it writes the slot and then publishes it by
///   a release store of the sequence `p + 1`. The consumer at `head` takes
///   a slot only when it says `head + 1` (acquire), and hands it back for
///   the next lap by a release store of `head + RING`. So a slot is written
///   by the one producer that claimed it and read by the consumer only
///   after it was published. Sequences are kept less the slot's index, so
///   the ring starts all zeros. Tested, not proven (PERCORE.md, stage 7).
pub struct Inbox {
    head: Padded<AtomicUsize>,
    tail: Padded<AtomicUsize>,
    /// Frames put in, ever (by the producers), and taken out (the consumer).
    frames_in: AtomicUsize,
    taken_frames: AtomicUsize,
    seq: [AtomicUsize; RING],
    slots: [UnsafeCell<Option<Vec<u8>>>; RING],
}

// Safety: a slot is touched by one side at a time (above).
unsafe impl Sync for Inbox {}

impl Inbox {
    const fn new() -> Inbox {
        Inbox {
            head: Padded(AtomicUsize::new(0)),
            tail: Padded(AtomicUsize::new(0)),
            frames_in: AtomicUsize::new(0),
            taken_frames: AtomicUsize::new(0),
            seq: [const { AtomicUsize::new(0) }; RING],
            slots: [const { UnsafeCell::new(None) }; RING],
        }
    }

    /// Any producer adds a message, if there is room.
    fn push(&self, m: Vec<u8>) -> Result<(), Vec<u8>> {
        let frame = m.first() == Some(&2);
        loop {
            let p = self.tail.load(Ordering::Relaxed);
            let i = p % RING;
            let (Some(sq), Some(c)) = (self.seq.get(i), self.slots.get(i)) else { return Err(m) };
            let lap = p.wrapping_sub(i);
            let d = sq.load(Ordering::Acquire).wrapping_sub(lap) as isize;
            if d == 0 {
                if self.tail.compare_exchange_weak(p, p.wrapping_add(1), Ordering::Relaxed, Ordering::Relaxed).is_ok() {
                    // Safety: position p is ours alone (the swap), and the
                    // consumer is done with the slot (its sequence says so).
                    unsafe { *c.get() = Some(m) };
                    sq.store(lap.wrapping_add(1), Ordering::Release);
                    if frame {
                        self.frames_in.fetch_add(1, Ordering::Relaxed);
                    }
                    return Ok(());
                }
            } else if d < 0 {
                return Err(m); // full: the slot is a lap behind
            }
            // Another producer took p: look again.
            core::hint::spin_loop();
        }
    }

    /// Frames put in and not yet taken out.
    fn frames(&self) -> usize {
        self.frames_in.load(Ordering::Relaxed).wrapping_sub(self.taken_frames.load(Ordering::Relaxed))
    }

    /// The length of the next message, if one is published (the consumer's
    /// look before it takes it).
    ///
    /// # Safety
    /// Only the consumer (see `Inbox`), never two at once.
    unsafe fn next_len(&self) -> Option<usize> {
        let h = self.head.load(Ordering::Relaxed);
        let i = h % RING;
        let (sq, c) = (self.seq.get(i)?, self.slots.get(i)?);
        if sq.load(Ordering::Acquire) != h.wrapping_sub(i).wrapping_add(1) {
            return None;
        }
        (*c.get()).as_ref().map(Vec::len)
    }

    /// Is a message published and not yet taken? (Any core may ask.)
    fn pending(&self) -> bool {
        let h = self.head.load(Ordering::Acquire);
        let i = h % RING;
        self.seq.get(i).is_some_and(|sq| sq.load(Ordering::Acquire) == h.wrapping_sub(i).wrapping_add(1))
    }

    /// The consumer takes the next message, if one is published.
    ///
    /// # Safety
    /// Only the consumer (see `Inbox`), never two at once.
    unsafe fn pop(&self) -> Option<Vec<u8>> {
        let h = self.head.load(Ordering::Relaxed);
        let i = h % RING;
        let (sq, c) = (self.seq.get(i)?, self.slots.get(i)?);
        let lap = h.wrapping_sub(i);
        if sq.load(Ordering::Acquire) != lap.wrapping_add(1) {
            return None;
        }
        let m = (*c.get()).take();
        sq.store(lap.wrapping_add(RING), Ordering::Release);
        self.head.store(h.wrapping_add(1), Ordering::Relaxed);
        if m.as_ref().is_some_and(|m| m.first() == Some(&2)) {
            self.taken_frames.fetch_add(1, Ordering::Relaxed);
        }
        m
    }
}

static INBOXES: [Inbox; MAX_PROCS] = [const { Inbox::new() }; MAX_PROCS];
const MAX_PROCS: usize = crate::mmu::MAX_PROCS as usize;

/// A copy of the TCP port table any core reads with no lock: the process
/// holding each port, alone or through a block, or its port group
/// (`netown::GROUP_BASE` and up) (`FREE`: none). Written under `BKL`, right after each
/// change to the verified table (`sync_port`, `sync_owner`), so it is the
/// table as of the last change; trusted to be (the proof of the copy is
/// still to do: `PERCORE.md`, stage 4).
static PORT_OWNER: [AtomicU8; 65536] = [const { AtomicU8::new(FREE) }; 65536];
const FREE: u8 = 0xff;

/// A copy of the UDP port table any core reads with no lock: the process
/// holding each UDP port (`FREE`: none). Written under `BKL` right after
/// each change to the verified `UdpTable` (`sync_udp`, `sync_udp_owner`);
/// trusted to be the table as of the last change, as `PORT_OWNER` is.
static UDP_OWNER: [AtomicU8; 65536] = [const { AtomicU8::new(FREE) }; 65536];

/// The IP identification of the next datagram the core sends as fragments
/// (for any process, with no lock).
static NEXT_IP_ID: AtomicU16 = AtomicU16::new(1);

/// The port groups (the copies of a lambda task sharing its port), fixed at
/// boot (`set_groups`), read by any core with no lock.
static GROUPS: crate::percore::BootOnce<Groups> = crate::percore::BootOnce::new();

/// Which processes are up to take a group's connections: set when one
/// listens on its group's port, cleared when it releases it or ends. Read
/// with no lock to pick a member (`Groups::pick`).
static UP: [AtomicBool; MAX_PROCS] = [const { AtomicBool::new(false) }; MAX_PROCS];

fn up_now() -> [bool; MAX_PROCS] {
    let mut u = [false; MAX_PROCS];
    for (k, f) in UP.iter().enumerate() {
        if let Some(x) = u.get_mut(k) {
            *x = f.load(Ordering::Acquire);
        }
    }
    u
}

/// A connection's hash, from the peer's address and port: the same
/// connection goes to the same member of a group.
fn conn_hash(ip: [u8; 4], port: u16) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for b in ip.iter().chain(port.to_be_bytes().iter()) {
        h = (h ^ *b as u32).wrapping_mul(0x0100_0193);
    }
    h
}

/// Who gets a TCP segment for `dst` from `ip`:`sport`, from the copy of the
/// port table: the holder, or the member of its group the verified
/// `Groups::pick` chooses. `FREE`: nobody.
fn target_now(dst: u16, ip: [u8; 4], sport: u16) -> u8 {
    let o = PORT_OWNER.get(dst as usize).map_or(FREE, |x| x.load(Ordering::Acquire));
    if o < netown::GROUP_BASE {
        return o;
    }
    let g = o.wrapping_sub(netown::GROUP_BASE) as usize;
    match GROUPS.get() {
        Some(gs) if g < netown::MAX_GROUPS => gs.pick(g, conn_hash(ip, sport), &up_now()).unwrap_or(FREE),
        _ => FREE,
    }
}
/// What each core took from the card with no lock and could not hand on
/// itself (ARP, ICMP, fragments, a datagram for no app's own UDP: they need
/// the stack), for its next
/// `poll` under `BKL`; and whether it just looked at the card, so that poll
/// need not look again.
struct Stash {
    frames: UnsafeCell<Vec<Vec<u8>>>,
    fresh: AtomicBool,
}
// Safety: each core touches only its own (`stash`), one thing at a time.
unsafe impl Sync for Stash {}
static STASH: [Padded<Stash>; crate::arch::MAX_CORES] =
    [const { Padded(Stash { frames: UnsafeCell::new(Vec::new()), fresh: AtomicBool::new(false) }) }; crate::arch::MAX_CORES];

/// Is there anything in this core's stash (for `poll`, under `BKL`)?
pub fn stashed() -> bool {
    // Safety: this core's own (`stash_take`).
    STASH.get(arch::core_id()).is_some_and(|st| unsafe { !(*st.0.frames.get()).is_empty() })
}

/// This core's stash, to take what is in it.
fn stash_take() -> Vec<Vec<u8>> {
    match STASH.get(arch::core_id()) {
        // Safety: this core's own, and a core runs one thing at a time
        // (no interrupt handler takes frames).
        Some(st) => unsafe { core::mem::take(&mut *st.0.frames.get()) },
        None => Vec::new(),
    }
}

/// Did this core just look at the card (`poll_card`)?
pub fn fresh() -> bool {
    STASH.get(arch::core_id()).is_some_and(|st| st.0.fresh.load(Ordering::Relaxed))
}

/// This call looked at the card before the lock (`Big::net_polled`): its
/// polls under the lock need not look again.
pub fn mark_fresh() {
    if let Some(st) = STASH.get(arch::core_id()) {
        st.0.fresh.store(true, Ordering::Relaxed);
    }
}

/// This core's last look at the card is no longer fresh: its next `poll`
/// looks again.
pub fn stale() {
    if let Some(st) = STASH.get(arch::core_id()) {
        st.0.fresh.store(false, Ordering::Relaxed);
    }
}

/// Frames for an app dropped because its inbox was full.
pub static INBOX_DROPS: AtomicU64 = AtomicU64::new(0);

/// Take what the card has, with no lock, if no other core has it now (it
/// is then sending, and the next look takes these), and hand each TCP
/// segment to its server's inbox: the port's holder from the copy of the
/// port table, the server from the copy of the verified routing
/// (`netown::tcp_route`), in the order they came (still holding the card).
/// What needs the stack waits in this core's stash for its next `poll`
/// under `BKL`. True if a frame went to a server (progress for whoever
/// waits for one) or waits in the stash.
pub fn poll_card() -> bool {
    poll_card_if_free().unwrap_or(false)
}

/// `poll_card`, saying when the look could not be made: `None` if another
/// core has the card (or there is none).
pub fn poll_card_if_free() -> Option<bool> {
    // What it allocates (frames, messages) outlives the call: the core's
    // own arena, not the container's whose call this may be.
    crate::rt::as_core(poll_card_now)
}

/// What `NetStack::watch` found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Watch {
    /// Nothing waits and the card will interrupt.
    On,
    /// Frames came and were taken in; no interrupts.
    Came,
    /// Another core has the card: not known; no interrupts.
    Busy,
}

/// A core is about to sleep with nothing to do: ask the card for an
/// interrupt when a frame arrives, then look once more, so a frame that
/// came before the card saw the request is not left waiting. `On` if
/// nothing came (the card will interrupt); `Came` if something did: it
/// was taken in (what needs the stack waits in the stash, `stashed`) and the
/// card is back to no interrupts; `Busy` if another core had the card for
/// either step, so nothing is known: the card is back to no interrupts and
/// the caller must not sleep on it. No lock. (The second look used to count
/// a busy card as an empty one: a frame that had come just before the
/// request then waited, with no interrupt, for the next frame or the next
/// core to look.)
pub fn watch_card() -> Watch {
    if card::with(|d| {
        d.ack_interrupts();
        d.rx_interrupts(true);
    })
    .is_none()
    {
        return Watch::Busy;
    }
    let Some(came) = poll_card_if_free() else {
        card::quiet();
        return Watch::Busy;
    };
    if came || stashed() {
        card::quiet();
        return Watch::Came;
    }
    Watch::On
}

/// When the card was last looked at (`now_us`), the longest gap between
/// two looks, and how many gaps were over 2 ms, since `look_gaps` last
/// asked (`lockstats`): a card with no interrupt drops what arrives while
/// nobody looks and its ring is full.
static LAST_LOOK: AtomicU64 = AtomicU64::new(0);
static MAX_GAP: AtomicU64 = AtomicU64::new(0);
static LONG_GAPS: AtomicU64 = AtomicU64::new(0);

/// When the card was last looked at (`now_us`; 0: never).
pub fn last_look() -> u64 {
    LAST_LOOK.load(Ordering::Relaxed)
}

pub fn look_gaps() -> (u64, u64) {
    (MAX_GAP.swap(0, Ordering::Relaxed), LONG_GAPS.swap(0, Ordering::Relaxed))
}

fn poll_card_now() -> Option<bool> {
    let st = STASH.get(arch::core_id())?;
    let now = arch::now_us();
    let last = LAST_LOOK.swap(now, Ordering::Relaxed);
    if last != 0 {
        let gap = now.saturating_sub(last);
        MAX_GAP.fetch_max(gap, Ordering::Relaxed);
        if gap > 2_000 {
            LONG_GAPS.fetch_add(1, Ordering::Relaxed);
        }
    }
    card::with(|d| {
        let mut moved = false;
        for _ in 0..64 {
            let Some(f) = d.recv_frame() else { break };
            moved = true;
            match ip::parse_tcp_route(&f, our_ip()) {
                Some(t) => {
                    let p = target_now(t.dst_port, t.src_ip, t.src_port);
                    if let Some(ib) = INBOXES.get(p as usize).filter(|_| is_own(p)) {
                        // Full: dropped, as a flood is (TCP sends it again).
                        if ib.frames() >= INBOX_FRAMES || ib.push(frame_msg(&f)).is_err() {
                            INBOX_DROPS.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                None => {
                    // A whole datagram (verified parse: checksums, ours,
                    // unfragmented) for a port an app holds for its own
                    // UDP goes straight to it, as a TCP segment does.
                    let own = udp::parse(&f, our_ip())
                        .map(|d| udp_holder(d.dst_port))
                        .filter(|&p| p != FREE && is_own(p));
                    match own.and_then(|p| INBOXES.get(p as usize)) {
                        Some(ib) => {
                            if ib.frames() >= INBOX_FRAMES || ib.push(frame_msg(&f)).is_err() {
                                INBOX_DROPS.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        // Safety: this core's own (above).
                        None => unsafe { (*st.0.frames.get()).push(f) },
                    }
                }
            }
        }
        moved
    })
}

/// Who holds UDP port `port`, from the copy (`FREE`: nobody).
fn udp_holder(port: u16) -> u8 {
    UDP_OWNER.get(port as usize).map_or(FREE, |o| o.load(Ordering::Acquire))
}

/// Process `proc` runs its own TCP (`tcp=own`): it takes the frames for
/// its ports itself, in batches (`own_take`), and sends its own
/// (`own_may_send`). Written when its record is made.
static OWN_TCP: [AtomicBool; MAX_PROCS] = [const { AtomicBool::new(false) }; MAX_PROCS];

pub fn mark_own(proc: u8, on: bool) {
    if let Some(f) = OWN_TCP.get(proc as usize) {
        f.store(on, Ordering::Release);
    }
}

pub fn is_own(proc: u8) -> bool {
    OWN_TCP.get(proc as usize).is_some_and(|f| f.load(Ordering::Acquire))
}

/// Has the app `proc` that runs its own TCP a message waiting (its
/// descriptor's readiness, `sock.rs`)? Any core may ask.
pub fn own_pending(proc: u8) -> bool {
    INBOXES.get(proc as usize).is_some_and(Inbox::pending)
}

/// The app `proc` that runs its own TCP (re)starts: what waited in its
/// ring was for its last run, and it takes no group's connections until it
/// listens again.
///
/// # Safety
/// Only on `proc`'s own core with no thread of it running (see `Inbox`).
pub unsafe fn own_reset(proc: u8) {
    if let Some(ib) = INBOXES.get(proc as usize) {
        while ib.pop().is_some() {}
    }
    if let Some(u) = UP.get(proc as usize) {
        u.store(false, Ordering::Release);
    }
}

/// The app `proc` that runs its own TCP takes what waits in its ring, with
/// no lock: each message goes to `put` while it fits in `room` bytes with
/// its two-byte length (a message that does not fit stays for the next
/// call), until `put` says no. The count taken.
///
/// # Safety
/// Only from a call of process `proc` itself, on its own core.
pub unsafe fn own_take(proc: u8, room: usize, mut put: impl FnMut(&[u8]) -> bool) -> usize {
    if !is_own(proc) {
        return 0;
    }
    let Some(ib) = INBOXES.get(proc as usize) else { return 0 };
    let mut n: usize = 0;
    let mut used = 0usize;
    while let Some(len) = ib.next_len() {
        if used.saturating_add(len).saturating_add(2) > room || len > u16::MAX as usize {
            break;
        }
        let Some(m) = ib.pop() else { break };
        used = used.saturating_add(len).saturating_add(2);
        n = n.saturating_add(1);
        if !put(&m) {
            break;
        }
    }
    n
}

/// What may become of a frame message an app that runs its own TCP and
/// UDP hands the core (`own_may_send`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OwnOut {
    /// Dropped.
    Refuse,
    /// Its frame (`m[1..]`) goes on the wire as it is.
    Frame,
    /// A whole UDP datagram too large for a frame: the core sends its IP
    /// payload as fragments (`send_fragments`).
    Fragments { dst: [u8; 4] },
}

/// May the app `proc` that runs its own TCP put frame message `m` on the
/// wire? The verified parse (`netown::app_frame_kind`): our ARP; a TCP
/// segment from a port `proc` may use (verified `netown::may_use_port`: it
/// holds it, alone or through a block, or its group does; the copy of the
/// port table, `PORT_OWNER`), one that opens a connection only to a
/// destination on its `out=` list (`out`, verified `policy::dest_allowed`);
/// or a UDP datagram from a UDP port it holds (the copy of the UDP table,
/// `UDP_OWNER`), which the core fragments if it is larger than a frame.
pub fn own_may_send(proc: u8, m: &[u8], out: &[u64]) -> OwnOut {
    if !is_own(proc) {
        return OwnOut::Refuse;
    }
    let ok = match netown::app_frame_kind(m, our_ip(), card::mac()) {
        netown::AppEgress::Refuse => false,
        netown::AppEgress::Arp => true,
        netown::AppEgress::Tcp { sport, dst, dport, opens } => {
            let o = PORT_OWNER.get(sport as usize).map_or(FREE, |o| o.load(Ordering::Acquire));
            GROUPS.get().is_some_and(|gs| netown::may_use_port(gs, o, proc))
                && (!opens || crate::policy::dest_allowed(out, u32::from_be_bytes(dst), dport))
        }
        netown::AppEgress::Udp { sport } => udp_holder(sport) == proc,
        netown::AppEgress::UdpBig { sport, dst } => {
            return if udp_holder(sport) == proc { OwnOut::Fragments { dst } } else { OwnOut::Refuse };
        }
    };
    if ok { OwnOut::Frame } else { OwnOut::Refuse }
}

/// Send the whole UDP datagram in message `m` (`OwnOut::Fragments`: kind
/// byte, Ethernet and 20-byte IP headers, then its IP payload) as IP
/// fragments the core builds: our MAC and address, the app's destination
/// MAC, a fresh identification, each piece inside the payload (verified
/// `ip::frag_at`, `ip::build_ip`). All or none: none if the card has no
/// room for every piece. True if they went.
pub fn send_fragments(m: &[u8], dst: [u8; 4]) -> bool {
    let (Some(body), Some(mac)) = (m.get(1 + udp::ETH_HDR + udp::IP_MIN..), m.get(1..7)) else { return false };
    let Ok(dst_mac) = <[u8; 6]>::try_from(mac) else { return false };
    // `frag_count`'s precondition, checked rather than taken from the parse.
    if body.is_empty() || body.len() > ip::MAX_IP_PAYLOAD {
        return false;
    }
    let n = ip::frag_count(body.len());
    if card::room() < n {
        return false;
    }
    let id = NEXT_IP_ID.fetch_add(1, Ordering::Relaxed);
    let me = card::mac();
    let mut pieces: Vec<Vec<u8>> = Vec::with_capacity(n);
    for idx in 0..n {
        let (off, len, more) = ip::frag_at(body.len(), idx);
        let Some(piece) = off.checked_add(len).and_then(|e| body.get(off..e)) else { return false };
        let flags_off = (off / 8) as u16 | if more { 0x2000 } else { 0 };
        pieces.push(ip::build_ip(dst_mac, me, our_ip(), dst, 17, id, flags_off, piece));
    }
    let refs: Vec<&[u8]> = pieces.iter().map(|p| p.as_slice()).collect();
    card::send_all(&refs) == n
}

pub struct NetStack {
    /// TCP ports some process has bound: one owner per port, machine-wide.
    ports: PortTable,
    /// Blocks of local ports for the outgoing connections of apps that run
    /// their own TCP; never a port `ports` has (`policy::claim_listen`).
    blocks: crate::policy::PortBlocks,
    /// UDP: its own port table (a UDP port is separate from a TCP port),
    /// each port an app holds for its own UDP a slot of the verified
    /// `UdpTable` bound to it.
    udp: UdpTable<()>,
    frags: Vec<FragSlot>,
    last_icmp_us: u64,
    /// Which tenant each process belongs to (verified: fixed once set; a
    /// port group has the processes of one tenant only).
    tenants: Tenants,
    /// Where the next search for an ephemeral port starts.
    next_eph: u16,
    /// Per-tenant caps on UDP sockets, summed over all of a tenant's
    /// processes (`tenant_udp=`). A tenant with no entry has only its
    /// processes' own caps.
    tenant_caps: Vec<(u8, TenantCaps)>,
    /// A `poll` moved something since the scheduler last asked (`take_moved`).
    moved: bool,
}

/// A tenant's caps on what its processes hold together.
#[derive(Clone, Copy, Default, Debug)]
pub struct TenantCaps {
    pub udp: Option<u64>,
}

impl NetStack {
    /// The stack on the card (`card::install`, at boot).
    pub fn new() -> NetStack {
        NetStack {
            ports: PortTable::new(),
            blocks: crate::policy::PortBlocks::new(),
            udp: UdpTable::new(MAX_UDP),
            frags: Vec::new(),
            last_icmp_us: 0,
            tenants: Tenants::new(Vec::new()),
            next_eph: crate::policy::EPHEMERAL,
            tenant_caps: Vec::new(),
            moved: false,
        }
    }

    /// Take what the device has: ARP, fragments, echo requests and
    /// datagrams for ports nobody holds are handled here by the verified
    /// code; a TCP frame goes to the app that holds its destination port,
    /// or the member of the port group that does (verified header parse,
    /// port table and `netown::tcp_target`), and a UDP datagram to the app
    /// that holds its port; the rest is dropped. True if a frame arrived.
    pub fn poll(&mut self) -> bool {
        let mut busy = false;
        // Look at the card (TCP goes straight to the apps), unless this call
        // looked with no lock on its way here (`Big::net_polled`: the look
        // is fresh until the call ends).
        if !fresh() {
            busy |= poll_card();
        }
        for frame in stash_take() {
            busy = true;
        if let Some(a) = ip::parse_arp(&frame, our_ip()) {
                // Who has our address? We do (verified parse and reply). Replies go to the apps.
                if a.op == 1 {
                    let r = ip::arp_reply(a, card::mac(), our_ip());
                    card::send(&r);
                } else {
                    // ARP replies go to every app that runs its own TCP (they
                    // carry no container's traffic).
                    for p in 0..MAX_PROCS as u8 {
                        if is_own(p) {
                            to_app(p, &frame);
                        }
                    }
                }
            } else if let Some(d) = udp::parse(&frame, our_ip()) {
                self.udp_deliver(d, &frame);
            } else if let Some(info) = ip::parse_ip(&frame, our_ip()) {
                if info.proto == 17 && info.flags_off & 0x3fff != 0 {
                    self.reassemble(info, &frame);
                } else if let Some(r) = (info.proto == 1).then(|| ip::echo_reply(&frame, our_ip(), card::mac())).flatten() {
                    card::send(&r);
                } else if let Some(t) = ip::parse_tcp_route(&frame, our_ip()) {
                    // Only the app that holds the port, or a member of the
                    // group that does, ever sees this connection's frames
                    // (verified `netown::tcp_target`).
                    if let Some(gs) = GROUPS.get() {
                        let h = conn_hash(t.src_ip, t.src_port);
                        if let Some(p) = netown::tcp_target(&self.ports, &self.blocks, gs, t.dst_port, h, &up_now()) {
                            to_app(p, &frame);
                        }
                    }
                }
            }
        }
        self.moved |= busy;
        busy
    }

    /// The card was looked at before the lock and that moved something.
    pub fn mark_moved(&mut self) {
        self.moved = true;
    }

    /// Did a `poll` move anything since this was last asked? A system call
    /// polls on its way in, whatever it then returns: a frame it handed to a
    /// TCP server, or a datagram it queued for another process, is work for
    /// a thread that is parked until something changes, and the scheduler
    /// counts it as progress (`core.rs`, `run`).
    pub fn take_moved(&mut self) -> bool {
        core::mem::take(&mut self.moved)
    }

    /// A core is about to sleep with nothing to do: ask the card for an
    /// interrupt when a frame arrives, then look once more, so a frame that
    /// came before the card saw the request is not left waiting. `On` if
    /// nothing came (the card will interrupt); `Came` if something did: it
    /// was taken in and the card is back to no interrupts; `Busy` if
    /// another core had the card for either step, so nothing is known: the
    /// card is back to no interrupts and the caller must not sleep on it.
    /// (The second look used to count a busy card as an empty one: a frame
    /// that had come just before the request then waited, with no
    /// interrupt, for the next frame or the next core to look.)
    /// The GIC's number for the card's interrupt line.
    pub fn interrupt_id(&self) -> u32 {
        card::with(|d| d.interrupt_id()).unwrap_or(0)
    }

    /// The GIC's number for queue `q`'s interrupt (0: none), and whether it
    /// is edge-triggered (an MSI-X vector) or a level line.
    pub fn queue_interrupt(&self, q: u16) -> (u32, bool) {
        card::with(|d| d.queue_interrupt(q)).unwrap_or((0, false))
    }

    /// Which process holds TCP (UDP) port `port`, if any.
    pub fn tcp_owner(&self, port: u16) -> Option<u8> {
        self.ports.owner_of(port)
    }
    pub fn udp_owner(&self, port: u16) -> Option<u8> {
        self.udp.owner_of(port)
    }

    /// Port `port`'s entry in the copy other cores read (`PORT_OWNER`), as
    /// the verified table has it now.
    fn sync_port(&self, port: u16) {
        if let Some(x) = PORT_OWNER.get(port as usize) {
            let o = self.ports.owner_of(port).or_else(|| self.blocks.owner_of(port));
            x.store(o.unwrap_or(FREE), Ordering::Release);
        }
    }

    /// Every entry of `owner`'s in the copy, after it released ports.
    fn sync_owner(&self, owner: u8) {
        for p in 0..PORT_OWNER.len() {
            let Some(x) = PORT_OWNER.get(p) else { continue };
            if x.load(Ordering::Relaxed) == owner {
                let o = self.ports.owner_of(p as u16).or_else(|| self.blocks.owner_of(p as u16));
                x.store(o.unwrap_or(FREE), Ordering::Release);
            }
        }
    }

    /// Claim a TCP port for process `owner` to listen on (see
    /// `policy::claim_listen`). A port its port group holds is granted to
    /// it as a member (verified `netown::may_use_port`): it is then up to
    /// take the group's connections.
    pub fn claim_port(&mut self, port: u16, owner: u8, allowed: Option<&[u16]>) -> Grant {
        if let (Some(o), Some(gs)) = (self.ports.owner_of(port), GROUPS.get()) {
            if o >= netown::GROUP_BASE {
                if !netown::may_use_port(gs, o, owner) {
                    return Grant::InUse;
                }
                if let Some(u) = UP.get(owner as usize) {
                    u.store(true, Ordering::Release);
                }
                return Grant::Granted;
            }
        }
        let g = crate::policy::claim_listen(&mut self.ports, &self.blocks, port, owner, allowed.is_some(), allowed.unwrap_or(&[]));
        self.sync_port(port);
        g
    }

    /// The port groups, once, at boot: from each process's tenant and
    /// `lambda=` port (0: none). Each group's port is held for the group in
    /// the port table (its leader's `net=` list applies; `allowed`), so it
    /// stays the group's while its copies restart. The groups whose port
    /// could not be held.
    pub fn set_groups(&mut self, port_of: &[u16], allowed: &[Option<Vec<u16>>]) -> Vec<u8> {
        let gs = Groups::new(&self.tenants, port_of.get(..netown::MAX_GROUPS.min(port_of.len())).unwrap_or(&[]));
        let mut failed = Vec::new();
        for (k, &port) in port_of.iter().enumerate().take(netown::MAX_GROUPS) {
            if port == 0 || !gs.leads(k as u8) {
                continue;
            }
            let al = allowed.get(k).and_then(|a| a.as_deref());
            let owner = netown::GROUP_BASE.wrapping_add(k as u8);
            if crate::policy::claim_listen(&mut self.ports, &self.blocks, port, owner, al.is_some(), al.unwrap_or(&[])) == Grant::Granted {
                self.sync_port(port);
            } else {
                failed.push(k as u8);
            }
        }
        GROUPS.set(gs);
        failed
    }

    /// The group process `k` is a member of, if any: its leader.
    pub fn group_of(&self, k: u8) -> Option<u8> {
        let gs = GROUPS.get()?;
        (0..netown::MAX_GROUPS).find(|&g| gs.is_member(g, k)).map(|g| g as u8)
    }

    /// A block of local ports for `owner`'s outgoing connections (an app
    /// that runs its own TCP picks each connection's port in it): its first
    /// port, or `None` if every block is taken.
    pub fn claim_block(&mut self, owner: u8) -> Option<u16> {
        let start = self.blocks.claim(owner, &self.ports)?;
        for p in start..start.saturating_add(crate::policy::BLOCK_PORTS) {
            self.sync_port(p);
        }
        Some(start)
    }

    pub fn release_port(&mut self, port: u16, owner: u8) {
        if self.ports.owner_of(port).is_some_and(|o| o >= netown::GROUP_BASE) {
            // A member stops listening on its group's port: the group keeps it.
            if let Some(u) = UP.get(owner as usize) {
                u.store(false, Ordering::Release);
            }
            return;
        }
        self.ports.release(port, owner);
        self.sync_port(port);
    }

    /// A process ended: it holds no port any more, and takes none of its
    /// group's connections (the group keeps its port for its other copies
    /// and the next run).
    pub fn release_owner(&mut self, owner: u8) {
        self.ports.release_owner(owner);
        self.blocks.release_owner(owner);
        self.sync_owner(owner);
        if let Some(u) = UP.get(owner as usize) {
            u.store(false, Ordering::Release);
        }
        self.udp.release_owner(owner);
        self.sync_udp_owner(owner);
    }

    /// Set the tenants once, at boot: process `k` belongs to `of[k]`.
    pub fn set_tenants(&mut self, of: Vec<u8>) {
        self.tenants = Tenants::new(of);
    }

    /// Set the per-tenant caps once, at boot.
    pub fn set_tenant_caps(&mut self, caps: Vec<(u8, TenantCaps)>) {
        self.tenant_caps = caps;
    }

    fn caps_of(&self, owner: u8) -> Option<(u8, TenantCaps)> {
        let t = self.tenants.tenant_of(owner)?;
        self.tenant_caps.iter().find(|(u, _)| *u == t).copied()
    }

    /// UDP sockets held by processes of tenant `t`.
    fn tenant_udp(&self, t: u8) -> u64 {
        let mut n = 0u64;
        for h in 0..self.udp.len() {
            if self.udp.tag(h).is_some_and(|tag| self.tenants.tenant_of(tag.owner) == Some(t)) {
                n = n.saturating_add(1);
            }
        }
        n
    }

    /// May process `owner` open one more UDP socket without taking its tenant
    /// over `tenant_udp=`?
    fn tenant_udp_room(&self, owner: u8) -> bool {
        match self.caps_of(owner) {
            Some((t, TenantCaps { udp: Some(cap), .. })) => crate::policy::Budget { cap, used: self.tenant_udp(t) }.take(1),
            _ => true,
        }
    }

    // ------------------------------------------------------------- UDP ----

    /// UDP port `port`'s entry in the copy other cores read (`UDP_OWNER`),
    /// as the verified table has it now.
    fn sync_udp(&self, port: u16) {
        if let Some(x) = UDP_OWNER.get(port as usize) {
            x.store(self.udp.owner_of(port).unwrap_or(FREE), Ordering::Release);
        }
    }

    /// Every entry of `owner`'s in the copy, after it released UDP ports.
    fn sync_udp_owner(&self, owner: u8) {
        for p in 0..UDP_OWNER.len() {
            let Some(x) = UDP_OWNER.get(p) else { continue };
            if x.load(Ordering::Relaxed) == owner {
                x.store(self.udp.owner_of(p as u16).unwrap_or(FREE), Ordering::Release);
            }
        }
    }

    /// UDP ports process `owner` holds (its sockets, or its own UDP's ports).
    fn udp_held(&self, owner: u8) -> u64 {
        let mut n = 0u64;
        for h in 0..self.udp.len() {
            if self.udp.tag(h).is_some_and(|t| t.owner == owner) {
                n = n.saturating_add(1);
            }
        }
        n
    }

    /// Process `owner`, which runs its own UDP, holds UDP port `port` (0: a
    /// free ephemeral port the verified table picks) for a socket of its
    /// own: the port, or why not. A slot of the verified `UdpTable` stands
    /// for the port, so the same rules hold as for the core's sockets: a
    /// port by number only if its `net=` list (`allowed`) names it, one
    /// holder per port, at most `MAX_UDP_PER_PROC` a process and its
    /// tenant's `tenant_udp=`.
    pub fn claim_udp(&mut self, owner: u8, port: u16, allowed: Option<&[u16]>) -> Result<u16, Grant> {
        if !(Budget { cap: MAX_UDP_PER_PROC as u64, used: self.udp_held(owner) }).take(1) {
            return Err(Grant::Full);
        }
        if !self.tenant_udp_room(owner) {
            return Err(Grant::Full); // its tenant's UDP ports are used up (tenant_udp=)
        }
        let Some(h) = self.udp.open(owner, ()) else { return Err(Grant::Full) };
        // An allow-list limits the ports a process may hold by number; an
        // ephemeral port (49152 and up, picked by the verified table) is
        // always allowed, so an allow-listed client can still send (DNS, ...).
        match self.udp.bind(h, owner, port, allowed.is_some(), allowed.unwrap_or(&[])) {
            Grant::Granted => {
                let p = self.udp.port_of(h, owner);
                self.sync_udp(p);
                Ok(p)
            }
            g => {
                self.udp.close(h, owner);
                Err(g)
            }
        }
    }

    /// Process `owner` gives back UDP port `port` it held for its own UDP.
    pub fn release_udp(&mut self, owner: u8, port: u16) {
        if let Some(h) = self.udp.target(port) {
            self.udp.close(h, owner);
            self.sync_udp(port);
        }
    }

    /// A datagram the verified parser accepted: hand it only to the process
    /// that holds the destination port (a whole one reassembled from
    /// fragments too, larger than a frame), or say nobody listens.
    fn udp_deliver(&mut self, d: udp::Datagram, frame: &[u8]) {
        // Verified: only the process that holds the port (`UdpTable::target`).
        let to = self.udp.target(d.dst_port).and_then(|h| self.udp.tag(h)).map(|t| t.owner).filter(|&o| is_own(o));
        let Some(o) = to else {
            // Nobody listens there: say so (ICMP port unreachable), at most once a millisecond.
            let now = arch::now_us();
            if now.wrapping_sub(self.last_icmp_us) >= 1000 {
                self.last_icmp_us = now;
                if let Some(r) = ip::port_unreachable(frame, our_ip(), card::mac()) {
                    card::send(&r);
                }
            }
            return;
        };
        to_app(o, frame);
    }

    /// One more fragment of a UDP datagram: keep it in a bounded slot, and when the
    /// datagram is whole, deliver it like any other.
    fn reassemble(&mut self, info: ip::IpInfo, frame: &[u8]) {
        let now = arch::now_us();
        self.frags.retain(|s| now.wrapping_sub(s.born) < FRAG_TIMEOUT_US);
        // `ip::parse_ip` proves the payload lies inside the frame.
        let Some(payload) = info.payload_off.checked_add(info.payload_len).and_then(|e| frame.get(info.payload_off..e)) else { return };
        let i = match self.frags.iter().position(|s| s.src == info.src_ip && s.id == info.id) {
            Some(i) => i,
            None => {
                if self.frags.len() >= FRAG_SLOTS {
                    take(&mut self.frags, 0); // the oldest
                }
                self.frags.push(FragSlot { src: info.src_ip, id: info.id, mac: info.src_mac, r: ip::Reasm::new(), born: now });
                self.frags.len().saturating_sub(1)
            }
        };
        let off = ((info.flags_off & 0x1fff) as usize) * 8;
        let more = info.flags_off & 0x2000 != 0;
        let Some(slot) = self.frags.get_mut(i) else { return };
        match slot.r.add(off, more, payload) {
            ip::Add::Pending => {}
            ip::Add::Rejected => {
                take(&mut self.frags, i);
            }
            ip::Add::Complete => {
                let Some(s) = take(&mut self.frags, i) else { return };
                // `Reasm` keeps `total` within its buffer (verified).
                let data = s.r.data.get(..s.r.total).unwrap_or(&[]);
                // `build_ip`'s precondition, checked rather than assumed.
                if data.len() > ip::MAX_IP_PAYLOAD {
                    return;
                }
                let full = ip::build_ip(card::mac(), s.mac, s.src, our_ip(), 17, s.id, 0, data);
                if let Some(d) = udp::parse(&full, our_ip()) {
                    self.udp_deliver(d, &full);
                }
            }
        }
    }

    /// Boot self-test of UDP port ownership: a port one process holds for
    /// its own UDP is not granted to another, another cannot give it back,
    /// and once its holder does, it is free.
    pub fn handle_selftest(&mut self) -> bool {
        // The self-test's processes run no UDP of their own: the copy other
        // cores read must not route to them meanwhile.
        let granted = self.claim_udp(0, 40000, None) == Ok(40000);
        let mine = self.udp_owner(40000) == Some(0);
        let theirs = self.claim_udp(1, 40000, None) == Err(Grant::InUse);
        self.release_udp(1, 40000); // another process cannot give it back
        let still = self.udp_owner(40000) == Some(0);
        let eph = self.claim_udp(1, 0, Some(&[])).is_ok_and(|p| p >= netown::EPHEMERAL);
        self.release_udp(0, 40000);
        let gone = self.udp_owner(40000).is_none();
        self.release_owner(0);
        self.release_owner(1);
        granted && mine && theirs && still && eph && gone
    }

    /// Boot self-test of the egress rule for apps that run their own TCP
    /// (verified `netown::app_frame_kind`, `netown::may_use_port`) on a
    /// scratch table: process 0 holds port 7001, process 1 port 7002, and
    /// group 2 (processes 2 and 3, one tenant) port 7003; process 0 holds UDP
    /// port 7005. Process 0 may send TCP from 7001, UDP from 7005 (a whole
    /// datagram larger than a frame too) and ARP, and nothing else: not TCP
    /// from 1's port or the group's, UDP from its TCP port, a fragment, or a
    /// frame longer than its IP header says; process 1 may not send UDP from
    /// 7005; process 3 may send from the group's port, process 4 (another
    /// tenant) may not.
    pub fn egress_selftest(&self) -> bool {
        let me = card::mac();
        let mut ports = PortTable::new();
        let gs = Groups::new(&Tenants::new(vec![0, 0, 1, 1, 2]), &[0, 0, 7003, 7003, 7003]);
        let g2 = netown::GROUP_BASE + 2;
        if ports.claim(7001, 0, false, &[]) != Grant::Granted || ports.claim(7002, 1, false, &[]) != Grant::Granted
            || ports.claim(7003, g2, false, &[]) != Grant::Granted {
            return false;
        }
        let mut uports: UdpTable<()> = UdpTable::new(2);
        let Some(uh) = uports.open(0, ()) else { return false };
        if uports.bind(uh, 0, 7005, false, &[]) != Grant::Granted {
            return false;
        }
        let msg = |proto: u8, sport: u16, flags_off: u16| {
            let mut seg = Vec::with_capacity(20);
            seg.extend_from_slice(&sport.to_be_bytes());
            seg.extend_from_slice(&40000u16.to_be_bytes());
            seg.extend_from_slice(&[0; 8]);
            seg.push(5 << 4);
            seg.extend_from_slice(&[0; 7]);
            let mut m = vec![1u8];
            m.extend_from_slice(&ip::build_ip(GATEWAY_MAC, me, our_ip(), [10, 0, 2, 2], proto, 1, flags_off, &seg));
            m
        };
        let ok = |m: &[u8], p: u8| match netown::app_frame_kind(m, our_ip(), me) {
            netown::AppEgress::Refuse => false,
            netown::AppEgress::Arp => true,
            netown::AppEgress::Tcp { sport, .. } => ports.owner_of(sport).is_some_and(|o| netown::may_use_port(&gs, o, p)),
            netown::AppEgress::Udp { sport } | netown::AppEgress::UdpBig { sport, .. } => uports.owner_of(sport) == Some(p),
        };
        // A whole datagram of 4000 bytes from 7005, as one message; the same
        // with its IP total length one byte short.
        let mut big = vec![1u8];
        big.extend_from_slice(&udp::build(GATEWAY_MAC, me, our_ip(), [10, 0, 2, 2], 7005, 9, &[7u8; 4000]));
        let mut short = big.clone();
        if let Some(b) = short.get_mut(18) {
            *b = b.wrapping_sub(1);
        }
        let mut arp = vec![1u8];
        arp.extend_from_slice(&ip::arp_reply(ip::ArpInfo { op: 1, sender_mac: GATEWAY_MAC, sender_ip: [10, 0, 2, 2] }, me, our_ip()));
        ok(&msg(6, 7001, 0), 0)
            && ok(&arp, 0)
            && !ok(&msg(6, 7002, 0), 0)
            && !ok(&msg(6, 7003, 0), 0)
            && !ok(&msg(6, 7004, 0), 0)
            && !ok(&msg(6, 7001, 0x2000), 0)
            && !ok(&msg(17, 7001, 0), 0)
            && ok(&msg(17, 7005, 0), 0)
            && !ok(&msg(17, 7005, 0), 1)
            && !ok(&msg(17, 7005, 0x2000), 0)
            && ok(&big, 0)
            && !ok(&big, 1)
            && !ok(&short, 0)
            && ok(&msg(6, 7003, 0), 3)
            && !ok(&msg(6, 7003, 0), 4)
    }

    /// Boot self-test of the checksums and framing: a frame we build must
    /// parse back to what we put in, and one flipped bit anywhere that is
    /// covered by a checksum must make it be refused.
    pub fn udp_selftest() -> bool {
        let payload = b"verified udp self-test, odd length!";
        let f = udp::build(GATEWAY_MAC, [2; 6], [10, 0, 2, 2], our_ip(), 1234, 4433, payload);
        let Some(d) = udp::parse(&f, our_ip()) else { return false };
        if d.src_port != 1234 || d.dst_port != 4433 || d.src_ip != [10, 0, 2, 2] || sub(&f, d.off..d.off.saturating_add(d.len)) != payload {
            return false;
        }
        for i in 14..f.len() {
            let mut g = f.clone();
            if let Some(b) = g.get_mut(i) {
                *b ^= 0x10;
            }
            if udp::parse(&g, our_ip()).is_some() {
                return false;
            }
        }
        if !(udp::parse(&f, [10, 0, 2, 16]).is_none() && udp::parse(sub(&f, 0..40), our_ip()).is_none()) {
            return false;
        }
        Self::ip_selftest()
    }

    /// ICMP and fragmentation, checked end to end on the verified code.
    fn ip_selftest() -> bool {
        let me = [2u8; 6];
        // An echo request for us gets an echo reply with the same data, and a corrupted one gets nothing.
        let body = b"ping data 0123456789";
        let mut msg = vec![8u8, 0, 0, 0, 0x12, 0x34, 0, 1];
        msg.extend_from_slice(body);
        let c = (!fold(&msg)).to_be_bytes();
        let mut msg = vec![8u8, 0, c[0], c[1], 0x12, 0x34, 0, 1];
        msg.extend_from_slice(body);
        let req = ip::build_ip(me, GATEWAY_MAC, [10, 0, 2, 2], our_ip(), 1, 7, 0, &msg);
        let Some(rep) = ip::echo_reply(&req, our_ip(), me) else { return false };
        let at = |b: &[u8], i: usize| b.get(i).copied();
        let tail = |b: &[u8], i: usize| b.get(i..).unwrap_or(&[]).to_vec();
        if at(&rep, 34) != Some(0) || fold(&tail(&rep, 34)) != 0xffff || tail(&rep, 42) != tail(&msg, 8)
            || sub(&rep, 0..6) != GATEWAY_MAC || sub(&rep, 30..34) != [10, 0, 2, 2]
        {
            return false;
        }
        let mut bad = req.clone();
        if let Some(b) = bad.get_mut(40) {
            *b ^= 1;
        }
        if ip::echo_reply(&bad, our_ip(), me).is_some() {
            return false;
        }
        // A UDP datagram for a closed port is answered with port unreachable quoting its header and 8 bytes.
        let u = udp::build(me, GATEWAY_MAC, [10, 0, 2, 2], our_ip(), 5, 6, b"closed port");
        let Some(pu) = ip::port_unreachable(&u, our_ip(), me) else { return false };
        if at(&pu, 34) != Some(3) || at(&pu, 35) != Some(3) || fold(&tail(&pu, 34)) != 0xffff || tail(&pu, 42) != sub(&u, 14..42) {
            return false;
        }
        // Fragments arrive out of order, with a duplicate and a conflicting overlap: first wins.
        let data: Vec<u8> = (0..4000u32).map(|i| (i.wrapping_mul(7) % 251) as u8).collect();
        let big = udp::build(me, GATEWAY_MAC, [10, 0, 2, 2], our_ip(), 1, 2, &data);
        let body = big.get(34..).unwrap_or(&[]);
        let n = ip::frag_count(body.len());
        let mut r = ip::Reasm::new();
        let mut done = false;
        let mut feed = |r: &mut ip::Reasm, idx: usize, poison: bool| -> bool {
            let (off, len, more) = ip::frag_at(body.len(), idx);
            let mut piece = sub(body, off..off.saturating_add(len)).to_vec();
            if poison {
                piece.iter_mut().for_each(|b| *b ^= 0xff); // an attacker's overlapping copy
            }
            match r.add(off, more, &piece) {
                ip::Add::Complete => {
                    done = true;
                    true
                }
                ip::Add::Rejected => false,
                ip::Add::Pending => true,
            }
        };
        for idx in (1..n).rev() {
            if !feed(&mut r, idx, false) {
                return false;
            }
        }
        if !feed(&mut r, 1, true) || !feed(&mut r, 0, false) {
            return false;
        }
        done && r.data.get(..r.total) == Some(body)
    }

}

/// A frame from the wire, as a message for an app (kind 2).
fn frame_msg(frame: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(frame.len().saturating_add(1));
    m.push(2);
    m.extend_from_slice(frame);
    m
}

/// Hand a frame to app `p`'s inbox (under `BKL`): dropped if it is full,
/// as a flood is (TCP sends it again).
fn to_app(p: u8, frame: &[u8]) {
    if let Some(ib) = INBOXES.get(p as usize) {
        if ib.frames() >= INBOX_FRAMES || ib.push(frame_msg(frame)).is_err() {
            INBOX_DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Ones-complement sum of 16-bit words, folded (checksum helper for the self-test).
fn fold(b: &[u8]) -> u16 {
    let mut s: u64 = 0;
    for c in b.chunks(2) {
        let w = ((*c.first().unwrap_or(&0) as u64) << 8) | *c.get(1).unwrap_or(&0) as u64;
        s = s.wrapping_add(w);
    }
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    s as u16
}

/// Remove and return `v[i]`, if there is one.
fn take<T>(v: &mut Vec<T>, i: usize) -> Option<T> {
    // Move it to the end, keeping the others in order, and pop it.
    let rest = v.get_mut(i..)?;
    if let Some(n) = rest.len().checked_sub(1) {
        for k in 0..n {
            rest.swap(k, k + 1);
        }
    }
    if i < v.len() { v.pop() } else { None }
}

/// `b[r]`, or nothing if the range is not inside `b` (self-tests only).
fn sub(b: &[u8], r: core::ops::Range<usize>) -> &[u8] {
    b.get(r).unwrap_or(&[])
}
