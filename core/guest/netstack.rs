//! The core's network: the verified UDP/IP layer, and a thin TCP *proxy*.
//!
//! The core owns the device and handles what it can afford to verify (UDP,
//! ICMP echo, IP fragments: `../src/udp.rs`, `../src/ip.rs`). It contains no
//! TCP code. TCP runs in `netd`, an ordinary process at EL0 with its own
//! address space (smoltcp lives there, see `linux/netd`). The core hands
//! `netd` the frames it does not handle itself and keeps, for every TCP
//! socket, only a small record: its state, its receive queue and its send
//! credit, updated from `netd`'s messages. Policy stays in the core: which
//! process may bind which port is decided by the verified `PortTable` before
//! `netd` hears of it. A bug in `netd` can harm the connections and traffic,
//! not the core or any process's memory.
//!
//! Messages are little-endian. Core to netd: 1 Hello{mac}, 2 Frame{bytes},
//! 3 New{id}, 4 Listen{id,port}, 5 Close{id}, 6 Abort{id}, 7 TxData{id,bytes},
//! 8 RxCredit{id,n}, 9 Connect{id,lport,rip,rport}. Netd to core: 1 Frame{bytes}, 2 State{id,state,lport,
//! rip,rport}, 3 RxData{id,bytes}, 4 TxAck{id,n}.

use alloc::collections::VecDeque;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use alloc::vec;
use alloc::vec::Vec;

use crate::arch;
use crate::card;
use crate::percore::Padded;
use crate::netown::{self, NetdMap, Owned, Tag, Tenants, UdpTable};
use crate::policy::{Budget, Grant, PortTable};
use crate::ip;
use crate::udp;

/// Hard cap on sockets (including ones still closing): an app cannot use up
/// the core's memory by opening sockets.
pub const MAX_SOCKETS: usize = 1024;
/// Per-direction TCP buffer.
pub const BUF: usize = 16 * 1024;
/// Frames waiting for netd.
const INBOX_FRAMES: usize = 256;
/// QEMU user networking: this guest is 10.0.2.15, the gateway 10.0.2.2.
pub const OUR_IP: [u8; 4] = [10, 0, 2, 15];

/// Most UDP sockets on the machine, and what one may have queued.
pub const MAX_UDP: usize = 16;
const UDP_QUEUE_BYTES: u64 = 64 * 1024;
const UDP_QUEUE_LEN: usize = 64;
/// QEMU user networking's gateway (and the host's side of the tap the
/// benchmarks use).
pub const GATEWAY_IP: [u8; 4] = [10, 0, 2, 2];
/// QEMU user networking's gateway, used when we have not heard from a peer.
const GATEWAY_MAC: [u8; 6] = [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02];
const EMSGSIZE: i64 = 90;
const EAGAIN: i64 = 11;

/// A UDP socket's queue. Its owner and bound port are in the verified
/// `UdpTable`, out of the glue's reach.
pub struct UdpSock {
    pub q: VecDeque<([u8; 4], u16, Vec<u8>)>,
    bytes: Budget,
    pub dropped: u64,
}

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

/// One TCP server process's side of its message queue, the side that puts
/// messages in: only under `BKL`, through `&mut` (so one producer at a
/// time). Which process it is and whom it serves are in the verified
/// `NetdMap`. The messages go to the process's `Inbox`, a ring its own
/// core takes them from without the lock; what does not fit waits here,
/// in order, until there is room.
struct Netd {
    proc: u8,
    overflow: VecDeque<Vec<u8>>,
}

/// Slots in a `netd`'s ring (a power of two).
const RING: usize = 256;

/// A `netd`'s inbox: a bounded ring with many producers and one consumer
/// (the design of Dmitry Vyukov's bounded queue, each slot with a
/// sequence number).
///
/// * The producers are any core, with or without `BKL`: a core that took
///   frames from the card (`poll_card`, with no lock), an app's socket call
///   and the stack's own messages (under `BKL`, which keeps those in order
///   through the overflow, `Netd`).
/// * The consumer is the `netd` itself, asking for its next message
///   (`0x1000`). The process is pinned to its core and a core runs one
///   call at a time, so it is one: with no lock when a message is waiting
///   (`netd_take`), under `BKL` when it goes on (`netd_recv`). `netd_start`,
///   which empties it, runs on the same core with no thread of the process
///   running (a restart happens where its last thread ended; at boot, no
///   core runs threads yet).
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
    /// When the `netd`'s wait for a message ends (`u64::MAX`: not waiting).
    /// The consumer's, read under `BKL` on the same core.
    wait: AtomicU64,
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
            wait: AtomicU64::new(u64::MAX),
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
        self.wait.store(u64::MAX, Ordering::Relaxed);
        m
    }
}

static INBOXES: [Inbox; MAX_PROCS] = [const { Inbox::new() }; MAX_PROCS];
/// Which processes are TCP servers (`linux::Proc::is_netd`), for the call
/// that takes a message without the lock. Set whenever a process's record
/// is made (`mark_netd`).
static IS_NETD: [AtomicBool; MAX_PROCS] = [const { AtomicBool::new(false) }; MAX_PROCS];
const MAX_PROCS: usize = crate::mmu::MAX_PROCS as usize;

/// Process `proc` is (or is no longer) a TCP server.
pub fn mark_netd(proc: u8, on: bool) {
    if let Some(f) = IS_NETD.get(proc as usize) {
        f.store(on, Ordering::Release);
    }
}

/// The TCP server `proc` asks for its next message, with no lock: the
/// message if one is waiting in its ring. `None` if there is none, or
/// `proc` is not a TCP server: then the call goes on under `BKL`
/// (`netd_recv`), which looks at the card and the overflow.
///
/// # Safety
/// Only from a call of process `proc` itself, on its own core.
pub unsafe fn netd_take(proc: u8) -> Option<Vec<u8>> {
    if !IS_NETD.get(proc as usize)?.load(Ordering::Acquire) {
        return None;
    }
    INBOXES.get(proc as usize)?.pop()
}

/// A copy of the TCP port table any core reads with no lock: the process
/// holding each port (`FREE`: none). Written under `BKL`, right after each
/// change to the verified table (`sync_port`, `sync_owner`), so it is the
/// table as of the last change; trusted to be (the proof of the copy is
/// still to do: `PERCORE.md`, stage 4).
static PORT_OWNER: [AtomicU8; 65536] = [const { AtomicU8::new(FREE) }; 65536];
const FREE: u8 = 0xff;
/// Whom each TCP server serves, by its process: bit `o` set if it serves
/// process `o` (the verified `NetdMap::does_serve`). Written under `BKL`
/// when a server starts (`sync_serves`).
static SERVES: [AtomicU32; MAX_PROCS] = [const { AtomicU32::new(0) }; MAX_PROCS];

/// Which TCP server's inbox gets the frames for each process's ports: the
/// verified `NetdMap::serving` (`FREE`: none). Written under `BKL` when a
/// server starts (`sync_serves`).
static ROUTE: [AtomicU8; MAX_PROCS] = [const { AtomicU8::new(FREE) }; MAX_PROCS];

/// What each core took from the card with no lock and could not hand on
/// itself (ARP, UDP, ICMP, fragments: they need the stack), for its next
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

/// Frames for a TCP server dropped because its inbox was full.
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
    // What it allocates (frames, messages) outlives the call: the core's
    // own arena, not the container's whose call this may be.
    crate::rt::as_core(poll_card_now)
}

fn poll_card_now() -> bool {
    let Some(st) = STASH.get(arch::core_id()) else { return false };
    card::with(|d| {
        let mut moved = false;
        for _ in 0..64 {
            let Some(f) = d.recv_frame() else { break };
            moved = true;
            match ip::parse_tcp_route(&f, OUR_IP) {
                Some(t) => {
                    let o = PORT_OWNER.get(t.dst_port as usize).map_or(FREE, |x| x.load(Ordering::Acquire));
                    let nd = ROUTE.get(o as usize).map_or(FREE, |x| x.load(Ordering::Acquire));
                    if let Some(ib) = INBOXES.get(nd as usize) {
                        // Full: dropped, as a flood is (TCP sends it again).
                        if ib.frames() >= INBOX_FRAMES || ib.push(frame_msg(&f)).is_err() {
                            INBOX_DROPS.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                // Safety: this core's own (above).
                None => unsafe { (*st.0.frames.get()).push(f) },
            }
        }
        moved
    })
    .unwrap_or(false)
}

/// In `SERVES`: the server has started (`netd_start`); the other bits are
/// the processes it serves.
const STARTED: u32 = 1 << 31;

/// May the TCP server `proc` put message `m` (a frame, kind 1) on the
/// wire? The verified rule (`netown::netd_egress`): the verified parse of
/// the frame (`netd_frame_kind`), then the port's holder must be served by
/// `proc`, looked up in the copies above with no lock.
pub fn netd_may_send(proc: u8, m: &[u8]) -> bool {
    match netown::netd_frame_kind(m, OUR_IP, card::mac()) {
        netown::Egress::Refuse => false,
        // As under the lock: only from a server that has started.
        netown::Egress::Arp => SERVES.get(proc as usize).is_some_and(|m| m.load(Ordering::Acquire) & STARTED != 0),
        netown::Egress::Tcp(sport) => {
            let o = PORT_OWNER.get(sport as usize).map_or(FREE, |x| x.load(Ordering::Acquire));
            (o as usize) < MAX_PROCS.min(31) && SERVES.get(proc as usize).is_some_and(|m| m.load(Ordering::Acquire) & (1u32 << (o % 32)) != 0)
        }
    }
}

/// Process `proc` runs its own TCP (`tcp=own`): it takes the frames for
/// its ports itself, in batches (`own_take`), and sends its own
/// (`own_may_send`). Written when its record is made, like `IS_NETD`.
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

/// May the app `proc` that runs its own TCP put frame message `m` on the
/// wire? The verified parse (`netown::app_frame_kind`): our ARP, or a TCP
/// segment from a port `proc` holds (the copy of the port table and its
/// blocks, `PORT_OWNER`); a segment that opens a connection only to a
/// destination on its `out=` list (`out`, verified `policy::dest_allowed`).
pub fn own_may_send(proc: u8, m: &[u8], out: &[u64]) -> bool {
    if !is_own(proc) {
        return false;
    }
    match netown::app_frame_kind(m, OUR_IP, card::mac()) {
        netown::AppEgress::Refuse => false,
        netown::AppEgress::Arp => true,
        netown::AppEgress::Tcp { sport, dst, dport, opens } => {
            PORT_OWNER.get(sport as usize).is_some_and(|o| o.load(Ordering::Acquire) == proc)
                && (!opens || crate::policy::dest_allowed(out, u32::from_be_bytes(dst), dport))
        }
    }
}

/// Is process `proc` a TCP server (`mark_netd`)?
pub fn is_netd(proc: u8) -> bool {
    IS_NETD.get(proc as usize).is_some_and(|f| f.load(Ordering::Acquire))
}

/// When the TCP server `proc`'s wait for a message ends (`u64::MAX`: it is
/// not waiting, or is no TCP server), with no lock: its own core's.
pub fn netd_wait(proc: u8) -> u64 {
    if !IS_NETD.get(proc as usize).is_some_and(|f| f.load(Ordering::Acquire)) {
        return u64::MAX;
    }
    INBOXES.get(proc as usize).map_or(u64::MAX, |ib| ib.wait.load(Ordering::Relaxed))
}

impl Netd {
    fn new(proc: u8) -> Netd {
        Netd { proc, overflow: VecDeque::new() }
    }

    fn inbox(&self) -> Option<&'static Inbox> {
        INBOXES.get(self.proc as usize)
    }

    /// Put one message into the ring, if it has room.
    fn put(&mut self, m: Vec<u8>) -> Result<(), Vec<u8>> {
        match self.inbox() {
            Some(ib) => ib.push(m),
            None => Err(m),
        }
    }

    /// Move what waits in the overflow into the ring, in order, while it fits.
    fn flush(&mut self) {
        while let Some(m) = self.overflow.pop_front() {
            if let Err(m) = self.put(m) {
                self.overflow.push_front(m);
                return;
            }
        }
    }

    /// Queue a message for the `netd`, after everything already queued.
    fn push(&mut self, m: Vec<u8>) {
        self.flush();
        if !self.overflow.is_empty() {
            self.overflow.push_back(m);
        } else if let Err(m) = self.put(m) {
            self.overflow.push_back(m);
        }
    }

    fn extend(&mut self, ms: impl IntoIterator<Item = Vec<u8>>) {
        for m in ms {
            self.push(m);
        }
    }

    /// Forget every message. Only where the ring's consumer cannot be
    /// running (`Inbox`): `netd_start`.
    fn clear(&mut self) {
        self.overflow.clear();
        if let Some(ib) = self.inbox() {
            // Safety: the consumer is not running (above).
            while unsafe { ib.pop() }.is_some() {}
            ib.wait.store(u64::MAX, Ordering::Relaxed);
        }
    }
}

pub struct NetStack {
    /// TCP sockets (records only; the protocol runs in netd). Slot = handle.
    /// Verified: each slot's owner, its netd and its id (`netown::Owned`).
    socks: Owned<TcpSock>,
    /// What a bad handle resolves to (see `tcp`).
    dead: TcpSock,
    /// What a bad handle resolves to for `tcp_ref`: never changed.
    closed: TcpSock,
    next_id: u32,
    /// The TCP servers (netd processes): verified who serves whom, each with its own message queue.
    netds: NetdMap<Netd>,
    /// TCP ports some process has bound: one owner per port, machine-wide.
    ports: PortTable,
    /// Blocks of local ports for the outgoing connections of apps that run
    /// their own TCP; never a port `ports` has (`policy::claim_listen`).
    blocks: crate::policy::PortBlocks,
    /// UDP: its own port table (a UDP port is separate from a TCP port) and
    /// the sockets, kept together by the verified `UdpTable`; and the
    /// link-layer addresses we have heard.
    udp: UdpTable<UdpSock>,
    neighbors: Vec<([u8; 4], [u8; 6])>,
    frags: Vec<FragSlot>,
    next_ip_id: u16,
    last_icmp_us: u64,
    /// Lambda tasks' ports: the core listens for them, so connections wait
    /// in the backlog while the task is stopped, wiped or reloaded.
    lambdas: Vec<Lambda>,
    /// Which tenant each process belongs to (verified: fixed once set, and a
    /// socket passes only within a tenant).
    tenants: Tenants,
    /// Where the next search for an ephemeral port starts.
    next_eph: u16,
    /// Per-tenant caps on TCP and UDP sockets, summed over all of a
    /// tenant's processes (`tenant_tcp=`, `tenant_udp=`). A tenant
    /// with no entry has only its processes' own caps.
    tenant_caps: Vec<(u8, TenantCaps)>,
    /// A `poll` moved something since the scheduler last asked (`take_moved`).
    moved: bool,
    /// Sockets that may have commands queued for their TCP server: every
    /// socket handed out to be changed (`tcp`) since the last `poll`, each
    /// once (`TcpSock::listed`). `poll` looks only at these, not at every
    /// socket: with hundreds of sockets (a listener's waiting sockets, many
    /// containers) looking at all of them on every call was most of the
    /// time a request took.
    touched: Vec<usize>,
    /// Sockets closing gracefully (`close_graceful`), to drop once finished.
    closing: Vec<usize>,
}

/// A tenant's caps on what its processes hold together.
#[derive(Clone, Copy, Default, Debug)]
pub struct TenantCaps {
    pub tcp: Option<u64>,
    pub udp: Option<u64>,
}

/// A lambda task's port and the listening sockets the core keeps for it
/// (owned by the task in the verified socket table, like any of its sockets).
struct Lambda {
    owner: u8,
    port: u16,
    backlog: Vec<usize>,
}

/// Listening sockets the core keeps per lambda port: connections beyond
/// these, all at once, wait for the client's next try (the TCP server drops
/// their SYN while every listening socket of the port is taken).
const LAMBDA_BACKLOG: usize = 8;

impl NetStack {
    /// The stack on the card (`card::install`, at boot).
    pub fn new() -> NetStack {
        NetStack {
            socks: Owned::new(MAX_SOCKETS),
            dead: TcpSock::new(0),
            closed: TcpSock::new(0),
            next_id: 1,
            netds: NetdMap::new(),
            ports: PortTable::new(),
            blocks: crate::policy::PortBlocks::new(),
            udp: UdpTable::new(MAX_UDP),
            neighbors: Vec::new(),
            frags: Vec::new(),
            next_ip_id: 1,
            last_icmp_us: 0,
            lambdas: Vec::new(),
            tenants: Tenants::new(Vec::new()),
            next_eph: crate::policy::EPHEMERAL,
            tenant_caps: Vec::new(),
            moved: false,
            touched: Vec::new(),
            closing: Vec::new(),
        }
    }

    /// Take what the device has: ARP, UDP, fragments and echo requests are
    /// handled here by the verified code; a TCP frame goes to the TCP server of
    /// the process that owns its destination port (found by the verified
    /// header parse and the verified port table); the rest is dropped. Then
    /// give the TCP servers the commands the sockets have queued, and drop
    /// finished sockets.
    /// True if anything happened: a frame arrived, a command went to a TCP
    /// server, or a socket was dropped.
    pub fn poll(&mut self) -> bool {
        let mut busy = false;
        // What the card has, if no other core has it now (it is then
        // sending, and the next poll takes these).
        // Look at the card (TCP goes straight to the servers), unless this
        // call looked with no lock on its way here (`Big::net_polled`: the
        // look is fresh until the call ends).
        if !fresh() {
            busy |= poll_card();
        }
        for frame in stash_take() {
            busy = true;
            if let Some(a) = ip::parse_arp(&frame, OUR_IP) {
                // Who has our address? We do (verified parse and reply). Replies go to the TCP servers.
                self.learn(a.sender_ip, a.sender_mac);
                if a.op == 1 {
                    let r = ip::arp_reply(a, card::mac(), OUR_IP);
                    card::send(&r);
                } else {
                    // ARP replies go to every TCP server (they carry no container's traffic).
                    for i in 0..self.netds.len() {
                        self.to_netd(i, frame.clone());
                    }
                }
            } else if let Some(d) = udp::parse(&frame, OUR_IP) {
                self.udp_deliver(d, &frame);
            } else if let Some(info) = ip::parse_ip(&frame, OUR_IP) {
                if info.proto == 17 && info.flags_off & 0x3fff != 0 {
                    self.reassemble(info, &frame);
                } else if let Some(r) = (info.proto == 1).then(|| ip::echo_reply(&frame, OUR_IP, card::mac())).flatten() {
                    card::send(&r);
                } else if let Some(t) = ip::parse_tcp_route(&frame, OUR_IP) {
                    // Only a netd serving the process that owns the port ever sees this
                    // connection's frames (verified `netown::tcp_route`).
                    if let Some(i) = netown::tcp_route(&self.ports, &self.blocks, &self.netds, t.dst_port) {
                        self.to_netd(i, frame);
                    }
                }
            }
        }
        // In the order they were changed. A handle can be listed twice (its
        // socket was dropped and the slot reused); the second look finds
        // nothing more to send.
        for i in core::mem::take(&mut self.touched) {
            let Some(tag) = self.socks.tag(i) else { continue };
            let Some(s) = self.socks.get_any_mut(i) else { continue };
            s.listed = false;
            let cmds = core::mem::take(&mut s.out);
            busy |= !cmds.is_empty();
            if let Some(nd) = self.netds.get_mut(tag.link as usize) {
                nd.extend(cmds);
            }
        }
        if !self.closing.is_empty() {
            let mut still = Vec::new();
            for i in core::mem::take(&mut self.closing) {
                let (closing, done) = self.socks.get_any(i).map_or((false, false), |s| (s.closing, matches!(s.state, State::Closed | State::TimeWait)));
                if closing && done {
                    let owner = self.socks.tag(i).map(|t| t.owner);
                    if let (Some(s), Some(o)) = (self.socks.remove(i), owner) {
                        self.release_eph(&s, o);
                    }
                    busy = true;
                } else if closing {
                    still.push(i);
                }
            }
            self.closing = still;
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
    /// came before the card saw the request is not left waiting. True if
    /// nothing came (the card will interrupt); false if something did: it
    /// was taken in (`take_moved` says so) and the card is back to no
    /// interrupts.
    pub fn watch(&mut self) -> bool {
        // Another core has the card: it is busy, so no sleep now.
        if card::with(|d| {
            d.ack_interrupts();
            d.rx_interrupts(true);
        })
        .is_none()
        {
            return false;
        }
        if self.poll() {
            self.unwatch();
            return false;
        }
        true
    }

    /// The sleep is over: no more interrupts from the card, and its line is
    /// low until it is asked again.
    pub fn unwatch(&mut self) {
        card::quiet();
    }

    /// The GIC's number for the card's interrupt line.
    pub fn interrupt_id(&self) -> u32 {
        card::with(|d| d.interrupt_id()).unwrap_or(0)
    }

    /// The GIC's number for queue `q`'s interrupt (0: none), and whether it
    /// is edge-triggered (an MSI-X vector) or a level line.
    pub fn queue_interrupt(&self, q: u16) -> (u32, bool) {
        card::with(|d| d.queue_interrupt(q)).unwrap_or((0, false))
    }

    fn to_netd(&mut self, i: usize, frame: Vec<u8>) {
        let Some(nd) = self.netds.get_mut(i) else { return };
        if nd.inbox().is_some_and(|ib| ib.frames() >= INBOX_FRAMES) {
            return; // a flood: dropped
        }
        nd.push(frame_msg(&frame));
    }

    // --------------------------------------------------------------- netd --

    /// Which TCP server handles process `owner`'s sockets.
    pub fn netd_for(&self, owner: u8) -> Option<usize> {
        self.netds.serving(owner)
    }

    pub fn has_netd_for(&self, owner: u8) -> bool {
        self.netd_for(owner).is_some()
    }

    fn netd_link(&self, proc: u8) -> Option<usize> {
        self.netds.link_of(proc)
    }

    /// The TCP server running as process `proc` (re)started: forget its
    /// messages, tell it who we are, and replay what it lost: its listeners are
    /// recreated, its connections are gone.
    pub fn netd_start(&mut self, proc: u8, serves: Vec<u8>) {
        let Some(i) = self.netds.start(proc, serves, Netd::new(proc)) else { return };
        self.sync_serves();
        let mac = card::mac();
        let Some(nd) = self.netds.get_mut(i) else { return };
        nd.clear();
        let mut hello = vec![1u8];
        hello.extend_from_slice(&mac);
        nd.push(hello);
        for h in 0..self.socks.len() {
            if !self.socks.tag(h).is_some_and(|t| t.link as usize == i) {
                continue;
            }
            let Some(s) = self.socks.get_any_mut(h) else { continue };
            s.out.clear();
            nd.push(msg_id(3, s.id));
            if s.state == State::Listen {
                let mut m = msg_id(4, s.id);
                m.extend_from_slice(&s.local_port.to_le_bytes());
                nd.push(m);
            } else {
                s.state = State::Closed;
                s.rx.clear();
                s.remote = None;
            }
        }
    }

    /// The TCP server `proc` asks for its next message. `Some(Some(msg))`:
    /// here it is; `Some(None)`: the timeout passed with nothing to do;
    /// `None`: nothing yet, ask again later. A message already in its ring
    /// was taken without the lock (`netd_take`); this is the rest: look at
    /// the card, move the overflow in, and take what came.
    pub fn netd_recv(&mut self, proc: u8, timeout_us: u64) -> Option<Option<Vec<u8>>> {
        self.poll();
        let i = self.netd_link(proc)?;
        let nd = self.netds.get_mut(i)?;
        nd.flush();
        let ib = nd.inbox()?;
        // Safety: this is the call of the TCP server `proc` (linux.rs), on its own core.
        if let Some(m) = unsafe { ib.pop() } {
            return Some(Some(m));
        }
        let now = arch::now_us();
        let mut deadline = ib.wait.load(Ordering::Relaxed);
        if deadline == u64::MAX {
            deadline = now.saturating_add(timeout_us).min(u64::MAX - 1);
            ib.wait.store(deadline, Ordering::Relaxed);
        }
        if now >= deadline {
            ib.wait.store(u64::MAX, Ordering::Relaxed);
            return Some(None);
        }
        None
    }

    /// When the TCP server `proc`'s wait for a message ends (`netd_recv`'s
    /// timeout: its own TCP timers), if it is waiting; `u64::MAX` if not.
    /// The scheduler retries it then, not only when something changes.
    pub fn netd_deadline(&self, proc: u8) -> u64 {
        self.netd_link(proc).and_then(|i| self.netds.get(i)).and_then(|nd| nd.inbox()).map_or(u64::MAX, |ib| ib.wait.load(Ordering::Relaxed))
    }

    /// A message from the TCP server `proc`. It is untrusted: every id and
    /// length is checked, it can only touch sockets that are its own
    /// (verified `Owned::find_link_key`), and a frame goes on the wire only if
    /// it is our ARP or TCP from a port held by a process it serves (verified
    /// `netown::netd_egress`).
    pub fn netd_send(&mut self, proc: u8, m: &[u8]) {
        use crate::netd_msg::{parse_netd, NetdMsg};
        let Some(link) = self.netd_link(proc) else { return };
        match parse_netd(m, OUR_IP, card::mac()) {
            NetdMsg::Frame => {
                if netown::netd_egress(m, OUR_IP, card::mac(), &self.ports, &self.netds, link) {
                    card::send(m.get(1..).unwrap_or(&[]));
                }
            }
            NetdMsg::State { id, st, lport, rip, rport } => {
                let Some(s) = self.sock_by_id(id, link) else { return };
                if let Some(st) = State::from_u8(st) {
                    if st == State::Established {
                        s.connecting = false;
                    }
                    s.state = st;
                }
                s.local_port = lport;
                s.remote = (rport != 0).then_some((rip, rport));
            }
            NetdMsg::Data { id } => {
                let Some(s) = self.sock_by_id(id, link) else { return };
                // The data follows a 5-byte header (`parse_netd` checked it is
                // there); take what fits in the receive buffer.
                let room = BUF.saturating_sub(s.rx.len());
                let data = m.get(5..).unwrap_or(&[]);
                s.rx.extend(data.get(..room).unwrap_or(data));
            }
            NetdMsg::Ack { id, n } => {
                if let Some(s) = self.sock_by_id(id, link) {
                    s.tx_free = s.tx_free.saturating_add(n as usize).min(BUF);
                }
            }
            NetdMsg::Ignore => {}
        }
    }

    fn sock_by_id(&mut self, id: u32, link: usize) -> Option<&mut TcpSock> {
        let h = self.socks.find_link_key(link as u8, id)?;
        self.socks.get_any_mut(h)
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

    /// Whom each TCP server serves, in the copy (`SERVES`).
    fn sync_serves(&self) {
        for i in 0..self.netds.len() {
            let Some(nd) = self.netds.get(i) else { continue };
            let mut mask = STARTED;
            for o in 0..MAX_PROCS.min(31) {
                if self.netds.does_serve(i, o as u8) {
                    mask |= 1u32 << o;
                }
            }
            if let Some(x) = SERVES.get(nd.proc as usize) {
                x.store(mask, Ordering::Release);
            }
        }
        for o in 0..MAX_PROCS {
            let to = self.netds.serving(o as u8).and_then(|i| self.netds.get(i)).map_or(FREE, |nd| nd.proc);
            if let Some(x) = ROUTE.get(o) {
                x.store(to, Ordering::Release);
            }
        }
    }

    /// Claim a TCP port for process `owner` (see `policy::PortTable::claim`).
    pub fn claim_port(&mut self, port: u16, owner: u8, allowed: Option<&[u16]>) -> Grant {
        let g = crate::policy::claim_listen(&mut self.ports, &self.blocks, port, owner, allowed.is_some(), allowed.unwrap_or(&[]));
        self.sync_port(port);
        g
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
        self.ports.release(port, owner);
        self.sync_port(port);
    }

    /// A process ended: it holds no port any more. A lambda task keeps its
    /// port and the core's listening sockets for it, so connections that
    /// arrive while it is wiped and reloaded wait for its next run.
    pub fn release_owner(&mut self, owner: u8) {
        self.ports.release_owner(owner);
        self.blocks.release_owner(owner);
        self.sync_owner(owner);
        let keep: Vec<usize> = self.lambdas.iter().filter(|l| l.owner == owner).flat_map(|l| l.backlog.iter().copied()).collect();
        // Every other TCP socket the process still holds is dropped (the peer sees a reset).
        for i in 0..self.socks.len() {
            if self.socks.tag(i).is_some_and(|t| t.owner == owner) && !keep.contains(&i) {
                self.discard(i);
            }
        }
        self.udp.release_owner(owner);
        let ports: Vec<u16> = self.lambdas.iter().filter(|l| l.owner == owner).map(|l| l.port).collect();
        for port in ports {
            self.ports.claim(port, owner, false, &[]);
            self.sync_port(port);
        }
    }

    // ------------------------------------------------------------ lambdas --

    /// Listen on `port` for lambda task `owner`: the port is claimed for it
    /// under the verified port table (its `net=` allow-list applies) and the
    /// core keeps the listening sockets. True once listening (again: a no-op).
    pub fn lambda_listen(&mut self, owner: u8, port: u16, allowed: Option<&[u16]>) -> bool {
        if self.lambdas.iter().any(|l| l.owner == owner && l.port == port) {
            return true;
        }
        if self.netd_for(owner).is_none() {
            return false; // its TCP server has not started yet
        }
        if self.claim_port(port, owner, allowed) != Grant::Granted {
            return false;
        }
        let mut backlog = Vec::new();
        for _ in 0..LAMBDA_BACKLOG {
            let Some(h) = self.tcp_new(owner) else { break };
            if self.tcp(h, owner).listen(port).is_err() {
                self.discard_for(h, owner);
                break;
            }
            backlog.push(h);
        }
        if backlog.is_empty() {
            self.release_port(port, owner);
            return false;
        }
        self.lambdas.push(Lambda { owner, port, backlog });
        true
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

    /// TCP sockets in the core's table held by processes of tenant `t`:
    /// listeners, their ready sockets, connections, and ones still opening
    /// or closing. Each takes a slot of the machine's `MAX_SOCKETS` and core
    /// memory, so this is what a tenant cap must bound.
    fn tenant_tcp(&self, t: u8) -> u64 {
        let mut n = 0u64;
        for h in 0..self.socks.len() {
            if self.socks.tag(h).is_some_and(|tag| self.tenants.tenant_of(tag.owner) == Some(t)) {
                n = n.saturating_add(1);
            }
        }
        n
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

    /// May process `owner` have one more TCP socket without taking its
    /// tenant over `tenant_tcp=`? (The verified `Budget` arithmetic.)
    pub fn tenant_tcp_room(&self, owner: u8) -> bool {
        match self.caps_of(owner) {
            Some((t, TenantCaps { tcp: Some(cap), .. })) => crate::policy::Budget { cap, used: self.tenant_tcp(t) }.take(1),
            _ => true,
        }
    }

    /// May process `owner` open one more UDP socket without taking its tenant
    /// over `tenant_udp=`?
    pub fn tenant_udp_room(&self, owner: u8) -> bool {
        match self.caps_of(owner) {
            Some((t, TenantCaps { udp: Some(cap), .. })) => crate::policy::Budget { cap, used: self.tenant_udp(t) }.take(1),
            _ => true,
        }
    }

    /// Hand the connection `h`, taken from the pool's listening process
    /// `from`, to the pool's copy `to`: only if both are the same tenant's
    /// (verified `Owned::pass_within`).
    pub fn lambda_pass(&mut self, h: usize, from: u8, to: u8) -> bool {
        from == to || self.socks.pass_within(h, from, to, &self.tenants)
    }

    /// A connection waiting for lambda task `owner`, if one has arrived: its
    /// socket handle (the task's own), with a fresh listener in its place.
    pub fn lambda_take(&mut self, owner: u8) -> Option<usize> {
        self.poll();
        let li = self.lambdas.iter().position(|l| l.owner == owner)?;
        let (port, ready) = {
            let l = self.lambdas.get(li)?;
            let r = l.backlog.iter().position(|&h| {
                self.socks.get(h, owner).is_some_and(|s| matches!(s.state, State::Established | State::CloseWait))
            });
            (l.port, r?)
        };
        let fresh = self.tcp_new(owner).filter(|&n| {
            let ok = self.tcp(n, owner).listen(port).is_ok();
            if !ok {
                self.discard_for(n, owner);
            }
            ok
        });
        let l = self.lambdas.get_mut(li)?;
        let h = match fresh {
            Some(n) => core::mem::replace(l.backlog.get_mut(ready)?, n),
            None => take(&mut l.backlog, ready)?,
        };
        Some(h)
    }

    // ------------------------------------------------------------- UDP ----

    pub fn udp_open(&mut self, owner: u8) -> Option<usize> {
        if !self.tenant_udp_room(owner) {
            return None; // its tenant's UDP sockets are used up (tenant_udp=)
        }
        let sock = UdpSock { q: VecDeque::new(), bytes: Budget::new(UDP_QUEUE_BYTES), dropped: 0 };
        self.udp.open(owner, sock)
    }

    /// Bind socket `h` of process `owner` to `port` (0: any free port).
    pub fn udp_bind(&mut self, h: usize, port: u16, owner: u8, allowed: Option<&[u16]>) -> Grant {
        // An allow-list limits the ports a process may bind by number; an
        // ephemeral source port (49152 and up, picked by the verified table)
        // is always allowed, so an allow-listed client can still send (DNS, ...).
        self.udp.bind(h, owner, port, allowed.is_some(), allowed.unwrap_or(&[]))
    }

    /// The port `owner`'s socket `h` is bound to (0: none, or not its socket);
    /// verified to be a port `owner` holds.
    pub fn udp_port(&self, h: usize, owner: u8) -> u16 {
        self.udp.port_of(h, owner)
    }

    pub fn udp_close(&mut self, h: usize, owner: u8) {
        self.udp.close(h, owner);
    }

    fn learn(&mut self, ip: [u8; 4], mac: [u8; 6]) {
        if let Some(e) = self.neighbors.iter_mut().find(|e| e.0 == ip) {
            e.1 = mac;
        } else if self.neighbors.len() < 16 {
            self.neighbors.push((ip, mac));
        }
    }

    /// A datagram the verified parser accepted: hand it only to the process
    /// that owns the destination port.
    fn udp_deliver(&mut self, d: udp::Datagram, frame: &[u8]) {
        self.learn(d.src_ip, d.src_mac);
        // Verified: only a socket bound to the port, of the process that holds it.
        let sock = self.udp.target(d.dst_port).and_then(|h| self.udp.deliver_mut(h));
        let Some(s) = sock else {
            // Nobody listens there: say so (ICMP port unreachable), at most once a millisecond.
            let now = arch::now_us();
            if now.wrapping_sub(self.last_icmp_us) >= 1000 {
                self.last_icmp_us = now;
                if let Some(r) = ip::port_unreachable(frame, OUR_IP, card::mac()) {
                    card::send(&r);
                }
            }
            return;
        };
        // `udp::parse` proves the payload lies inside the frame.
        let Some(payload) = d.off.checked_add(d.len).and_then(|e| frame.get(d.off..e)) else { return };
        if s.q.len() >= UDP_QUEUE_LEN || !s.bytes.take(d.len as u64) {
            s.dropped = s.dropped.saturating_add(1);
            return;
        }
        s.q.push_back((d.src_ip, d.src_port, payload.to_vec()));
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
                let full = ip::build_ip(card::mac(), s.mac, s.src, OUR_IP, 17, s.id, 0, data);
                if let Some(d) = udp::parse(&full, OUR_IP) {
                    self.udp_deliver(d, &full);
                }
            }
        }
    }

    pub fn udp_recv(&mut self, h: usize, owner: u8) -> Option<([u8; 4], u16, Vec<u8>)> {
        let s = self.udp.get_mut(h, owner)?;
        let (ip, port, data) = s.q.pop_front()?;
        s.bytes.give(data.len() as u64);
        Some((ip, port, data))
    }

    pub fn udp_queued(&self, h: usize, owner: u8) -> usize {
        self.udp.get(h, owner).map_or(0, |s| s.q.len())
    }

    /// Send `payload` from socket `h` (which must be bound).
    pub fn udp_send(&mut self, h: usize, owner: u8, dst_ip: [u8; 4], dst_port: u16, payload: &[u8]) -> Result<usize, i64> {
        let port = self.udp_port(h, owner);
        if port == 0 {
            return Err(9); // EBADF: not this process's bound socket
        }
        if payload.len() > udp::MAX_UDP_PAYLOAD || dst_port == 0 {
            return Err(EMSGSIZE);
        }
        let dst_mac = self.neighbors.iter().find(|e| e.0 == dst_ip).map_or(GATEWAY_MAC, |e| e.1);
        let mac = card::mac();
        let frame = udp::build(dst_mac, mac, OUR_IP, dst_ip, port, dst_port, payload);
        if payload.len() <= udp::MAX_PAYLOAD {
            return if card::send(&frame) { Ok(payload.len()) } else { Err(EAGAIN) };
        }
        // Too big for one frame: send the IP payload as fragments (all or none).
        let Some(body) = frame.get(udp::ETH_HDR + udp::IP_MIN..) else { return Err(EMSGSIZE) };
        // `frag_count`'s precondition (0 < len <= MAX_IP_PAYLOAD), checked
        // rather than taken from `udp::build`'s length.
        if body.is_empty() || body.len() > ip::MAX_IP_PAYLOAD {
            return Err(EMSGSIZE);
        }
        let n = ip::frag_count(body.len());
        if card::room() < n {
            return Err(EAGAIN);
        }
        let id = self.next_ip_id;
        self.next_ip_id = self.next_ip_id.wrapping_add(1);
        for idx in 0..n {
            // `frag_at` proves each piece lies inside the payload.
            let (off, len, more) = ip::frag_at(body.len(), idx);
            let Some(piece) = off.checked_add(len).and_then(|e| body.get(off..e)) else { break };
            let flags_off = (off / 8) as u16 | if more { 0x2000 } else { 0 };
            let fr = ip::build_ip(dst_mac, mac, OUR_IP, dst_ip, 17, id, flags_off, piece);
            card::send(&fr);
        }
        Ok(payload.len())
    }

    /// Boot self-test of handle ownership: a socket handle works only for the
    /// process that opened it, and a bad TCP handle is a dead socket, not a panic.
    pub fn handle_selftest(&mut self) -> bool {
        let Some(h) = self.udp_open(0) else { return false };
        let granted = self.udp_bind(h, 40000, 0, None) == Grant::Granted;
        let mine = self.udp_port(h, 0) == 40000;
        let theirs = self.udp_port(h, 1) == 0
            && self.udp_queued(h, 1) == 0
            && self.udp_recv(h, 1).is_none()
            && self.udp_send(h, 1, [10, 0, 2, 2], 9, b"x").is_err();
        self.udp_close(h, 1); // another process cannot close it
        let still = self.udp_port(h, 0) == 40000;
        self.udp_close(h, 0);
        let gone = self.udp_port(h, 0) == 0;
        let dead = self.tcp(9999, 1).state() == State::Closed && self.tcp(0, 1).state() == State::Closed;
        self.release_owner(0);
        granted && mine && theirs && still && gone && dead
    }

    /// Boot self-test of the netd egress rule (verified `netown::netd_egress`)
    /// on a scratch table: netd A serves process 0 and netd B process 1; A
    /// may send TCP from 0's port and ARP, and nothing else: not TCP from 1's
    /// port, from a port nobody holds, as a fragment, or any UDP.
    pub fn egress_selftest(&self) -> bool {
        let me = card::mac();
        let mut ports = PortTable::new();
        let mut netds: NetdMap<()> = NetdMap::new();
        let (Some(a), Some(_b)) = (netds.start(200, vec![0], ()), netds.start(201, vec![1], ())) else { return false };
        if ports.claim(7001, 0, false, &[]) != Grant::Granted || ports.claim(7002, 1, false, &[]) != Grant::Granted {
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
            m.extend_from_slice(&ip::build_ip(GATEWAY_MAC, me, OUR_IP, [10, 0, 2, 2], proto, 1, flags_off, &seg));
            m
        };
        let ok = |m: &[u8]| netown::netd_egress(m, OUR_IP, me, &ports, &netds, a);
        let mut arp = vec![1u8];
        arp.extend_from_slice(&ip::arp_reply(ip::ArpInfo { op: 1, sender_mac: GATEWAY_MAC, sender_ip: [10, 0, 2, 2] }, me, OUR_IP));
        ok(&msg(6, 7001, 0))
            && ok(&arp)
            && !ok(&msg(6, 7002, 0))
            && !ok(&msg(6, 7003, 0))
            && !ok(&msg(6, 7001, 0x2000))
            && !ok(&msg(17, 7001, 0))
            && !netown::netd_egress(&msg(6, 7001, 0), OUR_IP, me, &ports, &netds, a.wrapping_add(1))
    }

    /// Boot self-test of the checksums and framing: a frame we build must
    /// parse back to what we put in, and one flipped bit anywhere that is
    /// covered by a checksum must make it be refused.
    pub fn udp_selftest() -> bool {
        let payload = b"verified udp self-test, odd length!";
        let f = udp::build(GATEWAY_MAC, [2; 6], [10, 0, 2, 2], OUR_IP, 1234, 4433, payload);
        let Some(d) = udp::parse(&f, OUR_IP) else { return false };
        if d.src_port != 1234 || d.dst_port != 4433 || d.src_ip != [10, 0, 2, 2] || sub(&f, d.off..d.off.saturating_add(d.len)) != payload {
            return false;
        }
        for i in 14..f.len() {
            let mut g = f.clone();
            if let Some(b) = g.get_mut(i) {
                *b ^= 0x10;
            }
            if udp::parse(&g, OUR_IP).is_some() {
                return false;
            }
        }
        if !(udp::parse(&f, [10, 0, 2, 16]).is_none() && udp::parse(sub(&f, 0..40), OUR_IP).is_none()) {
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
        let req = ip::build_ip(me, GATEWAY_MAC, [10, 0, 2, 2], OUR_IP, 1, 7, 0, &msg);
        let Some(rep) = ip::echo_reply(&req, OUR_IP, me) else { return false };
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
        if ip::echo_reply(&bad, OUR_IP, me).is_some() {
            return false;
        }
        // A UDP datagram for a closed port is answered with port unreachable quoting its header and 8 bytes.
        let u = udp::build(me, GATEWAY_MAC, [10, 0, 2, 2], OUR_IP, 5, 6, b"closed port");
        let Some(pu) = ip::port_unreachable(&u, OUR_IP, me) else { return false };
        if at(&pu, 34) != Some(3) || at(&pu, 35) != Some(3) || fold(&tail(&pu, 34)) != 0xffff || tail(&pu, 42) != sub(&u, 14..42) {
            return false;
        }
        // Fragments arrive out of order, with a duplicate and a conflicting overlap: first wins.
        let data: Vec<u8> = (0..4000u32).map(|i| (i.wrapping_mul(7) % 251) as u8).collect();
        let big = udp::build(me, GATEWAY_MAC, [10, 0, 2, 2], OUR_IP, 1, 2, &data);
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

    // ---------------------------------------------------------------- TCP --

    pub fn tcp_new(&mut self, owner: u8) -> Option<usize> {
        if !self.tenant_tcp_room(owner) {
            return None; // its tenant's sockets are used up (tenant_tcp=)
        }
        let link = self.netd_for(owner)?;
        let id = self.next_id;
        let i = self.socks.insert(Tag { owner, link: link as u8, key: id }, TcpSock::new(id)).ok()?;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.netds.get_mut(link)?.push(msg_id(3, id));
        Some(i)
    }

    /// The TCP socket `h` of process `owner`. A handle that is stale or
    /// belongs to another process gets a dead socket (closed, nothing queued
    /// reaches anyone), never someone else's connection and never a panic.
    pub fn tcp(&mut self, h: usize, owner: u8) -> &mut TcpSock {
        if self.socks.get(h, owner).is_some() {
            self.list(h);
            if let Some(s) = self.socks.get_mut(h, owner) {
                return s;
            }
        }
        self.dead = TcpSock::new(0);
        &mut self.dead
    }

    /// The TCP socket `h` of process `owner`, to look at only: as `tcp`,
    /// but it queues nothing, so `poll` need not look at it. A handle that
    /// is stale or another process's gets a closed socket.
    pub fn tcp_ref(&self, h: usize, owner: u8) -> &TcpSock {
        self.socks.get(h, owner).unwrap_or(&self.closed)
    }

    /// Socket `h` may queue commands: `poll` looks at it next time.
    fn list(&mut self, h: usize) {
        if let Some(s) = self.socks.get_any_mut(h) {
            if !s.listed {
                s.listed = true;
                self.touched.push(h);
            }
        }
    }

    /// Drop process `owner`'s socket `h` at once; a handle it does not own is ignored.
    pub fn discard_for(&mut self, h: usize, owner: u8) {
        if self.socks.get(h, owner).is_some() {
            self.discard(h);
        }
    }

    /// Drop a socket at once (the peer sees a reset).
    fn discard(&mut self, h: usize) {
        let Some(tag) = self.socks.tag(h) else { return };
        if let Some(mut s) = self.socks.remove(h) {
            self.release_eph(&s, tag.owner);
            let Some(nd) = self.netds.get_mut(tag.link as usize) else { return };
            nd.extend(core::mem::take(&mut s.out));
            nd.push(msg_id(6, s.id));
        }
    }

    /// An outgoing TCP connection for process `owner` to `to`: only to a
    /// destination on its `out=` list `allowed` (verified
    /// `policy::dest_allowed`), from a fresh local port in the ephemeral range
    /// (verified `PortTable::claim_ephemeral`), held until the socket is gone.
    /// Its socket handle, or a negative errno.
    pub fn tcp_connect(&mut self, owner: u8, to: ([u8; 4], u16), allowed: &[u64]) -> Result<usize, i64> {
        if !crate::policy::dest_allowed(allowed, u32::from_be_bytes(to.0), to.1) {
            return Err(-13); // EACCES: not on its list
        }
        if self.netd_for(owner).is_none() {
            return Err(-100); // ENETDOWN: no TCP server for it
        }
        let Some(lport) = self.ports.claim_ephemeral(owner, self.next_eph) else { return Err(-99) }; // EADDRNOTAVAIL
        self.sync_port(lport);
        self.next_eph = lport.checked_add(1).unwrap_or(crate::policy::EPHEMERAL);
        let Some(h) = self.tcp_new(owner) else {
            self.ports.release(lport, owner);
            self.sync_port(lport);
            return Err(-12); // ENOMEM
        };
        self.list(h);
        let Some(s) = self.socks.get_mut(h, owner) else { return Err(-12) };
        s.state = State::SynSent;
        s.local_port = lport;
        s.remote = Some(to);
        s.eph = lport;
        s.connecting = true;
        let mut m = msg_id(9, s.id);
        m.extend_from_slice(&lport.to_le_bytes());
        m.extend_from_slice(&to.0);
        m.extend_from_slice(&to.1.to_le_bytes());
        s.out.push(m);
        Ok(h)
    }

    /// A socket is gone: the ephemeral port its outgoing connection held goes back.
    fn release_eph(&mut self, s: &TcpSock, owner: u8) {
        if s.eph != 0 {
            self.ports.release(s.eph, owner);
            self.sync_port(s.eph);
        }
    }

    /// Send FIN and drop the record once the connection is finished.
    pub fn close_graceful(&mut self, h: usize, owner: u8) {
        let s = self.tcp(h, owner);
        s.close();
        let was = core::mem::replace(&mut s.closing, true);
        if !was && self.socks.get(h, owner).is_some() {
            self.closing.push(h);
        }
    }
}

/// How a TCP connection stands (the numbering netd uses).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
}

impl State {
    fn from_u8(v: u8) -> Option<State> {
        use State::*;
        Some(match v {
            0 => Closed,
            1 => Listen,
            2 => SynSent,
            3 => SynReceived,
            4 => Established,
            5 => FinWait1,
            6 => FinWait2,
            7 => CloseWait,
            8 => Closing,
            9 => LastAck,
            10 => TimeWait,
            _ => return None,
        })
    }
}

/// A frame from the wire, as a message for a `netd` (kind 2).
fn frame_msg(frame: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(frame.len().saturating_add(1));
    m.push(2);
    m.extend_from_slice(frame);
    m
}

fn msg_id(kind: u8, id: u32) -> Vec<u8> {
    let mut m = vec![kind];
    m.extend_from_slice(&id.to_le_bytes());
    m
}

/// The core's record of one TCP socket. Its methods mirror what `sock.rs`
/// needs; anything that must reach netd is queued in `out`.
/// Its owner and the TCP server that runs it are in the verified `Owned` tag.
pub struct TcpSock {
    pub id: u32,
    state: State,
    local_port: u16,
    remote: Option<([u8; 4], u16)>,
    rx: VecDeque<u8>,
    /// Room left in netd's send buffer for us.
    tx_free: usize,
    closing: bool,
    out: Vec<Vec<u8>>,
    /// On `NetStack::touched`.
    listed: bool,
    /// The ephemeral port an outgoing connection holds (0: none).
    eph: u16,
    /// An outgoing connection not yet established.
    connecting: bool,
}

impl TcpSock {
    fn new(id: u32) -> TcpSock {
        TcpSock { id, state: State::Closed, local_port: 0, remote: None, rx: VecDeque::new(), tx_free: BUF, closing: false, out: Vec::new(), listed: false, eph: 0, connecting: false }
    }

    pub fn state(&self) -> State {
        self.state
    }
    /// An outgoing connection that ended before it was established.
    pub fn refused(&self) -> bool {
        self.connecting && matches!(self.state, State::Closed | State::TimeWait)
    }
    /// It was opened by `connect`.
    pub fn was_connect(&self) -> bool {
        self.eph != 0
    }
    pub fn recv_queue(&self) -> usize {
        self.rx.len()
    }
    pub fn may_recv(&self) -> bool {
        matches!(self.state, State::Established | State::FinWait1 | State::FinWait2)
    }
    pub fn may_send(&self) -> bool {
        matches!(self.state, State::Established | State::CloseWait)
    }
    pub fn can_send(&self) -> bool {
        self.may_send() && self.tx_free > 0
    }
    pub fn send_capacity(&self) -> usize {
        BUF
    }
    pub fn send_queue(&self) -> usize {
        BUF.saturating_sub(self.tx_free)
    }
    pub fn remote_endpoint(&self) -> Option<([u8; 4], u16)> {
        self.remote
    }
    pub fn local_endpoint(&self) -> Option<([u8; 4], u16)> {
        (self.local_port != 0).then_some((OUR_IP, self.local_port))
    }

    /// Move up to `buf.len()` received bytes out; the sender may send that much more.
    pub fn recv_slice(&mut self, buf: &mut [u8]) -> usize {
        let n = buf.len().min(self.rx.len());
        for (d, b) in buf.iter_mut().zip(self.rx.drain(..n)) {
            *d = b;
        }
        if n > 0 {
            let mut m = msg_id(8, self.id);
            m.extend_from_slice(&(n as u32).to_le_bytes());
            self.out.push(m);
        }
        n
    }

    /// Queue up to `data.len()` bytes for sending; how many fit.
    pub fn send_slice(&mut self, data: &[u8]) -> usize {
        let n = data.len().min(self.tx_free);
        if n > 0 {
            self.tx_free -= n;
            let mut m = msg_id(7, self.id);
            m.extend_from_slice(&data[..n]);
            self.out.push(m);
        }
        n
    }

    pub fn listen(&mut self, port: u16) -> Result<(), ()> {
        if port == 0 || self.state != State::Closed {
            return Err(());
        }
        self.state = State::Listen;
        self.local_port = port;
        let mut m = msg_id(4, self.id);
        m.extend_from_slice(&port.to_le_bytes());
        self.out.push(m);
        Ok(())
    }

    pub fn close(&mut self) {
        if self.state == State::Listen {
            self.state = State::Closed;
        }
        self.out.push(msg_id(5, self.id));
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
