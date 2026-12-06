//! `virtq.rs`: the split virtqueue of virtio 1.2 (§2.7), driver side: the
//! descriptor table, available ring and used ring that every driver here
//! shares with its device. The tests run it against `device.rs`, whose
//! device walks each chain as §2.7.5 says a device does, checks every access
//! the driver makes, and can be made to lie.
//!
//! Proven (ASSURANCE.md, "The virtio queues are memory safe"): every
//! descriptor is free or belongs to exactly one request in flight; none is
//! written while the device may read it; a chain is complete before
//! `avail.idx` moves; `submit` adds exactly one request, whose chain is the
//! buffers it was given; `poll` removes exactly the request the device
//! names and gives back its token; any used ring at all is handled, and
//! what no honest device writes there is named (`DeviceBug`), after which
//! the queue does no more work (`Broken`).
//!
//! The proofs see the queue's memory only through `hw.rs`'s specs. Added
//! here: the same seen from the device's side, in memory laid out as §2.7
//! says and walked the way a device walks it, with a write barrier before
//! `avail.idx` is stored (§2.7.13.3.1) and a read barrier before a used
//! element is read; that `submit` writes nothing but the chain's
//! descriptors, its slot of the available ring and then `avail.idx`, and
//! never notifies; that `poll` writes nothing; that a chain is taken
//! whenever enough descriptors are free and a refusal touches nothing; and
//! that every descriptor comes back, so a queue goes on for as long as its
//! device does, past the point where the 16-bit ring indices wrap.
//!
//! Left to the callers, and tested in their files (`blk.rs`, `net.rs`,
//! `rng.rs`): what a chain's buffers are (in the DMA window, apart from each
//! other, the device-writable ones last, §2.7.4.2, and at most 2^32 bytes in
//! all, §2.7.5.2); notifying the device; and judging the length a device
//! reports, which `poll` passes on as the device wrote it (§2.7.8.3).
//!
//! Not pinned down: which free descriptors a chain is given (only that they
//! are free, distinct and in the table) and in what order `submit` writes
//! them; how much of the used ring one `poll` reads; what `submit` does once
//! something other than the driver has written `avail.idx`, which only the
//! driver may write (§2.7.6; today it stores one more than it finds there).

use crate::device::{self, Access, Finish, When};
use crate::hw::*;
use crate::support::{cases, Rng};
use crate::virtq::*;
use std::collections::BTreeMap;

/// Bytes of DMA memory set aside for each descriptor's buffer.
const PIECE: u64 = 64;

/// The echo device (any chain, read and filled) and its one queue, set up
/// and live as a driver sets it up.
struct Ring {
    bus: Bus,
    t: Transport,
    q: VirtQueue<u64>,
    /// Where the queue's areas are, as the device was told.
    desc: u64,
    avail: u64,
    used: u64,
    /// One piece of DMA memory per descriptor, to cut the chains' buffers from.
    pieces: Vec<u64>,
}

fn ring(size: u16, when: When, finish: Finish) -> Ring {
    device::fresh();
    let mut d = device::echo();
    d.when = when;
    d.finish = finish;
    device::plug(0, d);
    let mut bus = Bus::model();
    let mut t = Transport::find(&mut bus, device::ECHO).expect("the device is there");
    t.reset(&mut bus);
    t.add_status(&mut bus, ACKNOWLEDGE);
    t.add_status(&mut bus, DRIVER);
    let offered = t.device_features(&mut bus);
    t.set_features(&mut bus, offered & F_VERSION_1);
    t.add_status(&mut bus, FEATURES_OK);
    assert!(t.confirm_features(&mut bus));
    assert!(t.read_queue_max(&mut bus, 0) >= size as u32);
    let mut alloc = DmaAlloc::guest_ram();
    let mem = VqMem::new(&mut bus, &mut alloc, size).expect("room for the queue");
    t.setup_queue(&mut bus, 0, &mem);
    t.add_status(&mut bus, DRIVER_OK);
    let room = alloc.alloc((PIECE * size as u64) as u32, PIECE).expect("room for the buffers");
    let pieces = (0..size as u64).map(|i| room.get_addr() + i * PIECE).collect();
    let (_, desc, avail, used) = device::with(0, |d| d.queue(0));
    device::clean();
    Ring { bus, t, q: VirtQueue::new(mem, size), desc, avail, used, pieces }
}

/// A request as the test made it.
struct Req {
    bufs: Vec<Buf>,
    /// The pieces its buffers were cut from, to be used again once it is back.
    pieces: Vec<u64>,
    /// What it gave the device to read, in chain order.
    data: Vec<u8>,
}

impl Req {
    /// The bytes the device may write.
    fn room(&self) -> u32 {
        self.bufs.iter().filter(|b| b.write).map(|b| b.len).sum()
    }
}

/// A request with a buffer cut from each of `pieces`, the first `readable`
/// of them for the device to read (random bytes) and the rest for it to
/// write (zeroed, so that its writing shows).
fn request(r: &mut Rng, g: &mut Ring, pieces: Vec<u64>, readable: usize) -> Req {
    let mut bufs = Vec::new();
    let mut data = Vec::new();
    for (i, &p) in pieces.iter().enumerate() {
        let off = r.below(PIECE);
        let len = 1 + r.below(PIECE - off);
        let write = i >= readable;
        let bytes = if write { vec![0; len as usize] } else { r.bytes(len as usize) };
        g.bus.write(p + off, &bytes);
        if !write {
            data.extend(&bytes);
        }
        bufs.push(Buf { addr: p + off, len: len as u32, write });
    }
    Req { bufs, pieces, data }
}

fn shown(p: &Poll<u64>) -> String {
    match p {
        Poll::Empty => "Empty".to_string(),
        Poll::Done { head, token, len } => format!("Done {{ head: {head}, token: {token}, len: {len} }}"),
        Poll::DeviceBug(Bug::UsedIdxJump) => "DeviceBug(UsedIdxJump)".to_string(),
        Poll::DeviceBug(Bug::IdOutOfRange) => "DeviceBug(IdOutOfRange)".to_string(),
        Poll::DeviceBug(Bug::NotInFlight) => "DeviceBug(NotInFlight)".to_string(),
        Poll::Broken => "Broken".to_string(),
    }
}

/// What the device read of the chain at `head` when it last took it (and
/// forget it).
fn read_by_device(head: u16) -> Vec<u8> {
    device::with(0, |d| {
        let read = &mut d.echo().read;
        let i = read.iter().rposition(|(h, _)| *h == head).expect("the device took the chain it gave back");
        read.remove(i).1
    })
}

/// A completion of `req` shows what the device did with it: it read the
/// request's own bytes, in order, filled every byte it could write, and the
/// length says so.
fn came_back(req: &Req, head: u16, len: u32) {
    assert_eq!(len, req.room(), "the length is what the device wrote");
    assert_eq!(read_by_device(head), req.data, "the device read the request's own bytes, in order");
    let fill = device::with(0, |d| d.echo().fill);
    for b in req.bufs.iter().filter(|b| b.write) {
        assert!(device::peek(b.addr, b.len as usize).iter().all(|&x| x == fill), "the device wrote the buffer at {:#x}", b.addr);
    }
}

fn writes(log: &[Access]) -> Vec<(u64, usize)> {
    log.iter()
        .filter_map(|a| match *a {
            Access::Write { addr, len } => Some((addr, len)),
            _ => None,
        })
        .collect()
}

fn registers(log: &[Access]) -> usize {
    let regs = device::MMIO_BASE..device::MMIO_BASE + device::SLOTS as u64 * device::SLOT_SIZE;
    log.iter().filter(|a| matches!(a, Access::Read { addr, .. } | Access::Write { addr, .. } if regs.contains(addr))).count()
}

// ------------------------------------------------------------- examples --

/// A chain reaches the device as exactly the buffers it was given, in order,
/// at the head `submit` names, and comes back with that head, its token and
/// the length the device wrote. `submit` writes the chain's descriptors and
/// its slot of the available ring, then `avail.idx` last, and nothing else:
/// no register (notifying is the caller's) and no other memory. `poll`
/// writes nothing at all.
#[test]
fn a_chain_reaches_the_device_as_the_buffers_it_was_given() {
    let mut r = Rng::new(1);
    let mut g = ring(8, When::Asked, Finish::Held);
    let mut published: u16 = 0;
    for n in 1..=8 {
        for readable in 0..=n {
            let pieces = g.pieces[..n].to_vec();
            let req = request(&mut r, &mut g, pieces, readable);
            let token = (100 * n + readable) as u64;
            device::watch();
            let h = g.q.submit(&mut g.bus, &req.bufs, token).expect("every descriptor is free");
            let log = device::log();
            let held = device::with(0, |d| d.holds(0));
            assert_eq!(held.len(), 1, "the device holds the one chain");
            let c = &held[0];
            assert_eq!(c.head, h, "submit names the head the device was given");
            let given = |w: bool| req.bufs.iter().filter(|b| b.write == w).map(|b| (b.addr, b.len)).collect::<Vec<_>>();
            assert_eq!((&c.readable, &c.writable), (&given(false), &given(true)), "{n} buffers, {readable} to read");
            assert_eq!(c.descs.len(), n);

            assert_eq!(registers(&log), 0, "submit does not notify");
            let wrote = writes(&log);
            let (last, before) = wrote.split_last().expect("submit wrote");
            assert_eq!(*last, (g.avail + 2, 2), "avail.idx is stored last");
            let slot = g.avail + 4 + 2 * (published % 8) as u64;
            for &(a, len) in before {
                let in_chain = c.descs.iter().any(|&d| a >= g.desc + 16 * d as u64 && a + len as u64 <= g.desc + 16 * (d as u64 + 1));
                assert!(in_chain || (a, len) == (slot, 2), "submit wrote {len} bytes at {a:#x}");
            }
            published = published.wrapping_add(1);
            assert_eq!(device::peek(g.avail + 2, 2), published.to_le_bytes(), "avail.idx counts the chains made available");

            device::serve(0, 0);
            device::finish(0, 0, 0);
            device::watch();
            let p = g.q.poll(&mut g.bus);
            assert_eq!(writes(&device::log()), vec![], "poll writes nothing");
            match p {
                Poll::Done { head, token: t, len } => {
                    assert_eq!((head, t), (h, token));
                    came_back(&req, head, len);
                }
                p => panic!("{}", shown(&p)),
            }
            assert_eq!(g.q.num_free(), 8, "every descriptor is free again");
            assert_eq!(shown(&g.q.poll(&mut g.bus)), "Empty");
        }
    }
    device::clean();
}

/// The length a device reports is passed on as it was written, even one
/// larger than the chain or than any chain can hold: the queue does not
/// judge it. Each caller must (§2.7.8.3), and does (`rng.rs`, `net.rs`).
#[test]
fn the_length_a_device_reports_is_passed_on_unjudged() {
    let mut r = Rng::new(3);
    let mut g = ring(4, When::Asked, Finish::InOrder);
    for lie in [0, 1, 63, 64, 65, u32::MAX - 1, u32::MAX] {
        device::with(0, |d| d.used_len = Some(lie));
        let pieces = vec![g.pieces[0]];
        let req = request(&mut r, &mut g, pieces, 0);
        let h = g.q.submit(&mut g.bus, &req.bufs, lie as u64).expect("a free descriptor");
        device::serve(0, 0);
        match g.q.poll(&mut g.bus) {
            Poll::Done { head, token, len } => assert_eq!((head, token, len), (h, lie as u64, lie)),
            p => panic!("{}", shown(&p)),
        }
    }
    device::clean();
}

// ----------------------------------------------------------- boundaries --

/// A chain is taken whenever there are as many free descriptors as it has
/// buffers, a whole queue's worth included, and refused when there are
/// fewer or it has none: the token comes back and nothing is touched.
#[test]
fn a_chain_is_taken_when_enough_descriptors_are_free_and_refused_untouched_otherwise() {
    fn refused(g: &mut Ring, bufs: &Vec<Buf>, token: u64) {
        device::watch();
        assert_eq!(g.q.submit(&mut g.bus, bufs, token), Err(token), "a chain of {}", bufs.len());
        assert_eq!(device::log(), vec![], "a refused chain touches nothing");
    }
    let mut r = Rng::new(2);
    for size in [1u16, 2, 8, 16, 256] {
        let mut g = ring(size, When::Asked, Finish::Held);
        let n = size as usize;
        let piece = |i: usize| Buf { addr: g.pieces[i % n], len: 8, write: true };
        let too_long: Vec<Buf> = (0..=n).map(piece).collect();
        let one = vec![piece(0)];
        refused(&mut g, &Vec::new(), 1);
        refused(&mut g, &too_long, 2);
        assert_eq!(g.q.num_free(), n);

        let readable = r.below(n as u64 + 1) as usize;
        let pieces = g.pieces.clone();
        let whole = request(&mut r, &mut g, pieces, readable);
        let h = g.q.submit(&mut g.bus, &whole.bufs, 3).expect("a chain as long as the queue, all of it free");
        assert_eq!(g.q.num_free(), 0);
        refused(&mut g, &one, 4);

        device::serve(0, 0);
        device::finish(0, 0, 0);
        match g.q.poll(&mut g.bus) {
            Poll::Done { head, token, len } => {
                assert_eq!((head, token), (h, 3));
                came_back(&whole, head, len);
            }
            p => panic!("{}", shown(&p)),
        }
        assert_eq!(g.q.num_free(), n, "the whole chain is free again");
        if n > 1 {
            let pieces = g.pieces[..n - 1].to_vec();
            let most = request(&mut r, &mut g, pieces, 0);
            g.q.submit(&mut g.bus, &most.bufs, 5).expect("all but one descriptor");
            refused(&mut g, &too_long[..2].to_vec(), 6);
            assert_eq!(g.q.num_free(), 1);
        }
        device::clean();
    }
}

/// What no honest device writes in the used ring is named, once, and the
/// queue then does no more work: `poll` answers `Broken` and `submit`
/// refuses without touching anything. No token comes back for an entry
/// that does not name a request in flight, and nothing is freed. A device
/// that gives a whole queue back at once is honest.
#[test]
fn a_used_ring_no_honest_device_writes_is_named_and_stops_the_queue() {
    for case in 0..7 {
        let mut r = Rng::new(case);
        let mut g = ring(8, When::Asked, Finish::Held);
        // Three requests in flight, of one, three and two buffers.
        let mut heads = Vec::new();
        for (token, range) in [0..1, 1..4, 4..6].into_iter().enumerate() {
            let pieces = g.pieces[range].to_vec();
            let req = request(&mut r, &mut g, pieces, 1);
            heads.push(g.q.submit(&mut g.bus, &req.bufs, token as u64).expect("free descriptors"));
        }
        let held = device::with(0, |d| d.holds(0));
        let inner = held.iter().find(|c| c.head == heads[1]).expect("the second chain").descs[1];
        let spare = (0..8).find(|d| held.iter().all(|c| !c.descs.contains(d))).expect("two descriptors are free");
        let (what, elements, idx, bug): (_, Vec<(u32, u32)>, u16, _) = match case {
            0 => ("used.idx moved on by more than the queue", vec![], 9, "UsedIdxJump"),
            1 => ("used.idx moved back", vec![], 0xffff, "UsedIdxJump"),
            2 => ("an id just past the table", vec![(8, 0)], 1, "IdOutOfRange"),
            3 => ("the largest id", vec![(u32::MAX, 0)], 1, "IdOutOfRange"),
            4 => ("a free descriptor", vec![(spare as u32, 0)], 1, "NotInFlight"),
            5 => ("a descriptor inside a chain, not its head", vec![(inner as u32, 0)], 1, "NotInFlight"),
            _ => ("a request already given back", vec![(heads[0] as u32, 0), (heads[0] as u32, 0)], 2, "NotInFlight"),
        };
        for (i, (id, len)) in elements.iter().enumerate() {
            device::poke(g.used + 4 + 8 * i as u64, &[id.to_le_bytes(), len.to_le_bytes()].concat());
        }
        device::poke(g.used + 2, &idx.to_le_bytes());
        if case == 6 {
            match g.q.poll(&mut g.bus) {
                Poll::Done { head, token, .. } => assert_eq!((head, token), (heads[0], 0)),
                p => panic!("{}", shown(&p)),
            }
        }
        let free = g.q.num_free();
        device::watch();
        assert_eq!(shown(&g.q.poll(&mut g.bus)), format!("DeviceBug({bug})"), "{what}");
        assert_eq!(writes(&device::log()), vec![], "{what}: poll writes nothing");
        assert_eq!(g.q.num_free(), free, "{what}: nothing is freed");
        for _ in 0..3 {
            assert_eq!(shown(&g.q.poll(&mut g.bus)), "Broken", "{what}");
        }
        let bufs = vec![Buf { addr: g.pieces[7], len: 8, write: true }];
        device::watch();
        assert_eq!(g.q.submit(&mut g.bus, &bufs, 99), Err(99), "{what}: a broken queue takes nothing");
        assert_eq!(device::log(), vec![], "{what}: and touches nothing");
        device::clean();
    }

    let mut r = Rng::new(7);
    let mut g = ring(8, When::Asked, Finish::Reversed);
    let mut heads = BTreeMap::new();
    for token in 0..8u64 {
        let pieces = vec![g.pieces[token as usize]];
        let req = request(&mut r, &mut g, pieces, 0);
        heads.insert(token, g.q.submit(&mut g.bus, &req.bufs, token).expect("a free descriptor"));
    }
    device::serve(0, 0);
    assert_eq!(device::peek(g.used + 2, 2), 8u16.to_le_bytes(), "the device gave all eight back at once");
    for _ in 0..8 {
        match g.q.poll(&mut g.bus) {
            Poll::Done { head, token, .. } => assert_eq!(heads.remove(&token), Some(head), "each token once, with its head"),
            p => panic!("{}", shown(&p)),
        }
    }
    assert_eq!(shown(&g.q.poll(&mut g.bus)), "Empty");
    assert_eq!(g.q.num_free(), 8);
    device::clean();
}

/// Every descriptor comes back, so a queue goes on for as long as its
/// device does: 70,000 requests through a queue of 16, finished out of
/// order, past the point where the 16-bit ring indices wrap.
#[test]
fn a_queue_goes_on_past_the_point_where_its_ring_indices_wrap() {
    const REQUESTS: u64 = 70_000;
    let mut r = Rng::new(4);
    let mut g = ring(16, When::Published, Finish::Mixed(4));
    let mut spare = g.pieces.clone();
    let mut out: BTreeMap<u64, (u16, Req)> = BTreeMap::new();
    let (mut sent, mut back) = (0u64, 0u64);
    let mut idle = 0;
    while back < REQUESTS {
        idle += 1;
        assert!(idle < 100, "{} requests in flight and none came back in 100 steps", out.len());
        while sent < REQUESTS && g.q.num_free() >= 3 {
            let n = 1 + r.below(3) as usize;
            let pieces = spare.split_off(spare.len() - n);
            let readable = r.below(n as u64 + 1) as usize;
            let req = request(&mut r, &mut g, pieces, readable);
            let h = g.q.submit(&mut g.bus, &req.bufs, sent).expect("free descriptors");
            out.insert(sent, (h, req));
            sent += 1;
        }
        g.bus.step();
        loop {
            match g.q.poll(&mut g.bus) {
                Poll::Empty => break,
                Poll::Done { head, token, len } => {
                    let (h, req) = out.remove(&token).expect("a token in flight");
                    assert_eq!(head, h);
                    came_back(&req, head, len);
                    spare.extend(req.pieces);
                    back += 1;
                    idle = 0;
                }
                p => panic!("{}", shown(&p)),
            }
        }
    }
    assert!(out.is_empty());
    assert_eq!(g.q.num_free(), 16);
    let wrapped = (REQUESTS % 65536) as u16;
    assert_eq!((device::peek(g.avail + 2, 2), device::peek(g.used + 2, 2)), (wrapped.to_le_bytes().to_vec(), wrapped.to_le_bytes().to_vec()));
    device::clean();
}

// --------------------------------------------------------------- random --

/// Chains of every shape, submitted and finished in any order, under every
/// timing a device may have: each completion names a request in flight and
/// gives back its token, with what the device did to that request's own
/// buffers; each request comes back once; the free count is the queue less
/// the descriptors in flight; and the machine saw no access the
/// specification forbids (no descriptor or buffer the device holds written,
/// no index stored without its barrier).
#[test]
fn requests_finished_in_any_order_come_back_once_each_with_their_own_tokens() {
    cases(200, |r: &mut Rng| {
        let size = r.pick(&[1u16, 2, 4, 8, 16, 64, 256]);
        let when = r.pick(&[When::Notified, When::Published, When::Asked]);
        let finish = match r.below(4) {
            0 => Finish::InOrder,
            1 => Finish::Reversed,
            2 => Finish::Mixed(r.u64()),
            _ => Finish::Held,
        };
        let mut g = ring(size, when, finish);
        let mut spare = g.pieces.clone();
        let mut out: BTreeMap<u64, (u16, Req)> = BTreeMap::new();
        let mut in_flight = 0;
        let mut token = 0u64;
        let done = |out: &mut BTreeMap<u64, (u16, Req)>, spare: &mut Vec<u64>, in_flight: &mut usize, p: Poll<u64>| -> bool {
            match p {
                Poll::Empty => false,
                Poll::Done { head, token, len } => {
                    let (h, req) = out.remove(&token).expect("a token in flight, given back once");
                    assert_eq!(head, h, "the head it was submitted at");
                    came_back(&req, head, len);
                    *in_flight -= req.bufs.len();
                    spare.extend(req.pieces);
                    true
                }
                p => panic!("{}", shown(&p)),
            }
        };
        for _ in 0..r.below(400) {
            assert_eq!(g.q.num_free(), size as usize - in_flight);
            match r.below(8) {
                0..=2 => {
                    let free = spare.len();
                    if free == 0 || r.chance(1, 10) {
                        let n = free + 1;
                        let bufs: Vec<Buf> = (0..n).map(|i| Buf { addr: g.pieces[i % size as usize], len: 1, write: false }).collect();
                        device::watch();
                        assert_eq!(g.q.submit(&mut g.bus, &bufs, u64::MAX), Err(u64::MAX), "{n} buffers, {free} free");
                        assert_eq!(device::log(), vec![]);
                        continue;
                    }
                    let n = 1 + r.below(free.min(8) as u64) as usize;
                    let pieces = spare.split_off(free - n);
                    let readable = r.below(n as u64 + 1) as usize;
                    let req = request(r, &mut g, pieces, readable);
                    let h = g.q.submit(&mut g.bus, &req.bufs, token).expect("free descriptors");
                    assert!(h < size && out.values().all(|(other, _)| *other != h), "head {h} is in the table and not in flight");
                    in_flight += n;
                    out.insert(token, (h, req));
                    token += 1;
                    if when == When::Notified && r.chance(3, 4) {
                        g.t.notify(&mut g.bus, 0);
                    }
                }
                3 => g.bus.step(),
                4 => match when {
                    When::Asked => device::serve(0, 0),
                    _ => {
                        g.t.notify(&mut g.bus, 0);
                        g.bus.step();
                    }
                },
                5 => {
                    let taken = device::with(0, |d| d.taken(0).len()) as u64;
                    if finish == Finish::Held && taken > 0 {
                        let i = r.below(taken) as usize;
                        device::finish(0, 0, i);
                    }
                }
                _ => {
                    let p = g.q.poll(&mut g.bus);
                    done(&mut out, &mut spare, &mut in_flight, p);
                }
            }
        }
        device::with(0, |d| {
            d.when = When::Asked;
            d.finish = Finish::InOrder;
        });
        device::serve(0, 0);
        loop {
            let p = g.q.poll(&mut g.bus);
            if !done(&mut out, &mut spare, &mut in_flight, p) {
                break;
            }
        }
        assert!(out.is_empty(), "every request came back");
        assert_eq!(g.q.num_free(), size as usize);
        device::clean();
    });
}
