//! `uring.rs`: the arithmetic of the UDP rings a program shares with the
//! core: a submission ring and a completion ring in the program's own
//! memory, which the program can scribble on at any time.
//!
//! Proven (ASSURANCE.md): every address the core computes is inside the
//! registered area whatever the indices; a submission count above the ring
//! size is refused and a completion count above it means no room; the
//! core's own indices move one step at a time; `post` never hands out a
//! slot holding a completion the program has not consumed; a submission
//! entry decodes only to a known operation with a legal length, and its
//! fields are the bytes at fixed offsets.
//!
//! Not proven: that those offsets, and the places of the header fields and
//! of the two arrays, are where the program's side looks for them; and
//! that a ring used properly works: that what is submitted arrives, once
//! and in order, and that every answer comes back.
//!
//! Added here: both rings driven from the program's side by an "app"
//! written from the layout the program's own library uses
//! (`guest/linux/udp/src/ring.rs`, the comment at its top), against plain
//! queues; with counters about to wrap, as in a ring long in use; and with
//! an app that lies about its indices.

use std::collections::VecDeque;

use crate::support::{cases, Rng};
use crate::uring::*;

// The layout, as the program's side has it: a 64-byte header of 32-bit
// words (the program's submission tail, the core's submission head, the
// core's completion tail, the program's completion head, the ring size),
// then `entries` submissions of 32 bytes, then `entries` completions of 32.
const APP_SQ_TAIL: usize = 0;
const APP_SQ_HEAD: usize = 4;
const APP_CQ_TAIL: usize = 8;
const APP_CQ_HEAD: usize = 12;
const APP_HEADER: usize = 64;
const APP_ENTRY: usize = 32;
const SEND: u8 = 1;
const RECV: u8 = 2;

/// A submission as the program writes it: op, 3 spare, length (32 bits),
/// buffer (64), user data (64), address (4 bytes), port (16), 2 spare.
fn submission(op: u8, len: u32, buf: u64, user_data: u64, ip: [u8; 4], port: u16) -> [u8; 32] {
    let mut e = [0u8; 32];
    e[0] = op;
    e[4..8].copy_from_slice(&len.to_le_bytes());
    e[8..16].copy_from_slice(&buf.to_le_bytes());
    e[16..24].copy_from_slice(&user_data.to_le_bytes());
    e[24..28].copy_from_slice(&ip);
    e[28..30].copy_from_slice(&port.to_le_bytes());
    e
}

/// The program's side of a ring, and the memory the two sides share.
struct App {
    base: u64,
    entries: u32,
    mem: Vec<u8>,
    sq_tail: u32,
    cq_head: u32,
}

impl App {
    /// A ring registered at `base`, and its app. `used` is how many
    /// submissions and completions have been through it before.
    fn new(base: u64, entries: u32, used: (u32, u32)) -> (Ring, App) {
        let mut ring = Ring::new(base, entries).expect("a ring the core accepts");
        (ring.sq_head, ring.cq_tail) = used;
        let mut app = App { base, entries, mem: vec![0; APP_HEADER + entries as usize * 2 * APP_ENTRY], sq_tail: used.0, cq_head: used.1 };
        assert_eq!(ring.size_bytes(), app.mem.len() as u64, "the area the core registers is the area the program allocates");
        for (at, v) in [(APP_SQ_TAIL, used.0), (APP_SQ_HEAD, used.0), (APP_CQ_TAIL, used.1), (APP_CQ_HEAD, used.1)] {
            app.set_word(at, v);
        }
        (ring, app)
    }

    fn word(&self, at: usize) -> u32 {
        u32::from_le_bytes(self.mem[at..at + 4].try_into().unwrap())
    }

    fn set_word(&mut self, at: usize, v: u32) {
        self.mem[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    /// Room for another submission: the core has consumed up to its head.
    fn sq_room(&self) -> u32 {
        self.entries - self.sq_tail.wrapping_sub(self.word(APP_SQ_HEAD))
    }

    fn push(&mut self, e: [u8; 32]) {
        let at = APP_HEADER + (self.sq_tail % self.entries) as usize * APP_ENTRY;
        self.mem[at..at + APP_ENTRY].copy_from_slice(&e);
        self.sq_tail = self.sq_tail.wrapping_add(1);
        self.set_word(APP_SQ_TAIL, self.sq_tail);
    }

    fn pop(&mut self) -> Option<[u8; 32]> {
        if self.word(APP_CQ_TAIL) == self.cq_head {
            return None;
        }
        let at = APP_HEADER + (self.entries + self.cq_head % self.entries) as usize * APP_ENTRY;
        self.cq_head = self.cq_head.wrapping_add(1);
        self.set_word(APP_CQ_HEAD, self.cq_head);
        Some(self.mem[at..at + APP_ENTRY].try_into().unwrap())
    }

    /// The shared memory at an address the core computed, which must be
    /// inside the registered area.
    fn at(&mut self, addr: u64, len: usize) -> &mut [u8] {
        let off = addr.checked_sub(self.base).filter(|&o| o as usize + len <= self.mem.len());
        let off = off.unwrap_or_else(|| panic!("the core reaches for {len} bytes at {addr:#x}, outside the ring at {:#x}", self.base)) as usize;
        &mut self.mem[off..off + len]
    }
}

/// What the core does with a ring on one `ring_enter`: it reads the
/// program's two indices once, takes every submission, posts what it has
/// while there is room, and publishes its own two indices.
fn enter(ring: &mut Ring, app: &mut App, taken: &mut Vec<Option<Sqe>>, answers: &mut VecDeque<[u8; 32]>) {
    let sq_tail = u32::from_le_bytes(app.at(ring.field(SQ_TAIL), 4).try_into().unwrap());
    let cq_head = u32::from_le_bytes(app.at(ring.field(CQ_HEAD), 4).try_into().unwrap());
    while let Some(a) = ring.next_sqe(sq_tail) {
        let entry: [u8; 32] = app.at(a, 32).try_into().unwrap();
        taken.push(parse_sqe(&entry));
    }
    while !answers.is_empty() {
        let Some(a) = ring.post(cq_head) else { break };
        app.at(a, 32).copy_from_slice(&answers.pop_front().unwrap());
    }
    let (sq_head, cq_tail) = (ring.sq_head, ring.cq_tail);
    app.at(ring.field(SQ_HEAD), 4).copy_from_slice(&sq_head.to_le_bytes());
    app.at(ring.field(CQ_TAIL), 4).copy_from_slice(&cq_tail.to_le_bytes());
}

// ------------------------------------------------------------- a ring used --

/// A program submits, the core takes and answers, the program collects, in
/// any interleaving and through counters that wrap: every submission
/// reaches the core exactly once and in order, as it was written; every
/// answer reaches the program exactly once and in order; an answer waits in
/// the core while the completion ring is full, and none is overwritten.
#[test]
fn what_is_submitted_arrives_once_and_every_answer_comes_back() {
    let mut rounds = [0u32; 3];
    cases(200, |r: &mut Rng| {
        let entries = r.pick(&[1, 2, 4, 16, MAX_ENTRIES]);
        let used = (r.pick(&[0, 7, u32::MAX - 5, 1 << 31]), r.pick(&[0, 3, u32::MAX - 2, 1 << 31]));
        let (mut ring, mut app) = App::new(0x4a00_0000 + 8 * r.below(4096), entries, used);
        let mut next_id = 0u64;
        // Written by the program and not yet seen by the core; answered by
        // the core and not yet collected by the program.
        let mut submitted: VecDeque<[u8; 32]> = VecDeque::new();
        let mut expected: VecDeque<u64> = VecDeque::new();
        let mut answers: VecDeque<[u8; 32]> = VecDeque::new();
        for step in 0..400 {
            match if step > 360 { 1 + step % 2 } else { r.below(3) } {
                0 => {
                    for _ in 0..r.below(app.sq_room() as u64 + 1) {
                        let e = submission(r.pick(&[SEND, RECV]), r.below(MAX_LEN as u64 + 1) as u32, r.u64(), next_id, [r.u64() as u8, 2, 3, 4], r.u64() as u16);
                        next_id += 1;
                        app.push(e);
                        submitted.push_back(e);
                    }
                    rounds[0] += 1;
                }
                1 => {
                    let mut taken = Vec::new();
                    let waiting = answers.len();
                    let room = entries - ring.cq_tail.wrapping_sub(app.cq_head);
                    enter(&mut ring, &mut app, &mut taken, &mut answers);
                    assert_eq!(waiting - answers.len(), waiting.min(room as usize), "{waiting} answers were waiting and the program had room for {room}");
                    assert_eq!(taken.len(), submitted.len(), "the core took {} submissions of the {} written", taken.len(), submitted.len());
                    for s in taken {
                        let e = submitted.pop_front().unwrap();
                        let s = s.expect("a submission the program wrote properly");
                        assert_eq!(submission(s.op, s.len, s.buf, s.user_data, s.ip, s.port), e, "the core read a submission other than the one written");
                        // The answer: as many bytes as asked, from the address in the submission.
                        answers.push_back(build_cqe(s.user_data, s.len as i32, 0, s.ip, s.port));
                        expected.push_back(s.user_data);
                    }
                    rounds[1] += 1;
                }
                _ => {
                    for _ in 0..r.below(entries as u64 + 2) {
                        let Some(c) = app.pop() else { break };
                        let id = expected.pop_front().expect("an answer nobody is waiting for");
                        assert_eq!(u64::from_le_bytes(c[..8].try_into().unwrap()), id, "answers out of order, or one lost or overwritten");
                    }
                    rounds[2] += 1;
                }
            }
        }
        // Everything submitted was taken; every answer that fitted was collected.
        assert!(submitted.is_empty());
        assert_eq!(expected.len(), answers.len() + (ring.cq_tail.wrapping_sub(app.cq_head)) as usize);
    });
    assert!(rounds.iter().all(|&n| n > 10_000), "rounds of submitting, entering and collecting: {rounds:?}");
}

// -------------------------------------------------------- a lying program --

/// The program's indices are whatever it wrote. Whatever they are, the
/// core reads a submission only from the submission array and writes a
/// completion only into the completion array, on entry boundaries, and its
/// own indices move by at most one step a call.
#[test]
fn whatever_the_programs_indices_the_core_stays_inside_the_ring() {
    cases(40_000, |r: &mut Rng| {
        let entries = 1 << r.below(9);
        let base = 8 * r.below(1 << 40);
        let mut ring = Ring::new(base, entries).expect("a legal ring");
        let edges = [0, 1, entries as u64, u32::MAX as u64 / 2, u32::MAX as u64];
        (ring.sq_head, ring.cq_tail) = (r.near(&edges) as u32, r.near(&edges) as u32);
        let (sq_tail, cq_head) = (ring.sq_head.wrapping_add(r.near(&edges) as u32), ring.cq_tail.wrapping_sub(r.near(&edges) as u32));
        let (sq_head, cq_tail) = (ring.sq_head, ring.cq_tail);
        let sq = base + APP_HEADER as u64;
        let cq = sq + entries as u64 * APP_ENTRY as u64;

        // Submissions: as many as the program says, unless it says more than the ring holds.
        let claimed = sq_tail.wrapping_sub(sq_head);
        assert_eq!(ring.sq_ready(sq_tail), (claimed <= entries).then_some(claimed), "{claimed} submissions claimed in a ring of {entries}");
        match ring.next_sqe(sq_tail) {
            Some(a) => {
                assert!(claimed >= 1 && claimed <= entries, "a submission was read although {claimed} are claimed in a ring of {entries}");
                assert_eq!(a, sq + (sq_head % entries) as u64 * APP_ENTRY as u64, "not the slot the program wrote submission {sq_head} to");
                assert_eq!(ring.sq_head, sq_head.wrapping_add(1));
            }
            None => {
                assert!(claimed == 0 || claimed > entries, "{claimed} submissions wait in a ring of {entries} and none was read");
                assert_eq!(ring.sq_head, sq_head, "nothing was read, but the core's index moved");
            }
        }

        // Completions: room is what the program has not yet collected, by its own count.
        let uncollected = cq_tail.wrapping_sub(cq_head);
        let room = if uncollected <= entries { entries - uncollected } else { 0 };
        assert_eq!(ring.cq_room(cq_head), room, "{uncollected} completions uncollected in a ring of {entries}");
        match ring.post(cq_head) {
            Some(a) => {
                assert!(room > 0, "a completion was posted with no room");
                assert_eq!(a, cq + (cq_tail % entries) as u64 * APP_ENTRY as u64, "not the slot the program reads completion {cq_tail} from");
                assert_eq!(ring.cq_tail, cq_tail.wrapping_add(1));
            }
            None => {
                assert_eq!(room, 0, "the program has room for {room} completions and none was posted");
                assert_eq!(ring.cq_tail, cq_tail, "nothing was posted, but the core's index moved");
            }
        }
        assert_eq!((ring.base, ring.entries), (base, entries), "the ring moved or changed size");
        for (f, at) in [(SQ_TAIL, APP_SQ_TAIL), (SQ_HEAD, APP_SQ_HEAD), (CQ_TAIL, APP_CQ_TAIL), (CQ_HEAD, APP_CQ_HEAD)] {
            assert_eq!(ring.field(f), base + at as u64, "a header word is not where the program has it");
        }
    });
}

/// A ring is a power of two of entries, at most `MAX_ENTRIES`, at an
/// address a 64-bit word can sit at, with all of its area below the end of
/// memory. Anything else is not registered.
#[test]
fn only_a_well_formed_ring_is_registered() {
    for entries in (0..=2 * MAX_ENTRIES + 2).chain([1 << 16, 1 << 31, u32::MAX]) {
        let legal = entries.is_power_of_two() && entries <= MAX_ENTRIES;
        let ring = Ring::new(0x4a00_0000, entries);
        assert_eq!(ring.is_some(), legal, "a ring of {entries} entries");
        if let Some(ring) = ring {
            assert_eq!((ring.base, ring.entries, ring.sq_head, ring.cq_tail), (0x4a00_0000, entries, 0, 0));
            assert_eq!(ring.size_bytes(), (APP_HEADER + entries as usize * 2 * APP_ENTRY) as u64);
        }
    }
    for odd in 1..8 {
        assert!(Ring::new(0x4a00_0000 + odd, 16).is_none(), "a ring at an address {odd} past a multiple of 8");
    }
    let size = (APP_HEADER + 16 * 2 * APP_ENTRY) as u64;
    let last = (u64::MAX - size) / 8 * 8;
    assert!(Ring::new(last, 16).is_some(), "a ring that ends just below the end of memory");
    for base in [last + 8, u64::MAX - 7, u64::MAX / 8 * 8] {
        assert!(Ring::new(base, 16).is_none(), "a ring at {base:#x}, whose area would wrap");
    }
}

// ---------------------------------------------------------------- entries --

/// A submission decodes to what the program wrote, field for field, and
/// only if it is a send or a receive of no more than the largest datagram.
#[test]
fn a_submission_is_decoded_as_the_program_wrote_it_or_refused() {
    let mut decoded = 0;
    cases(20_000, |r: &mut Rng| {
        let op = if r.chance(3, 4) { r.pick(&[SEND, RECV]) } else { r.u64() as u8 };
        let len = if r.chance(3, 4) { r.below(MAX_LEN as u64 + 1) } else { r.near(&[MAX_LEN as u64, u32::MAX as u64]) } as u32;
        let (buf, user_data, ip, port) = (r.near(&[0, u64::MAX]), r.near(&[0, u64::MAX]), [r.u64() as u8, r.u64() as u8, r.u64() as u8, r.u64() as u8], r.u64() as u16);
        let mut e = submission(op, len, buf, user_data, ip, port);
        // The spare bytes are the program's to leave as it likes.
        for spare in [1, 2, 3, 30, 31] {
            e[spare] = r.u64() as u8;
        }
        match parse_sqe(&e) {
            Some(s) => {
                assert!((op == SEND || op == RECV) && len <= MAX_LEN, "operation {op} of {len} bytes was accepted");
                assert_eq!((s.op, s.len, s.buf, s.user_data, s.ip, s.port), (op, len, buf, user_data, ip, port));
                decoded += 1;
            }
            None => assert!(!(op == SEND || op == RECV) || len > MAX_LEN, "operation {op} of {len} bytes was refused"),
        }
    });
    assert!(decoded > 5000, "only {decoded} submissions were decoded");
}

/// A completion as the program reads it: user data (64 bits), the result
/// (32, signed: bytes or minus an error number), flags (32), the sender's
/// address (4 bytes) and port (16). The rest is zeros: nothing of the
/// core's leaves in the spare bytes.
#[test]
fn a_completion_is_laid_out_as_the_program_reads_it() {
    cases(5000, |r: &mut Rng| {
        let user_data = r.near(&[0, u64::MAX]);
        let res = r.near(&[0, 1, MAX_LEN as u64, i32::MAX as u64, (-1i32) as u32 as u64, (-22i32) as u32 as u64, i32::MIN as u32 as u64]) as u32 as i32;
        let flags = r.near(&[0, 1, u32::MAX as u64]) as u32;
        let (ip, port) = ([r.u64() as u8, r.u64() as u8, r.u64() as u8, r.u64() as u8], r.u64() as u16);
        let c = build_cqe(user_data, res, flags, ip, port);
        assert_eq!(u64::from_le_bytes(c[0..8].try_into().unwrap()), user_data);
        assert_eq!(i32::from_le_bytes(c[8..12].try_into().unwrap()), res);
        assert_eq!(u32::from_le_bytes(c[12..16].try_into().unwrap()), flags);
        assert_eq!((&c[16..20], u16::from_le_bytes(c[20..22].try_into().unwrap())), (&ip[..], port));
        assert_eq!(c[22..], [0; 10], "the spare bytes of a completion");
    });
}
