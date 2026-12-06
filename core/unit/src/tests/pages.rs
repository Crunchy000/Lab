//! `pages.rs`: the bytes of one overlay file, held in 4 KiB pieces, with
//! pieces of zeros taking no memory.
//!
//! Trusted, not proven: the type is plain Rust that the proofs of
//! `files.rs` take at its word (it holds the bytes it was given). The fuzz
//! target `files` reaches it through the store.
//!
//! Added here: the type itself against a plain vector, at and around the
//! piece boundaries and the edges of the leaves its list of pieces is kept
//! in, a byte at a time and a range at a time (`read` and `write`, which
//! copy whole pieces and are what the store uses); that a file cut short
//! and grown again reads as zeros where it was cut; that zeros written over
//! a hole take no memory; and the pieces kept in a process's own memory
//! (the scratch disk, `Backing`): they are touched only while that
//! process's address space is the active one, every block is given back
//! exactly once, and whatever the process writes over them changes bytes
//! and nothing else.

use crate::pages::{Pages, PIECE};
use crate::support::{cases, Rng};

fn contents(p: &Pages) -> Vec<u8> {
    (0..p.len()).map(|i| p.get(i)).collect()
}

/// Lengths on, next to and far from the piece boundaries.
fn lengths() -> Vec<usize> {
    vec![0, 1, 2, PIECE - 1, PIECE, PIECE + 1, 2 * PIECE - 1, 2 * PIECE, 2 * PIECE + 1, 5 * PIECE + 123]
}

#[test]
fn it_holds_the_bytes_it_was_given() {
    let mut r = Rng::new(1);
    for n in lengths() {
        let data = r.bytes(n);
        let p = Pages::from_slice(&data);
        assert_eq!(p.len(), n);
        assert_eq!(contents(&p), data, "{n} bytes");
    }
}

/// Zeros are held as holes; a hole reads as zeros and a byte written into
/// one is kept without disturbing the zeros around it.
#[test]
fn zeros_read_back_as_zeros_and_can_be_written_over() {
    let n = 3 * PIECE;
    let mut p = Pages::from_slice(&vec![0u8; n]);
    assert!(contents(&p).iter().all(|&b| b == 0));
    p.set(PIECE + 5, 0xaa);
    let mut want = vec![0u8; n];
    want[PIECE + 5] = 0xaa;
    assert_eq!(contents(&p), want);
    p.set(PIECE + 5, 0);
    assert!(contents(&p).iter().all(|&b| b == 0), "a byte set back to zero is zero");
}

/// What a file left behind when it was cut must not come back when it
/// grows: the bytes past the new end are zero, in the piece that was cut
/// through and in the pieces that were dropped.
#[test]
fn a_file_cut_short_and_grown_again_reads_zeros_where_it_was_cut() {
    for cut in [0, 1, PIECE - 1, PIECE, PIECE + 1, 2 * PIECE + 77] {
        let n = 4 * PIECE;
        let mut p = Pages::from_slice(&vec![0xeeu8; n]);
        p.truncate(cut);
        assert_eq!(p.len(), cut);
        while p.len() < n {
            p.push(0);
        }
        let got = contents(&p);
        assert!(got[..cut].iter().all(|&b| b == 0xee), "cut at {cut}: what was kept is intact");
        assert!(got[cut..].iter().all(|&b| b == 0), "cut at {cut}: what was cut off is gone");
    }
}

/// Growing a file adds zeros after what it holds. The new pieces are holes:
/// growing takes time and memory for the list of pieces, not for the bytes
/// (a file grown a byte at a time, a thousand million times with the core's
/// lock held, stalled every tenant: #89, fixed in #90).
#[test]
fn growing_adds_zeros_and_keeps_what_was_there() {
    let mut r = Rng::new(3);
    for from in lengths() {
        for by in lengths() {
            let data = r.bytes(from);
            let mut p = Pages::from_slice(&data);
            p.grow(from + by);
            let mut want = data.clone();
            want.resize(from + by, 0);
            assert_eq!(p.len(), from + by);
            assert_eq!(contents(&p), want, "{from} bytes grown by {by}");
            // And it is an ordinary file afterwards.
            p.push(7);
            want.push(7);
            if from + by > 0 {
                p.set(from + by - 1, 9);
                want[from + by - 1] = 9;
            }
            assert_eq!(contents(&p), want, "{from} bytes grown by {by}, then written");
        }
    }
}

/// Growing to the length a file already has changes nothing.
#[test]
fn growing_to_the_same_length_changes_nothing() {
    let mut r = Rng::new(4);
    for n in lengths() {
        let data = r.bytes(n);
        let mut p = Pages::from_slice(&data);
        p.grow(n);
        assert_eq!(contents(&p), data);
    }
}

/// A file cut in the middle of a piece and then grown: the bytes that were
/// cut off do not come back.
#[test]
fn a_file_cut_short_and_grown_with_holes_reads_zeros_where_it_was_cut() {
    for keep in [0, 1, PIECE - 1, PIECE, PIECE + 1] {
        let mut p = Pages::from_slice(&vec![0xee; 3 * PIECE]);
        p.truncate(keep);
        p.grow(3 * PIECE + 5);
        let got = contents(&p);
        assert!(got[..keep].iter().all(|&b| b == 0xee));
        assert!(got[keep..].iter().all(|&b| b == 0), "cut at {keep}: the bytes that were cut off are back");
    }
}

/// A file longer than a test should fill, grown and used at its far end:
/// length alone costs a slot in the list of pieces for every `LEAF_BYTES`
/// (512 of them here), and no bytes.
#[test]
fn a_very_long_file_of_holes_is_cheap() {
    let n: usize = 1 << 30;
    let mut p = Pages::new();
    p.grow(n);
    assert_eq!(p.len(), n);
    assert_eq!((p.get(0), p.get(n / 2), p.get(n - 1)), (0, 0, 0));
    p.set(n - 1, 5);
    p.set(n / 2, 6);
    assert_eq!((p.get(0), p.get(n / 2), p.get(n / 2 + 1), p.get(n - 1)), (0, 6, 0, 5));
    p.truncate(n / 2 + 1);
    assert_eq!((p.len(), p.get(n / 2)), (n / 2 + 1, 6));
}

#[test]
fn cutting_at_or_past_the_end_changes_nothing() {
    let data = Rng::new(2).bytes(PIECE + 9);
    let mut p = Pages::from_slice(&data);
    p.truncate(data.len());
    p.truncate(data.len() + 1);
    p.truncate(usize::MAX);
    assert_eq!(contents(&p), data);
}

/// Any mix of calls against a plain vector.
#[test]
fn it_agrees_with_a_plain_vector() {
    cases(300, |r: &mut Rng| {
        let start = r.pick(&lengths());
        let mut model = r.bytes(start);
        // Mostly zeros, so that holes come and go.
        for b in model.iter_mut() {
            if r.chance(3, 4) {
                *b = 0;
            }
        }
        let mut p = Pages::from_slice(&model);
        for _ in 0..60 {
            match r.below(4) {
                0 if !model.is_empty() => {
                    let i = r.below(model.len() as u64) as usize;
                    let b = if r.chance(1, 2) { 0 } else { r.u64() as u8 };
                    p.set(i, b);
                    model[i] = b;
                }
                1 => {
                    for _ in 0..r.below(2 * PIECE as u64) {
                        let b = if r.chance(1, 2) { 0 } else { r.u64() as u8 };
                        p.push(b);
                        model.push(b);
                    }
                }
                2 => {
                    let n = r.near(&[0, model.len() as u64, PIECE as u64, 2 * PIECE as u64]).min(1 << 40) as usize;
                    p.truncate(n);
                    model.truncate(n);
                }
                _ => {
                    let n = model.len() + r.near(&[0, 1, PIECE as u64, 2 * PIECE as u64]).min(3 * PIECE as u64) as usize;
                    p.grow(n);
                    model.resize(n, 0);
                }
            }
            assert_eq!(p.len(), model.len());
        }
        assert_eq!(contents(&p), model);
    });
}

// ---------------------------------------------------- a range in one call --

/// Positions in a file of `n` bytes: its ends, and on and next to the piece
/// boundaries inside it.
fn positions(n: usize) -> Vec<usize> {
    let mut at: Vec<usize> = lengths().into_iter().chain([n.saturating_sub(1), n]).filter(|&x| x <= n).collect();
    at.sort();
    at.dedup();
    at
}

/// A file of `n` random bytes whose second piece, if it has one, is zeros
/// (a hole).
fn with_a_hole(r: &mut Rng, n: usize) -> Vec<u8> {
    let mut data = r.bytes(n);
    if let Some(piece) = data.get_mut(PIECE..2 * PIECE) {
        piece.fill(0);
    }
    data
}

/// `read` copies a range a piece at a time: it is the same bytes as asking
/// for each one, wherever the range starts and ends (inside a piece, across
/// several, over a hole, up to the last byte, or empty).
#[test]
fn a_range_read_in_one_call_is_the_bytes_between_its_ends() {
    let mut r = Rng::new(5);
    for n in lengths() {
        let data = with_a_hole(&mut r, n);
        let p = Pages::from_slice(&data);
        for a in positions(n) {
            for b in positions(n).into_iter().filter(|&b| a <= b) {
                assert_eq!(p.read(a, b), data[a..b], "bytes {a}..{b} of {n}");
            }
        }
    }
}

/// `write` copies a range a piece at a time: the bytes of the range are the
/// ones given, every other byte is as it was, and the file is as long as it
/// was.
#[test]
fn a_range_written_in_one_call_changes_those_bytes_and_no_others() {
    let mut r = Rng::new(6);
    for n in lengths() {
        for at in positions(n) {
            for len in lengths().into_iter().filter(|&len| at + len <= n) {
                let mut model = with_a_hole(&mut r, n);
                let mut p = Pages::from_slice(&model);
                let data = r.bytes(len);
                p.write(at, &data);
                model[at..at + len].copy_from_slice(&data);
                assert_eq!(p.len(), n);
                assert_eq!(contents(&p), model, "{len} bytes written at {at} of {n}");
            }
        }
    }
}

/// Zeros written over bytes are zeros afterwards (written over a hole they
/// leave it a hole: `zeros_written_over_a_hole_take_no_block` below).
#[test]
fn zeros_written_over_a_range_read_back_as_zeros() {
    let n = 3 * PIECE;
    let mut p = Pages::from_slice(&vec![0xeeu8; n]);
    p.write(PIECE - 3, &vec![0u8; PIECE + 6]);
    let mut want = vec![0xeeu8; n];
    want[PIECE - 3..2 * PIECE + 3].fill(0);
    assert_eq!(p.read(0, n), want);
    assert_eq!(contents(&p), want);
}

/// Any mix of calls, ranges and single bytes together, against a plain
/// vector: the two ways of reading always agree with it and so with each
/// other.
#[test]
fn ranges_and_single_bytes_agree_with_a_plain_vector() {
    cases(300, |r: &mut Rng| {
        let start = r.pick(&lengths());
        let mut model: Vec<u8> = r.bytes(start).iter().map(|&b| if r.chance(3, 4) { 0 } else { b }).collect();
        let mut p = Pages::from_slice(&model);
        for _ in 0..60 {
            let (at, len) = a_range(r, model.len());
            match r.below(6) {
                0 | 1 => {
                    let data = some_bytes(r, len);
                    p.write(at, &data);
                    model[at..at + len].copy_from_slice(&data);
                }
                2 | 3 => assert_eq!(p.read(at, at + len), model[at..at + len], "bytes {at}..{} of {}", at + len, model.len()),
                4 if !model.is_empty() => {
                    let i = r.below(model.len() as u64) as usize;
                    let b = if r.chance(1, 2) { 0 } else { r.u64() as u8 };
                    p.set(i, b);
                    model[i] = b;
                }
                _ => {
                    let n = r.near(&[0, model.len() as u64, PIECE as u64, 2 * PIECE as u64]).min(6 * PIECE as u64) as usize;
                    p.truncate(n);
                    p.grow(n);
                    model.resize(n, 0);
                }
            }
            assert_eq!(p.len(), model.len());
        }
        assert_eq!(contents(&p), model);
        assert_eq!(p.read(0, model.len()), model);
    });
}

/// A range inside a file of `n` bytes, as (start, length): likely to start
/// or end on a piece boundary or next to one, and often longer than a piece.
fn a_range(r: &mut Rng, n: usize) -> (usize, usize) {
    let edges = [0, PIECE as u64, 2 * PIECE as u64, 3 * PIECE as u64, n as u64];
    let at = (r.near(&edges) % (n as u64 + 1)) as usize;
    let len = (r.near(&[0, 1, PIECE as u64, 2 * PIECE as u64]) % (3 * PIECE as u64 + 1)) as usize;
    (at, len.min(n - at))
}

/// `n` bytes: one time in three all zeros (which leave a hole a hole),
/// otherwise random with zeros among them.
fn some_bytes(r: &mut Rng, n: usize) -> Vec<u8> {
    if r.chance(1, 3) {
        vec![0; n]
    } else {
        r.bytes(n)
    }
}

// ------------------------------------------------ a process's own memory --

/// The scratch disk: a file's pieces live in blocks of the process's own
/// memory instead of the core's heap. The memory is the process's to
/// scribble on, and is mapped only while that process's address space is
/// the active one, so the core must never reach for a block at any other
/// time: the same address then belongs to another process.
mod in_the_processes_own_memory {
    use std::cell::RefCell;
    use std::sync::Once;

    use super::{a_range, contents, lengths, some_bytes};
    use crate::files::Store;
    use crate::pages::{set_backing, Backing, Pages, PIECE};
    use crate::support::{cases, Rng};

    /// The machine as the core's `Backing` sees it: blocks of process
    /// memory, the core's record of which are handed out and to whom, and
    /// which process is running.
    struct Machine {
        blocks: Vec<*mut u8>,
        held_by: Vec<Option<u8>>,
        running: u8,
        /// Every block given back: (block, the owner named).
        given_back: Vec<(usize, u8)>,
        /// A block was given back that was not handed out, or by the wrong owner.
        bad_free: bool,
        null_blocks: bool,
    }

    impl Machine {
        fn held(&self) -> usize {
            self.held_by.iter().flatten().count()
        }
        fn bytes(&self, block: usize) -> Vec<u8> {
            // SAFETY: a live allocation of PIECE bytes that nothing is writing now.
            unsafe { std::slice::from_raw_parts(self.blocks[block], PIECE).to_vec() }
        }
        fn scribble(&mut self, block: usize, with: u8) {
            // SAFETY: as above; the process writes over its own memory.
            unsafe { std::ptr::write_bytes(self.blocks[block], with, PIECE) }
        }
    }

    impl Drop for Machine {
        fn drop(&mut self) {
            for &b in &self.blocks {
                // SAFETY: made by `Box::into_raw` in `machine`, freed once here.
                drop(unsafe { Box::from_raw(b as *mut [u8; PIECE]) });
            }
        }
    }

    thread_local! {
        /// One machine per test; a test without one has no backing at all.
        static MACHINE: RefCell<Option<Machine>> = const { RefCell::new(None) };
    }

    fn with<R>(f: impl FnOnce(&mut Machine) -> R) -> R {
        MACHINE.with(|m| f(m.borrow_mut().as_mut().expect("this test has a machine")))
    }

    fn alloc() -> Option<(*mut u8, u8)> {
        MACHINE.try_with(|m| {
            let mut m = m.borrow_mut();
            let m = m.as_mut()?;
            if m.null_blocks {
                return Some((std::ptr::null_mut(), m.running));
            }
            let i = m.held_by.iter().position(Option::is_none)?;
            m.held_by[i] = Some(m.running);
            // SAFETY: block `i` is PIECE bytes and nobody holds it.
            unsafe { std::ptr::write_bytes(m.blocks[i], 0, PIECE) };
            Some((m.blocks[i], m.running))
        })
        .ok()
        .flatten()
    }

    fn live(owner: u8) -> bool {
        MACHINE.try_with(|m| m.borrow().as_ref().is_some_and(|m| m.running == owner)).unwrap_or(false)
    }

    fn free(at: *mut u8, owner: u8) {
        let _ = MACHINE.try_with(|m| {
            let mut m = m.borrow_mut();
            let Some(m) = m.as_mut() else { return };
            match m.blocks.iter().position(|&b| b == at) {
                Some(i) if m.held_by[i] == Some(owner) => {
                    m.held_by[i] = None;
                    m.given_back.push((i, owner));
                }
                _ => m.bad_free = true,
            }
        });
    }

    static BACKING: Backing = Backing { alloc, live, free };

    /// A machine with `blocks` blocks of process memory, process `running`
    /// running. The backing is set once for the whole test program; it
    /// offers blocks only to the thread of a test that made a machine.
    fn machine(blocks: usize, running: u8) {
        static SET: Once = Once::new();
        SET.call_once(|| set_backing(&BACKING));
        let blocks: Vec<*mut u8> = (0..blocks).map(|_| Box::into_raw(Box::new([0u8; PIECE])) as *mut u8).collect();
        let held_by = vec![None; blocks.len()];
        MACHINE.with(|m| *m.borrow_mut() = Some(Machine { blocks, held_by, running, given_back: Vec::new(), bad_free: false, null_blocks: false }));
    }

    fn run(process: u8) {
        with(|m| m.running = process);
    }

    /// Two and a half pieces: bytes, then a whole piece of zeros, then bytes.
    fn a_file() -> Vec<u8> {
        let mut data = Rng::new(7).bytes(2 * PIECE + PIECE / 2);
        data.iter_mut().for_each(|b| *b |= 1);
        data[PIECE..2 * PIECE].fill(0);
        data
    }

    #[test]
    fn a_files_bytes_are_kept_in_its_processes_blocks() {
        machine(8, 3);
        let data = a_file();
        let p = Pages::from_slice(&data);
        assert_eq!(contents(&p), data);
        assert_eq!(with(|m| m.held()), 2, "the piece of zeros takes no block");
        assert!(with(|m| m.held_by.iter().flatten().all(|&o| o == 3)), "the blocks are the running process's");
        // The blocks hold the file's bytes and nothing else.
        let (first, last) = with(|m| (m.bytes(0), m.bytes(1)));
        assert_eq!(first, data[..PIECE]);
        assert_eq!(last[..PIECE / 2], data[2 * PIECE..]);
        assert!(last[PIECE / 2..].iter().all(|&b| b == 0));
    }

    /// Growing a file takes none of the process's blocks, whoever is running.
    #[test]
    fn growing_a_file_takes_no_block() {
        machine(8, 3);
        let mut p = Pages::from_slice(&[1; 10]);
        assert_eq!(with(|m| m.held()), 1);
        p.grow(100 * PIECE);
        assert_eq!(with(|m| m.held()), 1, "ninety-nine new pieces, all holes");
        assert_eq!(p.len(), 100 * PIECE);
        assert!((10..3 * PIECE).all(|i| p.get(i) == 0));
        assert_eq!(p.get(9), 1);

        run(4);
        p.grow(200 * PIECE);
        assert_eq!(with(|m| (m.held(), m.bad_free)), (1, false), "grown while another process runs: still no block");
        assert_eq!(p.len(), 200 * PIECE);
    }

    /// While another process runs, the address of a block belongs to that
    /// other process. Nothing is read from it and nothing is written to it.
    #[test]
    fn while_another_process_runs_its_blocks_are_neither_read_nor_written() {
        machine(8, 3);
        let data = a_file();
        let mut p = Pages::from_slice(&data);
        let before = with(|m| (m.bytes(0), m.bytes(1)));

        run(4);
        assert!(contents(&p).iter().all(|&b| b == 0), "nothing is read: the file reads as zeros");
        p.set(5, 0xaa);
        p.set(2 * PIECE + 1, 0xbb);
        p.truncate(2 * PIECE + 100);
        assert_eq!(with(|m| (m.bytes(0), m.bytes(1))), before, "nothing was written to the blocks");

        run(3);
        assert_eq!(p.len(), 2 * PIECE + 100);
        assert_eq!(contents(&p)[..2 * PIECE], data[..2 * PIECE], "and the file is as its process left it");
    }

    /// A process is torn down while another runs: every block goes back to
    /// the core's record, and none is touched on the way.
    #[test]
    fn giving_a_file_back_frees_every_block_once_without_touching_it() {
        machine(8, 3);
        let data = a_file();
        let p = Pages::from_slice(&data);
        let before = with(|m| (m.bytes(0), m.bytes(1)));
        run(4);
        drop(p);
        let mut back = with(|m| m.given_back.clone());
        back.sort();
        assert_eq!(back, [(0, 3), (1, 3)], "each block once, in the name of the process it was handed to");
        assert!(!with(|m| m.bad_free));
        assert_eq!(with(|m| m.held()), 0);
        assert_eq!(with(|m| (m.bytes(0), m.bytes(1))), before, "freeing a block only changes the record");
    }

    #[test]
    fn cutting_a_file_gives_back_the_blocks_past_its_end() {
        machine(8, 3);
        let mut p = Pages::from_slice(&vec![9u8; 4 * PIECE]);
        assert_eq!(with(|m| m.held()), 4);
        p.truncate(PIECE + 1);
        assert_eq!(with(|m| m.held()), 2);
        p.truncate(0);
        assert_eq!(with(|m| m.held()), 0);
        assert!(!with(|m| m.bad_free));
    }

    /// The memory is the process's own: it can write anything over a block.
    /// That changes what its files hold, and nothing the core keeps for it.
    #[test]
    fn scribbling_on_a_block_changes_a_files_bytes_and_nothing_else() {
        machine(8, 3);
        let mut s = Store::with_cap(100_000);
        let a = s.create(&vec![1u8; PIECE + 10]).expect("room");
        let b = s.create(&vec![2u8; 10]).expect("room");
        let held = with(|m| m.held());
        for block in 0..8 {
            with(|m| m.scribble(block, 0xff));
        }
        assert_eq!((s.size(a), s.size(b)), (Some(PIECE + 10), Some(10)), "sizes are the core's");
        assert_eq!(s.used(), PIECE as u64 + 20, "and so is what is in use");
        assert_eq!(s.read(a, 0, usize::MAX).map(|d| d.len()), Some(PIECE + 10), "a read is still cut at the file's end");
        assert_eq!(s.read(b, 0, usize::MAX).as_deref(), Some(&[0xffu8; 10][..]));
        assert!(s.remove(a) && s.remove(b));
        assert_eq!((with(|m| m.held()), held), (0, 3), "and every block still goes back exactly once");
        assert!(!with(|m| m.bad_free));
    }

    #[test]
    fn a_file_that_does_not_fit_the_processes_blocks_spills_to_the_heap() {
        machine(1, 3);
        let data: Vec<u8> = Rng::new(8).bytes(3 * PIECE).iter().map(|b| b | 1).collect();
        let mut p = Pages::from_slice(&data);
        assert_eq!(with(|m| m.held()), 1);
        assert_eq!(contents(&p), data);
        p.set(2 * PIECE, 0);
        assert_eq!(p.get(2 * PIECE), 0);
        drop(p);
        assert_eq!(with(|m| (m.held(), m.bad_free)), (0, false));
    }

    /// A backing that has nothing hands out no block; one that hands out a
    /// null pointer is not believed.
    #[test]
    fn no_block_or_a_null_block_means_the_heap() {
        machine(0, 3);
        let data = a_file();
        assert_eq!(contents(&Pages::from_slice(&data)), data);
        with(|m| m.null_blocks = true);
        let p = Pages::from_slice(&data);
        assert_eq!(contents(&p), data);
        drop(p);
        assert!(!with(|m| m.bad_free), "and a block that was never handed out is never given back");
    }

    /// Any mix of calls, with too few blocks for everything: the bytes are
    /// right wherever each piece lives, and at the end every block that was
    /// handed out has come back exactly once.
    #[test]
    fn it_agrees_with_a_plain_vector_and_loses_no_block() {
        cases(200, |r: &mut Rng| {
            machine(r.below(6) as usize, 3);
            let start = r.pick(&lengths());
            let mut model: Vec<u8> = r.bytes(start).iter().map(|&b| if r.chance(1, 2) { 0 } else { b }).collect();
            let mut p = Pages::from_slice(&model);
            for _ in 0..40 {
                match r.below(3) {
                    0 if !model.is_empty() => {
                        let i = r.below(model.len() as u64) as usize;
                        let b = r.u64() as u8;
                        p.set(i, b);
                        model[i] = b;
                    }
                    1 => {
                        for _ in 0..r.below(2 * PIECE as u64) {
                            let b = if r.chance(1, 2) { 0 } else { r.u64() as u8 };
                            p.push(b);
                            model.push(b);
                        }
                    }
                    _ => {
                        let n = r.below(model.len() as u64 + 2) as usize;
                        p.truncate(n);
                        model.truncate(n);
                    }
                }
                assert!(with(|m| m.held()) <= model.len().div_ceil(PIECE), "never more blocks than pieces");
            }
            assert_eq!(contents(&p), model);
            drop(p);
            assert_eq!(with(|m| (m.held(), m.bad_free)), (0, false));
        });
    }

    /// A range written in one call lands in the process's blocks, byte for
    /// byte, and a range read in one call comes from them.
    #[test]
    fn a_range_written_in_one_call_is_kept_in_the_processes_blocks() {
        machine(8, 3);
        let mut p = Pages::new();
        p.grow(3 * PIECE);
        let data: Vec<u8> = Rng::new(9).bytes(PIECE + 200).iter().map(|b| b | 1).collect();
        p.write(PIECE - 100, &data);
        assert_eq!(with(|m| m.held()), 3, "the range touches three pieces");
        let (first, second, third) = with(|m| (m.bytes(0), m.bytes(1), m.bytes(2)));
        assert!(first[..PIECE - 100].iter().all(|&b| b == 0), "the block was zeros before the write");
        assert_eq!(first[PIECE - 100..], data[..100]);
        assert_eq!(second, data[100..100 + PIECE]);
        assert_eq!(third[..100], data[100 + PIECE..]);
        assert!(third[100..].iter().all(|&b| b == 0));
        assert_eq!(p.read(PIECE - 100, 2 * PIECE + 100), data);
        // What the process writes over a block is what the file then holds.
        with(|m| m.scribble(1, 0x5a));
        assert!(p.read(PIECE, 2 * PIECE).iter().all(|&b| b == 0x5a));
    }

    /// Zeros written over a hole leave it a hole: a block is taken for a
    /// piece only when a byte that is not zero is written to it.
    #[test]
    fn zeros_written_over_a_hole_take_no_block() {
        machine(8, 3);
        let n = 4 * PIECE;
        let mut p = Pages::new();
        p.grow(n);
        p.write(PIECE - 10, &vec![0u8; 2 * PIECE]);
        assert_eq!(with(|m| m.held()), 0, "three pieces written with zeros: still holes");
        // The last byte of one piece (zero), the first two of the next (7, 0).
        p.write(2 * PIECE - 1, &[0, 7, 0]);
        assert_eq!(with(|m| m.held()), 1, "only the piece that got a byte that is not zero");
        let mut want = vec![0u8; n];
        want[2 * PIECE] = 7;
        assert_eq!(p.read(0, n), want);
        assert_eq!(contents(&p), want);
    }

    /// As for single bytes: while another process runs, a range of the file
    /// reads as zeros and a range written changes nothing.
    #[test]
    fn while_another_process_runs_a_range_is_neither_read_nor_written() {
        machine(8, 3);
        let data = a_file();
        let mut p = Pages::from_slice(&data);
        let before = with(|m| (m.bytes(0), m.bytes(1)));

        run(4);
        assert!(p.read(0, data.len()).iter().all(|&b| b == 0), "nothing is read: the file reads as zeros");
        assert_eq!(p.read(PIECE - 7, PIECE + 7).len(), 14, "and a read is still as long as was asked");
        p.write(5, &[0xaa; 100]);
        p.write(2 * PIECE + 1, &[0xbb; 50]);
        assert_eq!(with(|m| (m.bytes(0), m.bytes(1))), before, "nothing was written to the blocks");

        run(3);
        assert_eq!(p.read(0, data.len()), data, "and the file is as its process left it");
    }

    /// Any mix of calls with ranges, with too few blocks for everything
    /// (so some pieces are on the heap and some in blocks): the bytes are
    /// right wherever each piece lives, a block is held only for a piece
    /// that was written, and every block comes back exactly once.
    #[test]
    fn ranges_agree_with_a_plain_vector_and_lose_no_block() {
        cases(200, |r: &mut Rng| {
            machine(r.below(6) as usize, 3);
            let start = r.pick(&lengths());
            let mut model: Vec<u8> = r.bytes(start).iter().map(|&b| if r.chance(1, 2) { 0 } else { b }).collect();
            let mut p = Pages::from_slice(&model);
            for _ in 0..40 {
                let (at, len) = a_range(r, model.len());
                match r.below(4) {
                    0 | 1 => {
                        let data = some_bytes(r, len);
                        p.write(at, &data);
                        model[at..at + len].copy_from_slice(&data);
                    }
                    2 => assert_eq!(p.read(at, at + len), model[at..at + len]),
                    _ => {
                        let n = r.below(model.len() as u64 + 2 * PIECE as u64) as usize;
                        p.truncate(n);
                        p.grow(n);
                        model.resize(n, 0);
                    }
                }
                assert!(with(|m| m.held()) <= model.len().div_ceil(PIECE), "never more blocks than pieces");
            }
            assert_eq!(contents(&p), model);
            assert_eq!(p.read(0, model.len()), model);
            drop(p);
            assert_eq!(with(|m| (m.held(), m.bad_free)), (0, false));
        });
    }
}

// --------------------------------------------------- the list of pieces --

/// The list of a file's pieces is kept in leaves, one for each
/// `LEAF_BYTES` of the file and made only where something is written, so
/// that no step of growing or writing a file asks the heap for more than a
/// leaf and a piece, however long the file is. As one block per file the
/// list was 1.5 MiB for a file over 128 MiB: more than a reserve segment of
/// the core's heap, so a process with a large scratch disk stopped the
/// machine by growing files of holes (`guest/hostile.sh`). Nothing a caller
/// sees may depend on where a leaf ends, and that is what these check: the
/// files here are holes with a few bytes written on, next to and a piece
/// away from the first two edges.
mod across_the_edges_of_the_list_of_pieces {
    use crate::pages::{Pages, LEAF_BYTES, PIECE};
    use crate::support::{cases, Rng};

    /// Places on, next to and a piece away from each leaf edge below `len`,
    /// and at the start and the end.
    fn spots(len: usize) -> Vec<usize> {
        let mut at = vec![0, 1, PIECE];
        for edge in (LEAF_BYTES..=len + PIECE).step_by(LEAF_BYTES) {
            for back in [PIECE + 1, PIECE, PIECE - 1, 2, 1] {
                at.push(edge - back);
            }
            for on in [0, 1, 2, PIECE - 1, PIECE, PIECE + 1] {
                at.push(edge + on);
            }
        }
        for back in [PIECE + 1, PIECE, 2, 1] {
            at.push(len.saturating_sub(back));
        }
        at.retain(|&i| i < len);
        at.sort();
        at.dedup();
        at
    }

    /// The byte a test keeps at place `i`: never zero, different next door.
    fn mark(i: usize) -> u8 {
        (i % 251) as u8 + 1
    }

    #[test]
    fn a_byte_is_kept_on_each_side_of_a_leaf_edge_and_nowhere_else() {
        let len = 2 * LEAF_BYTES + 3 * PIECE;
        let mut p = Pages::new();
        p.grow(len);
        for edge in [LEAF_BYTES, 2 * LEAF_BYTES] {
            p.set(edge - 1, 0xa1);
            p.set(edge, 0xb2);
        }
        for i in spots(len) {
            let want = match i {
                i if i == LEAF_BYTES - 1 || i == 2 * LEAF_BYTES - 1 => 0xa1,
                i if i == LEAF_BYTES || i == 2 * LEAF_BYTES => 0xb2,
                _ => 0,
            };
            assert_eq!(p.get(i), want, "byte {i}");
        }
    }

    #[test]
    fn it_holds_the_bytes_it_was_given_across_a_leaf_edge() {
        let mut data = vec![0u8; LEAF_BYTES + 2 * PIECE + 7];
        for i in spots(data.len()) {
            data[i] = mark(i);
        }
        let p = Pages::from_slice(&data);
        assert_eq!(p.len(), data.len());
        for i in spots(data.len()) {
            assert_eq!(p.get(i), data[i], "byte {i}");
        }
    }

    /// Cut on, next to or a piece away from a leaf edge, then grown back:
    /// what was kept is intact and what was cut off does not come back,
    /// whether the cut dropped part of a piece, whole pieces or whole
    /// leaves.
    #[test]
    fn a_file_cut_near_a_leaf_edge_and_grown_again_reads_zeros_where_it_was_cut() {
        let len = 2 * LEAF_BYTES + 3 * PIECE;
        for cut in [0, 1, PIECE, LEAF_BYTES - PIECE - 1, LEAF_BYTES - 1, LEAF_BYTES, LEAF_BYTES + 1, LEAF_BYTES + PIECE, 2 * LEAF_BYTES - 1, 2 * LEAF_BYTES, 2 * LEAF_BYTES + 1] {
            let mut p = Pages::new();
            p.grow(len);
            for i in spots(len) {
                p.set(i, mark(i));
            }
            p.truncate(cut);
            assert_eq!(p.len(), cut);
            p.grow(len);
            for i in spots(len) {
                let want = if i < cut { mark(i) } else { 0 };
                assert_eq!(p.get(i), want, "cut at {cut}: byte {i}");
            }
        }
    }

    /// Bytes pushed one at a time across a leaf edge land where they should.
    #[test]
    fn pushing_across_a_leaf_edge_keeps_every_byte() {
        let mut p = Pages::new();
        p.grow(LEAF_BYTES - 3);
        for k in 0..8u8 {
            p.push(k + 1);
        }
        assert_eq!(p.len(), LEAF_BYTES + 5);
        for k in 0..8usize {
            assert_eq!(p.get(LEAF_BYTES - 3 + k), k as u8 + 1, "pushed byte {k}");
        }
        assert_eq!(p.get(LEAF_BYTES - 4), 0);
    }

    /// A range written and read in one call across a leaf edge: the bytes
    /// land on both sides of the edge, the pieces around them stay holes
    /// that read as zeros, and zeros written across the edge change nothing.
    #[test]
    fn a_range_is_written_and_read_across_a_leaf_edge() {
        let len = 2 * LEAF_BYTES + 3 * PIECE;
        for edge in [LEAF_BYTES, 2 * LEAF_BYTES] {
            for (before, after) in [(1, 1), (5, PIECE + 9), (PIECE + 3, 2), (2 * PIECE, 2 * PIECE)] {
                let mut p = Pages::new();
                p.grow(len);
                let at = edge - before;
                let data: Vec<u8> = (at..edge + after).map(mark).collect();
                p.write(at, &data);
                assert_eq!(p.len(), len);
                assert_eq!(p.read(at, edge + after), data, "{before} bytes before and {after} after the edge at {edge}");
                // A piece on each side, read in one call with what was written.
                let (from, to) = (at.saturating_sub(PIECE), (edge + after + PIECE).min(len));
                let mut want = vec![0u8; to - from];
                want[at - from..at - from + data.len()].copy_from_slice(&data);
                assert_eq!(p.read(from, to), want);
                for i in spots(len) {
                    let want = if (at..edge + after).contains(&i) { mark(i) } else { 0 };
                    assert_eq!(p.get(i), want, "byte {i}");
                }
                // Zeros over the same range, and over holes on both sides.
                p.write(from, &vec![0u8; to - from]);
                assert!(p.read(from, to).iter().all(|&b| b == 0));
            }
        }
    }

    /// Any mix of calls against a plain vector, with every length and
    /// place drawn from around the leaf edges.
    #[test]
    fn it_agrees_with_a_plain_vector() {
        let most = 2 * LEAF_BYTES + 3 * PIECE;
        let edges = [0, PIECE as u64, LEAF_BYTES as u64, 2 * LEAF_BYTES as u64, most as u64];
        cases(40, |r: &mut Rng| {
            let mut p = Pages::new();
            let mut model: Vec<u8> = Vec::new();
            for step in 0..60 {
                match r.below(5) {
                    0 | 1 if !model.is_empty() => {
                        // A few bytes around one place, zeros among them.
                        let i = (r.near(&edges) as usize).min(model.len() - 1);
                        for j in i..(i + 3).min(model.len()) {
                            let b = if r.chance(1, 3) { 0 } else { mark(j ^ step) };
                            p.set(j, b);
                            model[j] = b;
                        }
                    }
                    2 => {
                        for _ in 0..r.below(6) {
                            if model.len() < most {
                                let b = if r.chance(1, 2) { 0 } else { r.u64() as u8 };
                                p.push(b);
                                model.push(b);
                            }
                        }
                    }
                    3 => {
                        let n = (r.near(&edges) as usize).min(model.len());
                        p.truncate(n);
                        model.truncate(n);
                    }
                    _ => {
                        let n = (r.near(&edges) as usize).min(most).max(model.len());
                        p.grow(n);
                        model.resize(n, 0);
                    }
                }
                assert_eq!(p.len(), model.len());
                for i in spots(model.len()) {
                    assert_eq!(p.get(i), model[i], "step {step}: byte {i} of {}", model.len());
                }
            }
        });
    }
}
