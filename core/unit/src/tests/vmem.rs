//! `vmem.rs`: the memory system calls of a process: brk, mmap, munmap,
//! mremap, mprotect and madvise.
//!
//! Proven (ASSURANCE.md): whatever the arguments, no handler overflows,
//! wraps or panics; every effect is inside the window, through `Space`,
//! whose preconditions the handlers always meet; `mmap` and `mremap` hand
//! out only pages of the mmap area that no live mapping holds; `brk` stays
//! in the heap.
//!
//! Added here (no host fuzz target reaches this module): the handlers
//! against a plain model of a process's memory. What each call answers;
//! that memory handed out reads as zeros even when the page was used
//! before; that a move keeps the contents; that a refused call changes
//! nothing; that no page is ever writable and executable. The test's
//! `Space` checks the preconditions of every call the handlers make, so a
//! handler reaching outside the window fails here as it fails the proof.
//!
//! Not pinned down, because no program can rely on it:
//!
//! * where a mapping is put (the tests check that the place is legal, and
//!   that a refusal for want of room means there was none);
//! * which error a call gets when more than one applies;
//! * prot, flag and advice bits Linux does not define (except that no such
//!   bit gets a program a writable and executable page);
//! * what `MADV_DONTNEED` does to a page the program may read but not write;
//! * what `mremap` does with a mapping whose pages differ in permission, and
//!   whether a mapping with no access at all can move;
//! * what `brk` does once the program has taken write access from its own
//!   heap;
//! * what a process of more than one unit gets when it unmaps or moves its
//!   own stack, or unmaps or maps (with `mprotect`) the guard pages around
//!   it. A one-unit process is refused each of these, which is tested; a
//!   larger one is not, and can only hurt itself. (Either may change the
//!   permission of its stack, as on Linux.)

use std::collections::{BTreeMap, BTreeSet};

use crate::mmu::{APP_END, APP_SIZE, APP_START, P_NONE, P_R, P_RW, P_RX};
use crate::support::{cases, Rng};
use crate::vmem::*;

// What a Linux program passes and gets back (include/uapi/asm-generic/
// mman-common.h, mman.h and errno-base.h), written out here so that a wrong
// number in the core's source does not agree with itself.
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const PROT_EXEC: u64 = 4;
const MAP_SHARED: u64 = 0x01;
const MAP_PRIVATE: u64 = 0x02;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
const MREMAP_MAYMOVE: u64 = 1;
const MADV_DONTNEED: u64 = 4;
/// Advice that asks for nothing a program could see: NORMAL, RANDOM,
/// SEQUENTIAL, WILLNEED, HUGEPAGE, NOHUGEPAGE.
const MADV_HINTS: [u64; 6] = [0, 1, 2, 3, 14, 15];
const ENOMEM: i64 = 12;
const EACCES: i64 = 13;
const EINVAL: i64 = 22;

const RW: u64 = PROT_READ | PROT_WRITE;
const ANON: u64 = MAP_PRIVATE | MAP_ANONYMOUS;
const NO_FD: u64 = u64::MAX;

fn up(x: u64) -> Option<u64> {
    x.checked_add(PAGE - 1).map(|y| y / PAGE * PAGE)
}

// --------------------------------------------------- a process's memory --

/// A process's window as the glue shows it to the handlers (`Cur` in
/// `guest/linux.rs`): a permission for every page, and the bytes behind
/// them. Memory is the process's own whether mapped or not, so bytes stay
/// where they are when a page is unmapped.
#[derive(Clone)]
struct Mem {
    end: u64,
    perm: Vec<u8>,
    /// Every byte that is not zero.
    bytes: BTreeMap<u64, u8>,
    /// Make every `clear` fail, as it would if the pages could not be written.
    refuse_clear: bool,
}

impl Mem {
    fn new(units: u64) -> Mem {
        let end = APP_START + units * APP_SIZE;
        Mem { end, perm: vec![P_NONE; ((end - APP_START) / PAGE) as usize], bytes: BTreeMap::new(), refuse_clear: false }
    }

    fn at(&self, addr: u64) -> u8 {
        if addr < APP_START || addr >= self.end {
            return P_NONE;
        }
        self.perm[((addr - APP_START) / PAGE) as usize]
    }

    /// The pages `[addr, addr + len)` touches, if all of it is in this window.
    fn pages(&self, addr: u64, len: u64) -> Option<std::ops::Range<usize>> {
        let end = addr.checked_add(len)?;
        if addr < APP_START || end > self.end {
            return None;
        }
        let first = ((addr - APP_START) / PAGE) as usize;
        let last = if len == 0 { first } else { ((end - 1 - APP_START) / PAGE) as usize + 1 };
        Some(first..last)
    }

    fn all(&self, addr: u64, len: u64, ok: impl Fn(u8) -> bool) -> bool {
        self.pages(addr, len).is_some_and(|r| self.perm[r].iter().all(|&p| ok(p)))
    }

    fn set(&mut self, addr: u64, len: u64, perm: u8) {
        let r = self.pages(addr, len).expect("inside this window");
        self.perm[r].fill(perm);
    }

    fn zero(&mut self, addr: u64, len: u64) {
        let gone: Vec<u64> = self.bytes.range(addr..addr + len).map(|(&a, _)| a).collect();
        for a in gone {
            self.bytes.remove(&a);
        }
    }

    /// The program writes a byte, which it can only where it may write.
    fn poke(&mut self, addr: u64, b: u8) {
        assert_eq!(self.at(addr), P_RW, "the program writes at {addr:#x}");
        if b == 0 {
            self.bytes.remove(&addr);
        } else {
            self.bytes.insert(addr, b);
        }
    }

    fn peek(&self, addr: u64) -> u8 {
        assert_ne!(self.at(addr), P_NONE, "the program reads at {addr:#x}");
        self.bytes.get(&addr).copied().unwrap_or(0)
    }

    fn is_zero(&self, addr: u64, len: u64) -> bool {
        self.bytes.range(addr..addr + len).next().is_none()
    }

    fn visible(&self) -> impl Iterator<Item = (u64, u8)> + '_ {
        self.bytes.iter().filter(|(&a, _)| self.at(a) != P_NONE).map(|(&a, &b)| (a, b))
    }

    /// What the program can see: every page's permission, and the bytes of
    /// the pages it can reach.
    fn seen(&self) -> (Vec<u8>, Vec<(u64, u8)>) {
        (self.perm.clone(), self.visible().collect())
    }

    /// Does the program see the same in both?
    fn same_as(&self, other: &Mem) -> bool {
        self.perm == other.perm && self.visible().eq(other.visible())
    }
}

/// The handlers' side of the contract: each method checks what its
/// `requires` in `vmem.rs` says before doing anything.
impl Space for Mem {
    fn set_pages(&mut self, addr: u64, len: u64, perm: u8) {
        assert!(addr % PAGE == 0 && len % PAGE == 0, "set_pages({addr:#x}, {len:#x}): not whole pages");
        assert!(addr >= APP_START && addr as u128 + len as u128 <= APP_END as u128, "set_pages({addr:#x}, {len:#x}): outside the window");
        assert!(perm <= P_RX, "set_pages: permission {perm}");
        // The core ignores a range that is not all inside this process's window.
        if self.pages(addr, len).is_some() {
            self.set(addr, len, perm);
        }
    }

    fn page_perm(&self, addr: u64) -> u8 {
        assert!((APP_START..APP_END).contains(&addr), "page_perm({addr:#x}): outside the window");
        self.at(addr)
    }

    fn clear(&mut self, addr: u64, len: u64) -> bool {
        assert!(addr >= APP_START && addr as u128 + len as u128 <= APP_END as u128, "clear({addr:#x}, {len:#x}): outside the window");
        if self.refuse_clear || !self.all(addr, len, |p| p == P_RW) {
            return false;
        }
        self.zero(addr, len);
        true
    }

    fn copy(&mut self, dst: u64, src: u64, len: u64) -> bool {
        for a in [dst, src] {
            assert!(a >= APP_START && a as u128 + len as u128 <= APP_END as u128, "copy({dst:#x}, {src:#x}, {len:#x}): outside the window");
        }
        assert!(len <= COPY_CHUNK, "copy of {len:#x} bytes at once");
        if !self.all(src, len, |p| p != P_NONE) || !self.all(dst, len, |p| p == P_RW) {
            return false;
        }
        let moved: Vec<(u64, u8)> = self.bytes.range(src..src + len).map(|(&a, &b)| (a - src + dst, b)).collect();
        self.zero(dst, len);
        self.bytes.extend(moved);
        true
    }
}

/// A process of `units` units as the loader leaves it: a program of two
/// pages of code and one of data, the stack, and nothing else.
fn loaded(units: u64) -> Mem {
    let mut s = Mem::new(units);
    s.set(APP_START, 2 * PAGE, P_RX);
    s.set(APP_START + 2 * PAGE, PAGE, P_RW);
    s.set(STACK_BOTTOM, STACK_TOP - STACK_BOTTOM, P_RW);
    s
}

const IMAGE_END: u64 = APP_START + 3 * PAGE;

/// A process of one unit, loaded, with its memory state.
fn process() -> (Mm, Mem) {
    (Mm::new(IMAGE_END, APP_START + APP_SIZE), loaded(1))
}

fn mmap(m: &mut Mm, s: &mut Mem, len: u64, prot: u64) -> u64 {
    let r = m.mmap(s, len, prot, ANON, NO_FD);
    assert!(r > 0, "mmap of {len:#x} bytes failed with {r}");
    r as u64
}

/// Map every page of the mmap area that is still free.
fn take_the_rest(m: &mut Mm, s: &mut Mem) {
    let mut taken = 0;
    for pages in [1024, 32, 1] {
        while m.mmap(s, pages * PAGE, RW, ANON, NO_FD) > 0 {
            taken += pages;
            assert!(taken * PAGE <= APP_END - MMAP_START, "the mmap area never runs out");
        }
    }
}

/// Is there a run of `n` pages in `[MMAP_START, limit)` none of which is `held`?
fn room(limit: u64, n: u64, held: impl Fn(u64) -> bool) -> bool {
    let mut run = 0;
    for page in (MMAP_START..limit).step_by(PAGE as usize) {
        run = if held(page) { 0 } else { run + 1 };
        if run >= n {
            return true;
        }
    }
    n == 0
}

// ---------------------------------------------------------------- copy --

/// A clone's memory state (`Mm::copy`) is its template's where it froze:
/// the same break, and the same pages handed out, so its next `mmap` and
/// `brk` give exactly what the template's next would have, and never a
/// page the template's program already uses.
#[test]
fn a_clones_memory_state_is_its_templates_where_it_froze() {
    let (mut m, mut s) = process();
    let a = mmap(&mut m, &mut s, 5 * PAGE, RW);
    let b = mmap(&mut m, &mut s, PAGE, RW);
    assert_eq!(m.munmap(&mut s, a + PAGE, PAGE), 0);
    let top = m.brk(&mut s, 0) as u64 + 3 * PAGE;
    assert_eq!(m.brk(&mut s, top), top as i64);
    let (mut c, mut cs) = (m.copy(), s.clone());
    assert_eq!(c.brk(&mut cs, 0), top as i64, "the break moved");
    // Both hand out the same pages next: the hole the template left, then
    // past its last mapping, and neither the template's live pages.
    for len in [PAGE, 2 * PAGE] {
        let (x, y) = (mmap(&mut m, &mut s, len, RW), mmap(&mut c, &mut cs, len, RW));
        assert_eq!(x, y, "a clone's mmap of {len:#x} bytes differs from its template's");
        let live = [(a, a + PAGE), (a + 2 * PAGE, a + 5 * PAGE), (b, b + PAGE)];
        assert!(live.iter().all(|&(lo, hi)| y + len <= lo || y >= hi), "the clone was handed a page the template's program uses");
    }
}

/// A larger window's clone can have every page its template could still
/// have had, up to the last page of the window.
#[test]
fn a_larger_clone_can_have_every_page_its_template_could() {
    let end = APP_START + 2 * APP_SIZE;
    let mut m = Mm::new(IMAGE_END, end);
    let mut s = loaded(2);
    mmap(&mut m, &mut s, 3 * PAGE, RW);
    let (mut c, mut cs) = (m.copy(), s.clone());
    let mut count = |m: &mut Mm, s: &mut Mem| {
        let mut n = 0u64;
        // Bounded: a window has no more pages than this.
        while n <= 2 * APP_SIZE / PAGE && m.mmap(s, PAGE, RW, ANON, NO_FD) > 0 {
            n += 1;
        }
        n
    };
    assert_eq!(count(&mut c, &mut cs), count(&mut m, &mut s), "a clone has fewer pages to map than its template");
    assert_eq!(cs.at(end - PAGE), P_RW, "the window's last page was never handed out");
}

// ------------------------------------------------------------------- brk --

/// The heap starts at the first page after the program, never below
/// `BRK_BASE_MIN`, and a program that reaches past the heap has none.
#[test]
fn the_heap_starts_after_the_program_and_never_leaves_the_heap_area() {
    let ends = [0, APP_START, IMAGE_END, BRK_BASE_MIN - 1, BRK_BASE_MIN, BRK_BASE_MIN + 1, BRK_LIMIT - PAGE, BRK_LIMIT - 1, BRK_LIMIT, BRK_LIMIT + 1, APP_END, u64::MAX];
    for image_end in ends {
        let mut m = Mm::new(image_end, APP_START + APP_SIZE);
        let mut s = loaded(1);
        let start = up(image_end).unwrap_or(u64::MAX).clamp(BRK_BASE_MIN, BRK_LIMIT);
        assert_eq!(m.brk(&mut s, 0), start as i64, "a program ending at {image_end:#x}: where its heap starts");
        // The whole heap area can be had, and not one byte more.
        assert_eq!(m.brk(&mut s, BRK_LIMIT), BRK_LIMIT as i64);
        assert!(s.all(start, BRK_LIMIT - start, |p| p == P_RW));
        for outside in [BRK_LIMIT + 1, start.wrapping_sub(1), MMAP_START + PAGE, APP_END, u64::MAX] {
            if outside < start || outside > BRK_LIMIT {
                let before = s.seen();
                assert_eq!(m.brk(&mut s, outside), BRK_LIMIT as i64, "brk({outside:#x}) is refused: the break stays where it is");
                assert!(s.seen() == before, "brk({outside:#x}) changed the process's memory");
            }
        }
    }
}

#[test]
fn growing_the_heap_maps_zeroed_pages_and_shrinking_unmaps_them() {
    let (mut m, mut s) = process();
    let start = m.brk(&mut s, 0) as u64;
    assert_eq!(s.at(start), P_NONE, "an empty heap has no page");

    assert_eq!(m.brk(&mut s, start + 3 * PAGE + 1), (start + 3 * PAGE + 1) as i64);
    assert!(s.all(start, 4 * PAGE, |p| p == P_RW), "four pages hold 3 pages and a byte");
    assert_eq!(s.at(start + 4 * PAGE), P_NONE, "and no more");
    s.poke(start + 10, 0xaa);
    s.poke(start + 3 * PAGE, 0xbb);

    assert_eq!(m.brk(&mut s, start + PAGE), (start + PAGE) as i64);
    assert_eq!((s.at(start), s.at(start + PAGE), s.at(start + 3 * PAGE)), (P_RW, P_NONE, P_NONE), "the pages past the break are gone");
    assert_eq!(s.peek(start + 10), 0xaa, "what is below the break stays");

    assert_eq!(m.brk(&mut s, start + 4 * PAGE), (start + 4 * PAGE) as i64);
    assert_eq!(s.peek(start + 3 * PAGE), 0, "a page that comes back reads as zeros");
    assert!(s.is_zero(start + PAGE, 3 * PAGE));
}

/// The break also moves inside a page, which stays mapped: what the heap
/// gave up there must not come back when it grows again.
#[test]
fn heap_bytes_given_up_inside_a_page_read_zero_when_the_heap_grows_again() {
    let (mut m, mut s) = process();
    let start = m.brk(&mut s, 0) as u64;
    m.brk(&mut s, start + 1000);
    s.poke(start + 100, 1);
    s.poke(start + 600, 2);
    assert_eq!(m.brk(&mut s, start + 500), (start + 500) as i64);
    assert_eq!(m.brk(&mut s, start + 2 * PAGE), (start + 2 * PAGE) as i64);
    assert_eq!((s.peek(start + 100), s.peek(start + 600)), (1, 0));
}

#[test]
fn a_heap_that_cannot_be_zeroed_does_not_grow() {
    let (mut m, mut s) = process();
    let start = m.brk(&mut s, 0) as u64;
    s.refuse_clear = true;
    assert_eq!(m.brk(&mut s, start + 2 * PAGE), start as i64, "the break stays");
    assert!(s.all(start, 2 * PAGE, |p| p == P_NONE), "and the pages are not left mapped unwiped");

    // Nor inside a page it already has, where bytes it gave up may lie.
    s.refuse_clear = false;
    assert_eq!(m.brk(&mut s, start + 100), (start + 100) as i64);
    s.refuse_clear = true;
    assert_eq!(m.brk(&mut s, start + 200), (start + 100) as i64, "the break stays");
    assert_eq!(m.brk(&mut s, start + 50), (start + 50) as i64, "shrinking wipes nothing, so it still works");
}

/// Growing the heap inside its last page needs that page writable (the bytes
/// above the break must read as zero). A process that made it read-only
/// gets the old break back, and nothing else changes: no page above it is
/// mapped. (They were: the new pages were mapped before the last page was
/// found read-only. Found by fuzz/vmem.rs.)
#[test]
fn a_heap_whose_last_page_is_read_only_does_not_grow_and_maps_nothing() {
    let (mut m, mut s) = process();
    let start = m.brk(&mut s, 0) as u64;
    assert_eq!(m.brk(&mut s, start + 100), (start + 100) as i64);
    for prot in [PROT_READ, PROT_READ | PROT_EXEC] {
        assert_eq!(m.mprotect(&mut s, start, PAGE, prot), 0);
        let before = s.seen();
        for to in [start + 200, start + PAGE, start + 3 * PAGE + 5, BRK_LIMIT] {
            assert_eq!(m.brk(&mut s, to), (start + 100) as i64, "brk({to:#x}) with the last page {prot:#x}: the break stays");
            assert!(s.seen() == before, "brk({to:#x}) with the last page {prot:#x} changed something");
        }
    }
    // Shrinking needs nothing of the page; and once it is writable again the heap grows.
    assert_eq!(m.brk(&mut s, start + 50), (start + 50) as i64);
    assert_eq!(m.mprotect(&mut s, start, PAGE, RW), 0);
    assert_eq!(m.brk(&mut s, start + 3 * PAGE), (start + 3 * PAGE) as i64);
    assert!(s.all(start, 3 * PAGE, |p| p == P_RW));
}

// ------------------------------------------------------------------ mmap --

#[test]
fn mmap_hands_out_zeroed_pages_of_the_mmap_area_with_the_permission_asked() {
    for (prot, perm) in [(0, P_NONE), (PROT_READ, P_R), (RW, P_RW), (PROT_WRITE, P_RW), (PROT_READ | PROT_EXEC, P_RX), (PROT_EXEC, P_RX)] {
        let (mut m, mut s) = process();
        // Something every page there held before (memory is not wiped on the way out).
        for page in (MMAP_START..MMAP_LIMIT).step_by(PAGE as usize) {
            s.bytes.insert(page + 5, 0x77);
        }
        let before = s.perm.clone();
        let a = mmap(&mut m, &mut s, 2 * PAGE + 1, prot);
        assert!(a % PAGE == 0 && a >= MMAP_START && a + 3 * PAGE <= MMAP_LIMIT, "{a:#x} is three pages of the mmap area");
        assert!(s.all(a, 3 * PAGE, |p| p == perm), "prot {prot}: every page has permission {perm}");
        assert!(s.is_zero(a, 3 * PAGE), "prot {prot}: handed out without being wiped");
        s.set(a, 3 * PAGE, P_NONE);
        assert!(s.perm == before, "prot {prot}: a page outside the new mapping changed");
    }
}

/// There is no page a program can both write and run, by mmap or by
/// mprotect, whatever other bits it sets.
#[test]
fn no_page_is_ever_writable_and_executable() {
    let (mut m, mut s) = process();
    let a = mmap(&mut m, &mut s, PAGE, RW);
    let before = s.seen();
    for wx in [PROT_WRITE | PROT_EXEC, RW | PROT_EXEC] {
        assert_eq!(m.mmap(&mut s, PAGE, wx, ANON, NO_FD), -EACCES, "mmap with prot {wx:#x}");
        assert_eq!(m.mprotect(&mut s, a, PAGE, wx), -EACCES, "mprotect with prot {wx:#x}");
        assert_eq!(m.mprotect(&mut s, APP_START, PAGE, wx), -EACCES, "the program's own code made writable too");
        // Bits Linux does not define do not help.
        for more in [0x8, 0x100, 0xffff_ffff_ffff_fff8] {
            assert!(m.mmap(&mut s, PAGE, wx | more, ANON, NO_FD) < 0, "mmap with prot {:#x}", wx | more);
            assert!(m.mprotect(&mut s, a, PAGE, wx | more) < 0, "mprotect with prot {:#x}", wx | more);
        }
    }
    assert!(s.seen() == before, "a refused request changed something");
    // One after the other is allowed: never both at once.
    assert_eq!(m.mprotect(&mut s, a, PAGE, PROT_READ | PROT_EXEC), 0);
    assert_eq!(s.at(a), P_RX);
    for prot in 0..8 {
        assert_eq!(prot_perm(prot).is_none(), prot & PROT_WRITE != 0 && prot & PROT_EXEC != 0);
    }
}

#[test]
fn mmap_gives_anonymous_private_memory_and_nothing_else() {
    let (mut m, mut s) = process();
    let before = s.seen();
    let refused = [
        (PAGE, RW, MAP_ANONYMOUS, NO_FD, -EINVAL, "not private"),
        (PAGE, RW, MAP_ANONYMOUS | MAP_SHARED, NO_FD, -EINVAL, "shared"),
        (PAGE, RW, MAP_PRIVATE, NO_FD, -EINVAL, "not anonymous"),
        (PAGE, RW, MAP_PRIVATE, 3, -EINVAL, "a file"),
        (PAGE, RW, ANON, 3, -EINVAL, "anonymous, with a file descriptor"),
        (PAGE, RW, 0, NO_FD, -EINVAL, "no flags"),
        (0, RW, ANON, NO_FD, -EINVAL, "no bytes"),
        (PAGE, RW, ANON | MAP_FIXED, NO_FD, -ENOMEM, "at an address of the program's choosing"),
        (MMAP_LIMIT - MMAP_START + 1, RW, ANON, NO_FD, -ENOMEM, "a byte more than the mmap area"),
        (u64::MAX, RW, ANON, NO_FD, -ENOMEM, "a length that wraps when rounded"),
        (u64::MAX - PAGE, RW, ANON, NO_FD, -ENOMEM, "nearly every address there is"),
    ];
    for (len, prot, flags, fd, want, what) in refused {
        assert_eq!(m.mmap(&mut s, len, prot, flags, fd), want, "{what}");
    }
    assert!(s.seen() == before, "a refused mmap changed something");
}

/// The mmap area can be had whole, in one piece or in many, and then there
/// is no more; no two mappings share a page.
#[test]
fn live_mappings_never_share_a_page_and_the_area_runs_out() {
    let (mut m, mut s) = process();
    let whole = MMAP_LIMIT - MMAP_START;
    assert_eq!(mmap(&mut m, &mut s, whole, RW), MMAP_START, "all of it at once");
    assert_eq!(m.mmap(&mut s, 1, RW, ANON, NO_FD), -ENOMEM);
    assert_eq!(m.munmap(&mut s, MMAP_START, whole), 0);

    let mut r = Rng::new(11);
    let mut held = BTreeSet::new();
    loop {
        let pages = 1 + r.below(300);
        let a = m.mmap(&mut s, pages * PAGE, RW, ANON, NO_FD);
        if a == -ENOMEM {
            assert!(!room(MMAP_LIMIT, pages, |page| held.contains(&page)), "refused {pages} pages although that many lie free in a row");
            if pages == 1 {
                break;
            }
            continue;
        }
        for p in 0..pages {
            let page = a as u64 + p * PAGE;
            assert!((MMAP_START..MMAP_LIMIT).contains(&page), "{page:#x} is not in the mmap area");
            assert!(held.insert(page), "page {page:#x} handed out twice");
        }
    }
    assert_eq!(held.len() as u64 * PAGE, whole, "every page of the area was handed out before it ran out");
}

#[test]
fn an_unmapped_page_is_gone_and_reads_zero_when_it_is_handed_out_again() {
    let (mut m, mut s) = process();
    let a = mmap(&mut m, &mut s, 4 * PAGE, RW);
    for off in [0, PAGE - 1, PAGE, 4 * PAGE - 1] {
        s.poke(a + off, 0x5a);
    }
    assert_eq!(m.munmap(&mut s, a + PAGE, 2 * PAGE), 0, "the middle two pages");
    assert_eq!([0, 1, 2, 3].map(|p| s.at(a + p * PAGE)), [P_RW, P_NONE, P_NONE, P_RW]);
    assert_eq!((s.peek(a), s.peek(a + 4 * PAGE - 1)), (0x5a, 0x5a), "the pages that stay keep their bytes");

    // Take every free page of the area, the two given back among them.
    for taken in 0.. {
        if m.mmap(&mut s, PAGE, PROT_READ, ANON, NO_FD) < 0 {
            break;
        }
        assert!(taken * PAGE < MMAP_LIMIT - MMAP_START, "the mmap area never runs out");
    }
    assert_eq!((s.at(a + PAGE), s.at(a + 2 * PAGE)), (P_R, P_R), "the two pages were handed out again");
    assert_eq!((s.peek(a + PAGE), s.peek(a + PAGE - 1)), (0, 0x5a), "wiped, and the page before them untouched");
}

/// Memory is wiped through the program's own access to it. If that fails,
/// the pages are not handed out, and are not left mapped either.
#[test]
fn memory_that_cannot_be_wiped_is_not_handed_out() {
    let (mut m, mut s) = process();
    let a = mmap(&mut m, &mut s, PAGE, RW);
    s.refuse_clear = true;
    let before = s.seen();
    assert_eq!(m.mmap(&mut s, 2 * PAGE, RW, ANON, NO_FD), -ENOMEM);
    assert_eq!(m.mremap(&mut s, a, PAGE, 3 * PAGE, MREMAP_MAYMOVE), -ENOMEM, "nor is a mapping grown with it");
    assert!(s.seen() == before, "pages were left mapped unwiped");
    // The refusals took nothing: the whole area but that one page can still be had.
    s.refuse_clear = false;
    take_the_rest(&mut m, &mut s);
    assert!(s.all(MMAP_START, MMAP_LIMIT - MMAP_START, |p| p == P_RW));
}

// ---------------------------------------------------------------- munmap --

/// The addresses come from the program's registers. Fuzzing once found one
/// just above the mmap area that wrapped a bounds check and stopped the
/// core (#39).
#[test]
fn munmap_takes_whole_pages_of_the_mmap_area_and_nothing_else() {
    let (mut m, mut s) = process();
    let a = mmap(&mut m, &mut s, 2 * PAGE, RW);
    let before = s.seen();
    let refused = [
        (a + 1, PAGE, "an address inside a page"),
        (a, 0, "no bytes"),
        (MMAP_START - PAGE, PAGE, "the page below the area"),
        (MMAP_START - PAGE, 2 * PAGE, "a range that starts below the area"),
        (MMAP_LIMIT, PAGE, "the page above the area"),
        (MMAP_LIMIT + PAGE, u64::MAX - MMAP_LIMIT, "above the area, with a length that wraps the check"),
        (MMAP_LIMIT - PAGE, 2 * PAGE, "a range that ends above the area"),
        (STACK_BOTTOM, PAGE, "the stack"),
        (VDSO, PAGE, "the vDSO's page"),
        (APP_START, PAGE, "the program"),
        (BRK_BASE_MIN, PAGE, "the heap"),
        (a, u64::MAX, "a length that wraps when rounded"),
        (a, u64::MAX - PAGE, "a length to the end of memory"),
        (0, PAGE, "address 0"),
        (u64::MAX - PAGE + 1, PAGE, "the last page there is"),
        (0x4000_0000, PAGE, "the core's memory"),
    ];
    for (addr, len, what) in refused {
        assert_eq!(m.munmap(&mut s, addr, len), -EINVAL, "munmap of {what}");
        assert!(s.seen() == before, "munmap of {what} changed something");
    }
    assert_eq!(m.munmap(&mut s, a, 1), 0, "a length is rounded up to whole pages");
    assert_eq!((s.at(a), s.at(a + PAGE)), (P_NONE, P_RW));
    assert_eq!(m.munmap(&mut s, a, 2 * PAGE), 0, "pages already unmapped may be unmapped again");
}

/// The check behind munmap and mremap, and the rounding every call starts
/// with, against the same questions asked in numbers too wide to wrap.
#[test]
fn the_area_check_and_the_rounding_never_wrap() {
    let limits = [MMAP_LIMIT, HIGH_START + PAGE, APP_START + 2 * APP_SIZE, APP_END];
    let edges = [0, PAGE, MMAP_START, MMAP_LIMIT, HIGH_START, APP_END, 1 << 63, u64::MAX];
    let mut inside = 0;
    cases(1, |r: &mut Rng| {
        for _ in 0..200_000 {
            let limit = r.pick(&limits);
            let addr = if r.chance(1, 2) { MMAP_START + r.below((limit - MMAP_START) / PAGE + 2) * PAGE } else { r.near(&edges) };
            let len = match r.below(4) {
                0 => r.below(64) * PAGE,
                1 => limit.wrapping_sub(addr).wrapping_add(r.below(3) * PAGE).wrapping_sub(PAGE),
                2 => r.near(&edges),
                _ => r.near(&edges) / PAGE * PAGE,
            };
            let want = addr % PAGE == 0 && len % PAGE == 0 && addr >= MMAP_START && addr as u128 + len as u128 <= limit as u128;
            assert_eq!(in_mmap_area(addr, len, limit), want, "in_mmap_area({addr:#x}, {len:#x}, {limit:#x})");
            inside += want as u32;

            let x = if r.chance(1, 2) { len } else { u64::MAX - r.below(2 * PAGE) };
            let rounded = (x as u128 + (PAGE as u128 - 1)) / PAGE as u128 * PAGE as u128;
            assert_eq!(page_up(x), u64::try_from(rounded).ok(), "page_up({x:#x})");
        }
    });
    assert!(inside > 20_000, "only {inside} of the ranges tried were inside the area");
}

// -------------------------------------------------------------- mprotect --

#[test]
fn mprotect_changes_only_pages_the_process_has() {
    let (mut m, mut s) = process();
    let a = mmap(&mut m, &mut s, 3 * PAGE, RW);
    let hole = a + 3 * PAGE;
    assert_eq!(s.at(hole), P_NONE);

    assert_eq!(m.mprotect(&mut s, a + PAGE, PAGE, PROT_READ), 0);
    assert_eq!([0, 1, 2].map(|p| s.at(a + p * PAGE)), [P_RW, P_R, P_RW], "that page and no other");
    assert_eq!(m.mprotect(&mut s, a, 3 * PAGE, 0), 0);
    assert!(s.all(a, 3 * PAGE, |p| p == P_NONE));
    assert_eq!(m.mprotect(&mut s, a, 3 * PAGE, RW), 0, "a mapping with no access is still the process's, and can be given access again");
    assert_eq!(m.mprotect(&mut s, APP_START + 2 * PAGE, PAGE, PROT_READ), 0, "its program's data");
    assert_eq!(m.mprotect(&mut s, STACK_BOTTOM, PAGE, PROT_READ), 0, "its stack");

    let before = s.seen();
    let refused = [
        (hole, PAGE, RW, -ENOMEM, "a page it does not have"),
        (a, 4 * PAGE, PROT_READ, -ENOMEM, "a range that runs off its mapping: none of it changes"),
        (BRK_BASE_MIN, PAGE, RW, -ENOMEM, "heap it has not asked for"),
        (MMAP_LIMIT, PAGE, RW, -ENOMEM, "the gap below the stack"),
        (STACK_TOP, PAGE, RW, -ENOMEM, "the guard page above the stack"),
        (APP_START + APP_SIZE, PAGE, RW, -ENOMEM, "past the end of its window"),
        (a + 1, PAGE, RW, -EINVAL, "an address inside a page"),
        (APP_START - PAGE, PAGE, RW, -EINVAL, "the core's memory"),
        (0, PAGE, RW, -EINVAL, "address 0"),
        (APP_END, PAGE, RW, -EINVAL, "past every window"),
        (a, u64::MAX, RW, -EINVAL, "a length that wraps when rounded"),
        (a, u64::MAX - a, RW, -EINVAL, "a length to the end of memory"),
        (u64::MAX - PAGE + 1, PAGE, RW, -EINVAL, "the last page there is"),
    ];
    for (addr, len, prot, want, what) in refused {
        assert_eq!(m.mprotect(&mut s, addr, len, prot), want, "mprotect of {what}");
        assert!(s.seen() == before, "mprotect of {what} changed something");
    }
    assert_eq!(m.mprotect(&mut s, a, 0, PROT_READ), 0, "no bytes: nothing to do");
    assert!(s.seen() == before);
}

// --------------------------------------------------------------- madvise --

#[test]
fn madvise_dontneed_zeroes_writable_pages_and_other_advice_does_nothing() {
    let (mut m, mut s) = process();
    let a = mmap(&mut m, &mut s, 3 * PAGE, RW);
    for p in 0..3 {
        s.poke(a + p * PAGE + 7, 0x11);
    }
    assert_eq!(m.mprotect(&mut s, a + 2 * PAGE, PAGE, PROT_READ), 0);
    let before = s.seen();
    for advice in MADV_HINTS {
        assert_eq!(m.madvise(&mut s, a, 3 * PAGE, advice), 0);
        assert!(s.seen() == before, "advice {advice} changed something");
    }
    for advice in [5, 0x7fff_ffff, u64::MAX] {
        m.madvise(&mut s, a, 3 * PAGE, advice);
        assert!(s.seen() == before, "advice {advice}, which means nothing, changed something");
    }
    assert_eq!(m.madvise(&mut s, a + PAGE, PAGE, MADV_DONTNEED), 0);
    assert_eq!([0, 1].map(|p| s.peek(a + p * PAGE + 7)), [0x11, 0], "the page asked for is zeros, the one before it is not");
    assert_eq!(m.madvise(&mut s, a, 3 * PAGE, MADV_DONTNEED), 0);
    assert_eq!(s.peek(a + 7), 0);
    assert_eq!([0, 1, 2].map(|p| s.at(a + p * PAGE)), [P_RW, P_RW, P_R], "and no permission changed");

    let before = s.seen();
    for (addr, len) in [(a + 1, PAGE), (APP_START - PAGE, PAGE), (a, u64::MAX), (u64::MAX - PAGE + 1, PAGE), (APP_END, PAGE)] {
        assert_eq!(m.madvise(&mut s, addr, len, MADV_DONTNEED), -EINVAL, "madvise({addr:#x}, {len:#x})");
    }
    assert!(s.seen() == before);
    // The stack is the program's to wipe, as on Linux.
    s.poke(STACK_TOP - 8, 1);
    assert_eq!(m.madvise(&mut s, STACK_BOTTOM, STACK_TOP - STACK_BOTTOM, MADV_DONTNEED), 0);
    assert_eq!(s.peek(STACK_TOP - 8), 0);
}

/// Found by `guest/fuzz.sh` (a run on a Raspberry Pi 5 under KVM): the
/// fuzzer asked `madvise(MADV_DONTNEED)` from a page of its own mapping for
/// 256 MiB, past the end of its memory. The range was inside the window
/// check (`APP_END`), the pages it did not have were skipped, and every
/// writable page it did have was zeroed: the rest of its mmap area and its
/// whole stack, so it crashed on a zero return address and the core
/// restarted it again and again. Now all or nothing, as `mprotect`: ENOMEM,
/// and not a byte changes.
#[test]
fn madvise_of_a_range_running_past_the_process_memory_zeroes_nothing() {
    let (mut m, mut s) = process();
    let victim = mmap(&mut m, &mut s, 17 * PAGE, RW);
    assert_eq!(m.mprotect(&mut s, victim + 16 * PAGE, PAGE, 0), 0, "a guard page, still the process's");
    let later = mmap(&mut m, &mut s, 2 * PAGE, RW);
    for a in [victim + 5 * PAGE, victim + 15 * PAGE, later, STACK_TOP - 8, STACK_BOTTOM] {
        s.poke(a, 0x5a);
    }
    let before = s.seen();
    // The fuzzer's call: a page into its arena, 256 MiB on (past the window, inside APP_END).
    let (addr, len) = (victim + 5 * PAGE, 0x1000_4000);
    assert!(addr + len < APP_END && addr + len > APP_START + APP_SIZE);
    assert_eq!(m.madvise(&mut s, addr, len, MADV_DONTNEED), -ENOMEM);
    // A range with a hole in it: the pages after `later` are no one's.
    assert_eq!(m.madvise(&mut s, later, 4 * PAGE, MADV_DONTNEED), -ENOMEM);
    // From the arena through the gap below the stack to the stack itself.
    assert_eq!(m.madvise(&mut s, victim, STACK_TOP - victim, MADV_DONTNEED), -ENOMEM);
    // The heap's pages past the break are not the process's either.
    assert_eq!(m.madvise(&mut s, BRK_LIMIT - PAGE, PAGE, MADV_DONTNEED), -ENOMEM);
    for advice in MADV_HINTS {
        assert_eq!(m.madvise(&mut s, addr, len, advice), -ENOMEM, "advice {advice}: the same answer for any advice");
    }
    assert!(s.seen() == before, "a refused madvise changed something");
    assert_eq!(s.peek(STACK_TOP - 8), 0x5a, "the stack survives");

    // What is the process's is still its to zero: the whole arena with its
    // PROT_NONE guard, and the stack.
    assert_eq!(m.madvise(&mut s, victim, 17 * PAGE, MADV_DONTNEED), 0);
    assert_eq!([s.peek(victim + 5 * PAGE), s.peek(victim + 15 * PAGE), s.peek(later)], [0, 0, 0x5a]);
    assert_eq!(m.madvise(&mut s, STACK_BOTTOM, STACK_TOP - STACK_BOTTOM, MADV_DONTNEED), 0);
    assert_eq!(s.peek(STACK_TOP - 8), 0);
}

// ---------------------------------------------------------------- mremap --

#[test]
fn a_mapping_shrinks_and_grows_in_place_when_there_is_room() {
    let (mut m, mut s) = process();
    let a = mmap(&mut m, &mut s, 4 * PAGE, RW);
    s.poke(a + 5, 0x42);
    s.poke(a + 3 * PAGE, 0x43);

    assert_eq!(m.mremap(&mut s, a, 4 * PAGE, 2 * PAGE, 0), a as i64, "shrunk where it is");
    assert_eq!([0, 1, 2, 3].map(|p| s.at(a + p * PAGE)), [P_RW, P_RW, P_NONE, P_NONE]);
    assert_eq!(m.mremap(&mut s, a, 2 * PAGE, 2 * PAGE, 0), a as i64, "the same size: nothing to do");
    assert_eq!(m.mremap(&mut s, a, 2 * PAGE - 1, PAGE + 1, 0), a as i64, "lengths are rounded up to whole pages");

    assert_eq!(m.mremap(&mut s, a, 2 * PAGE, 4 * PAGE, 0), a as i64, "grown where it is: the pages after it are free");
    assert!(s.all(a, 4 * PAGE, |p| p == P_RW));
    assert_eq!((s.peek(a + 5), s.peek(a + 3 * PAGE)), (0x42, 0), "what it held stays; the new part reads as zeros");
}

/// When the pages after a mapping are taken, it can only grow by moving,
/// and only if the program allows that. A move keeps every byte.
#[test]
fn a_mapping_that_cannot_grow_in_place_moves_with_its_contents() {
    for (prot, perm) in [(RW, P_RW), (PROT_READ, P_R), (PROT_READ | PROT_EXEC, P_RX)] {
        let (mut m, mut s) = process();
        let old_len = 2 * COPY_CHUNK + 3 * PAGE;
        let new_len = old_len + 5 * PAGE;
        let a = mmap(&mut m, &mut s, old_len, RW);
        // Bytes on every edge of the pieces the copy is made in.
        let marks = [0, 1, PAGE - 1, PAGE, COPY_CHUNK - 1, COPY_CHUNK, COPY_CHUNK + 1, 2 * COPY_CHUNK - 1, 2 * COPY_CHUNK, old_len - 1];
        for (i, off) in marks.iter().enumerate() {
            s.poke(a + off, i as u8 + 1);
        }
        assert_eq!(m.mprotect(&mut s, a, old_len, prot), 0);

        // With every other page of the area taken there is nowhere to go.
        take_the_rest(&mut m, &mut s);
        let before = s.seen();
        assert_eq!(m.mremap(&mut s, a, old_len, new_len, MREMAP_MAYMOVE), -ENOMEM, "no room anywhere");
        assert!(s.seen() == before, "a refused mremap changed something");

        // Make room for it, but not where it is: the page after it stays taken.
        let spot = if a - MMAP_START >= new_len { MMAP_START } else { a + old_len + PAGE };
        assert!(spot + new_len <= MMAP_LIMIT, "this test needs another spot to free");
        s.poke(spot + 9, 0x98);
        s.poke(spot + old_len + 7, 0x99);
        assert_eq!(m.munmap(&mut s, spot, new_len), 0);
        let before = s.seen();
        assert_eq!(m.mremap(&mut s, a, old_len, new_len, 0), -ENOMEM, "it may not move");
        assert!(s.seen() == before, "a refused mremap changed something");

        assert_eq!(m.mremap(&mut s, a, old_len, new_len, MREMAP_MAYMOVE), spot as i64, "it moves to the only room there is");
        assert!(s.all(spot, new_len, |p| p == perm), "the new mapping has the old one's permission");
        for (i, off) in marks.iter().enumerate() {
            assert_eq!(s.peek(spot + off), i as u8 + 1, "the byte at offset {off:#x} moved with it");
        }
        assert_eq!(s.bytes.range(spot..spot + new_len).count(), marks.len(), "and nothing else is in it: the rest reads as zeros");
        assert!(s.all(a, old_len, |p| p == P_NONE), "the old mapping is gone");
        assert_eq!(mmap(&mut m, &mut s, old_len, RW), a, "and its pages can be handed out again");
    }
}

/// Like Linux, which moves or grows only one mapping, mremap grows or moves
/// a range only if every page of it has the first page's permission;
/// otherwise EFAULT and nothing changes. (A move gave the new mapping the
/// first page's permission throughout: a PROT_NONE guard page inside became
/// read-write, and what followed it was lost, since it could not be read to
/// be copied. Found by fuzz/vmem.rs.) Shrinking a mixed range still works.
#[test]
fn mremap_grows_or_moves_only_a_range_of_one_permission() {
    for (first, guard) in [(RW, 0), (RW, PROT_READ), (PROT_READ, PROT_READ | PROT_EXEC), (0, RW)] {
        let (mut m, mut s) = process();
        let a = mmap(&mut m, &mut s, 4 * PAGE, first);
        if first == RW {
            s.poke(a + 3 * PAGE + 7, 0x77);
        }
        assert_eq!(m.mprotect(&mut s, a + 2 * PAGE, PAGE, guard), 0);
        // Room after it (it would grow in place), then none (it would move).
        for crowd in [false, true] {
            if crowd {
                take_the_rest(&mut m, &mut s);
                let spot = MMAP_START + 1024 * PAGE;
                assert_eq!(m.munmap(&mut s, spot, 8 * PAGE), 0, "room elsewhere to move to");
            }
            let before = s.seen();
            for flags in [0, MREMAP_MAYMOVE] {
                assert_eq!(m.mremap(&mut s, a, 4 * PAGE, 8 * PAGE, flags), -EFAULT, "a range of two permissions ({first:#x}, {guard:#x}) grown, crowded {crowd}, flags {flags}");
                assert!(s.seen() == before, "a refused mremap changed something");
            }
        }
        assert_eq!(m.mremap(&mut s, a, 4 * PAGE, 2 * PAGE, MREMAP_MAYMOVE), a as i64, "shrinking it is fine");
        assert!(s.all(a + 2 * PAGE, 2 * PAGE, |p| p == P_NONE));
    }
}

#[test]
fn mremap_works_only_on_whole_live_mappings_of_the_mmap_area() {
    let (mut m, mut s) = process();
    let a = mmap(&mut m, &mut s, 2 * PAGE, RW);
    let before = s.seen();
    let may_move = MREMAP_MAYMOVE;
    let refused = [
        (a + 1, PAGE, 2 * PAGE, -EINVAL, "an address inside a page"),
        (a, 0, PAGE, -EINVAL, "no old bytes"),
        (a, PAGE, 0, -EINVAL, "no new bytes"),
        (a, u64::MAX, PAGE, -EINVAL, "an old length that wraps when rounded"),
        (a, PAGE, u64::MAX, -EINVAL, "a new length that wraps when rounded"),
        (a + 8 * PAGE, PAGE, 2 * PAGE, -EINVAL, "pages nobody mapped"),
        (a, 4 * PAGE, 8 * PAGE, -EINVAL, "a range that runs off the mapping"),
        (STACK_BOTTOM, PAGE, 2 * PAGE, -EINVAL, "the stack"),
        (APP_START, PAGE, 2 * PAGE, -EINVAL, "the program"),
        (BRK_BASE_MIN, PAGE, 2 * PAGE, -EINVAL, "the heap"),
        (MMAP_LIMIT + PAGE, u64::MAX - MMAP_LIMIT - 2 * PAGE, PAGE, -EINVAL, "above the area, with a length that wraps the check"),
        (a, 2 * PAGE, MMAP_LIMIT - MMAP_START + PAGE, -ENOMEM, "more than the whole area"),
        (a, 2 * PAGE, u64::MAX - 2 * PAGE, -ENOMEM, "nearly every address there is"),
    ];
    for (addr, old_len, new_len, want, what) in refused {
        assert_eq!(m.mremap(&mut s, addr, old_len, new_len, may_move), want, "mremap of {what}");
        assert!(s.seen() == before, "mremap of {what} changed something");
    }
}

// ------------------------------------------------------- larger processes --

/// A process of more than one unit has the rest of its window as mmap area
/// too. The gap below its stack, the stack and the page above it lie in the
/// middle of that and are never handed out.
#[test]
fn a_larger_process_gets_the_rest_of_its_window_but_never_its_stack() {
    for units in [2, 3] {
        let end = APP_START + units * APP_SIZE;
        let mut m = Mm::new(IMAGE_END, end);
        let mut s = loaded(units);
        let mut pages = 0;
        for len in [1024 * PAGE, 32 * PAGE, PAGE] {
            loop {
                let a = m.mmap(&mut s, len, RW, ANON, NO_FD);
                if a < 0 {
                    assert_eq!(a, -ENOMEM);
                    break;
                }
                let a = a as u64;
                assert!(a >= MMAP_START && a + len <= end, "{a:#x}: inside its window");
                assert!(a + len <= MMAP_LIMIT || a >= HIGH_START, "{a:#x}: in the gap, the stack or its guard page");
                pages += len / PAGE;
                assert!(pages * PAGE <= end - MMAP_START, "the mmap area never runs out");
            }
        }
        assert_eq!(pages * PAGE, (MMAP_LIMIT - MMAP_START) + (end - HIGH_START), "{units} units: every other page of the area was handed out");
        assert!(s.all(STACK_BOTTOM, STACK_TOP - STACK_BOTTOM, |p| p == P_RW), "the stack is as it was");
        assert!(s.all(MMAP_LIMIT, STACK_BOTTOM - MMAP_LIMIT, |p| p == P_NONE) && s.at(STACK_TOP) == P_NONE, "and its guards are unmapped");
    }
}

/// The end of the window comes from the core; anything that is not a
/// window of more than one unit leaves the process with the one-unit area.
#[test]
fn a_window_end_that_makes_no_sense_gives_the_one_unit_area() {
    for win_end in [0, APP_START, HIGH_START, HIGH_START + 1, HIGH_START + PAGE - 1, APP_END + PAGE, u64::MAX] {
        let mut m = Mm::new(IMAGE_END, win_end);
        let mut s = loaded(1);
        assert_eq!(m.mmap(&mut s, MMAP_LIMIT - MMAP_START + PAGE, RW, ANON, NO_FD), -ENOMEM, "window end {win_end:#x}");
        assert_eq!(mmap(&mut m, &mut s, MMAP_LIMIT - MMAP_START, RW), MMAP_START, "window end {win_end:#x}");
    }
}

// ------------------------------------------------------------------ model --

/// What the calls must do, written the obvious way.
struct Want {
    start: u64,
    brk: u64,
    limit: u64,
    /// For each page of the mmap area: does a mapping hold it (or is it set aside)?
    held: Vec<bool>,
    mem: Mem,
}

fn perm_of(prot: u64) -> Option<u8> {
    match (prot & PROT_READ != 0, prot & PROT_WRITE != 0, prot & PROT_EXEC != 0) {
        (_, true, true) => None,
        (_, true, false) => Some(P_RW),
        (_, false, true) => Some(P_RX),
        (true, false, false) => Some(P_R),
        (false, false, false) => Some(P_NONE),
    }
}

fn pages(addr: u64, len: u64) -> impl Iterator<Item = u64> {
    (addr..addr + len).step_by(PAGE as usize)
}

impl Want {
    fn new(image_end: u64, units: u64) -> Want {
        let end = APP_START + units * APP_SIZE;
        let limit = if units > 1 { end } else { MMAP_LIMIT };
        let start = up(image_end).unwrap_or(u64::MAX).clamp(BRK_BASE_MIN, BRK_LIMIT);
        let mut w = Want { start, brk: start, limit, held: vec![false; ((limit - MMAP_START) / PAGE) as usize], mem: loaded(units) };
        if units > 1 {
            // The gap below the stack, the stack and the page above it.
            pages(MMAP_LIMIT, HIGH_START - MMAP_LIMIT).for_each(|page| w.hold(page, true));
        }
        w
    }

    fn hold(&mut self, page: u64, held: bool) {
        self.held[((page - MMAP_START) / PAGE) as usize] = held;
    }

    fn is_held(&self, page: u64) -> bool {
        page >= MMAP_START && page < self.limit && self.held[((page - MMAP_START) / PAGE) as usize]
    }

    /// Whole pages inside the mmap area.
    fn in_area(&self, addr: u64, len: u64) -> bool {
        addr % PAGE == 0 && len % PAGE == 0 && addr >= MMAP_START && addr as u128 + len as u128 <= self.limit as u128
    }

    fn room_for(&self, n: u64) -> bool {
        room(self.limit, n, |page| self.is_held(page))
    }

    /// `[addr, addr + len)` becomes a fresh mapping: held, zeroed, with `perm`.
    fn map(&mut self, addr: u64, len: u64, perm: u8) {
        pages(addr, len).for_each(|page| self.hold(page, true));
        self.mem.zero(addr, len);
        self.mem.set(addr, len, perm);
    }

    fn unmap(&mut self, addr: u64, len: u64) {
        pages(addr, len).for_each(|page| self.hold(page, false));
        self.mem.set(addr, len, P_NONE);
    }

    fn brk(&mut self, addr: u64) -> i64 {
        if addr < self.start || addr > BRK_LIMIT {
            return self.brk as i64;
        }
        let (old_top, new_top) = (up(self.brk).unwrap(), up(addr).unwrap());
        if new_top > old_top {
            self.mem.zero(old_top, new_top - old_top);
            self.mem.set(old_top, new_top - old_top, P_RW);
        }
        if addr > self.brk {
            self.mem.zero(self.brk, addr - self.brk);
        }
        if new_top < old_top {
            self.mem.set(new_top, old_top - new_top, P_NONE);
        }
        self.brk = addr;
        addr as i64
    }

    /// The length and permission of the mapping an mmap must make, or every
    /// error that applies to it.
    fn mmap(&self, len: u64, prot: u64, flags: u64, fd: u64) -> Result<(u64, u8), Vec<i64>> {
        let mut no = Vec::new();
        if len == 0 || flags & MAP_ANONYMOUS == 0 || flags & MAP_PRIVATE == 0 || fd != NO_FD {
            no.push(-EINVAL);
        }
        if flags & MAP_FIXED != 0 {
            no.push(-ENOMEM);
        }
        let perm = perm_of(prot);
        if perm.is_none() {
            no.push(-EACCES);
        }
        let len = up(len);
        if !len.is_some_and(|len| self.room_for(len / PAGE)) {
            no.push(-ENOMEM);
        }
        match (len, perm) {
            (Some(len), Some(perm)) if no.is_empty() => Ok((len, perm)),
            _ => Err(no),
        }
    }

    /// The handlers chose `addr` for a new mapping of `len` bytes: is it a
    /// place they may choose?
    fn check_place(&self, addr: i64, len: u64) -> u64 {
        assert!(addr > 0, "a mapping of {len:#x} bytes was refused ({addr}) although there is room");
        let addr = addr as u64;
        assert!(self.in_area(addr, len), "{addr:#x}, {len:#x} bytes: not whole pages of the mmap area");
        for page in pages(addr, len) {
            assert!(!self.is_held(page), "page {page:#x} was handed out while a mapping holds it");
        }
        addr
    }

    fn munmap(&mut self, addr: u64, len: u64) -> i64 {
        match up(len) {
            Some(len) if len > 0 && self.in_area(addr, len) => {
                self.unmap(addr, len);
                0
            }
            _ => -EINVAL,
        }
    }

    /// A range of whole pages that could be inside a window, rounded up.
    fn range(addr: u64, len: u64) -> Option<u64> {
        let len = up(len)?;
        (addr % PAGE == 0 && addr >= APP_START && addr as u128 + len as u128 <= APP_END as u128).then_some(len)
    }

    fn mprotect(&mut self, addr: u64, len: u64, prot: u64) -> Result<(), Vec<i64>> {
        let mut no = Vec::new();
        let perm = perm_of(prot);
        if perm.is_none() {
            no.push(-EACCES);
        }
        let len = Self::range(addr, len);
        match len {
            None => no.push(-EINVAL),
            // Its own: a page some mapping of its holds, or any page that is mapped.
            Some(len) => {
                if pages(addr, len).any(|page| !self.is_held(page) && self.mem.at(page) == P_NONE) {
                    no.push(-ENOMEM);
                }
            }
        }
        match (len, perm) {
            (Some(len), Some(perm)) if no.is_empty() => {
                if len > 0 {
                    self.mem.set(addr, len, perm);
                }
                Ok(())
            }
            _ => Err(no),
        }
    }

    fn madvise(&mut self, addr: u64, len: u64, advice: u64) -> i64 {
        let Some(len) = Self::range(addr, len) else { return -EINVAL };
        // All or nothing, as mprotect: every page its own, or ENOMEM and nothing zeroed.
        if pages(addr, len).any(|page| !self.is_held(page) && self.mem.at(page) == P_NONE) {
            return -ENOMEM;
        }
        if advice == MADV_DONTNEED {
            for page in pages(addr, len) {
                if self.mem.at(page) == P_RW {
                    self.mem.zero(page, PAGE);
                }
            }
        }
        0
    }

    /// The old mapping of an mremap, rounded up, if it is one: whole pages
    /// of the area that mappings hold.
    fn mapping(&self, addr: u64, len: u64) -> Option<u64> {
        up(len).filter(|&len| len > 0 && self.in_area(addr, len) && pages(addr, len).all(|page| self.is_held(page)))
    }

    /// Can the mapping grow to `new_len` where it is?
    fn can_grow(&self, addr: u64, old_len: u64, new_len: u64) -> bool {
        self.in_area(addr + old_len, new_len - old_len) && pages(addr + old_len, new_len - old_len).all(|page| !self.is_held(page))
    }

    /// Would this mremap have to move the mapping?
    fn must_move(&self, addr: u64, old_len: u64, new_len: u64) -> bool {
        match (self.mapping(addr, old_len), up(new_len)) {
            (Some(old_len), Some(new_len)) => new_len > old_len && !self.can_grow(addr, old_len, new_len),
            _ => false,
        }
    }

    /// `got` is what the handlers answered: the model follows them to where
    /// they put a moved mapping, after checking the place. Its own answer,
    /// or every error that applies.
    fn mremap(&mut self, addr: u64, old_len: u64, new_len: u64, flags: u64, got: i64) -> Result<i64, Vec<i64>> {
        let mut no = Vec::new();
        let old_len = self.mapping(addr, old_len);
        if old_len.is_none() {
            no.push(-EINVAL);
        }
        let new_len = up(new_len).filter(|&len| len > 0);
        if new_len.is_none() {
            no.push(-EINVAL);
        }
        let (Some(old_len), Some(new_len)) = (old_len, new_len) else { return Err(no) };
        let perm = self.mem.at(addr);
        if new_len <= old_len {
            self.unmap(addr + new_len, old_len - new_len);
            return Ok(addr as i64);
        }
        if !self.mem.all(addr, old_len, |p| p == perm) {
            return Err(vec![-EFAULT]); // more than one mapping
        }
        if self.can_grow(addr, old_len, new_len) {
            self.map(addr + old_len, new_len - old_len, perm);
            return Ok(addr as i64);
        }
        if flags & MREMAP_MAYMOVE == 0 || !self.room_for(new_len / PAGE) {
            return Err(vec![-ENOMEM]);
        }
        let new = self.check_place(got, new_len);
        let kept: Vec<(u64, u8)> = self.mem.bytes.range(addr..addr + old_len).map(|(&a, &b)| (a - addr + new, b)).collect();
        self.map(new, new_len, perm);
        self.mem.bytes.extend(kept);
        self.unmap(addr, old_len);
        Ok(new as i64)
    }
}

/// Any mix of calls with arguments on every edge of the address space, in
/// processes of one unit and of two. After every call the handlers and the
/// model agree on the answer, on every page's permission and on every byte
/// the program can see.
#[test]
fn the_memory_calls_agree_with_a_plain_model() {
    let mut done = [0u32; 6];
    cases(120, |r: &mut Rng| {
        let units = 1 + r.below(2);
        let end = APP_START + units * APP_SIZE;
        let image_end = r.pick(&[IMAGE_END, BRK_BASE_MIN + 5 * PAGE + 1, BRK_LIMIT - 2 * PAGE]);
        let mut m = Mm::new(image_end, end);
        let mut s = loaded(units);
        let mut w = Want::new(image_end, units);
        // Mappings the test knows of: (address, length).
        let mut live: Vec<(u64, u64)> = Vec::new();
        let edges = [0, APP_START, w.start, BRK_LIMIT, MMAP_START, MMAP_LIMIT, STACK_BOTTOM, STACK_TOP, HIGH_START, end, APP_END, u64::MAX];
        let lens = [0, 1, PAGE, 2 * PAGE, 16 * PAGE, COPY_CHUNK, MMAP_LIMIT - MMAP_START, u64::MAX];
        // A larger process's stack and the guards around it (see the top of this file).
        let set_aside = |addr: u64, len: u64| units > 1 && addr < HIGH_START && addr.saturating_add(len).saturating_add(PAGE) > MMAP_LIMIT;

        for _ in 0..150 {
            // An address: in a mapping the test knows of, or on an edge.
            let known = if live.is_empty() { MMAP_START } else { r.pick(&live).0 };
            let edge = r.near(&edges);
            let addr = match r.below(8) {
                0..=3 => known + r.below(4) * PAGE,
                4..=6 => edge / PAGE * PAGE,
                _ => edge,
            };
            let len = if r.chance(2, 3) { (1 + r.below(40)) * PAGE - r.below(2) } else { r.near(&lens) };
            let prot = r.below(8);

            match r.below(16) {
                0..=2 => {
                    let flags = if r.chance(9, 10) { ANON } else { r.pick(&[0, MAP_PRIVATE, MAP_ANONYMOUS, MAP_FIXED, ANON | MAP_FIXED, MAP_SHARED | MAP_ANONYMOUS]) };
                    let fd = if r.chance(9, 10) { NO_FD } else { r.below(4) };
                    let got = m.mmap(&mut s, len, prot, flags, fd);
                    match w.mmap(len, prot, flags, fd) {
                        Err(no) => assert!(no.contains(&got), "mmap({len:#x}, {prot}, {flags:#x}, {fd:#x}) answered {got}, not one of {no:?}"),
                        Ok((len, perm)) => {
                            let a = w.check_place(got, len);
                            w.map(a, len, perm);
                            live.push((a, len));
                            done[0] += 1;
                        }
                    }
                }
                3 | 4 if !set_aside(addr, len) => {
                    let want = w.munmap(addr, len);
                    assert_eq!(m.munmap(&mut s, addr, len), want, "munmap({addr:#x}, {len:#x})");
                    done[1] += (want == 0) as u32;
                }
                5 | 6 if !set_aside(addr, len) => {
                    let touches_heap = addr < BRK_LIMIT && addr.saturating_add(len) > w.start;
                    if !touches_heap {
                        let got = m.mprotect(&mut s, addr, len, prot);
                        match w.mprotect(addr, len, prot) {
                            Err(no) => assert!(no.contains(&got), "mprotect({addr:#x}, {len:#x}, {prot}) answered {got}, not one of {no:?}"),
                            Ok(()) => {
                                assert_eq!(got, 0, "mprotect({addr:#x}, {len:#x}, {prot})");
                                done[2] += 1;
                            }
                        }
                    }
                }
                7 => {
                    let advice = if r.chance(2, 3) { MADV_DONTNEED } else { r.pick(&MADV_HINTS) };
                    let read_only_data = w.mem.bytes.keys().any(|&b| b >= addr && b - addr < len.saturating_add(PAGE) && matches!(w.mem.at(b), P_R | P_RX));
                    if !(advice == MADV_DONTNEED && read_only_data) {
                        let want = w.madvise(addr, len, advice);
                        assert_eq!(m.madvise(&mut s, addr, len, advice), want, "madvise({addr:#x}, {len:#x}, {advice})");
                        done[3] += (want == 0 && advice == MADV_DONTNEED) as u32;
                    }
                }
                8 | 9 => {
                    let to = if r.chance(3, 4) { w.start + r.below(64 * PAGE) } else { r.near(&edges) };
                    assert_eq!(m.brk(&mut s, to), w.brk(to), "brk({to:#x})");
                }
                10 | 11 => {
                    let (old, old_len) = if live.is_empty() || r.chance(1, 5) { (addr, len) } else { r.pick(&live) };
                    let new_len = if r.chance(3, 4) { (1 + r.below(60)) * PAGE } else { r.near(&lens) };
                    let flags = r.below(2);
                    let cannot_be_read = w.must_move(old, old_len, new_len) && w.mem.at(old) == P_NONE;
                    if !(cannot_be_read || set_aside(old, old_len)) {
                        let got = m.mremap(&mut s, old, old_len, new_len, flags);
                        match w.mremap(old, old_len, new_len, flags, got) {
                            Err(no) => assert!(no.contains(&got), "mremap({old:#x}, {old_len:#x}, {new_len:#x}, {flags}) answered {got}, not one of {no:?}"),
                            Ok(want) => {
                                assert_eq!(got, want, "mremap({old:#x}, {old_len:#x}, {new_len:#x}, {flags})");
                                live.push((got as u64, up(new_len).unwrap()));
                                done[if got as u64 == old { 4 } else { 5 }] += 1;
                            }
                        }
                    }
                }
                _ => {
                    // The program writes somewhere it may.
                    let at = if r.chance(1, 2) { known + r.below(4 * PAGE) } else { w.start + r.below(8 * PAGE) };
                    if w.mem.at(at) == P_RW {
                        let b = r.u64() as u8;
                        s.poke(at, b);
                        w.mem.poke(at, b);
                    }
                }
            }
            assert!(s.same_as(&w.mem), "the process's memory is not what the calls so far should have left");
        }
    });
    // The cases did what they are for: mappings made, unmapped, re-protected,
    // wiped, resized in place and moved.
    assert!(done.iter().all(|&n| n >= 100), "calls that did something, by kind: {done:?}");
}
