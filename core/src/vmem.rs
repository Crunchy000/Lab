//! Verified memory system calls of a container process: brk, mmap, munmap,
//! mremap, mprotect and madvise.
//!
//! Every argument comes straight from the app's registers, so any of them can
//! be any 64-bit value. Previously these handlers were unverified glue in
//! `guest/linux.rs`, and fuzzing found an address just above the mmap area
//! that wrapped around a bounds check and made the core panic, which takes
//! down every container. Here the handlers themselves are verified, which
//! closes that class rather than one bug:
//!
//! * **No panics, no wraparound.** Verus checks every exec operation in this
//!   file: no arithmetic overflows or underflows (u64 and usize, for every
//!   value the app can pass), every `Vec` index is in bounds, and no
//!   `unwrap` or division can fail.
//! * **Every effect is in range.** The handlers touch the address space only
//!   through [`Space`], whose methods require page-aligned ranges inside the
//!   app window (`set_pages`) or ranges inside it (`clear`, `copy`). So the
//!   `assert!` in the core's `set_pages` can never fire from a system call,
//!   and the index it computes cannot wrap.
//! * **mmap and mremap hand out only the mmap area,** and only pages that no
//!   live mapping holds: the returned range lies inside
//!   `[MMAP_START, limit)` and every page of it was free in the
//!   `reserved` map before the call and is reserved after it.
//! * **brk stays in the brk heap** `[brk_start, BRK_LIMIT]`.
//!
//! Trusted: the `Space` implementation in `guest/linux.rs`, which forwards to
//! the core's `set_pages` / `page_perm` (whose page-map update is the verified
//! `mmu::PageMap::set`) and to the verified `sys::clear_user`,
//! `sys::read_user` and `sys::write_user`.

#![allow(unused_imports)]

use crate::mmu::{APP_END, APP_START, P_NONE, P_R, P_RW, P_RX};
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

pub const PAGE: u64 = 4096;

/// App memory map (everything inside mmu::APP_START..APP_END):
///
///   0x4800_0000  image (musl static ELF, loaded here by the core)
///   0x4900_0000  brk heap  .. 0x4a00_0000
///   0x4a00_0000  mmap area .. 0x4be0_0000
///   0x4be4_0000  (the vDSO's page until December 2026), in the guard gap
///   0x4bef_f000  stack     .. 0x4bff_f000 (grows down)
///   0x4c00_0000  more mmap area, up to the end of the window, for a
///                process of more than one 64 MiB unit
///
/// A process of one unit has the mmap area `[MMAP_START, MMAP_LIMIT)`. A
/// larger one's area runs on to the end of its window, `[MMAP_START, limit)`,
/// and the pages from `MMAP_LIMIT` to `HIGH_START` (a guard gap with the vDSO
/// in it, the stack and its top guard page) start reserved, so nothing is
/// handed out there.
pub const BRK_BASE_MIN: u64 = 0x4900_0000;
pub const BRK_LIMIT: u64 = 0x4a00_0000;
pub const MMAP_START: u64 = 0x4a00_0000;
pub const MMAP_LIMIT: u64 = 0x4be0_0000;
pub const STACK_TOP: u64 = 0x4bff_f000;
/// The stack is mapped read-write from here to `STACK_TOP` (1 MiB).
pub const STACK_BOTTOM: u64 = 0x4bef_f000;
/// The vDSO's page (read-only and executable), a quarter of the way up the
/// guard gap between the mmap area and the stack, so there are unmapped
/// pages on either side of it (the web test reads the middle of the gap,
/// `0x4be8_0000`, as a page that is never mapped). mmap does not hand it
/// out: it is above a one-unit process's area, and reserved in a larger
/// one's (which may munmap it, as it may its stack: its own memory).
pub const VDSO: u64 = 0x4be4_0000;
/// Pages in the mmap area of a one-unit process.
pub const MMAP_PAGES: usize = 7680;
/// Where the second unit of a window starts: a larger process's mmap area
/// continues here, above the stack.
pub const HIGH_START: u64 = 0x4c00_0000;
/// Slots of the mmap area below `HIGH_START`.
pub const LOW_SLOTS: usize = 8192;

pub const EACCES: i64 = 13;
pub const ENOMEM: i64 = 12;
pub const EINVAL: i64 = 22;
pub const EFAULT: i64 = 14;

const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const PROT_EXEC: u64 = 4;
const MAP_PRIVATE: u64 = 0x02;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
const MREMAP_MAYMOVE: u64 = 1;
const MADV_DONTNEED: u64 = 4;
/// mremap copies the old contents in pieces of this size.
pub const COPY_CHUNK: u64 = 0x1_0000;

/// `[addr, addr + len)` lies inside the app window.
pub open spec fn in_window(addr: u64, len: u64) -> bool {
    APP_START <= addr && addr as nat + len as nat <= APP_END
}

/// `[addr, addr + len)` is whole pages inside the app window.
pub open spec fn pages_in_window(addr: u64, len: u64) -> bool {
    &&& addr % PAGE == 0
    &&& len % PAGE == 0
    &&& in_window(addr, len)
}

/// `[addr, addr + len)` is whole pages inside an mmap area ending at `limit`.
pub open spec fn in_area(addr: int, len: int, limit: int) -> bool {
    &&& addr % PAGE as int == 0
    &&& len % PAGE as int == 0
    &&& 0 <= len
    &&& MMAP_START <= addr
    &&& addr + len <= limit
}

/// A legal end of the mmap area: `MMAP_LIMIT` for a one-unit process, else
/// the end of its window (above `HIGH_START`, a whole page, inside `APP_END`).
pub open spec fn limit_ok(limit: u64) -> bool {
    limit == MMAP_LIMIT || (HIGH_START < limit <= APP_END && limit % PAGE == 0)
}

/// The `reserved` index of the mmap-area page at `addr`.
pub open spec fn slot_of(addr: int) -> int {
    (addr - MMAP_START) / PAGE as int
}

/// The current process's address space, as the handlers may change it.
/// Implemented (trusted) in `guest/linux.rs` over the core's page map.
pub trait Space {
    /// Give pages `[addr, addr + len)` permission `perm` (`P_NONE` unmaps them).
    fn set_pages(&mut self, addr: u64, len: u64, perm: u8)
        requires
            pages_in_window(addr, len),
            perm <= P_RX,
    ;

    /// The permission of the page holding `addr`, as `page_perm` reads it.
    spec fn perm_at(&self, addr: u64) -> u8;

    /// The permission of the page holding `addr`.
    fn page_perm(&self, addr: u64) -> (r: u8)
        requires
            APP_START <= addr < APP_END,
        ensures
            r == self.perm_at(addr),
    ;

    /// Zero `[addr, addr + len)`; false, touching nothing, unless the app
    /// could write all of it itself (`sys::clear_user`).
    fn clear(&mut self, addr: u64, len: u64) -> (ok: bool)
        requires
            in_window(addr, len),
    ;

    /// Copy `len` bytes from `src` to `dst`; false unless the app could read
    /// all of the source and write all of the destination itself
    /// (`sys::read_user`, `sys::write_user`).
    fn copy(&mut self, dst: u64, src: u64, len: u64) -> (ok: bool)
        requires
            in_window(dst, len),
            in_window(src, len),
            len <= COPY_CHUNK,
    ;
}

/// `x` rounded up to a whole page, or `None` if that does not fit in a u64.
pub fn page_up(x: u64) -> (r: Option<u64>)
    ensures
        r matches Some(v) ==> v % PAGE == 0 && x <= v && v < x + PAGE,
        r is None ==> x > u64::MAX - (PAGE - 1),
{
    if x > u64::MAX - (PAGE - 1) {
        None
    } else {
        let y = x + (PAGE - 1);
        Some(y - y % PAGE)
    }
}

/// A multiple of the page size at or above `x` is at or above `x` rounded up.
proof fn lemma_page_up_le(x: u64, v: u64, a: u64)
    requires
        v % PAGE == 0,
        x <= v,
        v < x + PAGE,
        a % PAGE == 0,
        x <= a,
    ensures
        v <= a,
{
    let (qv, qa) = ((v / PAGE) as int, (a / PAGE) as int);
    assert(v == qv * 4096 && a == qa * 4096);
    if qv > qa {
        assert(qv * 4096 >= (qa + 1) * 4096) by (nonlinear_arith)
            requires
                qv > qa,
        ;
    }
}

/// The page permission for `prot`: there is no writable-and-executable page
/// (W^X), so `prot` with both WRITE and EXEC is refused.
pub fn prot_perm(prot: u64) -> (r: Option<u8>)
    ensures
        r matches Some(p) ==> p <= P_RX,
{
    let w = prot & PROT_WRITE != 0;
    let x = prot & PROT_EXEC != 0;
    let rd = prot & PROT_READ != 0;
    if w && x {
        None
    } else if w {
        Some(P_RW)
    } else if x {
        Some(P_RX)
    } else if rd {
        Some(P_R)
    } else {
        Some(P_NONE)
    }
}

/// Is `[addr, addr + len)` page-aligned and inside the mmap area? Ordered so
/// that nothing wraps: an address above the area used to make
/// `MMAP_LIMIT - addr` wrap and pass a huge range (found by fuzz.sh).
pub fn in_mmap_area(addr: u64, len: u64, limit: u64) -> (r: bool)
    requires
        MMAP_START <= limit,
    ensures
        r == in_area(addr as int, len as int, limit as int),
{
    addr % PAGE == 0 && len % PAGE == 0 && addr >= MMAP_START && addr <= limit && len
        <= limit - addr
}

/// The `reserved` indices of `[addr, addr + len)` in the mmap area: the first
/// one and how many.
fn slots(addr: u64, len: u64, limit: u64) -> (r: (usize, usize))
    requires
        in_area(addr as int, len as int, limit as int),
        limit <= APP_END,
    ensures
        r.0 == slot_of(addr as int),
        r.1 == len / PAGE,
        r.0 + r.1 <= (limit - MMAP_START) / PAGE as int,
        forall|a: int|
            addr <= a < addr + len && a % PAGE as int == 0 ==> r.0 <= #[trigger] slot_of(a) < r.0
                + r.1,
{
    let off = addr - MMAP_START;
    assert((off + len) / 4096 == off / 4096 + len / 4096) by {
        assert(off % 4096 == 0);
    }
    assert((off + len) / 4096 <= (limit - MMAP_START) / 4096) by (nonlinear_arith)
        requires
            off + len <= limit - MMAP_START,
    ;
    assert forall|a: int|
        addr <= a < addr + len && a % PAGE as int == 0 implies (off / 4096) as int <= #[trigger] slot_of(
        a,
    ) < (off / 4096) as int + (len / 4096) as int by {
        let d = a - MMAP_START;
        assert(off <= d < off + len);
    }
    ((off / PAGE) as usize, (len / PAGE) as usize)
}

/// Per-run memory state of a container process: the brk heap and which
/// pages of the mmap area are handed out.
pub struct Mm {
    brk_start: u64,
    brk: u64,
    /// The end of the mmap area (`limit_ok`).
    limit: u64,
    /// Pages of the mmap area handed out by `mmap` (whatever their
    /// permission, `PROT_NONE` included), so they are not handed out twice.
    reserved: Vec<bool>,
}

impl Mm {
    pub closed spec fn wf(self) -> bool {
        &&& limit_ok(self.limit)
        &&& self.reserved@.len() == (self.limit - MMAP_START) / PAGE as int
        &&& BRK_BASE_MIN <= self.brk_start <= self.brk <= BRK_LIMIT
        &&& self.brk_start % PAGE == 0
    }

    pub closed spec fn reserved_at(self, i: int) -> bool {
        self.reserved@[i]
    }

    pub closed spec fn brk_view(self) -> u64 {
        self.brk
    }

    /// The end of the mmap area.
    pub closed spec fn limit_view(self) -> u64 {
        self.limit
    }

    /// Slots in the mmap area.
    pub closed spec fn slots_view(self) -> int {
        self.reserved@.len() as int
    }

    /// The heap starts at the first page after the image (and not below
    /// `BRK_BASE_MIN`); an image reaching past the heap leaves it empty.
    /// `win_end` is the end of the process's window: past `HIGH_START` the
    /// mmap area runs on to it (the stack's pages stay reserved).
    pub fn new(image_end: u64, win_end: u64) -> (m: Mm)
        ensures
            m.wf(),
            win_end <= HIGH_START || win_end > APP_END || win_end % PAGE != 0 ==> m.limit_view() == MMAP_LIMIT,
            HIGH_START < win_end <= APP_END && win_end % PAGE == 0 ==> m.limit_view() == win_end,
            forall|i: int| 0 <= i < MMAP_PAGES ==> !#[trigger] m.reserved_at(i),
            forall|i: int| LOW_SLOTS <= i < m.slots_view() ==> !#[trigger] m.reserved_at(i),
            m.limit_view() != MMAP_LIMIT ==> forall|i: int| MMAP_PAGES <= i < LOW_SLOTS ==> #[trigger] m.reserved_at(i),
    {
        let s = match page_up(image_end) {
            Some(v) if v <= BRK_BASE_MIN => BRK_BASE_MIN,
            Some(v) if v <= BRK_LIMIT => v,
            _ => BRK_LIMIT,
        };
        if win_end <= HIGH_START || win_end > APP_END || win_end % PAGE != 0 {
            return Mm { brk_start: s, brk: s, limit: MMAP_LIMIT, reserved: vec_false(MMAP_PAGES) };
        }
        let n = ((win_end - MMAP_START) / PAGE) as usize;
        let mut m = Mm { brk_start: s, brk: s, limit: win_end, reserved: vec_false(n) };
        // The guard gap, the stack and its top guard page are not mmap area.
        m.mark(MMAP_PAGES, LOW_SLOTS - MMAP_PAGES, true);
        m
    }

    /// The same state, for a clone of a frozen template: its memory is the
    /// template's, so its brk heap and its mmap area's handed-out pages are
    /// too.
    pub fn copy(&self) -> (m: Mm)
        requires
            self.wf(),
        ensures
            m.wf(),
            m.brk_view() == self.brk_view(),
            m.limit_view() == self.limit_view(),
            m.slots_view() == self.slots_view(),
            forall|i: int| 0 <= i < self.slots_view() ==> #[trigger] m.reserved_at(i) == self.reserved_at(i),
    {
        let mut reserved: Vec<bool> = Vec::new();
        let mut i: usize = 0;
        while i < self.reserved.len()
            invariant
                i <= self.reserved@.len(),
                reserved@.len() == i,
                forall|k: int| 0 <= k < i ==> #[trigger] reserved@[k] == self.reserved@[k],
            decreases self.reserved@.len() - i,
        {
            reserved.push(self.reserved[i]);
            i = i + 1;
        }
        Mm { brk_start: self.brk_start, brk: self.brk, limit: self.limit, reserved }
    }

    /// What a saved layer keeps of its map (`guest/core.rs`, the layer
    /// store): its break and, per slot of the mmap area, whether the page
    /// is handed out. The rest (heap start, limit) is its template's.
    pub fn saved_state(&self) -> (r: (u64, Vec<bool>))
        requires
            self.wf(),
        ensures
            r.0 == self.brk_view(),
            r.1@.len() == self.slots_view(),
    {
        let c = self.copy();
        (self.brk, c.reserved)
    }

    /// A saved layer's map back onto a copy of its template's: its break
    /// and its handed-out pages, if they fit this map (as many slots, a
    /// break inside the heap's bounds). False, and nothing changed,
    /// otherwise. Either way the map stays well formed, with this limit.
    pub fn restore_state(&mut self, brk: u64, reserved: Vec<bool>) -> (ok: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).limit_view() == old(self).limit_view(),
            final(self).slots_view() == old(self).slots_view(),
            !ok ==> final(self).brk_view() == old(self).brk_view(),
            ok ==> final(self).brk_view() == brk,
    {
        if reserved.len() != self.reserved.len() || brk < self.brk_start || brk > BRK_LIMIT {
            return false;
        }
        self.brk = brk;
        self.reserved = reserved;
        true
    }

    /// Mark `n` pages from slot `i` reserved (`v`) or free (`!v`).
    fn mark(&mut self, i: usize, n: usize, v: bool)
        requires
            old(self).wf(),
            i + n <= old(self).reserved@.len(),
        ensures
            final(self).wf(),
            final(self).brk_start == old(self).brk_start,
            final(self).brk == old(self).brk,
            final(self).limit == old(self).limit,
            final(self).reserved@.len() == old(self).reserved@.len(),
            forall|j: int| i <= j < i + n ==> #[trigger] final(self).reserved@[j] == v,
            forall|j: int|
                0 <= j < old(self).reserved@.len() && !(i <= j < i + n) ==> #[trigger] final(self).reserved@[j]
                    == old(self).reserved@[j],
    {
        let mut k = i;
        while k < i + n
            invariant
                i <= k <= i + n <= old(self).reserved@.len(),
                self.wf(),
                self.brk_start == old(self).brk_start,
                self.brk == old(self).brk,
                self.limit == old(self).limit,
                self.reserved@.len() == old(self).reserved@.len(),
                forall|j: int| i <= j < k ==> #[trigger] self.reserved@[j] == v,
                forall|j: int|
                    0 <= j < old(self).reserved@.len() && !(i <= j < k) ==> #[trigger] self.reserved@[j]
                        == old(self).reserved@[j],
            decreases i + n - k,
        {
            self.reserved.set(k, v);
            k = k + 1;
        }
    }

    /// Are all `n` slots from `i` reserved (`v`) or all free (`!v`)?
    fn all(&self, i: usize, n: usize, v: bool) -> (r: bool)
        requires
            self.wf(),
            i + n <= self.reserved@.len(),
        ensures
            r == forall|j: int| i <= j < i + n ==> #[trigger] self.reserved@[j] == v,
    {
        let mut k = i;
        while k < i + n
            invariant
                i <= k <= i + n <= self.reserved@.len(),
                self.wf(),
                forall|j: int| i <= j < k ==> #[trigger] self.reserved@[j] == v,
            decreases i + n - k,
        {
            if self.reserved[k] != v {
                return false;
            }
            k = k + 1;
        }
        true
    }

    /// First run of `n` free pages in the mmap area.
    fn find_free(&self, n: usize) -> (r: Option<usize>)
        requires
            self.wf(),
        ensures
            r matches Some(i) ==> 0 < n && i + n <= self.reserved@.len() && forall|j: int|
                i <= j < i + n ==> !#[trigger] self.reserved@[j],
    {
        let total = self.reserved.len();
        if n == 0 || n > total {
            return None;
        }
        let mut run: usize = 0;
        let mut i: usize = 0;
        while i < total
            invariant
                self.wf(),
                total == self.reserved@.len(),
                0 < n <= total,
                run <= i <= total,
                run < n,
                forall|j: int| i - run <= j < i ==> !#[trigger] self.reserved@[j],
            decreases total - i,
        {
            if self.reserved[i] {
                run = 0;
            } else {
                run = run + 1;
            }
            i = i + 1;
            if run == n {
                return Some(i - n);
            }
        }
        None
    }

    /// Map `[addr, addr + len)` with `perm`, reading as zeros: mapped
    /// read-write and wiped first, then given its permission. On failure the
    /// pages are left unmapped.
    fn map_zeroed<S: Space>(s: &mut S, addr: u64, len: u64, perm: u8) -> (ok: bool)
        requires
            pages_in_window(addr, len),
            perm <= P_RX,
    {
        s.set_pages(addr, len, P_RW);
        if !s.clear(addr, len) {
            s.set_pages(addr, len, P_NONE);
            return false;
        }
        if perm != P_RW {
            s.set_pages(addr, len, perm);
        }
        true
    }

    pub fn brk<S: Space>(&mut self, s: &mut S, addr: u64) -> (r: i64)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            r == final(self).brk_view(),
            final(self).limit_view() == old(self).limit_view(),
            final(self).slots_view() == old(self).slots_view(),
            forall|i: int| 0 <= i < old(self).slots_view() ==> #[trigger] final(self).reserved_at(i) == old(self).reserved_at(i),
            // Growing within the break's page needs that page writable; if it
            // is not, nothing changes (no new page is mapped).
            old(self).brk_view() < addr <= BRK_LIMIT && old(self).brk_view() % PAGE != 0
                && old(s).perm_at(old(self).brk_view()) != P_RW ==> r == old(self).brk_view() && *final(s) == *old(s),
    {
        if addr < self.brk_start || addr > BRK_LIMIT {
            return self.brk as i64;
        }
        // brk and addr are at most BRK_LIMIT, so neither rounding overflows
        // and both stay at or below BRK_LIMIT (a page boundary).
        let old_top = match page_up(self.brk) {
            Some(v) => v,
            None => return self.brk as i64,
        };
        let new_top = match page_up(addr) {
            Some(v) => v,
            None => return self.brk as i64,
        };
        proof {
            lemma_page_up_le(self.brk, old_top, BRK_LIMIT);
            lemma_page_up_le(addr, new_top, BRK_LIMIT);
        }
        // The bytes from the break to the end of its page must read as zero
        // once it grows: that page must be writable, checked before anything
        // changes. (It was checked after the new pages were mapped, so a
        // process that had made its last heap page read-only got them
        // mapped, and the break did not move: found by fuzz/vmem.rs.)
        if addr > self.brk && self.brk < old_top && s.page_perm(self.brk) != P_RW {
            return self.brk as i64;
        }
        if new_top > old_top && !Self::map_zeroed(s, old_top, new_top - old_top, P_RW) {
            return self.brk as i64;
        }
        if addr > self.brk {
            // Growing inside the last page: those bytes must read as zero too.
            let end = if addr < old_top { addr } else { old_top };
            if end > self.brk && !s.clear(self.brk, end - self.brk) {
                return self.brk as i64;
            }
        }
        if new_top < old_top {
            s.set_pages(new_top, old_top - new_top, P_NONE);
        }
        self.brk = addr;
        self.brk as i64
    }

    pub fn mmap<S: Space>(&mut self, s: &mut S, len: u64, prot: u64, flags: u64, fd: u64) -> (r: i64)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).brk_view() == old(self).brk_view(),
            final(self).limit_view() == old(self).limit_view(),
            r >= 0 ==> {
                &&& in_area(r as int, (len + (PAGE - 1)) as int / PAGE as int * PAGE as int, old(self).limit_view() as int)
                &&& forall|a: int|
                    r <= a < r + len && a % PAGE as int == 0 ==> {
                        &&& !old(self).reserved_at(#[trigger] slot_of(a))
                        &&& final(self).reserved_at(slot_of(a))
                    }
            },
    {
        if len == 0 || flags & MAP_ANONYMOUS == 0 || flags & MAP_PRIVATE == 0 || fd as i64 != -1 {
            return -EINVAL;  // no files: anonymous private memory only
        }
        if flags & MAP_FIXED != 0 {
            return -ENOMEM;
        }
        let perm = match prot_perm(prot) {
            Some(p) => p,
            None => return -EACCES,
        };
        if len > self.limit - MMAP_START {
            return -ENOMEM;
        }
        let len = match page_up(len) {
            Some(v) => v,
            None => return -ENOMEM,
        };
        let n = (len / PAGE) as usize;
        let i = match self.find_free(n) {
            Some(i) => i,
            None => return -ENOMEM,
        };
        proof {
            assert(i * 4096 + n * 4096 <= self.limit - MMAP_START) by (nonlinear_arith)
                requires
                    i + n <= (self.limit - MMAP_START) / 4096,
            ;
        }
        let addr = MMAP_START + i as u64 * PAGE;
        assert(len == n * 4096);
        assert(slot_of(addr as int) == i);
        if !Self::map_zeroed(s, addr, len, perm) {
            return -ENOMEM;
        }
        self.mark(i, n, true);
        proof {
            assert forall|a: int| addr <= a < addr + len && a % PAGE as int == 0 implies i <= #[trigger] slot_of(a) < i + n by {}
        }
        addr as i64
    }

    pub fn munmap<S: Space>(&mut self, s: &mut S, addr: u64, len: u64) -> (r: i64)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).brk_view() == old(self).brk_view(),
            final(self).limit_view() == old(self).limit_view(),
    {
        let len = match page_up(len) {
            Some(v) => v,
            None => return -EINVAL,
        };
        if len == 0 || !in_mmap_area(addr, len, self.limit) {
            return -EINVAL;
        }
        s.set_pages(addr, len, P_NONE);
        let (i, n) = slots(addr, len, self.limit);
        self.mark(i, n, false);
        0
    }

    /// Change the permission of pages the process has: its mmap'd pages
    /// (`PROT_NONE` ones too) or any page that is mapped. Never W and X at once.
    pub fn mprotect<S: Space>(&self, s: &mut S, addr: u64, len: u64, prot: u64) -> (r: i64)
        requires
            self.wf(),
    {
        let len = match page_up(len) {
            Some(v) => v,
            None => return -EINVAL,
        };
        if addr % PAGE != 0 || addr < APP_START || addr > APP_END || len > APP_END - addr {
            return -EINVAL;
        }
        let perm = match prot_perm(prot) {
            Some(p) => p,
            None => return -EACCES,
        };
        let n = len / PAGE;
        let mut k: u64 = 0;
        while k < n
            invariant
                self.wf(),
                n * 4096 == len,
                addr % 4096 == 0,
                APP_START <= addr,
                addr + len <= APP_END,
            decreases n - k,
        {
            let a = addr + k * PAGE;
            let ours = in_mmap_area(a, PAGE, self.limit) && {
                let (i, _) = slots(a, PAGE, self.limit);
                self.reserved[i]
            };
            if !ours && s.page_perm(a) == P_NONE {
                return -ENOMEM;
            }
            k = k + 1;
        }
        if len > 0 {
            s.set_pages(addr, len, perm);
        }
        0
    }

    /// Page `a` is the process's own: a page of its mmap area it holds
    /// (`PROT_NONE` ones too), or any page that is mapped (`perm` is the
    /// page's permission). What `mprotect` and `madvise` may act on.
    pub closed spec fn has_page(self, perm: u8, a: int) -> bool {
        ||| (in_area(a, PAGE as int, self.limit as int) && self.reserved_at(slot_of(a)))
        ||| perm != P_NONE
    }

    /// `MADV_DONTNEED` on private anonymous memory: the pages read as zero
    /// afterwards. Every other advice is accepted and ignored. Like
    /// `mprotect`, all or nothing: a range with a page that is not the
    /// process's (`has_page`) is refused with ENOMEM before anything is
    /// zeroed. (Linux zeroes the pages it has and then says ENOMEM; zeroing
    /// part of a range that ran past the end of the mmap area wiped the
    /// syscall fuzzer's stack, found by fuzz.sh.)
    pub fn madvise<S: Space>(&self, s: &mut S, addr: u64, len: u64, advice: u64) -> (r: i64)
        requires
            self.wf(),
        ensures
            r == 0 || r == -EINVAL || r == -ENOMEM,
            r != 0 ==> *final(s) == *old(s),
            r == 0 ==> forall|a: int|
                addr <= a < addr + len && a % PAGE as int == 0 ==> #[trigger] self.has_page(
                    old(s).perm_at(a as u64),
                    a,
                ),
    {
        let len_in = len;
        let len = match page_up(len) {
            Some(v) => v,
            None => return -EINVAL,
        };
        if addr % PAGE != 0 || addr < APP_START || addr > APP_END || len > APP_END - addr {
            return -EINVAL;
        }
        // Every page of the range is the process's, before anything changes.
        let n = len / PAGE;
        let mut k: u64 = 0;
        while k < n
            invariant
                self.wf(),
                n * 4096 == len,
                k <= n,
                addr % 4096 == 0,
                APP_START <= addr,
                addr + len <= APP_END,
                *s == *old(s),
                forall|b: int|
                    addr <= b < addr + k * 4096 && b % PAGE as int == 0 ==> #[trigger] self.has_page(
                        old(s).perm_at(b as u64),
                        b,
                    ),
            decreases n - k,
        {
            let a = addr + k * PAGE;
            assert(a % 4096 == 0) by (nonlinear_arith)
                requires
                    a == addr + k * 4096,
                    addr % 4096 == 0,
            ;
            let mut held = false;
            if in_mmap_area(a, PAGE, self.limit) {
                let (i, _) = slots(a, PAGE, self.limit);
                held = self.reserved[i];
            }
            if !held {
                let p = s.page_perm(a);
                if p == P_NONE {
                    return -ENOMEM;  // not all of it is the process's
                }
            }
            assert(self.has_page(old(s).perm_at(a), a as int));
            assert forall|b: int|
                addr <= b < addr + (k + 1) * 4096 && b % PAGE as int == 0 implies #[trigger] self.has_page(
                old(s).perm_at(b as u64),
                b,
            ) by {
                if b >= addr + k * 4096 {
                    assert(b == a as int) by (nonlinear_arith)
                        requires
                            a as int == addr + k * 4096,
                            addr + k * 4096 <= b < addr + (k + 1) * 4096,
                            b % 4096 == 0,
                            (a as int) % 4096 == 0,
                    ;
                }
            }
            k = k + 1;
        }
        assert(len_in <= len);
        if advice == MADV_DONTNEED {
            let mut k: u64 = 0;
            while k < n
                invariant
                    n * 4096 == len,
                    APP_START <= addr,
                    addr + len <= APP_END,
                    len_in <= len,
                    forall|b: int|
                        addr <= b < addr + len && b % PAGE as int == 0 ==> #[trigger] self.has_page(
                            old(s).perm_at(b as u64),
                            b,
                        ),
                decreases n - k,
            {
                let a = addr + k * PAGE;
                if s.page_perm(a) == P_RW {
                    s.clear(a, PAGE);
                }
                k = k + 1;
            }
        }
        0
    }

    pub fn mremap<S: Space>(&mut self, s: &mut S, old_addr: u64, old_len: u64, new_len: u64, flags: u64) -> (r: i64)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).brk_view() == old(self).brk_view(),
            final(self).limit_view() == old(self).limit_view(),
            r >= 0 ==> in_area(r as int, (new_len + (PAGE - 1)) as int / PAGE as int * PAGE as int, old(self).limit_view() as int),
            // It grows or moves only one mapping, as Linux's: every page of the
            // old range with the first one's permission. Otherwise EFAULT, and
            // nothing changes.
            r == -EFAULT ==> *final(s) == *old(s) && *final(self) == *old(self),
            r >= 0 && (new_len + (PAGE - 1)) as int / PAGE as int > (old_len + (PAGE - 1)) as int / PAGE as int ==> forall|a: int|
                old_addr <= a < old_addr + (old_len + (PAGE - 1)) as int / PAGE as int * PAGE as int && a % PAGE as int == 0
                    ==> #[trigger] old(s).perm_at(a as u64) == old(s).perm_at(old_addr),
    {
        let old_len_in = old_len;
        let old_len = match page_up(old_len) {
            Some(v) => v,
            None => return -EINVAL,
        };
        assert(old_len == (old_len_in + (PAGE - 1)) as int / PAGE as int * PAGE as int);
        let new_len_in = new_len;
        let new_len = match page_up(new_len) {
            Some(v) => v,
            None => return -EINVAL,
        };
        assert(new_len == (new_len_in + (PAGE - 1)) as int / PAGE as int * PAGE as int);
        if old_len == 0 || new_len == 0 || !in_mmap_area(old_addr, old_len, self.limit) {
            return -EINVAL;
        }
        let (oi, on) = slots(old_addr, old_len, self.limit);
        if !self.all(oi, on, true) {
            return -EINVAL;
        }
        let perm = s.page_perm(old_addr);
        if perm > P_RX {
            return -EINVAL;  // not a permission the core ever sets
        }
        if new_len <= old_len {
            if new_len < old_len {
                self.munmap(s, old_addr + new_len, old_len - new_len);
            }
            return old_addr as i64;
        }
        // One mapping: every page with the first one's permission. (A move
        // gave the new mapping the first page's permission throughout: a
        // PROT_NONE guard page inside the range became accessible, and what
        // followed a page that could not be read was lost. Found by
        // fuzz/vmem.rs.)
        let n_old = old_len / PAGE;
        let mut k: u64 = 1;
        while k < n_old
            invariant
                self.wf(),
                *self == *old(self),
                *s == *old(s),
                n_old * 4096 == old_len,
                1 <= k,
                k <= n_old || n_old == 0,
                old_addr % 4096 == 0,
                in_area(old_addr as int, old_len as int, self.limit as int),
                self.limit <= APP_END,
                perm == old(s).perm_at(old_addr),
                forall|b: int|
                    old_addr <= b < old_addr + k * 4096 && b % PAGE as int == 0 ==> #[trigger] old(s).perm_at(b as u64) == perm,
            decreases n_old - k,
        {
            let a = old_addr + k * PAGE;
            assert(a % 4096 == 0) by (nonlinear_arith)
                requires
                    a == old_addr + k * 4096,
                    old_addr % 4096 == 0,
            ;
            if s.page_perm(a) != perm {
                return -EFAULT;
            }
            assert forall|b: int|
                old_addr <= b < old_addr + (k + 1) * 4096 && b % PAGE as int == 0 implies #[trigger] old(s).perm_at(b as u64) == perm by {
                if b >= old_addr + k * 4096 {
                    assert(b == a as int) by (nonlinear_arith)
                        requires
                            a as int == old_addr + k * 4096,
                            old_addr + k * 4096 <= b < old_addr + (k + 1) * 4096,
                            b % 4096 == 0,
                            (a as int) % 4096 == 0,
                    ;
                }
            }
            k = k + 1;
        }
        // Grow in place if the pages after it are free.
        let extra = new_len - old_len;
        if in_mmap_area(old_addr + old_len, extra, self.limit) {
            let (i, n) = slots(old_addr + old_len, extra, self.limit);
            if self.all(i, n, false) && Self::map_zeroed(s, old_addr + old_len, extra, perm) {
                self.mark(i, n, true);
                return old_addr as i64;
            }
        }
        if flags & MREMAP_MAYMOVE == 0 || perm == P_NONE {
            return -ENOMEM;
        }
        // Move: a new mapping, the old contents copied over, the old one unmapped.
        if new_len > self.limit - MMAP_START {
            return -ENOMEM;
        }
        let n = (new_len / PAGE) as usize;
        let i = match self.find_free(n) {
            Some(i) => i,
            None => return -ENOMEM,
        };
        proof {
            assert(i * 4096 + n * 4096 <= self.limit - MMAP_START) by (nonlinear_arith)
                requires
                    i + n <= (self.limit - MMAP_START) / 4096,
            ;
        }
        let new = MMAP_START + i as u64 * PAGE;
        assert(new_len == n * 4096);
        if !Self::map_zeroed(s, new, new_len, P_RW) {
            return -ENOMEM;
        }
        self.mark(i, n, true);
        let mut off: u64 = 0;
        while off < old_len
            invariant
                off <= old_len < new_len,
                in_area(old_addr as int, old_len as int, self.limit as int),
                in_area(new as int, new_len as int, self.limit as int),
                self.limit <= APP_END,
            decreases old_len - off,
        {
            let c = if old_len - off < COPY_CHUNK { old_len - off } else { COPY_CHUNK };
            if !s.copy(new + off, old_addr + off, c) {
                break;
            }
            off = off + c;
        }
        if perm != P_RW {
            s.set_pages(new, new_len, perm);
        }
        self.munmap(s, old_addr, old_len);
        new as i64
    }
}

/// `n` times `false`.
fn vec_false(n: usize) -> (v: Vec<bool>)
    ensures
        v@.len() == n,
        forall|i: int| 0 <= i < n ==> !#[trigger] v@[i],
{
    let mut v: Vec<bool> = Vec::new();
    while v.len() < n
        invariant
            v@.len() <= n,
            forall|i: int| 0 <= i < v@.len() ==> !#[trigger] v@[i],
        decreases n - v@.len(),
    {
        v.push(false);
    }
    v
}

} // verus!
