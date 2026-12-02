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
//!   `[MMAP_START, MMAP_LIMIT)` and every page of it was free in the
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
///   0x4bef_f000  stack     .. 0x4bff_f000 (grows down)
pub const BRK_BASE_MIN: u64 = 0x4900_0000;
pub const BRK_LIMIT: u64 = 0x4a00_0000;
pub const MMAP_START: u64 = 0x4a00_0000;
pub const MMAP_LIMIT: u64 = 0x4be0_0000;
pub const STACK_TOP: u64 = 0x4bff_f000;
/// The stack is mapped read-write from here to `STACK_TOP` (1 MiB).
pub const STACK_BOTTOM: u64 = 0x4bef_f000;
/// Pages in the mmap area.
pub const MMAP_PAGES: usize = 7680;

pub const EACCES: i64 = 13;
pub const ENOMEM: i64 = 12;
pub const EINVAL: i64 = 22;

const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const PROT_EXEC: u64 = 4;
const MAP_PRIVATE: u64 = 0x02;
pub const MAP_FIXED: u64 = 0x10;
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

/// `[addr, addr + len)` is whole pages inside the mmap area.
pub open spec fn in_area(addr: int, len: int) -> bool {
    &&& addr % PAGE as int == 0
    &&& len % PAGE as int == 0
    &&& 0 <= len
    &&& MMAP_START <= addr
    &&& addr + len <= MMAP_LIMIT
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

    /// The permission of the page holding `addr`.
    fn page_perm(&self, addr: u64) -> (r: u8)
        requires
            APP_START <= addr < APP_END,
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
pub fn in_mmap_area(addr: u64, len: u64) -> (r: bool)
    ensures
        r == in_area(addr as int, len as int),
{
    addr % PAGE == 0 && len % PAGE == 0 && addr >= MMAP_START && addr <= MMAP_LIMIT && len
        <= MMAP_LIMIT - addr
}

/// The `reserved` indices of `[addr, addr + len)` in the mmap area: the first
/// one and how many.
fn slots(addr: u64, len: u64) -> (r: (usize, usize))
    requires
        in_area(addr as int, len as int),
    ensures
        r.0 == slot_of(addr as int),
        r.1 == len / PAGE,
        r.0 + r.1 <= MMAP_PAGES,
        forall|a: int|
            addr <= a < addr + len && a % PAGE as int == 0 ==> r.0 <= #[trigger] slot_of(a) < r.0
                + r.1,
{
    let off = addr - MMAP_START;
    assert((off + len) / 4096 == off / 4096 + len / 4096) by {
        assert(off % 4096 == 0);
    }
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
    /// Pages of the mmap area handed out by `mmap` (whatever their
    /// permission, `PROT_NONE` included), so they are not handed out twice.
    reserved: Vec<bool>,
}

impl Mm {
    pub closed spec fn wf(self) -> bool {
        &&& self.reserved@.len() == MMAP_PAGES
        &&& BRK_BASE_MIN <= self.brk_start <= self.brk <= BRK_LIMIT
        &&& self.brk_start % PAGE == 0
    }

    pub closed spec fn reserved_at(self, i: int) -> bool {
        self.reserved@[i]
    }

    pub closed spec fn brk_view(self) -> u64 {
        self.brk
    }

    /// The heap starts at the first page after the image (and not below
    /// `BRK_BASE_MIN`); an image reaching past the heap leaves it empty.
    pub fn new(image_end: u64) -> (m: Mm)
        ensures
            m.wf(),
            forall|i: int| 0 <= i < MMAP_PAGES ==> !#[trigger] m.reserved_at(i),
    {
        let s = match page_up(image_end) {
            Some(v) if v <= BRK_BASE_MIN => BRK_BASE_MIN,
            Some(v) if v <= BRK_LIMIT => v,
            _ => BRK_LIMIT,
        };
        Mm { brk_start: s, brk: s, reserved: vec_false(MMAP_PAGES) }
    }

    /// Mark `n` pages from slot `i` reserved (`v`) or free (`!v`).
    fn mark(&mut self, i: usize, n: usize, v: bool)
        requires
            old(self).wf(),
            i + n <= MMAP_PAGES,
        ensures
            final(self).wf(),
            final(self).brk_start == old(self).brk_start,
            final(self).brk == old(self).brk,
            forall|j: int| i <= j < i + n ==> #[trigger] final(self).reserved@[j] == v,
            forall|j: int|
                0 <= j < MMAP_PAGES && !(i <= j < i + n) ==> #[trigger] final(self).reserved@[j]
                    == old(self).reserved@[j],
    {
        let mut k = i;
        while k < i + n
            invariant
                i <= k <= i + n <= MMAP_PAGES,
                self.wf(),
                self.brk_start == old(self).brk_start,
                self.brk == old(self).brk,
                forall|j: int| i <= j < k ==> #[trigger] self.reserved@[j] == v,
                forall|j: int|
                    0 <= j < MMAP_PAGES && !(i <= j < k) ==> #[trigger] self.reserved@[j]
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
            i + n <= MMAP_PAGES,
        ensures
            r == forall|j: int| i <= j < i + n ==> #[trigger] self.reserved@[j] == v,
    {
        let mut k = i;
        while k < i + n
            invariant
                i <= k <= i + n <= MMAP_PAGES,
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
            r matches Some(i) ==> 0 < n && i + n <= MMAP_PAGES && forall|j: int|
                i <= j < i + n ==> !#[trigger] self.reserved@[j],
    {
        if n == 0 || n > MMAP_PAGES {
            return None;
        }
        let mut run: usize = 0;
        let mut i: usize = 0;
        while i < MMAP_PAGES
            invariant
                self.wf(),
                0 < n <= MMAP_PAGES,
                run <= i <= MMAP_PAGES,
                run < n,
                forall|j: int| i - run <= j < i ==> !#[trigger] self.reserved@[j],
            decreases MMAP_PAGES - i,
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
            forall|i: int| 0 <= i < MMAP_PAGES ==> #[trigger] final(self).reserved_at(i) == old(self).reserved_at(i),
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

    /// mmap(addr, len, prot, flags, fd). Without `MAP_FIXED` the address is
    /// only a hint and is ignored: the pages come from the first free run of
    /// the mmap area. With `MAP_FIXED` the range must lie inside the mmap
    /// area; whatever the process had mapped there is replaced (Linux
    /// semantics), which is how the Go runtime commits parts of the address
    /// space it reserved earlier with `PROT_NONE`.
    pub fn mmap<S: Space>(&mut self, s: &mut S, addr: u64, len: u64, prot: u64, flags: u64, fd: u64) -> (r: i64)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).brk_view() == old(self).brk_view(),
            r >= 0 ==> in_area(r as int, (len + (PAGE - 1)) as int / PAGE as int * PAGE as int),
            r >= 0 ==> forall|a: int|
                r <= a < r + len && a % PAGE as int == 0 ==> final(self).reserved_at(
                    #[trigger] slot_of(a),
                ),
            r >= 0 && flags & MAP_FIXED == 0 ==> forall|a: int|
                r <= a < r + len && a % PAGE as int == 0 ==> !old(self).reserved_at(
                    #[trigger] slot_of(a),
                ),
            r >= 0 && flags & MAP_FIXED != 0 ==> r == addr,
    {
        if len == 0 || flags & MAP_ANONYMOUS == 0 || flags & MAP_PRIVATE == 0 || fd as i64 != -1 {
            return -EINVAL;  // no files: anonymous private memory only
        }
        let perm = match prot_perm(prot) {
            Some(p) => p,
            None => return -EACCES,
        };
        if flags & MAP_FIXED != 0 {
            return self.mmap_fixed(s, addr, len, perm);
        }
        if len > MMAP_LIMIT - MMAP_START {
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

    /// `MAP_FIXED`: map `[addr, addr + len)` zeroed with `perm`, replacing
    /// what was there. Only inside the mmap area, so it can never overwrite
    /// the image, the brk heap or the stack.
    fn mmap_fixed<S: Space>(&mut self, s: &mut S, addr: u64, len: u64, perm: u8) -> (r: i64)
        requires
            old(self).wf(),
            perm <= P_RX,
        ensures
            final(self).wf(),
            final(self).brk_view() == old(self).brk_view(),
            r >= 0 ==> r == addr,
            r >= 0 ==> in_area(r as int, (len + (PAGE - 1)) as int / PAGE as int * PAGE as int),
            r >= 0 ==> forall|a: int|
                r <= a < r + len && a % PAGE as int == 0 ==> final(self).reserved_at(
                    #[trigger] slot_of(a),
                ),
    {
        let plen = match page_up(len) {
            Some(v) => v,
            None => return -ENOMEM,
        };
        if plen == 0 || !in_mmap_area(addr, plen) {
            return -ENOMEM;
        }
        if addr > i64::MAX as u64 {
            return -ENOMEM;
        }
        let (i, n) = slots(addr, plen);
        if !Self::map_zeroed(s, addr, plen, perm) {
            // The old pages may be gone: the range is no longer the
            // process's, as after a failed mmap on Linux.
            s.set_pages(addr, plen, P_NONE);
            self.mark(i, n, false);
            return -ENOMEM;
        }
        self.mark(i, n, true);
        assert(plen == (len + (PAGE - 1)) as int / PAGE as int * PAGE as int);
        addr as i64
    }

    pub fn munmap<S: Space>(&mut self, s: &mut S, addr: u64, len: u64) -> (r: i64)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).brk_view() == old(self).brk_view(),
    {
        let len = match page_up(len) {
            Some(v) => v,
            None => return -EINVAL,
        };
        if len == 0 || !in_mmap_area(addr, len) {
            return -EINVAL;
        }
        s.set_pages(addr, len, P_NONE);
        let (i, n) = slots(addr, len);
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
            let ours = in_mmap_area(a, PAGE) && {
                let (i, _) = slots(a, PAGE);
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

    /// `MADV_DONTNEED` on private anonymous memory: the pages read as zero
    /// afterwards. Every other advice is accepted and ignored.
    pub fn madvise<S: Space>(&self, s: &mut S, addr: u64, len: u64, advice: u64) -> (r: i64)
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
        if advice == MADV_DONTNEED {
            let n = len / PAGE;
            let mut k: u64 = 0;
            while k < n
                invariant
                    n * 4096 == len,
                    APP_START <= addr,
                    addr + len <= APP_END,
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
            r >= 0 ==> in_area(r as int, (new_len + (PAGE - 1)) as int / PAGE as int * PAGE as int),
    {
        let old_len = match page_up(old_len) {
            Some(v) => v,
            None => return -EINVAL,
        };
        let new_len_in = new_len;
        let new_len = match page_up(new_len) {
            Some(v) => v,
            None => return -EINVAL,
        };
        assert(new_len == (new_len_in + (PAGE - 1)) as int / PAGE as int * PAGE as int);
        if old_len == 0 || new_len == 0 || !in_mmap_area(old_addr, old_len) {
            return -EINVAL;
        }
        let (oi, on) = slots(old_addr, old_len);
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
        // Grow in place if the pages after it are free.
        let extra = new_len - old_len;
        if in_mmap_area(old_addr + old_len, extra) {
            let (i, n) = slots(old_addr + old_len, extra);
            if self.all(i, n, false) && Self::map_zeroed(s, old_addr + old_len, extra, perm) {
                self.mark(i, n, true);
                return old_addr as i64;
            }
        }
        if flags & MREMAP_MAYMOVE == 0 || perm == P_NONE {
            return -ENOMEM;
        }
        // Move: a new mapping, the old contents copied over, the old one unmapped.
        if new_len > MMAP_LIMIT - MMAP_START {
            return -ENOMEM;
        }
        let n = (new_len / PAGE) as usize;
        let i = match self.find_free(n) {
            Some(i) => i,
            None => return -ENOMEM,
        };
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
                in_area(old_addr as int, old_len as int),
                in_area(new as int, new_len as int),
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
