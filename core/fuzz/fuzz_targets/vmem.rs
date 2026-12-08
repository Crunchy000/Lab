//! A process's memory calls (`vmem.rs`: brk, mmap, munmap, mprotect,
//! madvise, mremap) through the same address-space glue the core uses
//! (`guest/linux.rs` and `guest/core.rs`: the verified page map, the
//! verified user-copy checks of `sys.rs`, the scratch region that reads as
//! unmapped), against a plain model of Linux's semantics for anonymous
//! private memory as `vmem.rs` restricts them: after every call the answer,
//! every page's permission, which mmap-area pages the process holds, the
//! break and every byte the program can see agree with the model. Calls
//! that fail change nothing (brk included); mremap moves or grows only a
//! mapping whose pages share one permission, as Linux moves only within one
//! mapping.
#![no_main]

use core_fuzz::machine::{fresh_app_memory, peek, poke, take_touched};
use core_fuzz::mmu::{self, PageMap, APP_END, APP_SIZE, APP_START, P_NONE, P_R, P_RW, P_RX};
use core_fuzz::sys;
use core_fuzz::vmem::*;
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;


/// The address space as the core gives it to `vmem.rs`.
struct Space_ {
    pm: PageMap,
    scratch: u64,
}

impl Space for Space_ {
    fn set_pages(&mut self, addr: u64, len: u64, perm: u8) {
        // guest/core.rs set_pages: ignored unless all inside the window,
        // below the scratch region.
        let end = self.pm.window_end().min(self.scratch);
        if !(addr % 4096 == 0 && len % 4096 == 0 && addr >= APP_START && addr <= end && len <= end - addr && perm <= P_RX) {
            return;
        }
        let (lo, hi) = ((addr - APP_START) / 4096, (addr - APP_START + len) / 4096);
        self.pm.set(lo, hi, perm);
    }
    fn page_perm(&self, addr: u64) -> u8 {
        if addr >= self.scratch {
            return P_NONE;
        }
        match addr.checked_sub(APP_START) {
            Some(off) if off / 4096 < self.pm.n_pages() => self.pm.get(off / 4096),
            _ => P_NONE,
        }
    }
    fn clear(&mut self, addr: u64, len: u64) -> bool {
        sys::clear_user(&self.pm, addr, len)
    }
    fn copy(&mut self, dst: u64, src: u64, len: u64) -> bool {
        match sys::read_user(&self.pm, src, len) {
            Some(v) => sys::write_user(&self.pm, dst, len, &v),
            None => false,
        }
    }
}

/// The model.
struct W {
    /// Every page of the window below the scratch region: its permission.
    perm: Vec<u8>,
    /// Which mmap-area pages the process holds (from MMAP_START to `limit`).
    held: Vec<bool>,
    start: u64,
    brk: u64,
    limit: u64,
    /// Every byte the program can see that is not zero.
    bytes: BTreeMap<u64, u8>,
}

fn up(x: u64) -> Option<u64> {
    x.checked_add(PAGE - 1).map(|y| y / PAGE * PAGE)
}

fn perm_of(prot: u64) -> Option<u8> {
    match (prot & 2 != 0, prot & 4 != 0, prot & 1 != 0) {
        (true, true, _) => None,
        (true, false, _) => Some(P_RW),
        (false, true, _) => Some(P_RX),
        (false, false, true) => Some(P_R),
        _ => Some(P_NONE),
    }
}

impl W {
    fn at(&self, a: u64) -> u8 {
        a.checked_sub(APP_START).and_then(|o| self.perm.get((o / PAGE) as usize)).copied().unwrap_or(P_NONE)
    }
    fn set(&mut self, a: u64, len: u64, p: u8) {
        for k in 0..len / PAGE {
            self.perm[((a - APP_START) / PAGE + k) as usize] = p;
        }
    }
    fn zero(&mut self, a: u64, len: u64) {
        let ks: Vec<u64> = self.bytes.range(a..a + len).map(|(&k, _)| k).collect();
        for k in ks {
            self.bytes.remove(&k);
        }
    }
    fn all(&self, a: u64, len: u64, f: impl Fn(u8) -> bool) -> bool {
        (0..len.div_ceil(PAGE).max(if len > 0 { 1 } else { 0 })).all(|k| f(self.at(a / PAGE * PAGE + k * PAGE)))
            && (len == 0 || f(self.at(a + len - 1)))
    }
    /// The slots of `[a, a + len)` if it is whole pages of the mmap area.
    fn area(&self, a: u64, len: u64) -> Option<std::ops::Range<usize>> {
        (a % PAGE == 0 && len % PAGE == 0 && a >= MMAP_START && a <= self.limit && len <= self.limit - a)
            .then(|| ((a - MMAP_START) / PAGE) as usize..((a - MMAP_START + len) / PAGE) as usize)
    }
    fn first_fit(&self, n: usize) -> Option<usize> {
        (0..self.held.len().saturating_sub(n.max(1) - 1)).find(|&i| self.held[i..i + n].iter().all(|h| !h))
    }
    /// A page the process has: held in the mmap area, or mapped.
    fn has(&self, a: u64) -> bool {
        self.area(a, PAGE).is_some_and(|r| self.held[r.start]) || self.at(a) != P_NONE
    }

    fn brk(&mut self, to: u64) -> i64 {
        if to < self.start || to > BRK_LIMIT {
            return self.brk as i64;
        }
        let (old_top, new_top) = (up(self.brk).unwrap(), up(to).unwrap());
        let tail = to.min(old_top);
        if tail > self.brk && !self.all(self.brk, tail - self.brk, |p| p == P_RW) {
            return self.brk as i64; // the old break's page is not writable: nothing changes
        }
        if new_top > old_top {
            self.zero(old_top, new_top - old_top);
            self.set(old_top, new_top - old_top, P_RW);
        }
        if tail > self.brk {
            self.zero(self.brk, tail - self.brk);
        }
        if new_top < old_top {
            self.set(new_top, old_top - new_top, P_NONE);
        }
        self.brk = to;
        to as i64
    }

    fn mmap(&mut self, len: u64, prot: u64, flags: u64, fd: u64) -> i64 {
        if len == 0 || flags & 0x20 == 0 || flags & 0x02 == 0 || fd as i64 != -1 {
            return -EINVAL;
        }
        if flags & 0x10 != 0 {
            return -ENOMEM;
        }
        let Some(p) = perm_of(prot) else { return -EACCES };
        let Some(len) = up(len).filter(|&l| l <= self.limit - MMAP_START) else { return -ENOMEM };
        let n = (len / PAGE) as usize;
        let Some(i) = self.first_fit(n) else { return -ENOMEM };
        let a = MMAP_START + i as u64 * PAGE;
        self.held[i..i + n].fill(true);
        self.zero(a, len);
        self.set(a, len, p);
        a as i64
    }

    fn munmap(&mut self, a: u64, len: u64) -> i64 {
        let Some(len) = up(len).filter(|&l| l > 0) else { return -EINVAL };
        let Some(r) = self.area(a, len) else { return -EINVAL };
        self.held[r].fill(false);
        self.set(a, len, P_NONE);
        0
    }

    /// Whole pages of the window, or EINVAL.
    fn range(&self, a: u64, len: u64) -> Result<u64, i64> {
        let len = up(len).ok_or(-EINVAL)?;
        if a % PAGE != 0 || a < APP_START || a > APP_END || len > APP_END - a {
            return Err(-EINVAL);
        }
        Ok(len)
    }

    fn mprotect(&mut self, a: u64, len: u64, prot: u64) -> i64 {
        let len = match self.range(a, len) {
            Ok(l) => l,
            Err(e) => return e,
        };
        let Some(p) = perm_of(prot) else { return -EACCES };
        if !(0..len / PAGE).all(|k| self.has(a + k * PAGE)) {
            return -ENOMEM;
        }
        self.set(a, len, p);
        0
    }

    fn madvise(&mut self, a: u64, len: u64, advice: u64) -> i64 {
        let len = match self.range(a, len) {
            Ok(l) => l,
            Err(e) => return e,
        };
        if !(0..len / PAGE).all(|k| self.has(a + k * PAGE)) {
            return -ENOMEM;
        }
        if advice == 4 {
            for k in 0..len / PAGE {
                if self.at(a + k * PAGE) == P_RW {
                    self.zero(a + k * PAGE, PAGE);
                }
            }
        }
        0
    }

    /// Linux moves or grows a mapping only within one mapping (one
    /// permission); `None` when the old range is not one, and the answer
    /// otherwise.
    fn mremap(&mut self, a: u64, old_len: u64, new_len: u64, flags: u64) -> i64 {
        let (Some(old_len), Some(new_len)) = (up(old_len), up(new_len)) else { return -EINVAL };
        if old_len == 0 || new_len == 0 {
            return -EINVAL;
        }
        let Some(r) = self.area(a, old_len) else { return -EINVAL };
        if !self.held[r.clone()].iter().all(|&h| h) {
            return -EINVAL;
        }
        let p = self.at(a);
        if new_len <= old_len {
            if new_len < old_len {
                self.munmap(a + new_len, old_len - new_len);
            }
            return a as i64;
        }
        if !self.all(a, old_len, |q| q == p) {
            return -EFAULT; // more than one mapping
        }
        let extra = new_len - old_len;
        if let Some(g) = self.area(a + old_len, extra) {
            if self.held[g.clone()].iter().all(|&h| !h) {
                self.held[g].fill(true);
                self.zero(a + old_len, extra);
                self.set(a + old_len, extra, p);
                return a as i64;
            }
        }
        if flags & 1 == 0 || p == P_NONE || new_len > self.limit - MMAP_START {
            return -ENOMEM;
        }
        let n = (new_len / PAGE) as usize;
        let Some(i) = self.first_fit(n) else { return -ENOMEM };
        let to = MMAP_START + i as u64 * PAGE;
        let kept: Vec<(u64, u8)> = self.bytes.range(a..a + old_len).map(|(&k, &b)| (k - a + to, b)).collect();
        self.held[i..i + n].fill(true);
        self.zero(to, new_len);
        self.set(to, new_len, p);
        self.bytes.extend(kept);
        self.munmap(a, old_len);
        to as i64
    }
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    fresh_app_memory();
    let units = 1 + i.below(3) as u64;
    let first = i.below((mmu::TOTAL_UNITS - units + 1) as usize) as u64;
    let pm = PageMap::new(mmu::unit_bases(first, units));
    let wend = APP_START + units * APP_SIZE;
    // A scratch region at the top of a larger window (never in the first unit).
    let scratch = if units > 1 && i.bool() { wend - (1 + i.below(((units - 1) * APP_SIZE / PAGE) as usize) as u64) * PAGE } else { u64::MAX };
    let image_end = [APP_START + 0x2_0000 + 1, BRK_BASE_MIN + 5 * PAGE + 1, BRK_LIMIT - 2 * PAGE, APP_START + 0x80_0000, BRK_LIMIT + PAGE, u64::MAX][i.below(6)];
    let mut m = Mm::new(image_end, wend.min(scratch));
    let mut s = Space_ { pm, scratch };
    let vis = wend.min(scratch);
    let limit = if wend.min(scratch) > HIGH_START { wend.min(scratch) } else { MMAP_LIMIT };
    let start = up(image_end).unwrap_or(BRK_LIMIT).clamp(BRK_BASE_MIN, BRK_LIMIT);
    let mut w = W { perm: vec![P_NONE; ((vis - APP_START) / PAGE) as usize], held: vec![false; ((limit - MMAP_START) / PAGE) as usize], start, brk: start, limit, bytes: BTreeMap::new() };
    if limit != MMAP_LIMIT {
        w.held[MMAP_PAGES..LOW_SLOTS].fill(true);
    }
    // What the loader maps: the image, the stack, the vDSO.
    for (a, len, p) in [(APP_START, up(image_end).unwrap_or(BRK_LIMIT).min(BRK_LIMIT) - APP_START, P_RW), (APP_START, 0x1_0000, P_RX), (STACK_BOTTOM, STACK_TOP - STACK_BOTTOM, P_RW), (VDSO, PAGE, P_RX)] {
        s.set_pages(a, len, p);
        w.set(a, len, p);
    }
    let edges = [0, APP_START, start, BRK_LIMIT, MMAP_START, MMAP_START + PAGE, MMAP_LIMIT, VDSO, STACK_BOTTOM, STACK_TOP, HIGH_START, wend, scratch, APP_END, u64::MAX];
    let lens = [0, 1, PAGE, 2 * PAGE, 16 * PAGE, COPY_CHUNK, COPY_CHUNK + PAGE, MMAP_LIMIT - MMAP_START, limit - MMAP_START + PAGE, u64::MAX];
    let mut live: Vec<(u64, u64)> = Vec::new();
    let mut steps = 0;
    while !i.done() && steps < 40 {
        steps += 1;
        let mut addr = match i.below(5) {
            0 if !live.is_empty() => live[i.below(live.len())].0 + i.below(4) as u64 * PAGE,
            4 => w.brk / PAGE * PAGE, // the break's page
            1 => edges[i.below(edges.len())].wrapping_add(PAGE * i.below(3) as u64).wrapping_sub(PAGE),
            2 => MMAP_START + i.below(w.held.len()) as u64 * PAGE,
            _ => edges[i.below(edges.len())],
        };
        let mut len = match i.below(4) {
            0 => (1 + i.below(40) as u64) * PAGE,
            1 if !live.is_empty() => live[i.below(live.len())].1,
            2 => i.u64() % (4 * COPY_CHUNK),
            _ => lens[i.below(lens.len())],
        };
        let (what, got, want) = match i.u8() % 9 {
            0 => {
                let to = match i.below(4) {
                    0 => w.brk + (i.below(64) as u64) * PAGE / 4,
                    1 => w.brk.saturating_sub(i.below(64) as u64 * PAGE / 3),
                    _ => edges[i.below(edges.len())].wrapping_add(i.below(3) as u64).wrapping_sub(1),
                };
                ("brk", m.brk(&mut s, to), w.brk(to))
            }
            1 | 2 => {
                let prot = i.below(8) as u64;
                let flags = if i.below(8) == 0 { [0, 0x02, 0x20, 0x32][i.below(4)] } else { 0x22 };
                let fd = if i.below(16) == 0 { 3 } else { u64::MAX };
                let r = (m.mmap(&mut s, len, prot, flags, fd), w.mmap(len, prot, flags, fd));
                if r.0 >= 0 {
                    live.push((r.0 as u64, len));
                }
                ("mmap", r.0, r.1)
            }
            3 => ("munmap", m.munmap(&mut s, addr, len), w.munmap(addr, len)),
            4 => {
                let prot = i.below(8) as u64;
                ("mprotect", m.mprotect(&mut s, addr, len, prot), w.mprotect(addr, len, prot))
            }
            5 => {
                let adv = [4, 4, 0, 9][i.below(4)];
                ("madvise", m.madvise(&mut s, addr, len, adv), w.madvise(addr, len, adv))
            }
            6 | 7 => {
                if !live.is_empty() && i.bool() {
                    // A whole mapping the program made.
                    (addr, len) = live[i.below(live.len())];
                }
                let new_len = if i.bool() { (1 + i.below(48) as u64) * PAGE } else { lens[i.below(lens.len())] };
                let flags = i.below(2) as u64;
                let r = (m.mremap(&mut s, addr, len, new_len, flags), w.mremap(addr, len, new_len, flags));
                if r.0 >= 0 {
                    live.push((r.0 as u64, new_len));
                }
                ("mremap", r.0, r.1)
            }
            _ => {
                // The program writes to a page it may write.
                let a = addr.wrapping_add(i.below(PAGE as usize) as u64);
                let b = [1 + i.u8() % 255, 0xa5];
                if a < vis && w.at(a) == P_RW && w.at(a + 1) == P_RW {
                    poke(a, &b);
                    w.bytes.insert(a, b[0]);
                    w.bytes.insert(a + 1, b[1]);
                }
                ("write", 0, 0)
            }
        };
        assert_eq!(got, want, "{what}: the handlers and the model disagree");
        // Every page, every held slot, the break.
        for (k, &p) in w.perm.iter().enumerate() {
            let a = APP_START + k as u64 * PAGE;
            assert_eq!(s.page_perm(a), p, "{what}: page {a:#x}");
        }
        assert_eq!(m.brk(&mut s, 0), w.brk as i64, "{what}: the break");
        for _ in 0..8 {
            // Slots the model says are free: mprotect of one fails unless mapped.
            let k = i.below(w.held.len());
            let a = MMAP_START + k as u64 * PAGE;
            if !w.held[k] && w.at(a) == P_NONE {
                assert_eq!(m.mprotect(&mut s, a, PAGE, 0), -ENOMEM, "{what}: slot {k} should be free");
            }
        }
        // Every byte: those the model says are not zero, and wherever the core wrote.
        for (&a, &b) in &w.bytes {
            assert_eq!(peek(a, 1)[0], b, "{what}: byte at {a:#x}");
        }
        for t in take_touched() {
            if t.write {
                let got = peek(t.addr, t.len as usize);
                for (k, &b) in got.iter().enumerate() {
                    let a = t.addr + k as u64;
                    assert_eq!(b, w.bytes.get(&a).copied().unwrap_or(0), "{what}: byte at {a:#x} after the core wrote there");
                }
            }
        }
    }
});
