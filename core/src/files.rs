//! Verified storage behind each container's writable filesystem overlay
//! (`guest/vfs.rs`): the bytes of every file a container creates or changes,
//! and the limits on them.
//!
//! The fields are private, so the unverified glue (which maps names to file
//! numbers) can only go through the functions below. Proven, for every
//! sequence of calls and every offset and length a container passes:
//!
//! * **Disk limits.** The overlay never holds more than its cap in all
//!   (`MAX_BYTES` at most; the core sets a smaller cap per container with
//!   `with_cap`, so that the overlay fits in the container's heap share), no file is ever longer than `MAX_FILE`, and files plus directories
//!   never number more than `MAX_ENTRIES`. The byte count the limit is
//!   checked against is always exactly the sum of the files' lengths (it
//!   cannot drift, so a container cannot free bytes it does not hold or grow
//!   a file without paying for it). A refused request changes nothing.
//! * **In bounds.** A read returns exactly the bytes of the file in
//!   `[off, off + len)`, cut at its end; a write puts exactly the given
//!   bytes at `off`, zero-filling any gap, and touches nothing else; no
//!   offset or length, however large, overflows, reads past the file or
//!   panics. `span` does the same for the read-only base image.
//!
//! Each container has its own `Store` (inside its own `Vfs`), so one
//! container's file numbers never reach another's files.

#![allow(unused_imports)]

use alloc::vec::Vec;
use crate::pages::Pages;
use vstd::prelude::*;

verus! {

pub const MAX_ENTRIES: u64 = 128;
/// The most any store may hold, and the longest any file may be.
pub const MAX_FILE: usize = 0x4000_0000;
pub const MAX_BYTES: u64 = 0x4000_0000;
/// A store of up to `SMALL_BYTES` (every store, unless `with_cap` is asked
/// for more) holds files of at most `SMALL_FILE`.
pub const SMALL_FILE: usize = 0x80_0000;
pub const SMALL_BYTES: u64 = 0x100_0000;

pub const ENOSPC: i64 = 28;
pub const EFBIG: i64 = 27;
pub const ENOENT: i64 = 2;

pub open spec fn flen(x: Option<Pages>) -> int {
    match x {
        Some(v) => v@.len() as int,
        None => 0,
    }
}

pub open spec fn flive(x: Option<Pages>) -> int {
    if x is Some { 1 } else { 0 }
}

/// The bytes held by all files.
pub open spec fn total(s: Seq<Option<Pages>>) -> int
    decreases s.len(),
{
    if s.len() == 0 { 0 } else { total(s.drop_last()) + flen(s.last()) }
}

/// The number of files.
pub open spec fn nlive(s: Seq<Option<Pages>>) -> int
    decreases s.len(),
{
    if s.len() == 0 { 0 } else { nlive(s.drop_last()) + flive(s.last()) }
}

proof fn lemma_update(s: Seq<Option<Pages>>, i: int, x: Option<Pages>)
    requires
        0 <= i < s.len(),
    ensures
        total(s.update(i, x)) == total(s) - flen(s[i]) + flen(x),
        nlive(s.update(i, x)) == nlive(s) - flive(s[i]) + flive(x),
    decreases s.len(),
{
    let t = s.update(i, x);
    if i == s.len() - 1 {
        assert(t.drop_last() =~= s.drop_last());
    } else {
        lemma_update(s.drop_last(), i, x);
        assert(t.drop_last() =~= s.drop_last().update(i, x));
    }
}

proof fn lemma_push(s: Seq<Option<Pages>>, x: Option<Pages>)
    ensures
        total(s.push(x)) == total(s) + flen(x),
        nlive(s.push(x)) == nlive(s) + flive(x),
{
    assert(s.push(x).drop_last() =~= s);
}

proof fn lemma_bounds(s: Seq<Option<Pages>>, i: int)
    requires
        0 <= i < s.len(),
    ensures
        total(s) >= flen(s[i]),
        nlive(s) >= flive(s[i]),
        total(s) >= 0,
        nlive(s) >= 0,
    decreases s.len(),
{
    lemma_nonneg(s.drop_last());
    lemma_nonneg(s);
    if i < s.len() - 1 {
        lemma_bounds(s.drop_last(), i);
        assert(s.drop_last()[i] == s[i]);
    }
}

proof fn lemma_nonneg(s: Seq<Option<Pages>>)
    ensures
        total(s) >= 0,
        nlive(s) >= 0,
        nlive(s) <= s.len(),
    decreases s.len(),
{
    if s.len() > 0 {
        lemma_nonneg(s.drop_last());
    }
}

/// Every slot live: then there are as many files as slots.
proof fn lemma_all_live(s: Seq<Option<Pages>>)
    requires
        forall|i: int| 0 <= i < s.len() ==> s[i] is Some,
    ensures
        nlive(s) == s.len(),
    decreases s.len(),
{
    if s.len() > 0 {
        lemma_all_live(s.drop_last());
    }
}

/// What a write of `data` at `off` makes of a file holding `old`.
pub open spec fn written(old: Seq<u8>, off: int, data: Seq<u8>) -> Seq<u8> {
    let end = off + data.len();
    let n = if end > old.len() { end } else { old.len() as int };
    Seq::new(n as nat, |i: int| if off <= i < end { data[i - off] } else if i < old.len() { old[i] } else { 0u8 })
}

/// What `[off, off + len)` of a file of `size` bytes is, cut at its end.
pub open spec fn span_of(off: int, len: int, size: int) -> (int, int) {
    let a = if off < size { off } else { size };
    let b = if off + len < size { off + len } else { size };
    (a, if b < a { a } else { b })
}

/// The part of a `size`-byte file that a read of `len` bytes at `off` covers.
pub fn span(off: u64, len: usize, size: usize) -> (r: (usize, usize))
    ensures
        r.0 <= r.1 <= size,
        r.1 - r.0 <= len,
        (r.0 as int, r.1 as int) == span_of(off as int, len as int, size as int),
{
    let a: usize = if off < size as u64 { off as usize } else { size };
    let b: usize = if len < size - a { a + len } else { size };
    (a, b)
}

pub struct Store {
    f: Vec<Option<Pages>>,
    used: u64,
    dirs: u64,
    /// Bytes this store may hold, at most `MAX_BYTES`.
    cap: u64,
    /// The longest a file may be, at most `MAX_FILE`.
    max_file: usize,
}

impl Store {
    pub closed spec fn wf(self) -> bool {
        &&& self.used as int == total(self.f@)
        &&& self.cap <= MAX_BYTES
        &&& self.max_file <= MAX_FILE
        &&& self.used <= self.cap
        &&& nlive(self.f@) + self.dirs <= MAX_ENTRIES
        &&& self.f@.len() <= MAX_ENTRIES
        &&& forall|i: int| 0 <= i < self.f@.len() ==> flen(#[trigger] self.f@[i]) <= self.max_file
    }

    /// The longest a file in this store may be.
    pub closed spec fn max_file(self) -> int {
        self.max_file as int
    }

    /// The files' contents, by number (`None`: no such file).
    pub closed spec fn files(self) -> Seq<Option<Pages>> {
        self.f@
    }

    pub closed spec fn bytes(self) -> int {
        total(self.f@)
    }

    /// The most bytes this store will ever hold.
    pub closed spec fn cap(self) -> int {
        self.cap as int
    }

    pub closed spec fn entries(self) -> int {
        nlive(self.f@) + self.dirs
    }

    pub open spec fn has(self, id: int) -> bool {
        0 <= id < self.files().len() && self.files()[id] is Some
    }

    pub open spec fn content(self, id: int) -> Seq<u8> {
        self.files()[id]->Some_0@
    }

    /// The limits, for any store the functions here can produce.
    pub proof fn lemma_limits(self)
        requires
            self.wf(),
        ensures
            self.bytes() <= self.cap(),
            self.cap() <= MAX_BYTES,
            self.entries() <= MAX_ENTRIES,
            self.max_file() <= MAX_FILE,
            forall|i: int| self.has(i) ==> #[trigger] self.content(i).len() <= self.max_file(),
    {
        assert forall|i: int| self.has(i) implies #[trigger] self.content(i).len() <= self.max_file() by {
            assert(flen(self.f@[i]) <= self.max_file);
        }
    }

    pub fn new() -> (s: Store)
        ensures
            s.wf(),
            s.files().len() == 0,
            s.entries() == 0,
            s.cap() == SMALL_BYTES,
            s.max_file() == SMALL_FILE,
    {
        Store { f: Vec::new(), used: 0, dirs: 0, cap: SMALL_BYTES, max_file: SMALL_FILE }
    }

    /// An empty store that holds at most `cap` bytes (and never more than
    /// `MAX_BYTES`, whatever `cap` says). A store of more than `SMALL_BYTES`
    /// may hold files up to `MAX_FILE`; a smaller one, up to `SMALL_FILE`.
    pub fn with_cap(cap: u64) -> (s: Store)
        ensures
            s.wf(),
            s.files().len() == 0,
            s.entries() == 0,
            s.cap() == if cap < MAX_BYTES { cap as int } else { MAX_BYTES as int },
            s.max_file() == if cap > SMALL_BYTES { MAX_FILE as int } else { SMALL_FILE as int },
    {
        let c = if cap < MAX_BYTES { cap } else { MAX_BYTES };
        let m = if cap > SMALL_BYTES { MAX_FILE } else { SMALL_FILE };
        Store { f: Vec::new(), used: 0, dirs: 0, cap: c, max_file: m }
    }

    /// The store's cap in bytes.
    pub fn cap_bytes(&self) -> (r: u64)
        requires
            self.wf(),
        ensures
            r == self.cap(),
    {
        self.cap
    }

    pub fn used(&self) -> (r: u64)
        requires
            self.wf(),
        ensures
            r == self.bytes(),
    {
        self.used
    }

    fn entry_room(&self) -> (r: bool)
        requires
            self.wf(),
        ensures
            r == (self.entries() < MAX_ENTRIES),
    {
        proof { lemma_nonneg(self.f@); }
        let n = self.count();
        n + self.dirs < MAX_ENTRIES
    }

    fn count(&self) -> (n: u64)
        requires
            self.wf(),
        ensures
            n == nlive(self.f@),
    {
        let mut i: usize = 0;
        let mut n: u64 = 0;
        while i < self.f.len()
            invariant
                self.wf(),
                i <= self.f@.len(),
                n == nlive(self.f@.subrange(0, i as int)),
                n <= i,
            decreases self.f@.len() - i,
        {
            proof {
                let s = self.f@.subrange(0, i as int + 1);
                assert(s.drop_last() =~= self.f@.subrange(0, i as int));
                lemma_nonneg(self.f@.subrange(0, i as int));
            }
            if self.f[i].is_some() {
                n = n + 1;
            }
            i += 1;
        }
        proof { assert(self.f@.subrange(0, self.f@.len() as int) =~= self.f@); }
        n
    }

    /// A new file holding `data` (empty for a new file, a base file's bytes
    /// when it is first changed). Refused, changing nothing, when there is no
    /// room for one more entry, `data` is over `MAX_FILE` or over the bytes left.
    pub fn create(&mut self, data: &[u8]) -> (r: Result<usize, i64>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            match r {
                Ok(id) => {
                    &&& id < final(self).files().len()
                    &&& (id < old(self).files().len() ==> old(self).files()[id as int] is None)
                    &&& final(self).has(id as int)
                    &&& final(self).content(id as int) == data@
                    &&& forall|j: int| 0 <= j < old(self).files().len() && j != id ==> final(self).files()[j] == old(self).files()[j]
                    &&& final(self).entries() == old(self).entries() + 1
                    &&& final(self).bytes() == old(self).bytes() + data@.len()
                },
                Err(_) => final(self).files() == old(self).files() && final(self).entries() == old(self).entries(),
            },
    {
        if !self.entry_room() {
            return Err(ENOSPC);
        }
        if data.len() > self.max_file {
            return Err(EFBIG);
        }
        if data.len() as u64 > self.cap - self.used {
            return Err(ENOSPC);
        }
        let v = Pages::from_slice(data);
        let n = self.f.len();
        let mut i: usize = 0;
        while i < n
            invariant
                n == self.f@.len(),
                i <= n,
                self.f@ == old(self).f@,
                self.used == old(self).used,
                self.dirs == old(self).dirs,
                old(self).wf(),
                forall|j: int| 0 <= j < i ==> self.f@[j] is Some,
            ensures
                i <= n,
                self.f@ == old(self).f@,
                self.used == old(self).used,
                self.dirs == old(self).dirs,
                i < n ==> self.f@[i as int] is None,
                forall|j: int| 0 <= j < i ==> self.f@[j] is Some,
            decreases n - i,
        {
            if self.f[i].is_none() {
                break;
            }
            i += 1;
        }
        let ghost s0 = self.f@;
        let ghost nv = Some(v);
        proof {
            lemma_nonneg(s0);
            assert(flen(nv) == data@.len());
            assert(flive(nv) == 1);
        }
        if i < n {
            self.f.set(i, Some(v));
            proof {
                lemma_update(s0, i as int, nv);
                assert(self.f@ == s0.update(i as int, nv));
                assert(flive(s0[i as int]) == 0 && flen(s0[i as int]) == 0);
            }
        } else {
            proof {
                lemma_all_live(s0);
                assert(n < MAX_ENTRIES);
                lemma_push(s0, nv);
                assert(self.f@ == s0);
            }
            self.f.push(Some(v));
            proof {
                assert(self.f@ == s0.push(nv));
            }
        }
        self.used = self.used + data.len() as u64;
        proof {
            assert(total(self.f@) == total(s0) + data@.len());
            assert(nlive(self.f@) == nlive(s0) + 1);
            assert(self.f@[i as int] == nv);
        }
        proof {
            assert forall|j: int| 0 <= j < self.f@.len() implies flen(#[trigger] self.f@[j]) <= self.max_file by {
                if j != i as int {
                    assert(self.f@[j] == s0[j]);
                }
            }
        }
        Ok(i)
    }

    /// File `id`'s length.
    pub fn size(&self, id: usize) -> (r: Option<usize>)
        requires
            self.wf(),
        ensures
            r is Some <==> self.has(id as int),
            r matches Some(n) ==> n == self.content(id as int).len() && n <= MAX_FILE,
    {
        if id < self.f.len() {
            match &self.f[id] {
                Some(d) => Some(d.len()),
                None => None,
            }
        } else {
            None
        }
    }

    /// Up to `len` bytes of file `id` from `off`: exactly `[off, off + len)`, cut at the end.
    pub fn read(&self, id: usize, off: u64, len: usize) -> (r: Option<Vec<u8>>)
        requires
            self.wf(),
        ensures
            r is Some <==> self.has(id as int),
            r matches Some(out) ==> {
                let (a, b) = span_of(off as int, len as int, self.content(id as int).len() as int);
                out@ == self.content(id as int).subrange(a, b)
            },
    {
        if id >= self.f.len() {
            return None;
        }
        match &self.f[id] {
            Some(d) => {
                let (a, b) = span(off, len, d.len());
                let mut out: Vec<u8> = Vec::new();
                let mut k = a;
                while k < b
                    invariant
                        a <= k <= b,
                        b <= d@.len(),
                        out@ == d@.subrange(a as int, k as int),
                    decreases b - k,
                {
                    out.push(d.get(k));
                    proof {
                        assert(out@ =~= d@.subrange(a as int, k as int + 1));
                    }
                    k += 1;
                }
                Some(out)
            },
            None => None,
        }
    }

    /// Write `data` at `off` in file `id`, growing it (zero-filled) if needed.
    /// Refused, changing nothing, if the file does not exist, the end is past
    /// `MAX_FILE`, or growing it would go over the store's cap.
    pub fn write(&mut self, id: usize, off: u64, data: &[u8]) -> (r: Result<usize, i64>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).entries() == old(self).entries(),
            final(self).files().len() == old(self).files().len(),
            forall|j: int| 0 <= j < old(self).files().len() && j != id ==> final(self).files()[j] == old(self).files()[j],
            match r {
                Ok(n) => {
                    &&& n == data@.len()
                    &&& old(self).has(id as int)
                    &&& final(self).has(id as int)
                    &&& final(self).content(id as int) == written(old(self).content(id as int), off as int, data@)
                },
                Err(_) => final(self).files() == old(self).files(),
            },
    {
        if id >= self.f.len() || self.f[id].is_none() {
            return Err(ENOENT);
        }
        if off > self.max_file as u64 || data.len() > self.max_file - off as usize {
            return Err(EFBIG);
        }
        let start = off as usize;
        let end = start + data.len();
        let old_len = match &self.f[id] {
            Some(d) => d.len(),
            None => 0,
        };
        proof {
            lemma_bounds(self.f@, id as int);
        }
        let grow: u64 = if end > old_len { (end - old_len) as u64 } else { 0 };
        if grow > self.cap - self.used {
            return Err(ENOSPC);
        }
        let ghost s0 = self.f@;
        let ghost od = self.f@[id as int]->Some_0@;
        let mut cur: Option<Pages> = None;
        self.f.set_and_swap(id, &mut cur);
        let mut d = match cur {
            Some(d) => d,
            None => Pages::new(),
        };
        assert(d@ == od);
        // A gap between the old end and `start` reads as zeros.
        if d.len() < end {
            d.grow(end);
        }
        let mut k: usize = 0;
        let ghost grown = d@;
        while k < data.len()
            invariant
                start + data@.len() == end,
                end <= d@.len(),
                d@.len() == grown.len(),
                k <= data@.len(),
                forall|i: int| 0 <= i < d@.len() ==> d@[i] == (if start <= i < start + k { data@[i - start] } else { grown[i] }),
            decreases data@.len() - k,
        {
            d.set(start + k, data[k]);
            k += 1;
        }
        proof {
            let w = written(od, off as int, data@);
            assert(grown.len() == w.len());
            assert forall|i: int| 0 <= i < w.len() implies d@[i] == w[i] by {
                if !(start <= i < end) && i < od.len() {
                    assert(grown.subrange(0, old_len as int)[i] == od[i]);
                }
            }
            assert(d@ =~= w);
        }
        let ghost nd = Some(d);
        self.f.set(id, Some(d));
        proof {
            lemma_update(s0, id as int, nd);
            assert(self.f@ == s0.update(id as int, nd));
        }
        self.used = self.used + grow;
        proof {
            assert forall|j: int| 0 <= j < self.f@.len() implies flen(#[trigger] self.f@[j]) <= self.max_file by {
                if j != id as int {
                    assert(self.f@[j] == s0[j]);
                }
            }
        }
        Ok(data.len())
    }

    /// Make file `id` exactly `len` bytes long (cut, or zero-filled).
    pub fn truncate(&mut self, id: usize, len: u64) -> (r: Result<(), i64>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).entries() == old(self).entries(),
            final(self).files().len() == old(self).files().len(),
            forall|j: int| 0 <= j < old(self).files().len() && j != id ==> final(self).files()[j] == old(self).files()[j],
            match r {
                Ok(_) => {
                    &&& old(self).has(id as int)
                    &&& final(self).has(id as int)
                    &&& final(self).content(id as int).len() == len
                    &&& forall|i: int| 0 <= i < len ==> #[trigger] final(self).content(id as int)[i] == (if i < old(self).content(id as int).len() { old(self).content(id as int)[i] } else { 0u8 })
                },
                Err(_) => final(self).files() == old(self).files(),
            },
    {
        if id >= self.f.len() || self.f[id].is_none() {
            return Err(ENOENT);
        }
        if len > self.max_file as u64 {
            return Err(EFBIG);
        }
        let n = len as usize;
        let old_len = match &self.f[id] {
            Some(d) => d.len(),
            None => 0,
        };
        proof {
            lemma_bounds(self.f@, id as int);
        }
        if n > old_len && (n - old_len) as u64 > self.cap - self.used {
            return Err(ENOSPC);
        }
        let ghost s0 = self.f@;
        let ghost od = self.f@[id as int]->Some_0@;
        let mut cur: Option<Pages> = None;
        self.f.set_and_swap(id, &mut cur);
        let mut d = match cur {
            Some(d) => d,
            None => Pages::new(),
        };
        if n <= old_len {
            d.truncate(n);
        } else {
            d.grow(n);
            proof {
                assert forall|i: int| 0 <= i < old_len implies d@[i] == od[i] by {
                    assert(d@.subrange(0, old_len as int)[i] == od[i]);
                }
            }
        }
        proof {
            assert(d@.len() == n);
        }
        let ghost nd = Some(d);
        self.f.set(id, Some(d));
        proof {
            lemma_update(s0, id as int, nd);
            assert(self.f@ == s0.update(id as int, nd));
            assert(flen(nd) == n);
            assert(flen(s0[id as int]) == old_len);
            assert(flive(nd) == 1 && flive(s0[id as int]) == 1);
        }
        if n > old_len {
            self.used = self.used + (n - old_len) as u64;
        } else {
            self.used = self.used - (old_len - n) as u64;
        }
        proof {
            assert forall|j: int| 0 <= j < self.f@.len() implies flen(#[trigger] self.f@[j]) <= self.max_file by {
                if j != id as int {
                    assert(self.f@[j] == s0[j]);
                }
            }
        }
        Ok(())
    }

    /// Delete file `id`: its bytes and its entry are given back.
    pub fn remove(&mut self, id: usize) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            r == old(self).has(id as int),
            final(self).files() == (if r { old(self).files().update(id as int, None) } else { old(self).files() }),
            r ==> final(self).entries() == old(self).entries() - 1,
            r ==> final(self).bytes() == old(self).bytes() - old(self).content(id as int).len(),
            !r ==> final(self).entries() == old(self).entries(),
    {
        if id >= self.f.len() || self.f[id].is_none() {
            return false;
        }
        let n = match &self.f[id] {
            Some(d) => d.len(),
            None => 0,
        };
        let ghost s0 = self.f@;
        proof {
            lemma_bounds(s0, id as int);
            lemma_update(s0, id as int, None);
        }
        self.f.set(id, None);
        self.used = self.used - n as u64;
        proof {
            assert forall|j: int| 0 <= j < self.f@.len() implies flen(#[trigger] self.f@[j]) <= self.max_file by {
                if j != id as int {
                    assert(self.f@[j] == s0[j]);
                }
            }
        }
        true
    }

    /// One more directory, if there is room for an entry.
    pub fn add_dir(&mut self) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).files() == old(self).files(),
            r == (old(self).entries() < MAX_ENTRIES),
            final(self).entries() == old(self).entries() + if r { 1int } else { 0int },
    {
        proof { lemma_nonneg(self.f@); }
        if self.entry_room() {
            self.dirs = self.dirs + 1;
            true
        } else {
            false
        }
    }

    /// One directory fewer.
    pub fn drop_dir(&mut self)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).files() == old(self).files(),
            final(self).entries() <= old(self).entries(),
    {
        if self.dirs > 0 {
            self.dirs = self.dirs - 1;
        }
    }
}

} // verus!
