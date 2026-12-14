//! Verified reading of a registry tenant's code as the code loader hands it
//! to the core (`core_code`, from object storage: untrusted bytes). The
//! glue (`guest/vfs.rs`, `Tree::parse`) builds the read-only tree mounted
//! at `/.code` from the records this gives back, and checks each name's
//! normal form (verified `policy::normalize`), that no name is there twice,
//! and that no file is also another's directory.
//!
//! The layout: records, one after another to the end, each a name's length
//! (u16 LE), the name, the file's length (u32 LE), the file's bytes.
//!
//! Proven, for every input: it never reads outside `b`; and the records it
//! gives back are exactly the input's, in order, tiling it from its first
//! byte to its last with nothing left over: each one's name and file bytes
//! inside `b`, its lengths the ones its own header gives, its name 1 to
//! `MAX_NAME` bytes of `a-z A-Z 0-9 . _ - /` only; and at most `MAX_FILES`
//! of them.

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// The most files a tenant's code holds.
pub const MAX_FILES: usize = 4096;

/// The longest name.
pub const MAX_NAME: usize = 255;

/// A byte a name may hold: `a-z A-Z 0-9 . _ - /`.
pub open spec fn name_byte(c: u8) -> bool {
    (48 <= c <= 57) || (65 <= c <= 90) || (97 <= c <= 122) || c == 46 || c == 95 || c == 45 || c == 47
}

/// One file's record: where its name and its bytes are in the input.
#[derive(Clone, Copy)]
pub struct Rec {
    pub name: usize,
    pub nlen: usize,
    pub data: usize,
    pub dlen: usize,
}

pub open spec fn le16(b: Seq<u8>, at: int) -> int {
    b[at] as int + 256 * b[at + 1] as int
}

pub open spec fn le32(b: Seq<u8>, at: int) -> int {
    b[at] as int + 256 * b[at + 1] as int + 65536 * b[at + 2] as int + 16777216 * b[at + 3] as int
}

/// Record `r` starts at `at` in `b` and is well formed.
pub open spec fn rec_at(b: Seq<u8>, at: int, r: Rec) -> bool {
    &&& r.name == at + 2
    &&& r.name + r.nlen + 4 == r.data
    &&& r.data + r.dlen <= b.len()
    &&& 0 < r.nlen <= MAX_NAME
    &&& r.nlen == le16(b, at)
    &&& r.dlen == le32(b, r.name + r.nlen)
    &&& forall|i: int| r.name <= i < r.name + r.nlen ==> #[trigger] name_byte(b[i])
}

/// Where the record after `r` starts.
pub open spec fn next(r: Rec) -> int {
    r.data + r.dlen
}

/// `v` is the records of `b`, one after another from its start; `end` is
/// where the last ends.
pub open spec fn tiles(b: Seq<u8>, v: Seq<Rec>, end: int) -> bool {
    &&& v.len() == 0 ==> end == 0
    &&& v.len() > 0 ==> rec_at(b, 0, v[0]) && end == next(v.last())
    &&& forall|i: int| 0 < i < v.len() ==> #[trigger] rec_at(b, next(v[i - 1]), v[i])
}

/// Are the bytes of `b` from `from` to `to` all name bytes?
fn name_ok(b: &[u8], from: usize, to: usize) -> (r: bool)
    requires
        from <= to <= b@.len(),
    ensures
        r <==> forall|i: int| from <= i < to ==> #[trigger] name_byte(b@[i]),
{
    let mut k: usize = from;
    while k < to
        invariant
            from <= k <= to <= b@.len(),
            forall|i: int| from <= i < k ==> #[trigger] name_byte(b@[i]),
        decreases to - k,
    {
        let c = b[k];
        let ok = (48 <= c && c <= 57) || (65 <= c && c <= 90) || (97 <= c && c <= 122) || c == 46 || c == 95 || c == 45 || c == 47;
        if !ok {
            assert(!name_byte(b@[k as int]));
            return false;
        }
        k += 1;
    }
    true
}

/// The record starting at `at`, if one is there whole and well formed.
fn rec(b: &[u8], at: usize) -> (r: Option<Rec>)
    requires
        at <= b@.len(),
    ensures
        r is Some ==> rec_at(b@, at as int, r->Some_0) && next(r->Some_0) > at,
{
    let len = b.len();
    if len - at < 2 {
        return None;
    }
    let nlen = b[at] as usize + 256 * (b[at + 1] as usize);
    let name = at + 2;
    if nlen == 0 || nlen > MAX_NAME || len - name < nlen + 4 {
        return None;
    }
    let s = name + nlen;
    let dlen = b[s] as usize + 256 * (b[s + 1] as usize) + 65536 * (b[s + 2] as usize) + 16777216 * (b[s + 3] as usize);
    let data = s + 4;
    if len - data < dlen {
        return None;
    }
    if !name_ok(b, name, s) {
        return None;
    }
    Some(Rec { name, nlen, data, dlen })
}

/// The records of `b`, or `None` if it is not records end to end (one cut
/// short, a name empty, too long or of another byte), or holds more than
/// `MAX_FILES`.
pub fn records(b: &[u8]) -> (r: Option<Vec<Rec>>)
    ensures
        r is Some ==> r->Some_0@.len() <= MAX_FILES && tiles(b@, r->Some_0@, b@.len() as int),
{
    let mut v: Vec<Rec> = Vec::new();
    let mut at: usize = 0;
    while at < b.len()
        invariant
            at <= b@.len(),
            v@.len() <= MAX_FILES,
            tiles(b@, v@, at as int),
        decreases b@.len() - at,
    {
        if v.len() >= MAX_FILES {
            return None;
        }
        let r = rec(b, at)?;
        let ghost v0 = v@;
        v.push(r);
        proof {
            assert(v@.last() == r);
            assert forall|i: int| 0 < i < v@.len() implies #[trigger] rec_at(b@, next(v@[i - 1]), v@[i]) by {
                if i < v0.len() {
                    assert(v@[i] == v0[i] && v@[i - 1] == v0[i - 1]);
                } else if v0.len() > 0 {
                    assert(v@[i - 1] == v0.last());
                }
            }
            if v0.len() > 0 {
                assert(v@[0] == v0[0]);
            }
        }
        at = r.data + r.dlen;
    }
    Some(v)
}

} // verus!
