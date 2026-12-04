//! Verified front of the edge proxy: which backend pool a TLS connection
//! goes to, read from its ClientHello without decrypting anything.
//!
//! The edge proxy (`guest/linux/edge`, an ordinary tenant process) accepts a
//! connection, reads the client's first bytes, and asks `decide` where to
//! send them. `decide` parses the outer ClientHello (the one on the wire)
//! and reads two things from it:
//!
//! * the **server name** (SNI). With Encrypted ClientHello (ECH, RFC 9849)
//!   this is the outer name, the `public_name` of the ECH configuration the
//!   client used, not the name it really wants;
//! * the **ECH `config_id`**, if the client sent the `encrypted_client_hello`
//!   extension. It is one byte naming which ECH key the client encrypted the
//!   inner ClientHello under. The pool that holds that key decrypts it.
//!
//! The proxy never holds an ECH key and never decrypts: the encrypted inner
//! ClientHello and everything after it go to the backend unchanged.
//!
//! Proven here, for every byte string a client can send:
//!
//! * **No panic, no read outside the input, no wraparound.** Every length the
//!   client sends is checked against what is really there before it is used,
//!   and the input is capped at `MAX_PEEK` bytes.
//! * **What is read is where TLS puts it.** A server name lies inside the
//!   record, inside the ClientHello, after its fixed fields, and is a valid
//!   host name of at most 253 bytes; a `config_id` is the byte at its place in
//!   an outer `encrypted_client_hello` extension whose fields fill it exactly.
//! * **The decision depends only on the name and the ECH fields read**
//!   (`selects`), and it is a function of them: one pool per (name,
//!   config_id) rule, one per name rule (`lemma_selects_functional`).
//! * **Rules, in order:** an ECH rule for (outer name, `config_id`); else a
//!   name rule for the outer name; else the default pool, if there is one.
//!   A ClientHello whose ECH extension is the *inner* kind is refused: it
//!   must never be seen on the wire (RFC 9849 §7.1).
//!
//! Not proven, and not safety properties: that a ClientHello with the same
//! extension twice is refused (RFC 8446 §4.2; tested), and that the parse
//! agrees with a TLS library's on every input (a client chooses its name and `config_id`
//! freely anyway), and which healthy member of a pool gets the connection
//! (`guest/linux/edge`).

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// The most bytes looked at before deciding: one TLS record and its header.
pub const MAX_PEEK: usize = 16 * 1024 + 5;
/// The longest host name (DNS).
pub const MAX_NAME: usize = 253;
/// Rules in a table.
pub const MAX_RULES: usize = 256;
/// The `config_id` slot of a name rule: matches with or without ECH.
pub const ANY: u16 = 256;
/// `encrypted_client_hello` (RFC 9849 §11.1).
pub const EXT_ECH: usize = 0xfe0d;

/// The ECH extension of a ClientHello, as sent.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Ech {
    /// No `encrypted_client_hello` extension.
    Absent,
    /// An outer ECH extension: the HPKE suite and the key's `config_id`.
    Outer { config_id: u8, kdf: u16, aead: u16 },
    /// The inner kind, which a client never sends in the clear.
    Inner,
}

/// What `decide` reads from a ClientHello.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Fields {
    /// A server name is `m[start .. start + len]`.
    pub has_name: bool,
    pub start: usize,
    pub len: usize,
    pub ech: Ech,
}

/// What the first bytes of a connection say.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Hello {
    Got(Fields),
    /// Not a whole ClientHello yet: read more (up to `MAX_PEEK`).
    NeedMore,
    /// Not TLS, malformed, or too long.
    Bad,
}

pub open spec fn be16(m: Seq<u8>, at: int) -> int {
    m[at] as int * 256 + m[at + 1] as int
}

fn get16(m: &[u8], at: usize) -> (r: usize)
    requires
        at + 2 <= m@.len(),
    ensures
        r == be16(m@, at as int),
        r < 65536,
{
    m[at] as usize * 256 + m[at + 1] as usize
}

// ---------------------------------------------------------------- names --

pub open spec fn name_byte(b: u8) -> bool {
    (97 <= b <= 122) || (65 <= b <= 90) || (48 <= b <= 57) || b == 46 || b == 45
}

pub open spec fn valid_name(s: Seq<u8>) -> bool {
    &&& 1 <= s.len() <= MAX_NAME
    &&& forall|i: int| 0 <= i < s.len() ==> name_byte(#[trigger] s[i])
}

pub open spec fn lower(b: u8) -> u8 {
    if 65 <= b <= 90 { (b + 32) as u8 } else { b }
}

fn low(b: u8) -> (r: u8)
    ensures
        r == lower(b),
{
    if b >= 65 && b <= 90 { b + 32 } else { b }
}

/// `s` in lower case.
pub open spec fn lower_seq(s: Seq<u8>) -> Seq<u8> {
    s.map_values(|b: u8| lower(b))
}

/// Is `m[start .. start + len]` a valid host name?
pub fn valid(m: &[u8], start: usize, len: usize) -> (r: bool)
    requires
        start + len <= m@.len(),
    ensures
        r == valid_name(m@.subrange(start as int, start + len)),
{
    if len == 0 || len > MAX_NAME {
        return false;
    }
    let n = m.len();
    let mut i = 0;
    while i < len
        invariant
            i <= len,
            n == m@.len(),
            start + len <= m@.len(),
            forall|j: int| 0 <= j < i ==> name_byte(#[trigger] m@.subrange(start as int, start + len)[j]),
        decreases len - i,
    {
        let b = m[start + i];
        if !((b >= 97 && b <= 122) || (b >= 65 && b <= 90) || (b >= 48 && b <= 57) || b == 46 || b == 45) {
            assert(!name_byte(m@.subrange(start as int, start + len)[i as int]));
            return false;
        }
        i += 1;
    }
    true
}

/// `a` is `m[start .. start + len]` in lower case.
fn eq_lower(a: &Vec<u8>, m: &[u8], start: usize, len: usize) -> (r: bool)
    requires
        start + len <= m@.len(),
    ensures
        r == (a@ == lower_seq(m@.subrange(start as int, start + len))),
{
    let ghost want = lower_seq(m@.subrange(start as int, start + len));
    if a.len() != len {
        return false;
    }
    let n = m.len();
    let mut i = 0;
    while i < len
        invariant
            i <= len,
            n == m@.len(),
            a@.len() == len,
            start + len <= m@.len(),
            want == lower_seq(m@.subrange(start as int, start + len)),
            want.len() == len,
            forall|j: int| 0 <= j < i ==> a@[j] == #[trigger] want[j],
        decreases len - i,
    {
        if a[i] != low(m[start + i]) {
            assert(a@[i as int] != want[i as int]);
            return false;
        }
        i += 1;
    }
    assert(a@ =~= want);
    true
}

// ----------------------------------------------------------- ClientHello --

/// The record and handshake framing every `Got` was read from: a handshake
/// record (type 22) carrying a ClientHello (type 1) that fits inside it.
pub open spec fn framed(m: Seq<u8>) -> bool {
    &&& m.len() >= 9
    &&& m[0] == 22u8
    &&& m[5] == 1u8
    &&& 5 + be16(m, 3) <= m.len()
    &&& 9 + (m[6] as int * 65536 + be16(m, 7)) <= 5 + be16(m, 3)
}

/// The end of the ClientHello in a framed record.
pub open spec fn hello_end(m: Seq<u8>) -> int {
    9 + (m[6] as int * 65536 + be16(m, 7))
}

/// A `config_id` and suite read from an outer ECH extension whose body is
/// `m[body .. body + blen]`: type 0, the suite, the id, then `enc` and
/// `payload` (non-empty), each with its 2-byte length, filling it exactly.
pub open spec fn ech_outer_at(m: Seq<u8>, body: int, blen: int, config_id: u8, kdf: u16, aead: u16) -> bool {
    &&& 0 <= body
    &&& body + blen <= m.len()
    &&& blen >= 10
    &&& m[body] == 0u8
    &&& kdf as int == be16(m, body + 1)
    &&& aead as int == be16(m, body + 3)
    &&& config_id == m[body + 5]
    &&& body + 6 + 2 + be16(m, body + 6) + 2 <= body + blen
    &&& {
        let pl = body + 6 + 2 + be16(m, body + 6);
        &&& be16(m, pl) >= 1
        &&& pl + 2 + be16(m, pl) == body + blen
    }
}

/// What a `Got` promises about the input it came from.
pub open spec fn fields_in(f: Fields, m: Seq<u8>) -> bool {
    &&& framed(m)
    &&& f.has_name ==> {
        &&& 9 + 2 + 32 + 1 <= f.start
        &&& f.start + f.len <= hello_end(m)
        &&& valid_name(m.subrange(f.start as int, f.start + f.len))
    }
    &&& !f.has_name ==> f.start == 0 && f.len == 0
    &&& match f.ech {
        Ech::Outer { config_id, kdf, aead } => exists|body: int, blen: int|
            9 + 2 + 32 + 1 <= body && body + blen <= hello_end(m)
            && #[trigger] ech_outer_at(m, body, blen, config_id, kdf, aead),
        _ => true,
    }
}

/// The server_name extension's body `m[body .. body + blen]`: the first
/// entry's host name, if it is a valid one.
fn sni_ext(m: &[u8], body: usize, blen: usize) -> (r: Option<(usize, usize)>)
    requires
        body + blen <= m@.len(),
        m@.len() <= MAX_PEEK,
    ensures
        match r {
            Some((s, l)) => body + 5 <= s && s + l <= body + blen && valid_name(m@.subrange(s as int, s + l)),
            None => true,
        },
{
    if blen < 2 {
        return None;
    }
    let list_end = body + 2 + get16(m, body);
    if list_end > body + blen {
        return None;
    }
    let q = body + 2;
    if q + 3 > list_end || m[q] != 0 {
        return None;
    }
    let nlen = get16(m, q + 1);
    if q + 3 + nlen > list_end || nlen == 0 || nlen > MAX_NAME {
        return None;
    }
    if !valid(m, q + 3, nlen) {
        return None;
    }
    Some((q + 3, nlen))
}

/// The encrypted_client_hello extension's body `m[body .. body + blen]`.
fn ech_ext(m: &[u8], body: usize, blen: usize) -> (r: Option<Ech>)
    requires
        body + blen <= m@.len(),
        m@.len() <= MAX_PEEK,
    ensures
        match r {
            Some(Ech::Outer { config_id, kdf, aead }) => ech_outer_at(m@, body as int, blen as int, config_id, kdf, aead),
            Some(Ech::Inner) => blen == 1 && m@[body as int] == 1u8,
            Some(Ech::Absent) => false,
            None => true,
        },
{
    if blen < 1 {
        return None;
    }
    let ty = m[body];
    if ty == 1 {
        return if blen == 1 { Some(Ech::Inner) } else { None };
    }
    if ty != 0 || blen < 10 {
        return None;
    }
    let kdf = get16(m, body + 1) as u16;
    let aead = get16(m, body + 3) as u16;
    let config_id = m[body + 5];
    let enc_end = body + 6 + 2 + get16(m, body + 6);
    if enc_end + 2 > body + blen {
        return None;
    }
    let plen = get16(m, enc_end);
    if plen < 1 || enc_end + 2 + plen != body + blen {
        return None;
    }
    Some(Ech::Outer { config_id, kdf, aead })
}

/// Read the server name and ECH fields from the outer TLS ClientHello at
/// the start of `m` (the first bytes of a connection).
pub fn client_hello(m: &[u8]) -> (r: Hello)
    ensures
        match r {
            Hello::Got(f) => fields_in(f, m@),
            _ => true,
        },
{
    if m.len() > MAX_PEEK {
        return Hello::Bad;
    }
    if m.len() < 5 {
        return if m.len() >= 1 && m[0] != 22 { Hello::Bad } else { Hello::NeedMore };
    }
    if m[0] != 22 {
        return Hello::Bad;
    }
    let rec = get16(m, 3);
    if rec > MAX_PEEK - 5 {
        return Hello::Bad;
    }
    let rec_end = 5 + rec;
    if m.len() < rec_end {
        return Hello::NeedMore;
    }
    if rec < 4 || m[5] != 1 {
        return Hello::Bad;
    }
    // The ClientHello must fit in this one record (no fragmented hellos).
    let hs = m[6] as usize * 65536 + get16(m, 7);
    let hs_end = 9 + hs;
    if hs_end > rec_end {
        return Hello::Bad;
    }
    assert(framed(m@));
    // legacy_version (2) and random (32), then session id, cipher suites, compression.
    let mut p: usize = 9 + 2 + 32;
    if p + 1 > hs_end {
        return Hello::Bad;
    }
    p = p + 1 + m[p] as usize;
    if p + 2 > hs_end {
        return Hello::Bad;
    }
    p = p + 2 + get16(m, p);
    if p + 1 > hs_end {
        return Hello::Bad;
    }
    p = p + 1 + m[p] as usize;
    let none = Fields { has_name: false, start: 0, len: 0, ech: Ech::Absent };
    if p == hs_end {
        return Hello::Got(none); // no extensions at all
    }
    if p + 2 > hs_end {
        return Hello::Bad;
    }
    let ext_end = p + 2 + get16(m, p);
    if ext_end != hs_end {
        return Hello::Bad;
    }
    p = p + 2;
    let mut f = none;
    let mut seen_sni = false;
    while p + 4 <= ext_end
        invariant
            ext_end == hs_end,
            hs_end <= rec_end,
            rec_end <= m@.len(),
            m@.len() <= MAX_PEEK,
            9 + 2 + 32 + 1 <= p,
            p <= ext_end,
            hs_end == hello_end(m@),
            framed(m@),
            fields_in(f, m@),
            !seen_sni ==> !f.has_name,
        decreases ext_end - p,
    {
        let ty = get16(m, p);
        let body = p + 4;
        let blen = get16(m, p + 2);
        if body + blen > ext_end {
            return Hello::Bad;
        }
        if ty == 0 {
            if seen_sni {
                return Hello::Bad; // the same extension twice
            }
            seen_sni = true;
            match sni_ext(m, body, blen) {
                Some((s, l)) => {
                    f = Fields { has_name: true, start: s, len: l, ech: f.ech };
                },
                None => return Hello::Bad,
            }
        } else if ty == EXT_ECH {
            match f.ech {
                Ech::Absent => {},
                _ => return Hello::Bad, // the same extension twice
            }
            match ech_ext(m, body, blen) {
                Some(e) => {
                    proof {
                        if let Ech::Outer { config_id, kdf, aead } = e {
                            assert(ech_outer_at(m@, body as int, blen as int, config_id, kdf, aead));
                        }
                    }
                    f = Fields { ech: e, ..f };
                },
                None => return Hello::Bad,
            }
        }
        p = body + blen;
    }
    if p != ext_end {
        return Hello::Bad;
    }
    Hello::Got(f)
}

// ---------------------------------------------------------------- rules --

/// Rules from (name, config_id) to a backend pool. `config_id` is `ANY` for
/// a name rule. The operator configures it; clients cannot change it.
pub struct Rules {
    names: Vec<Vec<u8>>,
    cids: Vec<u16>,
    pools: Vec<u16>,
    dflt: Option<u16>,
}

impl Rules {
    pub closed spec fn wf(self) -> bool {
        &&& self.names@.len() == self.cids@.len()
        &&& self.names@.len() == self.pools@.len()
        &&& self.names@.len() <= MAX_RULES
        &&& forall|i: int| 0 <= i < self.names@.len() ==> valid_name(#[trigger] self.names@[i]@)
            && lower_seq(self.names@[i]@) == self.names@[i]@ && self.cids@[i] <= ANY
        // Never the same (name, config_id) twice.
        &&& forall|i: int, j: int| 0 <= i < self.names@.len() && 0 <= j < self.names@.len() && i != j
            ==> !(#[trigger] self.names@[i]@ == #[trigger] self.names@[j]@ && self.cids@[i] == self.cids@[j])
    }

    /// The rule for `name` (any case) and `cid` sends to `pool`.
    pub closed spec fn maps(self, name: Seq<u8>, cid: u16, pool: u16) -> bool {
        exists|i: int| 0 <= i < self.names@.len() && #[trigger] self.names@[i]@ == lower_seq(name)
            && self.cids@[i] == cid && self.pools@[i] == pool
    }

    pub open spec fn has(self, name: Seq<u8>, cid: u16) -> bool {
        exists|p: u16| #[trigger] self.maps(name, cid, p)
    }

    pub closed spec fn default_pool(self) -> Option<u16> {
        self.dflt
    }

    pub fn new(dflt: Option<u16>) -> (r: Rules)
        ensures
            r.wf(),
            r.default_pool() == dflt,
            forall|n: Seq<u8>, c: u16, p: u16| !#[trigger] r.maps(n, c, p),
    {
        Rules { names: Vec::new(), cids: Vec::new(), pools: Vec::new(), dflt }
    }

    /// One pool per (name, config_id).
    pub proof fn lemma_one_pool(self, name: Seq<u8>, cid: u16, a: u16, b: u16)
        requires
            self.wf(),
            self.maps(name, cid, a),
            self.maps(name, cid, b),
        ensures
            a == b,
    {
        let i = choose|i: int| 0 <= i < self.names@.len() && #[trigger] self.names@[i]@ == lower_seq(name)
            && self.cids@[i] == cid && self.pools@[i] == a;
        let j = choose|j: int| 0 <= j < self.names@.len() && #[trigger] self.names@[j]@ == lower_seq(name)
            && self.cids@[j] == cid && self.pools@[j] == b;
        if i != j {
            assert(!(self.names@[i]@ == self.names@[j]@ && self.cids@[i] == self.cids@[j]));
        }
    }

    /// The pool of the rule for `m[start .. start + len]` and `cid`, if any.
    pub fn lookup(&self, m: &[u8], start: usize, len: usize, cid: u16) -> (r: Option<u16>)
        requires
            self.wf(),
            start + len <= m@.len(),
        ensures
            match r {
                Some(p) => self.maps(m@.subrange(start as int, start + len), cid, p),
                None => !self.has(m@.subrange(start as int, start + len), cid),
            },
    {
        let ghost name = m@.subrange(start as int, start + len);
        let mut i = 0;
        while i < self.names.len()
            invariant
                self.wf(),
                i <= self.names@.len(),
                start + len <= m@.len(),
                name == m@.subrange(start as int, start + len),
                forall|j: int| 0 <= j < i ==> !(#[trigger] self.names@[j]@ == lower_seq(name) && self.cids@[j] == cid),
            decreases self.names@.len() - i,
        {
            if self.cids[i] == cid && eq_lower(&self.names[i], m, start, len) {
                assert(self.maps(name, cid, self.pools@[i as int]));
                return Some(self.pools[i]);
            }
            i += 1;
        }
        proof {
            assert forall|p: u16| !#[trigger] self.maps(name, cid, p) by {
                if self.maps(name, cid, p) {
                    let k = choose|k: int| 0 <= k < self.names@.len() && #[trigger] self.names@[k]@ == lower_seq(name)
                        && self.cids@[k] == cid && self.pools@[k] == p;
                    assert(!(self.names@[k]@ == lower_seq(name) && self.cids@[k] == cid));
                }
            }
        }
        None
    }

    /// Add the rule (`name` in any case, `cid`) -> `pool`. Refused (nothing
    /// changes) for an invalid name, a `cid` over `ANY`, a (name, cid) that
    /// already has a rule, or a full table.
    pub fn add(&mut self, name: &[u8], cid: u16, pool: u16) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).default_pool() == old(self).default_pool(),
            r ==> valid_name(name@) && cid <= ANY && final(self).maps(name@, cid, pool) && !old(self).has(name@, cid),
            r ==> forall|n: Seq<u8>, c: u16, p: u16| old(self).maps(n, c, p) ==> final(self).maps(n, c, p),
            r ==> forall|n: Seq<u8>, c: u16, p: u16| #[trigger] final(self).maps(n, c, p) && !old(self).maps(n, c, p)
                ==> lower_seq(n) == lower_seq(name@) && c == cid && p == pool,
            !r ==> forall|n: Seq<u8>, c: u16, p: u16| final(self).maps(n, c, p) == old(self).maps(n, c, p),
    {
        if name.len() > MAX_NAME || self.names.len() >= MAX_RULES || cid > ANY {
            return false;
        }
        if !valid(name, 0, name.len()) {
            return false;
        }
        assert(name@.subrange(0, name@.len() as int) =~= name@);
        if self.lookup(name, 0, name.len(), cid).is_some() {
            return false;
        }
        let mut v: Vec<u8> = Vec::new();
        let mut i = 0;
        while i < name.len()
            invariant
                i <= name@.len(),
                v@.len() == i,
                forall|j: int| 0 <= j < i ==> v@[j] == lower(#[trigger] name@[j]),
            decreases name@.len() - i,
        {
            v.push(low(name[i]));
            i += 1;
        }
        let ghost lw = lower_seq(name@);
        assert(v@ =~= lw);
        proof {
            assert forall|j: int| 0 <= j < lw.len() implies name_byte(#[trigger] lw[j]) by {
                assert(name_byte(name@[j]));
            }
            assert(lower_seq(lw) =~= lw);
        }
        let ghost pre = *self;
        self.names.push(v);
        self.cids.push(cid);
        self.pools.push(pool);
        proof {
            let n = self.names@.len() - 1;
            assert(self.names@[n]@ == lw);
            assert forall|a: int, b: int| 0 <= a < self.names@.len() && 0 <= b < self.names@.len() && a != b
                implies !(#[trigger] self.names@[a]@ == #[trigger] self.names@[b]@ && self.cids@[a] == self.cids@[b]) by {
                if a == n && self.cids@[b] == cid {
                    assert(!pre.maps(name@, cid, pre.pools@[b]));
                    assert(pre.names@[b]@ != lw);
                } else if b == n && self.cids@[a] == cid {
                    assert(!pre.maps(name@, cid, pre.pools@[a]));
                    assert(pre.names@[a]@ != lw);
                }
            }
            assert(self.maps(name@, cid, pool));
            assert forall|nm: Seq<u8>, c: u16, p: u16| pre.maps(nm, c, p) implies self.maps(nm, c, p) by {
                let k = choose|k: int| 0 <= k < pre.names@.len() && #[trigger] pre.names@[k]@ == lower_seq(nm)
                    && pre.cids@[k] == c && pre.pools@[k] == p;
                assert(self.names@[k]@ == lower_seq(nm));
            }
            assert forall|nm: Seq<u8>, c: u16, p: u16| #[trigger] self.maps(nm, c, p) && !pre.maps(nm, c, p)
                implies lower_seq(nm) == lower_seq(name@) && c == cid && p == pool by {
                let k = choose|k: int| 0 <= k < self.names@.len() && #[trigger] self.names@[k]@ == lower_seq(nm)
                    && self.cids@[k] == c && self.pools@[k] == p;
                if k < n {
                    assert(pre.names@[k]@ == lower_seq(nm));
                }
            }
        }
        true
    }
}

// ------------------------------------------------------------- decision --

/// Where a connection goes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Pick {
    /// To backend pool `p`; `f` is what was read.
    Pool { p: u16, f: Fields },
    /// Not a whole ClientHello yet: read more.
    Wait,
    /// Close it: not TLS, malformed, an inner ECH hello, or no rule and no default.
    Refuse,
}

/// The pool the rules give for a connection with server name `name`
/// (`has_name`) and ECH extension `ech`: `r`, or refuse when `r` is `None`.
/// Nothing else about the connection enters into it.
pub open spec fn selects(rules: Rules, has_name: bool, name: Seq<u8>, ech: Ech, r: Option<u16>) -> bool {
    match ech {
        Ech::Inner => r is None,
        _ => {
            let by_ech = match ech {
                Ech::Outer { config_id, .. } => has_name && rules.has(name, config_id as u16),
                _ => false,
            };
            if by_ech {
                r is Some && rules.maps(name, (ech->config_id) as u16, r->Some_0)
            } else if has_name && rules.has(name, ANY) {
                r is Some && rules.maps(name, ANY, r->Some_0)
            } else {
                r == rules.default_pool()
            }
        },
    }
}

/// `selects` names at most one pool.
pub proof fn lemma_selects_functional(rules: Rules, has_name: bool, name: Seq<u8>, ech: Ech, a: Option<u16>, b: Option<u16>)
    requires
        rules.wf(),
        selects(rules, has_name, name, ech, a),
        selects(rules, has_name, name, ech, b),
    ensures
        a == b,
{
    match ech {
        Ech::Outer { config_id, .. } => {
            if has_name && rules.has(name, config_id as u16) {
                rules.lemma_one_pool(name, config_id as u16, a->Some_0, b->Some_0);
            } else if has_name && rules.has(name, ANY) {
                rules.lemma_one_pool(name, ANY, a->Some_0, b->Some_0);
            }
        },
        Ech::Absent => {
            if has_name && rules.has(name, ANY) {
                rules.lemma_one_pool(name, ANY, a->Some_0, b->Some_0);
            }
        },
        Ech::Inner => {},
    }
}

/// The server name `f` read from `m` (empty if none).
pub open spec fn name_of(f: Fields, m: Seq<u8>) -> Seq<u8> {
    if f.has_name { m.subrange(f.start as int, f.start + f.len) } else { Seq::empty() }
}

/// The pool the rules give for what was read (`f`, from `m`).
pub fn select(rules: &Rules, m: &[u8], f: Fields) -> (r: Option<u16>)
    requires
        rules.wf(),
        fields_in(f, m@),
    ensures
        selects(*rules, f.has_name, name_of(f, m@), f.ech, r),
{
    let cid: u16 = match f.ech {
        Ech::Inner => return None,
        Ech::Outer { config_id, .. } => config_id as u16,
        Ech::Absent => ANY,
    };
    if f.has_name {
        if cid != ANY {
            if let Some(p) = rules.lookup(m, f.start, f.len, cid) {
                return Some(p);
            }
        }
        if let Some(p) = rules.lookup(m, f.start, f.len, ANY) {
            return Some(p);
        }
    }
    rules.dflt
}

/// Where the connection whose first bytes are `m` goes.
pub fn decide(rules: &Rules, m: &[u8]) -> (r: Pick)
    requires
        rules.wf(),
    ensures
        match r {
            Pick::Pool { p, f } => fields_in(f, m@) && selects(*rules, f.has_name, name_of(f, m@), f.ech, Some(p)),
            Pick::Refuse => true,
            Pick::Wait => m@.len() < MAX_PEEK,
        },
{
    match client_hello(m) {
        Hello::Got(f) => match select(rules, m, f) {
            Some(p) => Pick::Pool { p, f },
            None => Pick::Refuse,
        },
        Hello::NeedMore => {
            if m.len() >= MAX_PEEK {
                Pick::Refuse
            } else {
                Pick::Wait
            }
        },
        Hello::Bad => Pick::Refuse,
    }
}

} // verus!
