//! The edge proxy's verified front (`edge.rs`): which backend pool a TLS
//! connection goes to, from its outer ClientHello. Against a parser written
//! here from RFC 8446 (section 5.1 records, 4.1.2 ClientHello, 4.2
//! extensions), RFC 6066 section 3 (server_name) and RFC 9849 (ECH), and the
//! rules as `edge.rs` states them (an ECH rule for the outer name and
//! config_id, else a name rule, else the default; names compared without
//! case; the inner ECH kind refused; one extension of each kind):
//! `client_hello`, `Rules::add`, `lookup`, `select` and `decide` give the
//! reference's answers on hellos built from the input (then perhaps broken
//! or cut short) and on any bytes. Every strict prefix of a whole record is
//! `NeedMore` (the proxy waits for the rest, never decides early).
#![no_main]

use core_fuzz::edge::{self, Ech, Hello, Pick, Rules, ANY, EXT_ECH, MAX_NAME, MAX_PEEK, MAX_RULES};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;

/// A cursor over one length-delimited piece of the input.
struct Rd<'a> {
    b: &'a [u8],
    at: usize,
    base: usize,
}

impl<'a> Rd<'a> {
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.at)?;
        self.at += 1;
        Some(v)
    }
    fn u16(&mut self) -> Option<usize> {
        Some((self.u8()? as usize) << 8 | self.u8()? as usize)
    }
    fn take(&mut self, n: usize) -> Option<Rd<'a>> {
        let s = self.b.get(self.at..self.at.checked_add(n)?)?;
        let r = Rd { b: s, at: 0, base: self.base + self.at };
        self.at += n;
        Some(r)
    }
    fn left(&self) -> usize {
        self.b.len() - self.at
    }
}

fn host_ok(s: &[u8]) -> bool {
    (1..=MAX_NAME).contains(&s.len()) && s.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-')
}

#[derive(Debug, PartialEq, Clone, Copy)]
enum E {
    Absent,
    Outer(u8, u16, u16),
    Inner,
}

#[derive(Debug, PartialEq)]
enum H {
    Got(Option<(usize, usize)>, E),
    NeedMore,
    Bad,
}

/// server_name (RFC 6066 3): a list whose first entry is a host_name (type
/// 0) that is a valid host name; the list may leave room at the end of the
/// extension, and later entries are not read.
fn sni(mut x: Rd) -> Option<(usize, usize)> {
    let n = x.u16()?;
    let mut list = x.take(n)?;
    if list.u8()? != 0 {
        return None;
    }
    let l = list.u16()?;
    let name = list.take(l)?;
    host_ok(name.b).then_some((name.base, l))
}

/// encrypted_client_hello (RFC 9849 5): the outer kind (0) with its suite,
/// config_id, enc and a non-empty payload filling it exactly; or the inner
/// kind (1), alone.
fn ech(mut x: Rd) -> Option<E> {
    match x.u8()? {
        1 if x.left() == 0 => Some(E::Inner),
        0 => {
            let (kdf, aead, id) = (x.u16()? as u16, x.u16()? as u16, x.u8()?);
            let n = x.u16()?;
            x.take(n)?;
            let p = x.u16()?;
            x.take(p)?;
            (p >= 1 && x.left() == 0).then_some(E::Outer(id, kdf, aead))
        }
        _ => None,
    }
}

fn hello(m: &[u8]) -> H {
    if m.len() > MAX_PEEK || m.first().is_some_and(|&t| t != 22) {
        return H::Bad;
    }
    if m.len() < 5 {
        return H::NeedMore;
    }
    let rec = (m[3] as usize) << 8 | m[4] as usize;
    if rec > MAX_PEEK - 5 {
        return H::Bad;
    }
    if m.len() < 5 + rec {
        return H::NeedMore;
    }
    let mut r = Rd { b: &m[5..5 + rec], at: 0, base: 5 };
    let parse = |r: &mut Rd| -> Option<(Option<(usize, usize)>, E)> {
        if r.u8()? != 1 {
            return None;
        }
        let n = (r.u8()? as usize) << 16 | r.u16()?;
        let mut h = r.take(n)?;
        h.take(2 + 32)?; // legacy_version, random
        let n = h.u8()? as usize;
        h.take(n)?; // legacy_session_id
        let n = h.u16()?;
        h.take(n)?; // cipher_suites
        let n = h.u8()? as usize;
        h.take(n)?; // legacy_compression_methods
        let (mut name, mut e, mut seen) = (None, E::Absent, false);
        if h.left() == 0 {
            return Some((name, e));
        }
        let n = h.u16()?;
        let mut exts = h.take(n)?;
        if h.left() != 0 {
            return None;
        }
        while exts.left() >= 4 {
            let ty = exts.u16()?;
            let n = exts.u16()?;
            let body = exts.take(n)?;
            if ty == 0 {
                if seen {
                    return None;
                }
                seen = true;
                name = Some(sni(body)?);
            } else if ty == EXT_ECH {
                if e != E::Absent {
                    return None;
                }
                e = ech(body)?;
            }
        }
        (exts.left() == 0).then_some((name, e))
    };
    match parse(&mut r) {
        Some((n, e)) => H::Got(n, e),
        None => H::Bad,
    }
}

fn of(h: Hello) -> H {
    match h {
        Hello::Got(f) => {
            if !f.has_name {
                assert!(f.start == 0 && f.len == 0);
            }
            H::Got(f.has_name.then_some((f.start, f.len)), e_of(f.ech))
        }
        Hello::NeedMore => H::NeedMore,
        Hello::Bad => H::Bad,
    }
}

fn e_of(e: Ech) -> E {
    match e {
        Ech::Absent => E::Absent,
        Ech::Outer { config_id, kdf, aead } => E::Outer(config_id, kdf, aead),
        Ech::Inner => E::Inner,
    }
}

const NAMES: [&[u8]; 9] = [b"a.example", b"A.Example", b"b.example", b"x", b"under_score.example", b"", b"-", b"a.example.", b"xn--d1acpjx3f.xn--p1ai"];

fn name(i: &mut Input) -> Vec<u8> {
    match i.below(12) {
        k @ 0..=8 => NAMES[k].to_vec(),
        9 => vec![b'a'; MAX_NAME + i.below(2)],
        10 => (0..1 + i.below(8)).map(|_| i.u8()).collect(),
        _ => {
            let mut n = NAMES[i.below(5)].to_vec();
            let k = i.below(n.len());
            n[k] ^= 0x20;
            n
        }
    }
}

fn cid(i: &mut Input) -> u16 {
    [0, 1, 7, 255, ANY, ANY + 1, ANY, ANY][i.below(8)]
}

fn put16(v: &mut Vec<u8>, x: usize) {
    v.extend([(x >> 8) as u8, x as u8]);
}

/// A ClientHello record built from the input.
fn build(i: &mut Input) -> Vec<u8> {
    let mut exts = Vec::new();
    for _ in 0..i.below(5) {
        let (ty, body): (usize, Vec<u8>) = match i.below(8) {
            0 | 1 => {
                // server_name
                let n = name(i);
                let mut e = vec![[0u8, 0, 1][i.below(3)]];
                put16(&mut e, n.len());
                e.extend(&n);
                if i.below(4) == 0 {
                    e.extend([0, 0, 1, b'z']);
                }
                let mut b = Vec::new();
                let slack = [0, 0, 0, 1, usize::MAX][i.below(5)];
                put16(&mut b, if slack == usize::MAX { e.len() + 1 } else { e.len() });
                b.extend(&e);
                b.extend(vec![0; slack.min(2)]);
                (0, b)
            }
            2 | 3 => {
                // encrypted_client_hello
                let mut b = Vec::new();
                match i.below(7) {
                    6 => {} // empty
                    0 => b.push(1),
                    1 => b.extend([1, 0]),
                    2 => b.push(2),
                    _ => {
                        b.push(0);
                        put16(&mut b, i.u16() as usize);
                        put16(&mut b, i.u16() as usize);
                        b.push([0, 1, 7, 255, i.u8()][i.below(5)]);
                        let enc = i.below(40);
                        put16(&mut b, if i.below(10) == 0 { i.u16() as usize } else { enc });
                        b.extend(vec![0xee; enc]);
                        let pl = [0, 1, 32, i.below(300)][i.below(4)];
                        let pl_field = if i.below(8) == 0 { pl + 1 } else { pl };
                        put16(&mut b, pl_field);
                        b.extend(vec![0xdd; pl]);
                        if i.below(8) == 0 {
                            b.push(0);
                        }
                    }
                }
                (EXT_ECH, b)
            }
            4 => (EXT_ECH ^ 1, vec![0; i.below(4)]),
            5 => (10, vec![0, 2, 0, 29]),
            _ => (i.u16() as usize, i.some(16).to_vec()),
        };
        put16(&mut exts, ty);
        put16(&mut exts, if i.below(16) == 0 { body.len() + 1 + i.below(4) } else { body.len() });
        exts.extend(body);
    }
    if i.below(10) == 0 {
        exts.extend([0, 0, 0][..1 + i.below(3)].iter()); // a partial extension header
    }
    let mut h = vec![3, 3];
    h.extend([0x42; 32]);
    let sid = [0, 32, 255][i.below(3)];
    h.push(sid as u8);
    h.extend(vec![1; sid]);
    put16(&mut h, 4);
    h.extend([0x13, 1, 0x13, 2]);
    h.extend([1, 0]);
    match i.below(8) {
        0 => {}
        1 => put16(&mut h, exts.len() + 1),
        _ => put16(&mut h, exts.len()),
    }
    h.extend(&exts);
    if i.below(12) == 0 {
        // A hello cut inside its fixed fields (its lengths still agree).
        let k = 34 + i.below(10);
        h.truncate(k);
        if k > 34 {
            h[34] = [0, 1, 2, 255][i.below(4)];
        }
    }
    let mut hs = vec![[1, 1, 1, 2][i.below(4)]];
    let hl = if i.below(10) == 0 { h.len() + 1 + i.below(4) } else { h.len() };
    hs.extend([(hl >> 16) as u8, (hl >> 8) as u8, hl as u8]);
    hs.extend(&h);
    hs.extend(vec![0; [0, 0, 0, 3][i.below(4)]]); // more after the hello, in the record
    let mut m = vec![[22, 22, 22, 23][i.below(4)], 3, 1];
    let rl = match i.below(12) {
        0 => MAX_PEEK - 4,
        1 => hs.len() + 1,
        _ => hs.len(),
    };
    put16(&mut m, rl.min(0xffff));
    m.extend(&hs);
    m.extend(i.some(8));
    if i.below(40) == 0 {
        m.resize(MAX_PEEK + i.below(2), 0); // the most the proxy reads, or one more
    }
    m
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    // The rules, and a model of them: (lower-case name, config_id, pool).
    let dflt = if i.bool() { Some(i.u16()) } else { None };
    let mut rules = Rules::new(dflt);
    let mut model: Vec<(Vec<u8>, u16, u16)> = Vec::new();
    let full = i.below(32) == 0;
    let n = if full { MAX_RULES + 2 } else { i.below(8) };
    for k in 0..n {
        let (nm, c, p) = if full { (format!("h{k}").into_bytes(), ANY, k as u16) } else { (name(&mut i), cid(&mut i), i.u16()) };
        let low = nm.to_ascii_lowercase();
        let ok = nm.len() <= MAX_NAME && model.len() < MAX_RULES && c <= ANY && host_ok(&nm) && !model.iter().any(|r| r.0 == low && r.1 == c);
        assert_eq!(rules.add(&nm, c, p), ok, "add {:?} {c}", String::from_utf8_lossy(&nm));
        if ok {
            model.push((low, c, p));
        }
    }
    let m = if i.below(8) == 0 { i.rest().to_vec() } else { build(&mut i) };
    let cut = i.below(m.len() + 2);
    let m = if i.below(6) == 0 { &m[..cut.min(m.len())] } else { &m[..] };
    let want = hello(m);
    let got = of(edge::client_hello(m));
    assert_eq!(got, want);
    // A whole record, cut anywhere before its end, says to wait for more.
    if matches!(got, H::Got(..)) {
        let end = 5 + ((m[3] as usize) << 8 | m[4] as usize);
        for k in [0, 1, 4, 5, end / 2, end - 1] {
            if k < end {
                assert_eq!(of(edge::client_hello(&m[..k])), H::NeedMore, "prefix of {k}");
            }
        }
    }
    let find = |nm: &[u8], c: u16| {
        let low = nm.to_ascii_lowercase();
        model.iter().find(|r| r.0 == low && r.1 == c).map(|r| r.2)
    };
    let pick = match want {
        H::Got(nm, e) => {
            let name = nm.map(|(s, l)| &m[s..s + l]);
            let p = match (e, name) {
                (E::Inner, _) => None,
                (E::Outer(id, ..), Some(nm)) if find(nm, id as u16).is_some() => find(nm, id as u16),
                (_, Some(nm)) if find(nm, ANY).is_some() => find(nm, ANY),
                _ => dflt,
            };
            if let Some((s, l)) = nm {
                for c in [ANY, 0, 255] {
                    assert_eq!(rules.lookup(m, s, l, c), find(&m[s..s + l], c));
                }
            }
            p
        }
        _ => None,
    };
    match edge::decide(&rules, m) {
        Pick::Pool { p, f } => {
            assert_eq!(Some(p), pick);
            assert_eq!(of(Hello::Got(f)), want);
            assert_eq!(edge::select(&rules, m, f), Some(p));
        }
        Pick::Wait => assert!(want == H::NeedMore && m.len() < MAX_PEEK),
        Pick::Refuse => assert!(want == H::Bad || (want == H::NeedMore && m.len() >= MAX_PEEK) || (matches!(want, H::Got(..)) && pick.is_none())),
    }
    // A name rule's lookup on a name from the rules, in any case.
    if let Some((nm, c, p)) = model.first() {
        let up = nm.to_ascii_uppercase();
        assert_eq!(rules.lookup(&up, 0, up.len(), *c), Some(*p));
        assert!(edge::valid(&up, 0, up.len()));
    }
});
