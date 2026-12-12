//! Verified HTTP/1.1 request heads for the shared gateway
//! (`guest/linux/relay`, `src/gateway.rs`, `CAPABI.md`).
//!
//! The gateway is the one piece every tenant's traffic passes through: a
//! load balancer's connection carries many tenants' requests one after
//! another. It reads each request's head with `parse_head` to find two
//! things, where the request ends and which tenant it is for, and sends
//! the request's bytes to that tenant's handler only. The handlers parse
//! the rest of HTTP themselves, each in its own sandbox.
//!
//! Its clients are a few load balancers, so it accepts only the plain
//! HTTP/1.1 (RFC 9112) they send, and refuses anything else with a status
//! after which the gateway closes the connection:
//!
//! * the head is at most `MAX_HEAD` bytes and ends at its first blank line;
//! * every line ends in CR LF: no CR or LF alone, no other control byte, no
//!   byte above 0x7e, no line that starts with a space or tab (folding);
//! * the request line is `METHOD SP /target SP HTTP/1.1` (method `A`-`Z`,
//!   target from `/`, visible bytes);
//! * header names are letters, digits and `-` (what a load balancer that
//!   drops invalid header fields passes on), at most `MAX_NAME` bytes;
//! * exactly one `Host`; the tenant is its first label (letters, digits,
//!   `-`, 1 to `MAX_TENANT` bytes);
//! * at most one `Content-Length`, 1 to 12 digits and nothing else, at most
//!   `MAX_BODY`; no `Transfer-Encoding` (501), `Expect` (417) or `Upgrade`
//!   (400) at all.
//!
//! Proven here, for every byte string a client can send:
//!
//! * **No panic, no read outside the input, no wraparound.**
//! * **The request ends where HTTP says.** The head ends at the first blank
//!   line, every byte of it is clean (`clean`), and the body is exactly the
//!   value of the one `Content-Length` line, or empty when there is none
//!   (and there is never a `Transfer-Encoding` line). So the gateway's idea
//!   of where the next request starts cannot be steered by a second length,
//!   a folded or bare-LF line, or a chunked body.
//! * **The tenant is the one its Host names.** There is exactly one Host
//!   line, and the tenant is the run of tenant bytes at the start of its
//!   value, ended by `.`, `:` or the end of the value.

#![allow(unused_imports)]

use vstd::prelude::*;

verus! {

pub const MAX_HEAD: usize = 16 * 1024;
pub const MAX_METHOD: usize = 16;
pub const MAX_NAME: usize = 64;
pub const MAX_TENANT: usize = 64;
pub const MAX_BODY: u64 = 64 * 1024 * 1024;

pub open spec fn lower(b: u8) -> u8 {
    if 65 <= b <= 90 { (b + 32) as u8 } else { b }
}

pub open spec fn digit(b: u8) -> bool {
    48 <= b <= 57
}

pub open spec fn alnum(b: u8) -> bool {
    digit(b) || (65 <= b <= 90) || (97 <= b <= 122)
}

pub open spec fn ows(b: u8) -> bool {
    b == 32 || b == 9
}

pub open spec fn name_byte(b: u8) -> bool {
    alnum(b) || b == 45
}

/// What a tenant's name may hold (compared in lower case).
pub open spec fn tenant_byte(b: u8) -> bool {
    alnum(b) || b == 45
}

/// Byte `i` of a head of `end` bytes is allowed where it is.
pub open spec fn clean_at(s: Seq<u8>, end: int, i: int) -> bool {
    let b = s[i];
    if b == 13 { i + 1 < end && s[i + 1] == 10 }
    else if b == 10 { i > 0 && s[i - 1] == 13 }
    else if ows(b) { i > 0 && s[i - 1] != 10 }
    else { 33 <= b <= 126 }
}

pub open spec fn clean(s: Seq<u8>, end: int) -> bool {
    forall|i: int| 0 <= i < end ==> clean_at(s, end, i)
}

pub open spec fn blank_at(s: Seq<u8>, n: int) -> bool {
    4 <= n <= s.len() && s[n - 4] == 13 && s[n - 3] == 10 && s[n - 2] == 13 && s[n - 1] == 10
}

/// A line starts at `p`.
pub open spec fn line_start(s: Seq<u8>, p: int) -> bool {
    2 <= p <= s.len() && s[p - 2] == 13 && s[p - 1] == 10
}

/// A header line starts at `p`: after the request line (which ends at
/// `first`), before the blank line that ends the head at `end`.
pub open spec fn field_at(s: Seq<u8>, first: int, end: int, p: int) -> bool {
    first <= p < end - 2 && line_start(s, p)
}

/// The header line at `p` is named `w` (in any case): `w` then `:`.
pub open spec fn named(s: Seq<u8>, p: int, w: Seq<u8>) -> bool {
    0 <= p && p + w.len() < s.len()
    && (forall|i: int| 0 <= i < w.len() ==> lower(#[trigger] s[p + i]) == w[i])
    && s[p + w.len()] == 58
}

pub open spec fn host_word() -> Seq<u8> { seq![104u8, 111u8, 115u8, 116u8] }
pub open spec fn cl_word() -> Seq<u8> {
    seq![99u8, 111u8, 110u8, 116u8, 101u8, 110u8, 116u8, 45u8, 108u8, 101u8, 110u8, 103u8, 116u8, 104u8]
}
pub open spec fn te_word() -> Seq<u8> {
    seq![116u8, 114u8, 97u8, 110u8, 115u8, 102u8, 101u8, 114u8, 45u8, 101u8, 110u8, 99u8, 111u8, 100u8, 105u8, 110u8, 103u8]
}
pub open spec fn expect_word() -> Seq<u8> { seq![101u8, 120u8, 112u8, 101u8, 99u8, 116u8] }
pub open spec fn upgrade_word() -> Seq<u8> { seq![117u8, 112u8, 103u8, 114u8, 97u8, 100u8, 101u8] }

/// A word's bytes are lower-case letters and `-`: never `:`.
pub open spec fn plain_word(w: Seq<u8>) -> bool {
    forall|i: int| 0 <= i < w.len() ==> (97 <= #[trigger] w[i] <= 122 || w[i] == 45)
}

/// The value of decimal digits.
pub open spec fn dec(d: Seq<u8>) -> nat
    decreases d.len(),
{
    if d.len() == 0 { 0 } else { dec(d.drop_last()) * 10 + (d.last() - 48) as nat }
}

/// A request head the gateway takes.
pub struct Head {
    /// Its length: the request's body starts here.
    pub end: usize,
    /// Where its first header line starts (the request line ends here).
    pub first: usize,
    /// Where its Host line starts.
    pub host: usize,
    /// The tenant: `len` bytes from `tenant`.
    pub tenant: usize,
    pub tenant_len: usize,
    /// Where its Content-Length line starts, if it has one, and its digits.
    pub cl: Option<usize>,
    pub digits: usize,
    pub ndigits: usize,
    /// The body's length.
    pub body: u64,
    /// The method is HEAD (its response has no body).
    pub head_method: bool,
    /// `Connection: close`.
    pub close: bool,
}

pub enum Parse {
    /// Not a whole head yet (and fewer than `MAX_HEAD` bytes).
    More,
    Ok(Head),
    /// Refused with this status; the gateway closes the connection.
    Bad(u16),
}

/// What `Ok` promises (see the module's comment).
pub open spec fn good(s: Seq<u8>, h: Head) -> bool {
    let end = h.end as int;
    // The head ends at its first blank line, and is clean.
    &&& blank_at(s, end) && end <= MAX_HEAD
    &&& forall|m: int| 4 <= m < end ==> !blank_at(s, m)
    &&& clean(s, end)
    // The request line is one line.
    &&& 2 <= h.first <= end - 2 && line_start(s, h.first as int)
    &&& forall|i: int| 0 <= i < h.first - 2 ==> s[i] != 13
    // Exactly one Host line, and the tenant at the start of its value.
    &&& field_at(s, h.first as int, end, h.host as int) && named(s, h.host as int, host_word())
    &&& forall|p: int| field_at(s, h.first as int, end, p) && named(s, p, host_word()) ==> p == h.host
    &&& h.host + 5 <= h.tenant && 1 <= h.tenant_len <= MAX_TENANT && h.tenant + h.tenant_len < end
    &&& forall|i: int| h.host + 5 <= i < h.tenant ==> ows(#[trigger] s[i])
    &&& forall|i: int| h.tenant <= i < h.tenant + h.tenant_len ==> tenant_byte(#[trigger] s[i])
    &&& { let b = s[h.tenant + h.tenant_len]; b == 46 || b == 58 || b == 13 || ows(b) }
    // No Transfer-Encoding, Expect or Upgrade line.
    &&& forall|p: int| field_at(s, h.first as int, end, p) ==> !named(s, p, te_word())
    &&& forall|p: int| field_at(s, h.first as int, end, p) ==> !named(s, p, expect_word())
    &&& forall|p: int| field_at(s, h.first as int, end, p) ==> !named(s, p, upgrade_word())
    // The body: the one Content-Length's value, or nothing.
    &&& match h.cl {
        None => h.body == 0 && forall|p: int| field_at(s, h.first as int, end, p) ==> !named(s, p, cl_word()),
        Some(c) => {
            &&& field_at(s, h.first as int, end, c as int) && named(s, c as int, cl_word())
            &&& forall|p: int| field_at(s, h.first as int, end, p) && named(s, p, cl_word()) ==> p == c
            &&& c + 15 <= h.digits && 1 <= h.ndigits <= 12 && h.digits + h.ndigits < end
            &&& forall|i: int| c + 15 <= i < h.digits ==> ows(#[trigger] s[i])
            &&& forall|i: int| h.digits <= i < h.digits + h.ndigits ==> digit(#[trigger] s[i])
            &&& { let b = s[h.digits + h.ndigits]; b == 13 || ows(b) }
            &&& h.body as nat == dec(s.subrange(h.digits as int, (h.digits + h.ndigits) as int))
            &&& h.body <= MAX_BODY
        },
    }
}

fn low(b: u8) -> (r: u8)
    ensures
        r == lower(b),
{
    if b >= 65 && b <= 90 { b + 32 } else { b }
}

/// Where the head `s` ends (`gateway::head_end`, again here so this file
/// stands alone).
fn find_end(s: &[u8]) -> (r: Option<usize>)
    ensures
        match r {
            Some(n) => blank_at(s@, n as int) && forall|m: int| 4 <= m < n ==> !blank_at(s@, m),
            None => forall|m: int| 4 <= m <= s@.len() ==> !blank_at(s@, m),
        },
{
    let len = s.len();
    if len < 4 {
        return None;
    }
    let mut i: usize = 0;
    while i < len - 3
        invariant
            len >= 4,
            i <= len - 3,
            len == s@.len(),
            forall|m: int| 4 <= m < i + 4 ==> !blank_at(s@, m),
        decreases len - 3 - i,
    {
        if s[i] == 13 && s[i + 1] == 10 && s[i + 2] == 13 && s[i + 3] == 10 {
            return Some(i + 4);
        }
        i += 1;
    }
    None
}

fn check_clean(s: &[u8], end: usize) -> (r: bool)
    requires
        end <= s@.len(),
    ensures
        r == clean(s@, end as int),
{
    let mut i: usize = 0;
    while i < end
        invariant
            i <= end,
            end <= s@.len(),
            forall|j: int| 0 <= j < i ==> clean_at(s@, end as int, j),
        decreases end - i,
    {
        let b = s[i];
        let ok = if b == 13 {
            i + 1 < end && s[i + 1] == 10
        } else if b == 10 {
            i > 0 && s[i - 1] == 13
        } else if b == 32 || b == 9 {
            i > 0 && s[i - 1] != 10
        } else {
            b >= 33 && b <= 126
        };
        if !ok {
            assert(!clean_at(s@, end as int, i as int));
            return false;
        }
        i += 1;
    }
    true
}

/// The request line: `METHOD SP /target SP HTTP/1.1 CR LF`. Where the next
/// line starts, and whether the method is HEAD.
fn request_line(s: &[u8], end: usize) -> (r: Option<(usize, bool)>)
    requires
        end <= s@.len(),
        clean(s@, end as int),
        blank_at(s@, end as int),
    ensures
        r matches Some((f, _)) ==> 2 <= f <= end - 2 && line_start(s@, f as int)
            && forall|i: int| 0 <= i < f - 2 ==> s@[i] != 13,
{
    // The method.
    let mut i: usize = 0;
    while i < end && i <= MAX_METHOD && s[i] >= 65 && s[i] <= 90
        invariant
            i <= end,
            end <= s@.len(),
            forall|j: int| 0 <= j < i ==> 65 <= #[trigger] s@[j] <= 90,
        decreases end - i,
    {
        i += 1;
    }
    if i == 0 || i > MAX_METHOD || i + 1 >= end || s[i] != 32 || s[i + 1] != 47 {
        return None;
    }
    let head_method = i == 4 && s[0] == 72 && s[1] == 69 && s[2] == 65 && s[3] == 68;
    // The target: visible bytes up to the space.
    let mut j: usize = i + 1;
    while j < end && s[j] >= 33 && s[j] <= 126
        invariant
            i + 1 <= j <= end,
            end <= s@.len(),
            forall|k: int| 0 <= k < i ==> 65 <= #[trigger] s@[k] <= 90,
            s@[i as int] == 32,
            forall|k: int| i + 1 <= k < j ==> 33 <= #[trigger] s@[k] <= 126,
        decreases end - j,
    {
        j += 1;
    }
    // ` HTTP/1.1\r\n`
    if j >= end || end - j < 11 {
        return None;
    }
    let v: [u8; 11] = [32, 72, 84, 84, 80, 47, 49, 46, 49, 13, 10];
    let mut k: usize = 0;
    while k < 11
        invariant
            k <= 11,
            j + 11 <= end,
            end <= s@.len(),
            forall|m: int| 0 <= m < k ==> #[trigger] s@[j + m] == v@[m],
        decreases 11 - k,
    {
        if s[j + k] != v[k] {
            return None;
        }
        k += 1;
    }
    let f = j + 11;
    assert(s@[j + 9] == v@[9]);
    assert(s@[j + 10] == v@[10]);
    assert forall|m: int| 0 <= m < f - 2 implies s@[m] != 13 by {
        if m < i {
        } else if m == i {
        } else if m < j {
        } else {
            assert(s@[j + (m - j)] == v@[m - j]);
        }
    }
    if f > end - 2 {
        return None;
    }
    Some((f, head_method))
}

/// The first CR at or after `p`: the end of the line at `p`.
fn line_end(s: &[u8], p: usize, end: usize) -> (r: usize)
    requires
        p < end - 2,
        end <= s@.len(),
        blank_at(s@, end as int),
    ensures
        p <= r <= end - 2,
        s@[r as int] == 13,
        forall|i: int| p <= i < r ==> s@[i] != 13,
{
    let mut e = p;
    while s[e] != 13
        invariant
            p <= e <= end - 2,
            end <= s@.len(),
            blank_at(s@, end as int),
            forall|i: int| p <= i < e ==> s@[i] != 13,
        decreases end - 2 - e,
    {
        e += 1;
    }
    e
}

/// Is the line at `p`, whose name ends at its first colon `colon`, named `w`?
fn is_named(s: &[u8], p: usize, colon: usize, w: &[u8]) -> (r: bool)
    requires
        p < colon < s@.len(),
        s@[colon as int] == 58,
        forall|i: int| p <= i < colon ==> s@[i] != 58,
        plain_word(w@),
    ensures
        r == named(s@, p as int, w@),
{
    if colon - p != w.len() {
        proof {
            if named(s@, p as int, w@) {
                // Then `p + w.len()` is a colon before `colon`, or `colon`
                // is within the word.
                if p + w.len() < colon {
                    assert(s@[p + w@.len()] == 58);
                } else {
                    assert(lower(s@[p + (colon - p) as int]) == w@[(colon - p) as int]);
                }
            }
        }
        return false;
    }
    let mut i: usize = 0;
    while i < w.len()
        invariant
            i <= w.len(),
            colon - p == w@.len(),
            colon < s@.len(),
            forall|j: int| 0 <= j < i ==> lower(#[trigger] s@[p + j]) == w@[j],
        decreases w.len() - i,
    {
        if low(s[p + i]) != w[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// The digits of a Content-Length value from `v` (after the colon) to the
/// line's end `e`: where they start, how many, their value.
fn length_value(s: &[u8], v: usize, e: usize) -> (r: Option<(usize, usize, u64)>)
    requires
        v <= e < s@.len(),
        s@[e as int] == 13,
    ensures
        r matches Some((d, n, val)) ==> {
            &&& v <= d && 1 <= n <= 12 && d + n <= e
            &&& forall|i: int| v <= i < d ==> ows(#[trigger] s@[i])
            &&& forall|i: int| d <= i < d + n ==> digit(#[trigger] s@[i])
            &&& { let b = s@[d + n]; b == 13 || ows(b) }
            &&& val as nat == dec(s@.subrange(d as int, (d + n) as int))
        },
{
    let mut d = v;
    while d < e && (s[d] == 32 || s[d] == 9)
        invariant
            v <= d <= e,
            e < s@.len(),
            forall|i: int| v <= i < d ==> ows(#[trigger] s@[i]),
        decreases e - d,
    {
        d += 1;
    }
    let mut n: usize = 0;
    let mut val: u64 = 0;
    while d + n < e && n < 13 && s[d + n] >= 48 && s[d + n] <= 57
        invariant
            d + n <= e,
            e < s@.len(),
            n <= 13,
            forall|i: int| d <= i < d + n ==> digit(#[trigger] s@[i]),
            val as nat == dec(s@.subrange(d as int, (d + n) as int)),
            val < pow10(n as nat),
        decreases e - d - n,
    {
        let ghost old_n = n;
        let c = s[d + n];
        proof {
            lemma_pow10_bound(n as nat);
            let sub = s@.subrange(d as int, (d + n + 1) as int);
            assert(sub.drop_last() =~= s@.subrange(d as int, (d + n) as int));
            assert(sub.last() == c);
        }
        val = val * 10 + (c - 48) as u64;
        n += 1;
        proof {
            assert(pow10(n as nat) == pow10(old_n as nat) * 10);
        }
    }
    if n == 0 || n > 12 {
        return None;
    }
    // Only spaces and tabs after the digits.
    let mut t = d + n;
    if !(s[t] == 13 || s[t] == 32 || s[t] == 9) {
        return None;
    }
    while t < e
        invariant
            d + n <= t <= e,
            e < s@.len(),
        decreases e - t,
    {
        if !(s[t] == 32 || s[t] == 9) {
            return None;
        }
        t += 1;
    }
    Some((d, n, val))
}

pub open spec fn pow10(n: nat) -> nat
    decreases n,
{
    if n == 0 { 1 } else { pow10((n - 1) as nat) * 10 }
}

proof fn lemma_pow10_bound(n: nat)
    requires
        n <= 13,
    ensures
        pow10(n) <= 10_000_000_000_000,
    decreases n,
{
    if n > 0 {
        lemma_pow10_bound((n - 1) as nat);
        if n == 13 {
            assert(pow10(13) == 10_000_000_000_000) by (compute);
        } else {
            assert(pow10((n - 1) as nat) <= 1_000_000_000_000) by {
                lemma_pow10_mono((n - 1) as nat, 12);
                assert(pow10(12) == 1_000_000_000_000) by (compute);
            }
        }
    }
}

proof fn lemma_pow10_mono(a: nat, b: nat)
    requires
        a <= b,
    ensures
        pow10(a) <= pow10(b),
    decreases b - a,
{
    if a < b {
        lemma_pow10_mono(a, (b - 1) as nat);
    }
}

/// The tenant: the run of tenant bytes at the start of a Host value (after
/// any spaces), ended by `.`, `:` or the value's end.
fn host_value(s: &[u8], v: usize, e: usize) -> (r: Option<(usize, usize)>)
    requires
        v <= e < s@.len(),
        s@[e as int] == 13,
    ensures
        r matches Some((t, n)) ==> {
            &&& v <= t && 1 <= n <= MAX_TENANT && t + n <= e
            &&& forall|i: int| v <= i < t ==> ows(#[trigger] s@[i])
            &&& forall|i: int| t <= i < t + n ==> tenant_byte(#[trigger] s@[i])
            &&& { let b = s@[t + n]; b == 46 || b == 58 || b == 13 || ows(b) }
        },
{
    let mut t = v;
    while t < e && (s[t] == 32 || s[t] == 9)
        invariant
            v <= t <= e,
            e < s@.len(),
            forall|i: int| v <= i < t ==> ows(#[trigger] s@[i]),
        decreases e - t,
    {
        t += 1;
    }
    let mut n: usize = 0;
    while t + n < e && n <= MAX_TENANT
        && ((s[t + n] >= 48 && s[t + n] <= 57) || (s[t + n] >= 65 && s[t + n] <= 90) || (s[t + n] >= 97 && s[t + n] <= 122) || s[t + n] == 45)
        invariant
            t + n <= e,
            e < s@.len(),
            n <= MAX_TENANT + 1,
            forall|i: int| t <= i < t + n ==> tenant_byte(#[trigger] s@[i]),
        decreases e - t - n,
    {
        n += 1;
    }
    if n == 0 || n > MAX_TENANT {
        return None;
    }
    let b = s[t + n];
    if !(b == 46 || b == 58 || b == 13 || b == 32 || b == 9) {
        return None;
    }
    // The rest of the value: a host name and port, then spaces.
    let mut k = t + n;
    while k < e && b != 13 && b != 32 && b != 9
        && ((s[k] >= 48 && s[k] <= 57) || (s[k] >= 65 && s[k] <= 90) || (s[k] >= 97 && s[k] <= 122) || s[k] == 45 || s[k] == 46 || s[k] == 58)
        invariant
            t + n <= k <= e,
            e < s@.len(),
        decreases e - k,
    {
        k += 1;
    }
    while k < e
        invariant
            k <= e,
            e < s@.len(),
        decreases e - k,
    {
        if !(s[k] == 32 || s[k] == 9) {
            return None;
        }
        k += 1;
    }
    Some((t, n))
}

pub open spec fn conn_word() -> Seq<u8> { seq![99u8, 111u8, 110u8, 110u8, 101u8, 99u8, 116u8, 105u8, 111u8, 110u8] }

/// The tenant facts of a Host line at `hl` (see `good`).
pub open spec fn host_ok(s: Seq<u8>, end: int, hl: int, t: int, n: int) -> bool {
    &&& hl + 5 <= t && 1 <= n <= MAX_TENANT && t + n < end
    &&& forall|i: int| hl + 5 <= i < t ==> ows(#[trigger] s[i])
    &&& forall|i: int| t <= i < t + n ==> tenant_byte(#[trigger] s[i])
    &&& { let b = s[t + n]; b == 46 || b == 58 || b == 13 || ows(b) }
}

/// The length facts of a Content-Length line at `c` (see `good`).
pub open spec fn cl_ok(s: Seq<u8>, end: int, c: int, d: int, n: int, val: nat) -> bool {
    &&& c + 15 <= d && 1 <= n <= 12 && d + n < end
    &&& forall|i: int| c + 15 <= i < d ==> ows(#[trigger] s[i])
    &&& forall|i: int| d <= i < d + n ==> digit(#[trigger] s[i])
    &&& { let b = s[d + n]; b == 13 || ows(b) }
    &&& val == dec(s.subrange(d, d + n))
    &&& val <= MAX_BODY
}

/// No header line in [lo, hi) is named `w`.
pub open spec fn none_named(s: Seq<u8>, first: int, end: int, hi: int, w: Seq<u8>) -> bool {
    forall|q: int| first <= q < hi && field_at(s, first, end, q) ==> !named(s, q, w)
}

/// Of the header lines in [first, hi), only the one at `at` is named `w`.
pub open spec fn only_named(s: Seq<u8>, first: int, end: int, hi: int, w: Seq<u8>, at: int) -> bool {
    forall|q: int| first <= q < hi && field_at(s, first, end, q) && named(s, q, w) ==> q == at
}

/// One header line.
pub enum Field {
    Host(usize, usize),
    Length(usize, usize, u64),
    Close(bool),
    Other,
    Bad(u16),
}

/// The header line at `p`: what it is, and where the next line starts.
#[verifier::loop_isolation(false)]
fn field(s: &[u8], end: usize, p: usize) -> (r: (Field, usize))
    requires
        end <= s@.len(),
        2 <= p < end - 2,
        blank_at(s@, end as int),
        forall|m: int| 4 <= m < end ==> !blank_at(s@, m),
        clean(s@, end as int),
        line_start(s@, p as int),
    ensures
        ({
            let (f, next) = r;
            &&& p < next <= end - 2 && line_start(s@, next as int)
            &&& forall|q: int| p < q < next ==> !line_start(s@, q)
            &&& (f matches Field::Bad(_)) || {
                &&& !named(s@, p as int, te_word()) && !named(s@, p as int, expect_word()) && !named(s@, p as int, upgrade_word())
                &&& (named(s@, p as int, host_word()) <==> f matches Field::Host(_, _))
                &&& (named(s@, p as int, cl_word()) <==> f matches Field::Length(_, _, _))
                &&& (f matches Field::Host(t, n) ==> host_ok(s@, end as int, p as int, t as int, n as int))
                &&& (f matches Field::Length(d, n, val) ==> cl_ok(s@, end as int, p as int, d as int, n as int, val as nat))
            }
        }),
{
    let e = line_end(s, p, end);
    assert(s@[p as int] != 13) by {
        if s@[p as int] == 13 {
            assert(clean_at(s@, end as int, p as int));
            assert(blank_at(s@, p + 2));
        }
    }
    assert(e + 2 <= end - 2) by {
        assert(s@[end - 4] == 13);
        if p > end - 4 {
            assert(p == end - 3);
            assert(s@[p - 1] == 10);
        }
    }
    assert(s@[e + 1] == 10) by { assert(clean_at(s@, end as int, e as int)); }
    assert forall|q: int| p < q < e + 2 implies !line_start(s@, q) by {
        if q == p + 1 {
            assert(clean_at(s@, end as int, p as int));
        } else {
            assert(s@[q - 2] != 13);
        }
    }
    let next = e + 2;
    // The name, up to the colon.
    let mut colon = p;
    while colon < e && s[colon] != 58
        invariant
            p <= colon <= e,
            e < s@.len(),
            forall|i: int| p <= i < colon ==> s@[i] != 58,
        decreases e - colon,
    {
        colon += 1;
    }
    if colon == e || colon == p || colon - p > MAX_NAME {
        return (Field::Bad(400), next);
    }
    let mut k = p;
    while k < colon
        invariant
            p <= k <= colon,
            colon < s@.len(),
        decreases colon - k,
    {
        let b = s[k];
        if !((b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) || b == 45) {
            return (Field::Bad(400), next);
        }
        k += 1;
    }
    let w_host: [u8; 4] = [104, 111, 115, 116];
    let w_cl: [u8; 14] = [99, 111, 110, 116, 101, 110, 116, 45, 108, 101, 110, 103, 116, 104];
    let w_te: [u8; 17] = [116, 114, 97, 110, 115, 102, 101, 114, 45, 101, 110, 99, 111, 100, 105, 110, 103];
    let w_expect: [u8; 6] = [101, 120, 112, 101, 99, 116];
    let w_upgrade: [u8; 7] = [117, 112, 103, 114, 97, 100, 101];
    let w_conn: [u8; 10] = [99, 111, 110, 110, 101, 99, 116, 105, 111, 110];
    assert(w_host@ =~= host_word());
    assert(w_cl@ =~= cl_word());
    assert(w_te@ =~= te_word());
    assert(w_expect@ =~= expect_word());
    assert(w_upgrade@ =~= upgrade_word());
    assert(w_conn@ =~= conn_word());
    assert(plain_word(w_host@));
    assert(plain_word(w_cl@));
    assert(plain_word(w_te@));
    assert(plain_word(w_expect@));
    assert(plain_word(w_upgrade@));
    assert(plain_word(w_conn@));
    let is_host = is_named(s, p, colon, &w_host);
    let is_cl = is_named(s, p, colon, &w_cl);
    if is_named(s, p, colon, &w_te) {
        return (Field::Bad(501), next);
    }
    if is_named(s, p, colon, &w_expect) {
        return (Field::Bad(417), next);
    }
    if is_named(s, p, colon, &w_upgrade) {
        return (Field::Bad(400), next);
    }
    if is_host {
        match host_value(s, colon + 1, e) {
            Some((t, n)) => {
                assert(colon == p + 4) by { assert(colon - p == w_host@.len()) by {
                    assert(s@[p + host_word().len()] == 58);
                } }
                (Field::Host(t, n), next)
            }
            None => (Field::Bad(400), next),
        }
    } else if is_cl {
        assert(colon == p + 14) by {
            assert(s@[p + cl_word().len()] == 58);
            if colon < p + 14 {
                assert(lower(s@[p + (colon - p) as int]) == cl_word()[(colon - p) as int]);
            }
        }
        match length_value(s, colon + 1, e) {
            Some((d, n, val)) => {
                if val > MAX_BODY {
                    return (Field::Bad(413), next);
                }
                (Field::Length(d, n, val), next)
            }
            None => (Field::Bad(400), next),
        }
    } else if is_named(s, p, colon, &w_conn) {
        // `close` among its tokens (a balancer sends close or keep-alive).
        (Field::Close(has_close(s, colon + 1, e)), next)
    } else {
        (Field::Other, next)
    }
}

pub open spec fn keepalive_word() -> Seq<u8> { seq![107u8, 101u8, 101u8, 112u8, 45u8, 97u8, 108u8, 105u8, 118u8, 101u8] }
pub open spec fn trailer_word() -> Seq<u8> { seq![116u8, 114u8, 97u8, 105u8, 108u8, 101u8, 114u8] }

/// A response header that says how the response is framed or how the
/// connection goes on: the gateway decides those, never a handler.
pub open spec fn framing(s: Seq<u8>, p: int) -> bool {
    named(s, p, cl_word()) || named(s, p, te_word()) || named(s, p, conn_word())
    || named(s, p, keepalive_word()) || named(s, p, upgrade_word()) || named(s, p, trailer_word())
}

pub enum Keep {
    /// Passed on as it is.
    Keep,
    /// Left out (`framing`).
    Drop,
    /// Not a header line the gateway passes on: the response is refused.
    Bad,
}

/// A handler's response header line at `p`: kept or dropped, and where the
/// next line starts. A kept line is one clean line (the head is `clean`)
/// that is not `framing`.
#[verifier::loop_isolation(false)]
pub fn resp_field(s: &[u8], end: usize, p: usize) -> (r: (Keep, usize))
    requires
        end <= s@.len(),
        2 <= p < end - 2,
        blank_at(s@, end as int),
        forall|m: int| 4 <= m < end ==> !blank_at(s@, m),
        clean(s@, end as int),
        line_start(s@, p as int),
    ensures
        ({
            let (k, next) = r;
            &&& p < next <= end - 2 && line_start(s@, next as int)
            &&& forall|q: int| p < q < next ==> !line_start(s@, q)
            &&& (k matches Keep::Keep ==> !framing(s@, p as int))
            &&& (k matches Keep::Drop ==> framing(s@, p as int))
        }),
{
    let e = line_end(s, p, end);
    assert(s@[p as int] != 13) by {
        if s@[p as int] == 13 {
            assert(clean_at(s@, end as int, p as int));
            assert(blank_at(s@, p + 2));
        }
    }
    assert(e + 2 <= end - 2) by {
        assert(s@[end - 4] == 13);
        if p > end - 4 {
            assert(p == end - 3);
            assert(s@[p - 1] == 10);
        }
    }
    assert(s@[e + 1] == 10) by { assert(clean_at(s@, end as int, e as int)); }
    assert forall|q: int| p < q < e + 2 implies !line_start(s@, q) by {
        if q == p + 1 {
            assert(clean_at(s@, end as int, p as int));
        } else {
            assert(s@[q - 2] != 13);
        }
    }
    let next = e + 2;
    // The name, up to the colon.
    let mut colon = p;
    while colon < e && s[colon] != 58
        invariant
            p <= colon <= e,
            e < s@.len(),
            forall|i: int| p <= i < colon ==> s@[i] != 58,
        decreases e - colon,
    {
        colon += 1;
    }
    if colon == e || colon == p || colon - p > MAX_NAME {
        return (Keep::Bad, next);
    }
    let mut k = p;
    while k < colon
        invariant
            p <= k <= colon,
            colon < s@.len(),
        decreases colon - k,
    {
        let b = s[k];
        if !((b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) || b == 45) {
            return (Keep::Bad, next);
        }
        k += 1;
    }
    let w_cl: [u8; 14] = [99, 111, 110, 116, 101, 110, 116, 45, 108, 101, 110, 103, 116, 104];
    let w_te: [u8; 17] = [116, 114, 97, 110, 115, 102, 101, 114, 45, 101, 110, 99, 111, 100, 105, 110, 103];
    let w_conn: [u8; 10] = [99, 111, 110, 110, 101, 99, 116, 105, 111, 110];
    let w_ka: [u8; 10] = [107, 101, 101, 112, 45, 97, 108, 105, 118, 101];
    let w_upgrade: [u8; 7] = [117, 112, 103, 114, 97, 100, 101];
    let w_trailer: [u8; 7] = [116, 114, 97, 105, 108, 101, 114];
    assert(w_cl@ =~= cl_word());
    assert(w_te@ =~= te_word());
    assert(w_conn@ =~= conn_word());
    assert(w_ka@ =~= keepalive_word());
    assert(w_upgrade@ =~= upgrade_word());
    assert(w_trailer@ =~= trailer_word());
    assert(plain_word(w_cl@));
    assert(plain_word(w_te@));
    assert(plain_word(w_conn@));
    assert(plain_word(w_ka@));
    assert(plain_word(w_upgrade@));
    assert(plain_word(w_trailer@));
    let drop = is_named(s, p, colon, &w_cl) || is_named(s, p, colon, &w_te) || is_named(s, p, colon, &w_conn)
        || is_named(s, p, colon, &w_ka) || is_named(s, p, colon, &w_upgrade) || is_named(s, p, colon, &w_trailer);
    (if drop { Keep::Drop } else { Keep::Keep }, next)
}

pub enum Resp {
    /// Not a whole head yet (and fewer than `MAX_HEAD` bytes).
    More,
    /// A head of `end` bytes whose status line ends at `first` (where its
    /// header lines start), and its status code.
    Ok(usize, usize, u16),
    Bad,
}

/// A handler's response head: one the gateway passes on is clean, ends at
/// its first blank line, and starts with a status line `gateway::status`
/// accepts. Its header lines are then checked one by one (`resp_field`).
pub fn response_head(s: &[u8]) -> (r: Resp)
    ensures
        match r {
            Resp::Ok(end, first, code) => {
                &&& blank_at(s@, end as int) && end <= MAX_HEAD
                &&& forall|m: int| 4 <= m < end ==> !blank_at(s@, m)
                &&& clean(s@, end as int)
                &&& 2 <= first <= end - 2 && line_start(s@, first as int)
                &&& crate::gateway::status_line(s@, first as int)
                &&& 200 <= code <= 599
            },
            Resp::More => s@.len() < MAX_HEAD,
            Resp::Bad => true,
        },
{
    let end = match find_end(s) {
        Some(n) => n,
        None => {
            return if s.len() < MAX_HEAD { Resp::More } else { Resp::Bad };
        }
    };
    if end > MAX_HEAD || !check_clean(s, end) {
        return Resp::Bad;
    }
    match crate::gateway::status(s) {
        crate::gateway::Status::Line(n) => {
            if n > end - 2 {
                return Resp::Bad;
            }
            let code = (s[9] - 48) as u16 * 100 + (s[10] - 48) as u16 * 10 + (s[11] - 48) as u16;
            assert(crate::gateway::head_byte(9, s@[9]));
            assert(crate::gateway::head_byte(10, s@[10]));
            assert(crate::gateway::head_byte(11, s@[11]));
            Resp::Ok(end, n, code)
        },
        _ => Resp::Bad,
    }
}

/// Read the request head at the start of `s` (see the module's comment).
pub fn parse_head(s: &[u8]) -> (r: Parse)
    ensures
        match r {
            Parse::Ok(h) => good(s@, h),
            Parse::More => s@.len() < MAX_HEAD,
            Parse::Bad(_) => true,
        },
{
    let end = match find_end(s) {
        Some(n) => n,
        None => {
            return if s.len() < MAX_HEAD { Parse::More } else { Parse::Bad(431) };
        }
    };
    if end > MAX_HEAD {
        return Parse::Bad(431);
    }
    if !check_clean(s, end) {
        return Parse::Bad(400);
    }
    let (first, head_method) = match request_line(s, end) {
        Some(x) => x,
        None => return Parse::Bad(400),
    };
    let ghost (sq, fi, en) = (s@, first as int, end as int);
    // Host: (line, tenant, len); Content-Length: (line, digits, n, value).
    let mut hl: usize = 0;
    let mut t: usize = 0;
    let mut tn: usize = 0;
    let mut has_host = false;
    let mut c: usize = 0;
    let mut d: usize = 0;
    let mut dn: usize = 0;
    let mut val: u64 = 0;
    let mut has_cl = false;
    let mut close = false;
    let mut p = first;
    while p < end - 2
        invariant
            sq == s@, fi == first, en == end,
            2 <= first <= p <= end - 2,
            end <= s@.len(),
            blank_at(sq, en),
            forall|m: int| 4 <= m < en ==> !blank_at(sq, m),
            clean(sq, en),
            line_start(sq, p as int),
            none_named(sq, fi, en, p as int, te_word()),
            none_named(sq, fi, en, p as int, expect_word()),
            none_named(sq, fi, en, p as int, upgrade_word()),
            !has_host ==> none_named(sq, fi, en, p as int, host_word()),
            has_host ==> fi <= hl < p && field_at(sq, fi, en, hl as int) && named(sq, hl as int, host_word())
                && only_named(sq, fi, en, p as int, host_word(), hl as int) && host_ok(sq, en, hl as int, t as int, tn as int),
            !has_cl ==> none_named(sq, fi, en, p as int, cl_word()),
            has_cl ==> fi <= c < p && field_at(sq, fi, en, c as int) && named(sq, c as int, cl_word())
                && only_named(sq, fi, en, p as int, cl_word(), c as int) && cl_ok(sq, en, c as int, d as int, dn as int, val as nat),
        decreases end - p,
    {
        let (f, next) = field(s, end, p);
        let ghost gp = p as int;
        let ghost gn = next as int;
        // Lines in [p, next) are the one at p.
        assert forall|q: int| gp <= q < gn && field_at(sq, fi, en, q) implies q == gp by {
            if q > gp {
                assert(!line_start(sq, q));
            }
        }
        match f {
            Field::Bad(code) => return Parse::Bad(code),
            Field::Host(tt, nn) => {
                if has_host {
                    return Parse::Bad(400);
                }
                hl = p;
                t = tt;
                tn = nn;
                has_host = true;
            }
            Field::Length(dd, nn, vv) => {
                if has_cl {
                    return Parse::Bad(400);
                }
                c = p;
                d = dd;
                dn = nn;
                val = vv;
                has_cl = true;
            }
            Field::Close(b) => {
                close = close || b;
            }
            Field::Other => {}
        }
        p = next;
    }
    if !has_host {
        return Parse::Bad(400);
    }
    let h = Head {
        end, first, host: hl, tenant: t, tenant_len: tn,
        cl: if has_cl { Some(c) } else { None },
        digits: d, ndigits: dn, body: if has_cl { val } else { 0 }, head_method, close,
    };
    assert(p == end - 2);
    assert forall|q: int| field_at(sq, fi, en, q) implies fi <= q < p by {}
    Parse::Ok(h)
}

/// `close`, in any case, somewhere in `s[v..e]` as a whole token.
fn has_close(s: &[u8], v: usize, e: usize) -> bool
    requires
        v <= e <= s@.len(),
{
    let w: [u8; 5] = [99, 108, 111, 115, 101];
    let mut i = v;
    while i < e && e - i >= 5
        invariant
            v <= i,
            e <= s@.len(),
        decreases e - i,
    {
        let before = i == v || s[i - 1] == 32 || s[i - 1] == 9 || s[i - 1] == 44;
        let after = i + 5 == e || s[i + 5] == 32 || s[i + 5] == 9 || s[i + 5] == 44;
        if before && after && low(s[i]) == w[0] && low(s[i + 1]) == w[1] && low(s[i + 2]) == w[2]
            && low(s[i + 3]) == w[3] && low(s[i + 4]) == w[4] {
            return true;
        }
        i += 1;
    }
    false
}

} // verus!
