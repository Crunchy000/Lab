//! Verified checks of the shared HTTP gateway (`guest/linux/relay`,
//! `CAPABI.md`), beside the request and response heads of `h1.rs`.
//!
//! A load balancer's connection carries many tenants' requests, one after
//! another. For each, the gateway reads the head (`h1::parse_head`: where
//! the request ends, which tenant), sends exactly that request to that
//! tenant's handler (a sandboxed task, a fresh clone of the tenant's
//! template once cloning lands), and writes the handler's response with
//! its own framing: the handler's status line (`status`), its header lines
//! that are clean and say nothing of framing (`h1::resp_field`), then the
//! gateway's `Transfer-Encoding: chunked` and the body in chunks the
//! gateway sizes, ending when the handler closes its link. So a handler can
//! neither end its response early nor run it into the next one, whatever
//! bytes it writes.
//!
//! Proven here, for every byte string a handler can send:
//!
//! * **No panic, no read outside the input, no wraparound.**
//! * **`status` accepts exactly a well-formed status line** (`status_line`):
//!   `HTTP/1.1`, a final code (200 to 599), a reason of visible characters,
//!   ending at the first CRLF. It asks for more bytes only while fewer than
//!   `MAX_STATUS` are held.
//! * **`head_end` finds the first blank line.**
//! * **Once a response has begun, no client byte reaches its handler**
//!   (`client_dest`), and the bytes held for a head never exceed
//!   `MAX_HOLD` (`may_hold`).
//! * **Each connection gets only its own requests' answers** (`Conn`, below):
//!   every decision about a balancer's connection, for any sequence of
//!   calls by any driver: which tenant each request's link goes to, which
//!   bytes reach it, and that the client gets exactly the gateway's framing
//!   of that link's bytes (or an error reply before any of it, then the
//!   end); the requests tile the client's bytes, so nothing carries from
//!   one request to the next.

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// The most request bytes held while the parser decides.
pub const MAX_HOLD: usize = 16 * 1024;
/// The longest status line taken from a handler (CRLF included).
pub const MAX_STATUS: usize = 256;

pub open spec fn digit(b: u8) -> bool {
    48 <= b <= 57
}

/// What a reason phrase may hold (RFC 9112: HTAB, SP, VCHAR; no obs-text).
pub open spec fn reason_byte(b: u8) -> bool {
    b == 9 || (32 <= b <= 126)
}

/// Byte `i` of `HTTP/1.1 `.
pub open spec fn version(i: int) -> u8 {
    if i == 0 { 72 } else if i == 1 { 84 } else if i == 2 { 84 } else if i == 3 { 80 }
    else if i == 4 { 47 } else if i == 5 { 49 } else if i == 6 { 46 } else if i == 7 { 49 } else { 32 }
}

/// Byte `i` (below 13) of a status line is what it may be: the version,
/// a final status code (first digit 2 to 5), a space.
pub open spec fn head_byte(i: int, b: u8) -> bool {
    if i < 9 { b == version(i) }
    else if i == 9 { 50 <= b <= 53 }
    else if i < 12 { digit(b) }
    else { b == 32 }
}

/// `s[..n]` is a whole status line.
pub open spec fn status_line(s: Seq<u8>, n: int) -> bool {
    15 <= n <= MAX_STATUS && n <= s.len()
    && (forall|i: int| 0 <= i < 13 ==> head_byte(i, #[trigger] s[i]))
    && (forall|i: int| 13 <= i < n - 2 ==> reason_byte(#[trigger] s[i]))
    && s[n - 2] == 13 && s[n - 1] == 10
}

pub enum Status {
    /// Not a whole line yet (and fewer than `MAX_STATUS` bytes held).
    More,
    /// A status line of this many bytes.
    Line(usize),
    /// Not a status line the gateway passes on.
    Bad,
}

fn version_byte(i: usize) -> (r: u8)
    requires
        i < 9,
    ensures
        r == version(i as int),
{
    if i == 0 { 72 } else if i == 1 { 84 } else if i == 2 { 84 } else if i == 3 { 80 }
    else if i == 4 { 47 } else if i == 5 { 49 } else if i == 6 { 46 } else if i == 7 { 49 } else { 32 }
}

fn head_ok(i: usize, b: u8) -> (r: bool)
    requires
        i < 13,
    ensures
        r == head_byte(i as int, b),
{
    if i < 9 { b == version_byte(i) }
    else if i == 9 { b >= 50 && b <= 53 }
    else if i < 12 { b >= 48 && b <= 57 }
    else { b == 32 }
}

/// The handler's response so far, `b`: its status line, if whole.
pub fn status(b: &[u8]) -> (r: Status)
    ensures
        match r {
            Status::Line(n) => status_line(b@, n as int),
            Status::More => b@.len() < MAX_STATUS,
            Status::Bad => true,
        },
        // The line ends at the first CR: nothing earlier ends it.
        r matches Status::Line(n) ==> forall|i: int| 0 <= i < n - 2 ==> b@[i] != 13,
{
    let len = b.len();
    let mut i: usize = 0;
    while i < 13 && i < len
        invariant
            i <= 13,
            len == b@.len(),
            forall|j: int| 0 <= j < i ==> head_byte(j, #[trigger] b@[j]),
        decreases 13 - i,
    {
        if !head_ok(i, b[i]) {
            return Status::Bad;
        }
        i += 1;
    }
    if len < 13 {
        return Status::More;
    }
    let mut j: usize = 13;
    while j < len && j < MAX_STATUS - 1
        invariant
            13 <= j <= len,
            len == b@.len(),
            forall|k: int| 0 <= k < 13 ==> head_byte(k, #[trigger] b@[k]),
            forall|k: int| 13 <= k < j ==> reason_byte(#[trigger] b@[k]),
        decreases len - j,
    {
        let c = b[j];
        if c == 13 {
            if j + 1 < len {
                if b[j + 1] == 10 {
                    if j + 2 < 15 {
                        return Status::Bad;
                    }
                    assert forall|k: int| 0 <= k < (j + 2) - 2 implies b@[k] != 13 by {
                        if k < 13 {
                            assert(head_byte(k, b@[k]));
                        } else {
                            assert(reason_byte(b@[k]));
                        }
                    }
                    return Status::Line(j + 2);
                }
                return Status::Bad;
            }
            if len >= MAX_STATUS {
                return Status::Bad;
            }
            return Status::More;
        }
        if !(c == 9 || (c >= 32 && c <= 126)) {
            return Status::Bad;
        }
        j += 1;
    }
    if len >= MAX_STATUS {
        return Status::Bad;
    }
    Status::More
}

/// `s[..n]` is a whole `101` status line: `HTTP/1.1 101 `, a reason of
/// visible characters, CR LF (a handler taking a WebSocket handshake).
pub open spec fn status101_line(s: Seq<u8>, n: int) -> bool {
    15 <= n <= MAX_STATUS && n <= s.len()
    && (forall|i: int| 0 <= i < 9 ==> #[trigger] s[i] == version(i))
    && s[9] == 49 && s[10] == 48 && s[11] == 49 && s[12] == 32
    && (forall|i: int| 13 <= i < n - 2 ==> reason_byte(#[trigger] s[i]))
    && s[n - 2] == 13 && s[n - 1] == 10
}

/// The handler's whole response head `b`: its `101` status line, if it
/// starts with one.
pub fn status101(b: &[u8]) -> (r: Option<usize>)
    ensures
        r matches Some(n) ==> status101_line(b@, n as int),
{
    let len = b.len();
    if len < 15 {
        return None;
    }
    let mut i: usize = 0;
    while i < 9
        invariant
            i <= 9,
            len == b@.len(),
            len >= 15,
            forall|j: int| 0 <= j < i ==> #[trigger] b@[j] == version(j),
        decreases 9 - i,
    {
        if b[i] != version_byte(i) {
            return None;
        }
        i += 1;
    }
    if b[9] != 49 || b[10] != 48 || b[11] != 49 || b[12] != 32 {
        return None;
    }
    let mut j: usize = 13;
    while j < len - 1 && j < MAX_STATUS - 1
        invariant
            13 <= j <= len,
            len == b@.len(),
            forall|k: int| 0 <= k < 9 ==> #[trigger] b@[k] == version(k),
            b@[9] == 49 && b@[10] == 48 && b@[11] == 49 && b@[12] == 32,
            forall|k: int| 13 <= k < j ==> reason_byte(#[trigger] b@[k]),
        decreases len - j,
    {
        let c = b[j];
        if c == 13 {
            if b[j + 1] == 10 && j + 2 >= 15 {
                return Some(j + 2);
            }
            return None;
        }
        if !(c == 9 || (c >= 32 && c <= 126)) {
            return None;
        }
        j += 1;
    }
    None
}

/// `s[n-4..n]` is CR LF CR LF.
pub open spec fn blank_at(s: Seq<u8>, n: int) -> bool {
    4 <= n <= s.len() && s[n - 4] == 13 && s[n - 3] == 10 && s[n - 2] == 13 && s[n - 1] == 10
}

/// Where the request head held so far, `b`, ends: just past its first
/// CR LF CR LF, if it has one.
pub fn head_end(b: &[u8]) -> (r: Option<usize>)
    ensures
        match r {
            Some(n) => blank_at(b@, n as int) && forall|m: int| 4 <= m < n ==> !blank_at(b@, m),
            None => forall|m: int| 4 <= m <= b@.len() ==> !blank_at(b@, m),
        },
{
    let len = b.len();
    if len < 4 {
        return None;
    }
    // The blank line ending at `i + 4`.
    let mut i: usize = 0;
    while i < len - 3
        invariant
            len >= 4,
            i <= len - 3,
            len == b@.len(),
            forall|m: int| 4 <= m < i + 4 ==> !blank_at(b@, m),
        decreases len - 3 - i,
    {
        if b[i] == 13 && b[i + 1] == 10 && b[i + 2] == 13 && b[i + 3] == 10 {
            return Some(i + 4);
        }
        i += 1;
    }
    None
}

/// The phase of one connection.
#[derive(PartialEq, Eq)]
pub enum Phase {
    /// The tenant's handler has the request; it has not answered yet.
    Request,
    /// The handler has begun its response.
    Response,
}

pub enum Dest {
    Handler,
    /// Not this handler's: once its response has begun, what the client
    /// sends is the next request (held for `h1::parse_head`), or nothing.
    Drop,
}

/// Where a byte from the client goes.
pub fn client_dest(p: &Phase) -> (r: Dest)
    ensures
        (*p == Phase::Response) <==> (r matches Dest::Drop),
{
    match p {
        Phase::Request => Dest::Handler,
        Phase::Response => Dest::Drop,
    }
}

/// May `more` bytes join the `held` already held while routing?
pub fn may_hold(held: usize, more: usize) -> (r: bool)
    ensures
        r == (held + more <= MAX_HOLD),
{
    held <= MAX_HOLD && more <= MAX_HOLD - held
}


// ===================================================== one connection ==

broadcast use {Seq::add_empty_left, Seq::add_empty_right};
//
// `Conn` is everything the gateway decides about one connection from the
// balancer, without doing any I/O: the driver (`guest/linux/relay`) hands
// it what the client sent, what the current handler's link gave, and
// timeouts; it answers with a `Step`: bytes for the handler, bytes for the
// client, and what to do next. The driver only moves those bytes. The
// proof is over every sequence of calls, made by any driver (its fields
// are private, so only these methods change it, and each keeps `wf`):
//
// * **Requests tile the client's stream.** The requests answered so far,
//   one after another, are exactly the bytes the client sent up to where
//   the next starts (`reqs(history) == client[..used]`): nothing skipped,
//   nothing taken twice, nothing carried from one request into another
//   but the client's own unread bytes.
// * **Each request goes to the tenant its head names, and only it.** The
//   link of a request is opened to `tenant()`, the lower-cased tenant of
//   the head `h1::parse_head` read from the request's own first bytes;
//   the bytes for that link are a prefix of that request (all of it,
//   unless the handler answered first); a handler's bytes are taken only
//   from the link the current request opened (`gen`).
// * **Each answer is the gateway's framing of its own handler's bytes.**
//   What the client gets for a request is the handler's status line, its
//   clean non-framing header lines (whole lines, in order), the gateway's
//   own `Transfer-Encoding: chunked` and `Connection: close`, the blank
//   line, then exactly the handler's body bytes in chunks and the last
//   chunk (or no body, for HEAD, 204 and 304). Or, only when nothing of
//   the answer has been sent, an error reply that depends on its status
//   code alone, after which the connection closes.
// * Nothing is sent after the connection is done (`Done`).

pub open spec fn crlf() -> Seq<u8> {
    seq![13u8, 10u8]
}

/// `Transfer-Encoding: chunked` CR LF.
pub open spec fn te_line() -> Seq<u8> {
    seq![84u8, 114u8, 97u8, 110u8, 115u8, 102u8, 101u8, 114u8, 45u8, 69u8, 110u8, 99u8, 111u8, 100u8, 105u8, 110u8, 103u8, 58u8, 32u8, 99u8, 104u8, 117u8, 110u8, 107u8, 101u8, 100u8, 13u8, 10u8]
}

/// `Connection: close` CR LF.
pub open spec fn close_line() -> Seq<u8> {
    seq![67u8, 111u8, 110u8, 110u8, 101u8, 99u8, 116u8, 105u8, 111u8, 110u8, 58u8, 32u8, 99u8, 108u8, 111u8, 115u8, 101u8, 13u8, 10u8]
}

/// `0` CR LF CR LF: the last chunk.
pub open spec fn last_chunk() -> Seq<u8> {
    seq![48u8, 13u8, 10u8, 13u8, 10u8]
}

pub open spec fn hex_digit(n: nat) -> u8 {
    if n < 10 { (48 + n) as u8 } else { (87 + n) as u8 }
}

/// `n` in lower-case hex, no leading zeros.
pub open spec fn hex(n: nat) -> Seq<u8>
    decreases n,
{
    if n < 16 { seq![hex_digit(n)] } else { hex(n / 16).push(hex_digit(n % 16)) }
}

/// One chunk of a chunked body (RFC 9112 7.1).
pub open spec fn chunk(d: Seq<u8>) -> Seq<u8> {
    hex(d.len()) + crlf() + d + crlf()
}

pub open spec fn chunks(ps: Seq<Seq<u8>>) -> Seq<u8>
    decreases ps.len(),
{
    if ps.len() == 0 { Seq::empty() } else { chunks(ps.drop_last()) + chunk(ps.last()) }
}

pub open spec fn cat(ps: Seq<Seq<u8>>) -> Seq<u8>
    decreases ps.len(),
{
    if ps.len() == 0 { Seq::empty() } else { cat(ps.drop_last()) + ps.last() }
}

/// The lines `ks` of `s`, one after another.
pub open spec fn kcat(s: Seq<u8>, ks: Seq<(int, int)>) -> Seq<u8>
    decreases ks.len(),
{
    if ks.len() == 0 { Seq::empty() } else { kcat(s, ks.drop_last()) + s.subrange(ks.last().0, ks.last().1) }
}

/// `s[p..q]` is one whole line (with its CR LF).
pub open spec fn whole_line(s: Seq<u8>, p: int, q: int) -> bool {
    &&& p < q
    &&& crate::h1::line_start(s, p) && crate::h1::line_start(s, q)
    &&& forall|r: int| p < r < q ==> !crate::h1::line_start(s, r)
}

/// The header lines kept: whole lines of the head, in order, none framing.
pub open spec fn kept_ok(s: Seq<u8>, first: int, end: int, ks: Seq<(int, int)>) -> bool {
    &&& forall|i: int| 0 <= i < ks.len() ==> first <= (#[trigger] ks[i]).0 && ks[i].1 <= end - 2
            && whole_line(s, ks[i].0, ks[i].1) && !crate::h1::framing(s, ks[i].0)
    &&& forall|i: int, j: int| 0 <= i < j < ks.len() ==> (#[trigger] ks[i]).1 <= (#[trigger] ks[j]).0
}

/// A handler's response head as the gateway read it: from `rs` (the
/// handler's bytes then), `end` bytes, its status line `first` bytes, its
/// code, and the header lines kept.
pub ghost struct RHead {
    pub rs: Seq<u8>,
    pub end: int,
    pub first: int,
    pub code: int,
    pub kept: Seq<(int, int)>,
}

pub open spec fn rhead_ok(r: RHead) -> bool {
    &&& crate::h1::blank_at(r.rs, r.end) && r.end <= crate::h1::MAX_HEAD
    &&& forall|m: int| 4 <= m < r.end ==> !crate::h1::blank_at(r.rs, m)
    &&& crate::h1::clean(r.rs, r.end)
    &&& 2 <= r.first <= r.end - 2 && crate::h1::line_start(r.rs, r.first)
    &&& status_line(r.rs, r.first)
    &&& 200 <= r.code <= 599
    &&& kept_ok(r.rs, r.first, r.end, r.kept)
}

/// The head the gateway sends for it.
pub open spec fn head_out(r: RHead, bodiless: bool, close: bool) -> Seq<u8> {
    r.rs.subrange(0, r.first) + kcat(r.rs, r.kept)
        + (if bodiless { Seq::empty() } else { te_line() })
        + (if close { close_line() } else { Seq::empty() })
        + crlf()
}

/// `HTTP/1.1 101 Switching Protocols`, `Upgrade: websocket`, `Connection:
/// Upgrade` (each with its CR LF), then `Sec-WebSocket-Accept: `.
pub open spec fn switching() -> Seq<u8> {
    seq![72u8, 84u8, 84u8, 80u8, 47u8, 49u8, 46u8, 49u8, 32u8, 49u8, 48u8, 49u8, 32u8, 83u8, 119u8, 105u8, 116u8, 99u8, 104u8, 105u8, 110u8, 103u8, 32u8, 80u8, 114u8, 111u8, 116u8, 111u8, 99u8, 111u8, 108u8, 115u8, 13u8, 10u8, 85u8, 112u8, 103u8, 114u8, 97u8, 100u8, 101u8, 58u8, 32u8, 119u8, 101u8, 98u8, 115u8, 111u8, 99u8, 107u8, 101u8, 116u8, 13u8, 10u8, 67u8, 111u8, 110u8, 110u8, 101u8, 99u8, 116u8, 105u8, 111u8, 110u8, 58u8, 32u8, 85u8, 112u8, 103u8, 114u8, 97u8, 100u8, 101u8, 13u8, 10u8, 83u8, 101u8, 99u8, 45u8, 87u8, 101u8, 98u8, 83u8, 111u8, 99u8, 107u8, 101u8, 116u8, 45u8, 65u8, 99u8, 99u8, 101u8, 112u8, 116u8, 58u8, 32u8]
}

/// The accept value for a WebSocket key (RFC 6455 4.2.2: the base64 of the
/// SHA-1 of the key and the protocol's GUID), as `accept` computes it.
pub uninterp spec fn ws_accept(key: Seq<u8>) -> Seq<u8>;

/// A handler's `101` head as the gateway read it (as `rhead_ok`, but the
/// status line is a `101` one).
pub open spec fn ws_rhead_ok(r: RHead) -> bool {
    &&& crate::h1::blank_at(r.rs, r.end) && r.end <= crate::h1::MAX_HEAD
    &&& forall|m: int| 4 <= m < r.end ==> !crate::h1::blank_at(r.rs, m)
    &&& crate::h1::clean(r.rs, r.end)
    &&& 2 <= r.first <= r.end - 2 && crate::h1::line_start(r.rs, r.first)
    &&& status101_line(r.rs, r.first)
    &&& r.code == 101
    &&& kept_ok(r.rs, r.first, r.end, r.kept)
}

/// The head the gateway sends when the handler takes a WebSocket with key
/// `key`: its own status, upgrade and accept lines, then the handler's
/// clean non-framing lines (a subprotocol, cookies).
pub open spec fn ws_head_out(key: Seq<u8>, r: RHead) -> Seq<u8> {
    switching() + ws_accept(key) + crlf() + kcat(r.rs, r.kept) + crlf()
}

/// The gateway's own error reply with status `code`: a function of the
/// code alone (`reply`).
pub uninterp spec fn err_reply(code: u16) -> Seq<u8>;

pub open spec fn lower_seq(s: Seq<u8>) -> Seq<u8> {
    Seq::new(s.len(), |i: int| crate::h1::lower(s[i]))
}

/// A request of `total` bytes whose head `h` was read from `hs` (the
/// client's bytes from the request's start, as held then), for `tenant`.
#[verifier::opaque]
pub open spec fn req_ok(hs: Seq<u8>, h: crate::h1::Head, total: int, tenant: Seq<u8>) -> bool {
    &&& crate::h1::good(hs, h)
    &&& h.end <= hs.len()
    &&& total == h.end + h.body
    &&& tenant == lower_seq(hs.subrange(h.tenant as int, (h.tenant + h.tenant_len) as int))
}

/// The answer so far (or, `done`, whole): the gateway's framing of what
/// the handler sent (`from_h`).
#[verifier::opaque]
pub open spec fn body_ok(
    rh: RHead, from_h: Seq<u8>, head_method: bool, close: bool, bodiless: bool,
    pieces: Seq<Seq<u8>>, out: Seq<u8>, done: bool,
) -> bool {
    &&& rhead_ok(rh)
    &&& rh.rs.len() <= from_h.len() && rh.rs == from_h.subrange(0, rh.rs.len() as int)
    &&& bodiless == (head_method || rh.code == 204 || rh.code == 304)
    &&& out == head_out(rh, bodiless, close) + (if bodiless { Seq::empty() }
            else if done { chunks(pieces) + last_chunk() } else { chunks(pieces) })
    &&& !bodiless ==> cat(pieces) == from_h.subrange(rh.end, from_h.len() as int)
    &&& forall|i: int| 0 <= i < pieces.len() ==> (#[trigger] pieces[i]).len() > 0
}

/// More of the handler's body (`b`): passed on as a chunk (`c`), or, for a
/// bodiless answer, dropped.
proof fn lemma_body_more(
    rh: RHead, f0: Seq<u8>, b: Seq<u8>, head_method: bool, close: bool, bodiless: bool,
    p0: Seq<Seq<u8>>, o0: Seq<u8>, c: Seq<u8>,
)
    requires
        body_ok(rh, f0, head_method, close, bodiless, p0, o0, false),
        b.len() > 0,
        c == (if bodiless { Seq::empty() } else { chunk(b) }),
    ensures
        body_ok(rh, f0 + b, head_method, close, bodiless, if bodiless { p0 } else { p0.push(b) }, o0 + c, false),
{
    reveal(body_ok);
    let f1 = f0 + b;
    assert(rh.rs =~= f1.subrange(0, rh.rs.len() as int));
    if bodiless {
        assert(o0 + c =~= o0);
    } else {
        let p1 = p0.push(b);
        assert(p1.drop_last() =~= p0);
        assert(p1.last() == b);
        assert(cat(p1) =~= f1.subrange(rh.end, f1.len() as int));
        assert(o0 + c =~= head_out(rh, false, close) + chunks(p1));
        assert forall|i: int| 0 <= i < p1.len() implies (#[trigger] p1[i]).len() > 0 by {
            if i < p0.len() {
                assert(p1[i] == p0[i]);
            }
        }
    }
}

/// One request and its answer, as the connection saw them.
pub ghost struct Ex {
    /// The request's bytes.
    pub req: Seq<u8>,
    /// The bytes its head was read from, and the head.
    pub hs: Seq<u8>,
    pub h: crate::h1::Head,
    /// The tenant its link was opened to.
    pub tenant: Seq<u8>,
    /// What its handler was sent, and what its handler sent.
    pub to_h: Seq<u8>,
    pub from_h: Seq<u8>,
    /// The handler's response head, and the body's pieces.
    pub rh: RHead,
    pub bodiless: bool,
    pub pieces: Seq<Seq<u8>>,
    /// What the client was sent for it.
    pub out: Seq<u8>,
}

pub open spec fn ex_ok(e: Ex) -> bool {
    &&& req_ok(e.hs, e.h, e.req.len() as int, e.tenant)
    &&& forall|i: int| 0 <= i < e.hs.len() && i < e.req.len() ==> e.hs[i] == e.req[i]
    &&& e.to_h.len() <= e.req.len() && e.to_h == e.req.subrange(0, e.to_h.len() as int)
    &&& body_ok(e.rh, e.from_h, e.h.head_method, e.h.close, e.bodiless, e.pieces, e.out, true)
}

/// The requests of `hist`, one after another.
pub open spec fn reqs(hist: Seq<Ex>) -> Seq<u8>
    decreases hist.len(),
{
    if hist.len() == 0 { Seq::empty() } else { reqs(hist.drop_last()) + hist.last().req }
}

proof fn lemma_reqs_push(hist: Seq<Ex>, e: Ex)
    ensures
        reqs(hist.push(e)) == reqs(hist) + e.req,
{
    assert(hist.push(e).drop_last() =~= hist);
}

/// The phase of a connection.
pub enum St {
    /// Waiting for a whole request head.
    Head,
    /// A head is read: the driver opens a link to `tenant()`, then says
    /// `linked` (or `link_failed`).
    Open,
    /// Sending the request to its handler (whose answer may have begun).
    Body,
    /// The request is sent; reading the handler's response head.
    RespHead,
    /// Sending the handler's body, in chunks.
    RespBody,
    /// The handler took a WebSocket: the connection is now its (`ws.rs`).
    Upgraded,
    /// Nothing more.
    Done,
}

/// What the driver does next.
pub enum Then {
    /// Wait for the client, the handler (`wants_client`, `wants_handler`)
    /// or the time (`idle`: the idle timeout, else the stall timeout).
    Wait,
    /// Call `next` (more can be done now).
    Go,
    /// Open a link to `tenant()`, number `gen()`.
    Open,
    /// The answer is whole: drop the link, then call `next`.
    Next,
    /// Close the connection (once `to_client` is written).
    Close,
    /// Reset the connection: send nothing more.
    Reset,
    /// The handler took the WebSocket handshake: write `to_client` (the
    /// gateway's `101` head), then carry the connection and this link on
    /// as a WebSocket (`ws::Session`), starting from `client_rest()` and
    /// `handler_rest()`.
    Upgrade,
}

/// Do these in order: write `to_handler` to the current link, shut the
/// link's sending side if `shut_handler`, write `to_client`, then `then`.
pub struct Step {
    pub to_handler: Vec<u8>,
    pub shut_handler: bool,
    pub to_client: Vec<u8>,
    pub then: Then,
}

fn step(then: Then) -> (r: Step)
    ensures
        r.to_handler@.len() == 0,
        r.to_client@.len() == 0,
        !r.shut_handler,
        r.then == then,
{
    Step { to_handler: Vec::new(), shut_handler: false, to_client: Vec::new(), then }
}

/// `b[i..j]` onto `out`, in one copy.
fn append(out: &mut Vec<u8>, b: &[u8], i: usize, j: usize)
    requires
        i <= j <= b@.len(),
    ensures
        final(out)@ == old(out)@ + b@.subrange(i as int, j as int),
{
    let ghost o = out@;
    let s = vstd::slice::slice_subrange(b, i, j);
    out.extend_from_slice(s);
    // A byte's clone is the byte.
    assert forall|k: int| 0 <= k < out@.len() implies #[trigger] out@[k] == (o + b@.subrange(i as int, j as int))[k] by {
        if k >= o.len() {
            assert(cloned::<u8>(s@[k - o.len()], out@[k]));
        }
    }
    assert(out@ =~= o + b@.subrange(i as int, j as int));
}

/// `n` in hex onto `out`.
fn hex_into(out: &mut Vec<u8>, n: usize)
    ensures
        final(out)@ == old(out)@ + hex(n as nat),
    decreases n,
{
    let d = (n % 16) as u8;
    let c = if d < 10 { 48 + d } else { 87 + d };
    if n < 16 {
        out.push(c);
        assert(out@ =~= old(out)@ + hex(n as nat));
    } else {
        hex_into(out, n / 16);
        out.push(c);
        assert(out@ =~= old(out)@ + hex(n as nat));
    }
}

/// `chunk(b[i..j])` onto `out`.
fn push_chunk(out: &mut Vec<u8>, b: &[u8], i: usize, j: usize)
    requires
        i <= j <= b@.len(),
    ensures
        final(out)@ == old(out)@ + chunk(b@.subrange(i as int, j as int)),
{
    let ghost o = out@;
    hex_into(out, j - i);
    out.push(13);
    out.push(10);
    append(out, b, i, j);
    out.push(13);
    out.push(10);
    assert(out@ =~= o + chunk(b@.subrange(i as int, j as int)));
}

/// Drop the first `n` bytes of `v`.
fn drop_front(v: &mut Vec<u8>, n: usize)
    requires
        n <= old(v)@.len(),
    ensures
        final(v)@ == old(v)@.subrange(n as int, old(v)@.len() as int),
{
    if n == v.len() {
        // The usual case (all of it): keep the buffer for the next request.
        v.clear();
        assert(v@ =~= old(v)@.subrange(n as int, old(v)@.len() as int));
    } else {
        let rest = v.split_off(n);
        *v = rest;
    }
}

/// The gateway's error reply with status `code` (`err_reply`): constant
/// text, a function of the code alone. Trusted: that it is (it reads
/// nothing but `code`).
#[verifier::external_body]
fn reply(code: u16) -> (r: Vec<u8>)
    ensures
        r@ == err_reply(code),
{
    // Only an error status (anything else a caller passes is 502).
    let code = if (400..600).contains(&code) { code } else { 502 };
    let (reason, why): (&str, &str) = match code {
        400 => ("Bad Request", "refused by the gateway (strict HTTP/1.1)"),
        404 => ("Not Found", "no such tenant"),
        408 => ("Request Timeout", "the request's body did not come in time"),
        413 => ("Content Too Large", "refused by the gateway (strict HTTP/1.1)"),
        417 => ("Expectation Failed", "refused by the gateway (strict HTTP/1.1)"),
        426 => ("Upgrade Required", "the gateway takes WebSocket version 13 only"),
        431 => ("Request Header Fields Too Large", "request head over 16 KiB"),
        501 => ("Not Implemented", "refused by the gateway (strict HTTP/1.1)"),
        502 => ("Bad Gateway", "the handler's response is not one the gateway passes on"),
        503 => ("Service Unavailable", "the tenant is not taking requests"),
        504 => ("Gateway Timeout", "the handler did not answer in time"),
        _ => ("Error", "refused by the gateway"),
    };
    // RFC 6455 4.4: a 426 names the version the gateway takes.
    let extra = if code == 426 { "Sec-WebSocket-Version: 13\r\n" } else { "" };
    alloc::format!(
        "HTTP/1.1 {code} {reason}\r\n{extra}Content-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{why}\n",
        why.len() + 1
    )
    .into_bytes()
}


/// The accept value for a WebSocket key (`ws_accept`, RFC 6455 4.2.2).
/// Trusted: that it is SHA-1 and base64 (`sha1`, `base64` below), checked
/// against the RFC's example and other implementations
/// (`fuzz/fuzz_targets/ws.rs`, `guest/websocket.sh`).
#[verifier::external_body]
fn accept(key: &[u8]) -> (r: Vec<u8>)
    ensures
        r@ == ws_accept(key@),
{
    ws_accept_exec(key)
}

/// The handler's status line and the header lines `resp_field` keeps, of
/// the head `s[..end]` (`response_head`'s); false if one is refused.
#[verifier::loop_isolation(false)]
fn head_lines(s: &[u8], end: usize, first: usize) -> (r: (bool, Vec<u8>, Ghost<Seq<(int, int)>>))
    requires
        crate::h1::blank_at(s@, end as int) && end <= crate::h1::MAX_HEAD,
        forall|m: int| 4 <= m < end ==> !crate::h1::blank_at(s@, m),
        crate::h1::clean(s@, end as int),
        2 <= first <= end - 2 && crate::h1::line_start(s@, first as int),
    ensures
        r.0 ==> r.1@ == s@.subrange(0, first as int) + kcat(s@, r.2@) && kept_ok(s@, first as int, end as int, r.2@),
{
    let ghost sq = s@;
    let mut out: Vec<u8> = Vec::new();
    append(&mut out, s, 0, first);
    let ghost mut ks: Seq<(int, int)> = Seq::empty();
    assert(out@ =~= sq.subrange(0, first as int) + kcat(sq, ks));
    let mut p = first;
    while p < end - 2
        invariant
            first <= p <= end - 2,
            crate::h1::line_start(sq, p as int),
            out@ == sq.subrange(0, first as int) + kcat(sq, ks),
            kept_ok(sq, first as int, end as int, ks),
            forall|i: int| 0 <= i < ks.len() ==> (#[trigger] ks[i]).1 <= p,
        decreases end - p,
    {
        let (keep, next) = crate::h1::resp_field(s, end, p);
        match keep {
            crate::h1::Keep::Keep => {
                append(&mut out, s, p, next);
                proof {
                    let ks2 = ks.push((p as int, next as int));
                    assert(ks2.drop_last() =~= ks);
                    assert(kcat(sq, ks2) == kcat(sq, ks) + sq.subrange(p as int, next as int));
                    assert(out@ =~= sq.subrange(0, first as int) + kcat(sq, ks2));
                    assert(whole_line(sq, p as int, next as int));
                    assert forall|i: int, j: int| 0 <= i < j < ks2.len() implies (#[trigger] ks2[i]).1 <= (#[trigger] ks2[j]).0 by {
                        if j < ks.len() {
                            assert(ks2[i] == ks[i] && ks2[j] == ks[j]);
                        } else {
                            assert(ks2[i] == ks[i]);
                        }
                    }
                    assert forall|i: int| 0 <= i < ks2.len() implies first <= (#[trigger] ks2[i]).0 && ks2[i].1 <= end - 2
                        && whole_line(sq, ks2[i].0, ks2[i].1) && !crate::h1::framing(sq, ks2[i].0) by {
                        if i < ks.len() {
                            assert(ks2[i] == ks[i]);
                        }
                    }
                    ks = ks2;
                }
            },
            crate::h1::Keep::Drop => {},
            crate::h1::Keep::Bad => {
                return (false, out, Ghost(ks));
            },
        }
        p = next;
    }
    (true, out, Ghost(ks))
}

impl Conn {
    /// The story of a connection, whatever its driver did (any sequence of
    /// calls keeps `wf`, from `new`): every request answered went to the
    /// tenant its own head names and got the gateway's framing of its own
    /// handler's bytes (`ex_ok`), and the requests, one after another, are
    /// the client's bytes from the start (nothing skipped, nothing reused).
    /// The current request's link is number `history().len() + 1`, and
    /// what its handler got so far is the client's bytes from where the
    /// request starts.
    pub proof fn lemma_story(self)
        requires
            self.wf(),
        ensures
            forall|j: int| 0 <= j < self.history().len() ==> ex_ok(#[trigger] self.history()[j]),
            reqs(self.history()).len() <= self.client_seq().len(),
            reqs(self.history()) == self.client_seq().subrange(0, reqs(self.history()).len() as int),
            self.busy() ==> self.gen_spec() == self.history().len() + 1 && ({
                let used = reqs(self.history()).len() as int;
                &&& used + self.sent_to_handler().len() <= self.client_seq().len()
                &&& self.sent_to_handler() == self.client_seq().subrange(used, used + self.sent_to_handler().len())
            }),
            // A WebSocket: the current request is a handshake (read from
            // the client's own bytes where it starts), its handler answered
            // with a `101` head, and the client got the gateway's `101`
            // head with the accept value of that request's one key.
            self.upgraded() ==> {
                let (hs, h) = (self.head_seq(), self.head_spec());
                let used = reqs(self.history()).len() as int;
                &&& self.busy()
                &&& crate::h1::good(hs, h) && h.ws && crate::h1::ws_ok(hs, h)
                &&& used + hs.len() <= self.client_seq().len() && hs == self.client_seq().subrange(used, used + hs.len())
                &&& ws_rhead_ok(self.resp_head()) && self.resp_head().rs == self.got_from_handler()
                &&& self.sent_to_client() == ws_head_out(hs.subrange(h.key as int, h.key + crate::h1::KEY_LEN), self.resp_head())
            },
    {
        reveal(req_ok);
    }
}

/// One connection from the balancer (see above).
pub struct Conn {
    st: St,
    /// What the client sent that no request has taken yet.
    inb: Vec<u8>,
    /// The handler's bytes while its head is incomplete.
    resp: Vec<u8>,
    /// Bytes of the request still to come from the client.
    left: u64,
    /// The handler closed its link.
    h_done: bool,
    /// The request is HEAD; it said `Connection: close`.
    head_method: bool,
    close: bool,
    /// The answer has no body.
    bodiless: bool,
    /// The client is done sending.
    client_done: bool,
    /// The number of the current request's link: requests are numbered
    /// from 1.
    gen: u64,
    /// The tenant of the current request, lower case.
    tenant: Vec<u8>,
    /// The current request is a WebSocket handshake, with this key.
    ws: bool,
    key: Vec<u8>,
    /// Everything the client sent.
    cl: Ghost<Seq<u8>>,
    /// The requests answered.
    hist: Ghost<Seq<Ex>>,
    /// The current request: its length, what its head was read from, its
    /// head; what its handler was sent and sent; its handler's response
    /// head, body pieces, and what the client was sent.
    total: Ghost<int>,
    hs: Ghost<Seq<u8>>,
    h: Ghost<crate::h1::Head>,
    to_h: Ghost<Seq<u8>>,
    from_h: Ghost<Seq<u8>>,
    rh: Ghost<RHead>,
    pieces: Ghost<Seq<Seq<u8>>>,
    out: Ghost<Seq<u8>>,
}

impl Conn {
    /// A request is under way.
    pub closed spec fn busy(self) -> bool {
        match self.st {
            St::Open | St::Body | St::RespHead | St::RespBody | St::Upgraded => true,
            _ => false,
        }
    }

    /// The handler took the current request's WebSocket handshake.
    pub closed spec fn upgraded(self) -> bool {
        self.st is Upgraded
    }

    /// The current request's head, the bytes it was read from, and the
    /// handler's response head.
    pub closed spec fn head_spec(self) -> crate::h1::Head {
        self.h@
    }

    pub closed spec fn head_seq(self) -> Seq<u8> {
        self.hs@
    }

    pub closed spec fn resp_head(self) -> RHead {
        self.rh@
    }

    pub closed spec fn opening(self) -> bool {
        self.st is Open
    }

    pub closed spec fn is_done(self) -> bool {
        self.st is Done
    }

    /// Everything the client sent.
    pub closed spec fn client_seq(self) -> Seq<u8> {
        self.cl@
    }

    /// The requests answered.
    pub closed spec fn history(self) -> Seq<Ex> {
        self.hist@
    }

    /// The current request's: what its handler was sent and sent, what
    /// the client was sent for it, its tenant, its link's number.
    pub closed spec fn sent_to_handler(self) -> Seq<u8> {
        self.to_h@
    }

    pub closed spec fn got_from_handler(self) -> Seq<u8> {
        self.from_h@
    }

    pub closed spec fn sent_to_client(self) -> Seq<u8> {
        self.out@
    }

    pub closed spec fn tenant_spec(self) -> Seq<u8> {
        self.tenant@
    }

    pub closed spec fn gen_spec(self) -> u64 {
        self.gen
    }

    /// The invariant (see above).
    pub closed spec fn wf(self) -> bool {
        let used = reqs(self.hist@).len() as int;
        let consumed = self.total@ - self.left;
        &&& forall|j: int| 0 <= j < self.hist@.len() ==> ex_ok(#[trigger] self.hist@[j])
        &&& used <= self.cl@.len() && reqs(self.hist@) == self.cl@.subrange(0, used)
        &&& self.st is Head ==> {
            &&& self.inb@ == self.cl@.subrange(used, self.cl@.len() as int)
            &&& self.gen as int == self.hist@.len()
        }
        &&& self.busy() ==> {
            &&& self.gen as int == self.hist@.len() + 1
            &&& req_ok(self.hs@, self.h@, self.total@, self.tenant@)
            &&& self.ws == self.h@.ws
            &&& self.ws ==> self.key@ == self.hs@.subrange(self.h@.key as int, self.h@.key + crate::h1::KEY_LEN)
            &&& self.head_method == self.h@.head_method && self.close == self.h@.close
            &&& used + self.hs@.len() <= self.cl@.len()
            &&& self.hs@ == self.cl@.subrange(used, used + self.hs@.len())
            &&& 0 <= consumed <= self.total@ && used + consumed <= self.cl@.len()
            &&& self.inb@ == self.cl@.subrange(used + consumed, self.cl@.len() as int)
            &&& self.to_h@.len() <= consumed
            &&& self.to_h@ == self.cl@.subrange(used, used + self.to_h@.len())
        }
        &&& self.st is Open ==> {
            &&& self.left as int == self.total@ && self.left > 0
            &&& self.to_h@.len() == 0 && self.from_h@.len() == 0 && self.out@.len() == 0
            &&& self.resp@.len() == 0 && !self.h_done
        }
        &&& self.st is Body ==> {
            &&& self.left > 0
            &&& self.resp@ == self.from_h@ && self.out@.len() == 0
            &&& self.resp@.len() == 0 ==> self.to_h@.len() == consumed && !self.h_done
        }
        &&& self.st is RespHead ==> self.left == 0 && self.resp@ == self.from_h@ && self.out@.len() == 0
        &&& self.st is RespBody ==> self.left == 0 && body_ok(
            self.rh@, self.from_h@, self.head_method, self.close, self.bodiless, self.pieces@, self.out@, false)
        &&& self.st is Upgraded ==> {
            &&& self.left == 0 && self.ws
            &&& ws_rhead_ok(self.rh@)
            &&& self.rh@.rs == self.from_h@
            &&& self.resp@ == self.from_h@.subrange(self.rh@.end, self.from_h@.len() as int)
            &&& self.out@ == ws_head_out(self.key@, self.rh@)
        }
    }

    /// What a step emits is what the connection's record says (see above):
    /// bytes for the handler extend the current request's, bytes for the
    /// client extend its answer, or end it (`Next`, `Close`), or are an
    /// error reply sent before anything of the answer; nothing on `Reset`.
    pub closed spec fn emits(self, new: Conn, r: Step) -> bool {
        let pre_to = if self.busy() { self.to_h@ } else { Seq::<u8>::empty() };
        let pre_out = if self.busy() { self.out@ } else { Seq::<u8>::empty() };
        let k = self.hist@.len();
        let finished = self.busy() && new.hist@.len() == k + 1 && new.hist@.subrange(0, k as int) == self.hist@
            && new.hist@[k as int].out == pre_out + r.to_client@
            && new.hist@[k as int].to_h == pre_to + r.to_handler@
            && new.hist@[k as int].from_h == self.from_h@
            && new.hist@[k as int].tenant == self.tenant@;
        &&& r.then is Reset ==> r.to_client@.len() == 0 && r.to_handler@.len() == 0 && new.st is Done
                && new.hist@ == self.hist@
        &&& (r.then is Wait || r.then is Go || r.then is Open) ==> {
            &&& new.hist@ == self.hist@
            &&& !(new.st is Done)
            &&& if new.busy() {
                &&& new.to_h@ == pre_to + r.to_handler@
                &&& new.out@ == pre_out + r.to_client@
                &&& self.busy() ==> new.gen == self.gen && new.tenant@ == self.tenant@
            } else {
                r.to_handler@.len() == 0 && r.to_client@.len() == 0
            }
        }
        &&& r.then is Open ==> new.st is Open && !self.busy()
        &&& r.then is Upgrade ==> {
            &&& self.st is RespHead && new.st is Upgraded
            &&& new.hist@ == self.hist@
            &&& pre_out.len() == 0 && r.to_handler@.len() == 0
            &&& new.to_h@ == pre_to && new.out@ == r.to_client@
            &&& new.gen == self.gen && new.tenant@ == self.tenant@
        }
        &&& r.then is Next ==> new.st is Head && finished
        &&& r.then is Close ==> {
            &&& new.st is Done
            &&& r.to_handler@.len() == 0
            &&& (r.to_client@.len() == 0 && new.hist@ == self.hist@)
                || (pre_out.len() == 0 && new.hist@ == self.hist@ && exists|code: u16| r.to_client@ == err_reply(code))
                || finished
        }
    }

    /// The handler's bytes of the current request are unchanged (all but
    /// `handler`).
    pub closed spec fn same_from(self, new: Conn) -> bool {
        &&& self.busy() && new.busy() && new.gen == self.gen ==> new.from_h@ == self.from_h@
        &&& !self.busy() && new.busy() ==> new.from_h@.len() == 0
    }

    pub fn new() -> (r: Conn)
        ensures
            r.wf(),
            r.history().len() == 0,
            r.client_seq().len() == 0,
            !r.busy(),
            !r.is_done(),
    {
        let r = Conn {
            st: St::Head, inb: Vec::new(), resp: Vec::new(), left: 0, h_done: false, head_method: false,
            close: false, bodiless: false, client_done: false, gen: 0, tenant: Vec::new(), ws: false, key: Vec::new(),
            cl: Ghost(Seq::empty()), hist: Ghost(Seq::empty()), total: Ghost(0), hs: Ghost(Seq::empty()),
            h: Ghost(arbitrary()), to_h: Ghost(Seq::empty()), from_h: Ghost(Seq::empty()), rh: Ghost(arbitrary()),
            pieces: Ghost(Seq::empty()), out: Ghost(Seq::empty()),
        };
        assert(reqs(r.hist@) =~= r.cl@.subrange(0, 0));
        assert(r.inb@ =~= r.cl@.subrange(0, 0));
        r
    }

    /// The current request's link number.
    pub fn gen(&self) -> (r: u64)
        ensures
            r == self.gen_spec(),
    {
        self.gen
    }

    /// The tenant to open the current request's link to.
    pub fn tenant(&self) -> (r: &[u8])
        ensures
            r@ == self.tenant_spec(),
    {
        self.tenant.as_slice()
    }

    pub fn is_open(&self) -> (r: bool)
        ensures
            r == self.opening(),
    {
        matches!(self.st, St::Open)
    }

    /// The handler took a WebSocket (`Then::Upgrade`).
    pub fn is_upgraded(&self) -> (r: bool)
        ensures
            r == self.upgraded(),
    {
        matches!(self.st, St::Upgraded)
    }

    /// Once upgraded: what the client sent after the handshake, which the
    /// WebSocket starts from.
    pub fn client_rest(&self) -> (r: &[u8])
        requires
            self.wf(),
            self.upgraded(),
        ensures
            r@ == self.client_seq().subrange(reqs(self.history()).len() + self.head_spec().end, self.client_seq().len() as int),
    {
        proof { reveal(req_ok); }
        self.inb.as_slice()
    }

    /// Once upgraded: what the handler sent after its `101` head, the
    /// start of its messages.
    pub fn handler_rest(&self) -> (r: &[u8])
        requires
            self.wf(),
            self.upgraded(),
        ensures
            r@ == self.got_from_handler().subrange(self.resp_head().end, self.got_from_handler().len() as int),
    {
        self.resp.as_slice()
    }

    /// Waiting between requests (the idle timeout applies).
    pub fn idle(&self) -> bool {
        matches!(self.st, St::Head) && self.inb.len() == 0
    }

    /// Whether to read from the client now.
    pub fn wants_client(&self) -> bool {
        match self.st {
            St::Head => !self.client_done,
            St::Body => true,
            St::RespHead | St::RespBody => !self.client_done && self.inb.len() < MAX_HOLD,
            _ => false,
        }
    }

    /// Whether to read from the handler now.
    pub fn wants_handler(&self) -> bool {
        match self.st {
            St::Body => self.resp.len() == 0,
            St::RespHead | St::RespBody => !self.h_done,
            _ => false,
        }
    }

    fn reset(&mut self) -> (r: Step)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            old(self).emits(*final(self), r),
            old(self).same_from(*final(self)),
            final(self).client_seq() == old(self).client_seq(),
            r.then is Reset,
            final(self).is_done(),
            final(self).history() == old(self).history(),
    {
        self.st = St::Done;
        step(Then::Reset)
    }

    /// Answer `code` and close: only before anything of the answer is sent.
    fn fail(&mut self, code: u16) -> (r: Step)
        requires
            old(self).wf(),
            old(self).busy() ==> old(self).out@.len() == 0,
        ensures
            final(self).history() == old(self).history(),
            final(self).is_done(),
            r.then is Close,
            final(self).wf(),
            old(self).emits(*final(self), r),
            old(self).same_from(*final(self)),
            final(self).client_seq() == old(self).client_seq(),
    {
        self.st = St::Done;
        let r = Step { to_handler: Vec::new(), shut_handler: false, to_client: reply(code), then: Then::Close };
        assert(r.to_client@ == err_reply(code));
        r
    }

    /// Close without a word (the client is done, or idle too long).
    fn quiet(&mut self) -> (r: Step)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            old(self).emits(*final(self), r),
            old(self).same_from(*final(self)),
            final(self).client_seq() == old(self).client_seq(),
    {
        self.st = St::Done;
        step(Then::Close)
    }

    /// Do what can be done now: read the next head (`Head`), or the
    /// handler's response head (`RespHead`).
    pub fn next(&mut self) -> (r: Step)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            old(self).emits(*final(self), r),
            old(self).same_from(*final(self)),
            final(self).client_seq() == old(self).client_seq(),
    {
        match self.st {
            St::Head => self.parse(),
            St::RespHead => self.try_head(),
            St::Done => self.reset(),
            _ => step(Then::Wait),
        }
    }

    #[verifier::loop_isolation(false)]
    fn parse(&mut self) -> (r: Step)
        requires
            old(self).wf(),
            old(self).st is Head,
        ensures
            final(self).wf(),
            old(self).emits(*final(self), r),
            old(self).same_from(*final(self)),
            final(self).client_seq() == old(self).client_seq(),
    {
        match crate::h1::parse_head(self.inb.as_slice()) {
            crate::h1::Parse::More => {
                if self.client_done { self.quiet() } else { step(Then::Wait) }
            },
            crate::h1::Parse::Bad(code) => self.fail(code),
            crate::h1::Parse::Ok(h) => {
                if self.gen == u64::MAX {
                    return self.reset();
                }
                let ghost sq = self.inb@;
                let ghost used = reqs(self.hist@).len() as int;
                assert(h.end <= sq.len());
                let mut t: Vec<u8> = Vec::new();
                let mut i = h.tenant;
                while i < h.tenant + h.tenant_len
                    invariant
                        h.tenant <= i <= h.tenant + h.tenant_len,
                        h.tenant + h.tenant_len < sq.len(),
                        sq == self.inb@,
                        t@ == lower_seq(sq.subrange(h.tenant as int, i as int)),
                    decreases h.tenant + h.tenant_len - i,
                {
                    let b = self.inb[i];
                    t.push(if b >= 65 && b <= 90 { b + 32 } else { b });
                    i += 1;
                    assert(t@ =~= lower_seq(sq.subrange(h.tenant as int, i as int)));
                }
                // A WebSocket handshake's key, for the accept value.
                let mut key: Vec<u8> = Vec::new();
                if h.ws {
                    append(&mut key, self.inb.as_slice(), h.key, h.key + crate::h1::KEY_LEN);
                }
                let total = h.end as u64 + h.body;
                self.ws = h.ws;
                self.key = key;
                self.tenant = t;
                self.gen = self.gen + 1;
                self.left = total;
                self.resp = Vec::new();
                self.h_done = false;
                self.head_method = h.head_method;
                self.close = h.close;
                self.st = St::Open;
                self.total = Ghost(total as int);
                self.hs = Ghost(sq);
                self.h = Ghost(h);
                self.to_h = Ghost(Seq::empty());
                self.from_h = Ghost(Seq::empty());
                self.out = Ghost(Seq::empty());
                self.pieces = Ghost(Seq::empty());
                assert(self.hs@ =~= self.cl@.subrange(used, used + self.hs@.len()));
                assert(self.to_h@ =~= self.cl@.subrange(used, used));
                assert(self.inb@ =~= self.cl@.subrange(used + 0, self.cl@.len() as int));
                assert(req_ok(self.hs@, self.h@, self.total@, self.tenant@)) by {
                    reveal(req_ok);
                };
                step(Then::Open)
            },
        }
    }

    #[verifier::loop_isolation(false)]
    fn try_head(&mut self) -> (r: Step)
        requires
            old(self).wf(),
            old(self).st is RespHead,
        ensures
            final(self).history() == old(self).history(),
            final(self).wf(),
            old(self).emits(*final(self), r),
            old(self).same_from(*final(self)),
            final(self).client_seq() == old(self).client_seq(),
    {
        match crate::h1::response_head(self.resp.as_slice(), self.ws) {
            crate::h1::Resp::More => {
                if self.h_done { self.fail(502) } else { step(Then::Wait) }
            },
            crate::h1::Resp::Bad => self.fail(502),
            crate::h1::Resp::Ok(end, first, code) => {
                if code == 101 {
                    return self.upgrade(end, first);
                }
                let ghost s = self.resp@;
                assert(s == self.from_h@);
                let (ok, mut out, Ghost(ks)) = head_lines(self.resp.as_slice(), end, first);
                if !ok {
                    return self.fail(502);
                }
                let bodiless = self.head_method || code == 204 || code == 304;
                let ghost oh = out@;
                if !bodiless {
                    let te: [u8; 28] = [84, 114, 97, 110, 115, 102, 101, 114, 45, 69, 110, 99, 111, 100, 105, 110, 103, 58, 32, 99, 104, 117, 110, 107, 101, 100, 13, 10];
                    assert(te@ =~= te_line());
                    append(&mut out, &te, 0, 28);
                }
                let ghost ot = out@;
                if self.close {
                    let cc: [u8; 19] = [67, 111, 110, 110, 101, 99, 116, 105, 111, 110, 58, 32, 99, 108, 111, 115, 101, 13, 10];
                    assert(cc@ =~= close_line());
                    append(&mut out, &cc, 0, 19);
                }
                let ghost oc = out@;
                out.push(13);
                out.push(10);
                let ghost rh = RHead { rs: s, end: end as int, first: first as int, code: code as int, kept: ks };
                assert(out@ =~= head_out(rh, bodiless, self.close)) by {
                    assert(ot =~= oh + (if bodiless { Seq::empty() } else { te_line() }));
                    assert(oc =~= ot + (if self.close { close_line() } else { Seq::empty() }));
                };
                let ghost oo = out@;
                let ghost mut pieces: Seq<Seq<u8>> = Seq::empty();
                if !bodiless && self.resp.len() > end {
                    push_chunk(&mut out, self.resp.as_slice(), end, self.resp.len());
                    proof {
                        pieces = seq![s.subrange(end as int, s.len() as int)];
                        assert(pieces.drop_last() =~= Seq::<Seq<u8>>::empty());
                        assert(pieces.last() == s.subrange(end as int, s.len() as int));
                        assert(cat(pieces.drop_last()) =~= Seq::<u8>::empty());
                        assert(chunks(pieces.drop_last()) =~= Seq::<u8>::empty());
                        assert(cat(pieces) =~= s.subrange(end as int, s.len() as int));
                        assert(chunks(pieces) =~= chunk(s.subrange(end as int, s.len() as int)));
                    }
                } else {
                    proof {
                        assert(chunks(pieces) =~= Seq::<u8>::empty());
                        if !bodiless {
                            assert(s.len() == end);
                            assert(cat(pieces) =~= s.subrange(end as int, s.len() as int));
                        }
                    }
                }
                assert(out@ =~= head_out(rh, bodiless, self.close) + (if bodiless { Seq::empty() } else { chunks(pieces) }));
                assert(s =~= self.from_h@.subrange(0, s.len() as int));
                assert(body_ok(rh, self.from_h@, self.head_method, self.close, bodiless, pieces, out@, false)) by {
                    reveal(body_ok);
                };
                self.bodiless = bodiless;
                self.rh = Ghost(rh);
                self.pieces = Ghost(pieces);
                self.out = Ghost(out@);
                self.resp = Vec::new();
                self.st = St::RespBody;
                Step { to_handler: Vec::new(), shut_handler: false, to_client: out, then: Then::Wait }
            },
        }
    }

    /// The handler took the WebSocket handshake with a `101` head of `end`
    /// bytes whose status line ends at `first`: the gateway's own `101`
    /// head with the accept value of the request's key, the handler's
    /// clean non-framing lines; then the connection is a WebSocket.
    #[verifier::loop_isolation(false)]
    fn upgrade(&mut self, end: usize, first: usize) -> (r: Step)
        requires
            old(self).wf(),
            old(self).st is RespHead,
            old(self).ws,
            crate::h1::blank_at(old(self).resp@, end as int) && end <= crate::h1::MAX_HEAD,
            forall|m: int| 4 <= m < end ==> !crate::h1::blank_at(old(self).resp@, m),
            crate::h1::clean(old(self).resp@, end as int),
            2 <= first <= end - 2 && crate::h1::line_start(old(self).resp@, first as int),
            status101_line(old(self).resp@, first as int),
        ensures
            final(self).history() == old(self).history(),
            final(self).wf(),
            old(self).emits(*final(self), r),
            old(self).same_from(*final(self)),
            final(self).client_seq() == old(self).client_seq(),
    {
        let ghost s = self.resp@;
        assert(s == self.from_h@);
        let (ok, lines, Ghost(ks)) = head_lines(self.resp.as_slice(), end, first);
        if !ok {
            return self.fail(502);
        }
        let sw: [u8; 97] = [72, 84, 84, 80, 47, 49, 46, 49, 32, 49, 48, 49, 32, 83, 119, 105, 116, 99, 104, 105, 110, 103, 32, 80, 114, 111, 116, 111, 99, 111, 108, 115, 13, 10, 85, 112, 103, 114, 97, 100, 101, 58, 32, 119, 101, 98, 115, 111, 99, 107, 101, 116, 13, 10, 67, 111, 110, 110, 101, 99, 116, 105, 111, 110, 58, 32, 85, 112, 103, 114, 97, 100, 101, 13, 10, 83, 101, 99, 45, 87, 101, 98, 83, 111, 99, 107, 101, 116, 45, 65, 99, 99, 101, 112, 116, 58, 32];
        assert(sw@ =~= switching());
        let mut out: Vec<u8> = Vec::new();
        append(&mut out, &sw, 0, 97);
        let acc = accept(self.key.as_slice());
        append(&mut out, acc.as_slice(), 0, acc.len());
        out.push(13);
        out.push(10);
        assert(lines@.subrange(first as int, lines@.len() as int) =~= kcat(s, ks));
        append(&mut out, lines.as_slice(), first, lines.len());
        out.push(13);
        out.push(10);
        let ghost rh = RHead { rs: s, end: end as int, first: first as int, code: 101, kept: ks };
        assert(acc@.subrange(0, acc@.len() as int) =~= acc@);
        assert(out@ =~= ws_head_out(self.key@, rh));
        self.rh = Ghost(rh);
        self.out = Ghost(out@);
        // What the handler sent after its head: the start of its messages.
        drop_front(&mut self.resp, end);
        self.st = St::Upgraded;
        Step { to_handler: Vec::new(), shut_handler: false, to_client: out, then: Then::Upgrade }
    }

    /// Bytes from the client: held for the next head, or (`Body`) sent on
    /// as the request's.
    pub fn client(&mut self, b: &[u8]) -> (r: Step)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            old(self).emits(*final(self), r),
            old(self).same_from(*final(self)),
            final(self).client_seq() == old(self).client_seq() + b@,
    {
        let ghost c0 = self.cl@;
        let ghost used = reqs(self.hist@).len() as int;
        let ok = match self.st {
            St::Done | St::Upgraded => false,
            St::Body => true,
            _ => may_hold(self.inb.len(), b.len()),
        };
        if !ok {
            let r = if matches!(self.st, St::Head) { self.fail(431) } else { self.reset() };
            self.cl = Ghost(c0 + b@);
            assert(self.cl@.subrange(0, used) =~= c0.subrange(0, used));
            return r;
        }
        let ghost consumed = self.total@ - self.left;
        self.cl = Ghost(c0 + b@);
        assert(self.cl@.subrange(0, used) =~= c0.subrange(0, used));
        proof {
            if self.busy() {
                assert(c0.subrange(used, used + self.hs@.len()) =~= self.cl@.subrange(used, used + self.hs@.len()));
                assert(c0.subrange(used, used + self.to_h@.len()) =~= self.cl@.subrange(used, used + self.to_h@.len()));
            }
        }
        append(&mut self.inb, b, 0, b.len());
        if self.busy_exec() {
            assert(self.inb@ =~= self.cl@.subrange(used + consumed, self.cl@.len() as int));
        } else {
            assert(self.inb@ =~= self.cl@.subrange(used, self.cl@.len() as int));
        }
        match self.st {
            St::Body => self.feed(),
            St::Head => self.parse(),
            _ => step(Then::Wait),
        }
    }

    fn busy_exec(&self) -> (r: bool)
        ensures
            r == self.busy(),
    {
        match self.st {
            St::Open | St::Body | St::RespHead | St::RespBody | St::Upgraded => true,
            _ => false,
        }
    }

    /// Send what the client sent of the request to its handler (or drop it,
    /// once the handler has begun its answer: `client_dest`).
    fn feed(&mut self) -> (r: Step)
        requires
            old(self).wf(),
            old(self).st is Body,
        ensures
            final(self).wf(),
            old(self).emits(*final(self), r),
            old(self).same_from(*final(self)),
            final(self).client_seq() == old(self).client_seq(),
    {
        let ghost used = reqs(self.hist@).len() as int;
        let ghost consumed = self.total@ - self.left;
        let n: usize = if (self.inb.len() as u64) < self.left { self.inb.len() } else { self.left as usize };
        let mut th: Vec<u8> = Vec::new();
        let dest = client_dest(&(if self.resp.len() == 0 { Phase::Request } else { Phase::Response }));
        if let Dest::Handler = dest {
            append(&mut th, self.inb.as_slice(), 0, n);
            assert(self.to_h@ + th@ =~= self.cl@.subrange(used, used + consumed + n));
            self.to_h = Ghost(self.to_h@ + th@);
        } else {
            assert(th@ =~= Seq::<u8>::empty());
            assert(self.to_h@ + th@ =~= self.to_h@);
        }
        drop_front(&mut self.inb, n);
        assert(self.inb@ =~= self.cl@.subrange(used + consumed + n, self.cl@.len() as int));
        self.left = self.left - n as u64;
        if self.left > 0 {
            return Step { to_handler: th, shut_handler: false, to_client: Vec::new(), then: Then::Wait };
        }
        self.st = St::RespHead;
        if self.inb.len() > MAX_HOLD {
            return self.reset();
        }
        // The request is whole: the handler's side is shut, but for a
        // WebSocket handshake, whose link goes on to carry its messages.
        Step { to_handler: th, shut_handler: !self.ws, to_client: Vec::new(), then: Then::Go }
    }

    /// The driver opened link `gen` to `tenant()`: the request starts.
    pub fn linked(&mut self, gen: u64) -> (r: Step)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            old(self).emits(*final(self), r),
            old(self).same_from(*final(self)),
            final(self).client_seq() == old(self).client_seq(),
            !(r.then is Reset) ==> gen == old(self).gen_spec() && old(self).opening(),
    {
        if !self.is_open() || gen != self.gen {
            return self.reset();
        }
        self.st = St::Body;
        assert(self.resp@ =~= self.from_h@);
        self.feed()
    }

    /// Link `gen` could not be opened, or failed before any answer: answer
    /// `code` (404, 502, 503) and close.
    pub fn link_failed(&mut self, gen: u64, code: u16) -> (r: Step)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            old(self).emits(*final(self), r),
            old(self).same_from(*final(self)),
            final(self).client_seq() == old(self).client_seq(),
    {
        if gen != self.gen {
            return self.reset();
        }
        match self.st {
            St::Open | St::Body | St::RespHead => self.fail(code),
            _ => self.reset(),
        }
    }

    /// Bytes from link `gen`: taken only from the current request's link.
    pub fn handler(&mut self, gen: u64, b: &[u8]) -> (r: Step)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            old(self).emits(*final(self), r),
            final(self).client_seq() == old(self).client_seq(),
            !(r.then is Reset) ==> gen == old(self).gen_spec(),
            final(self).busy() ==> old(self).busy() && final(self).gen_spec() == old(self).gen_spec()
                && final(self).got_from_handler() == old(self).got_from_handler() + b@,
    {
        if gen != self.gen {
            return self.reset();
        }
        if b.len() == 0 {
            assert(self.from_h@ + b@ =~= self.from_h@);
            return match self.st {
                St::Body | St::RespHead | St::RespBody => step(Then::Wait),
                _ => self.reset(),
            };
        }
        match self.st {
            St::Body | St::RespHead => self.handler_head(b),
            St::RespBody => self.handler_body(b),
            _ => self.reset(),
        }
    }

    /// The handler's bytes while its head is incomplete.
    fn handler_head(&mut self, b: &[u8]) -> (r: Step)
        requires
            old(self).wf(),
            old(self).st is Body || old(self).st is RespHead,
            b@.len() > 0,
        ensures
            final(self).wf(),
            old(self).emits(*final(self), r),
            final(self).client_seq() == old(self).client_seq(),
            final(self).busy() ==> old(self).busy() && final(self).gen_spec() == old(self).gen_spec()
                && final(self).got_from_handler() == old(self).got_from_handler() + b@,
    {
        append(&mut self.resp, b, 0, b.len());
        self.from_h = Ghost(self.from_h@ + b@);
        assert(self.resp@ =~= self.from_h@);
        if matches!(self.st, St::Body) {
            step(Then::Wait)
        } else {
            self.try_head()
        }
    }

    /// The handler's body bytes: on to the client, in a chunk.
    fn handler_body(&mut self, b: &[u8]) -> (r: Step)
        requires
            old(self).wf(),
            old(self).st is RespBody,
            b@.len() > 0,
        ensures
            final(self).wf(),
            old(self).emits(*final(self), r),
            final(self).client_seq() == old(self).client_seq(),
            final(self).busy() ==> old(self).busy() && final(self).gen_spec() == old(self).gen_spec()
                && final(self).got_from_handler() == old(self).got_from_handler() + b@,
    {
        let ghost f0 = self.from_h@;
        let ghost rh = self.rh@;
        let ghost p0 = self.pieces@;
        let ghost o0 = self.out@;
        self.from_h = Ghost(f0 + b@);
        if self.bodiless {
            proof { lemma_body_more(rh, f0, b@, self.head_method, self.close, true, p0, o0, Seq::empty()); }
            return step(Then::Wait);
        }
        let mut out: Vec<u8> = Vec::new();
        push_chunk(&mut out, b, 0, b.len());
        proof {
            assert(b@.subrange(0, b@.len() as int) =~= b@);
            lemma_body_more(rh, f0, b@, self.head_method, self.close, false, p0, o0, out@);
        }
        self.pieces = Ghost(p0.push(b@));
        self.out = Ghost(o0 + out@);
        Step { to_handler: Vec::new(), shut_handler: false, to_client: out, then: Then::Wait }
    }

    /// Link `gen` closed: the handler is done.
    pub fn handler_eof(&mut self, gen: u64) -> (r: Step)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            old(self).emits(*final(self), r),
            old(self).same_from(*final(self)),
            final(self).client_seq() == old(self).client_seq(),
            !(r.then is Reset) ==> gen == old(self).gen_spec(),
    {
        if gen != self.gen {
            return self.reset();
        }
        match self.st {
            St::Body => {
                if self.resp.len() == 0 {
                    self.fail(502)
                } else {
                    self.h_done = true;
                    step(Then::Wait)
                }
            },
            St::RespHead => {
                self.h_done = true;
                self.try_head()
            },
            St::RespBody => self.finish(),
            _ => self.reset(),
        }
    }

    fn finish(&mut self) -> (r: Step)
        requires
            old(self).wf(),
            old(self).st is RespBody,
        ensures
            final(self).wf(),
            old(self).emits(*final(self), r),
            old(self).same_from(*final(self)),
            final(self).client_seq() == old(self).client_seq(),
    {
        let mut out: Vec<u8> = Vec::new();
        if !self.bodiless {
            let z: [u8; 5] = [48, 13, 10, 13, 10];
            assert(z@ =~= last_chunk());
            append(&mut out, &z, 0, 5);
        }
        let ghost used = reqs(self.hist@).len() as int;
        let ghost h0 = self.hist@;
        let ghost e = Ex {
            req: self.cl@.subrange(used, used + self.total@),
            hs: self.hs@,
            h: self.h@,
            tenant: self.tenant@,
            to_h: self.to_h@,
            from_h: self.from_h@,
            rh: self.rh@,
            bodiless: self.bodiless,
            pieces: self.pieces@,
            out: self.out@ + out@,
        };
        proof {
            reveal(body_ok);
            lemma_reqs_push(h0, e);
            assert(reqs(h0.push(e)) =~= self.cl@.subrange(0, used + self.total@));
            assert(e.to_h =~= e.req.subrange(0, e.to_h.len() as int));
            assert(e.out =~= head_out(e.rh, e.bodiless, self.close) + (if e.bodiless { Seq::empty() } else { chunks(e.pieces) + last_chunk() }));
            assert(body_ok(e.rh, e.from_h, e.h.head_method, e.h.close, e.bodiless, e.pieces, e.out, true)) by {
                reveal(body_ok);
            };
            assert(ex_ok(e));
            assert forall|j: int| 0 <= j < h0.len() + 1 implies ex_ok(#[trigger] h0.push(e)[j]) by {
                if j < h0.len() {
                    assert(h0.push(e)[j] == h0[j]);
                }
            }
            assert(h0.push(e).subrange(0, h0.len() as int) =~= h0);
        }
        self.hist = Ghost(h0.push(e));
        if self.close {
            self.st = St::Done;
            Step { to_handler: Vec::new(), shut_handler: false, to_client: out, then: Then::Close }
        } else {
            self.st = St::Head;
            assert(self.inb@ =~= self.cl@.subrange(used + self.total@, self.cl@.len() as int));
            Step { to_handler: Vec::new(), shut_handler: false, to_client: out, then: Then::Next }
        }
    }

    /// The client is done sending.
    pub fn client_eof(&mut self) -> (r: Step)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            old(self).emits(*final(self), r),
            old(self).same_from(*final(self)),
            final(self).client_seq() == old(self).client_seq(),
    {
        self.client_done = true;
        match self.st {
            St::Head => self.parse(),
            St::Body => self.reset(),
            St::Done => self.reset(),
            _ => step(Then::Wait),
        }
    }

    /// Nothing came in time: between requests, close; waiting for the
    /// request's body (408) or the handler's head (504), answer that; in
    /// the middle of an answer, reset.
    pub fn timeout(&mut self) -> (r: Step)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            old(self).emits(*final(self), r),
            old(self).same_from(*final(self)),
            final(self).client_seq() == old(self).client_seq(),
    {
        match self.st {
            St::Head => self.quiet(),
            St::Body => self.fail(408),
            St::RespHead => self.fail(504),
            _ => self.reset(),
        }
    }
}

} // verus!

/// RFC 6455 4.2.2: base64(SHA-1(key ++ GUID)).
pub fn ws_accept_exec(key: &[u8]) -> Vec<u8> {
    const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut m = Vec::with_capacity(key.len() + GUID.len());
    m.extend_from_slice(key);
    m.extend_from_slice(GUID);
    base64(&sha1(&m))
}

/// SHA-1 (FIPS 180-4 6.1), for the WebSocket accept value only (RFC 6455
/// uses it as a checksum, not for security).
pub fn sha1(msg: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bits = (msg.len() as u64).wrapping_mul(8);
    let mut m = Vec::with_capacity(msg.len() + 72);
    m.extend_from_slice(msg);
    m.push(0x80);
    while m.len() % 64 != 56 {
        m.push(0);
    }
    m.extend_from_slice(&bits.to_be_bytes());
    for block in m.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[4 * i], block[4 * i + 1], block[4 * i + 2], block[4 * i + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

/// Standard base64 with padding (RFC 4648 4).
pub fn base64(b: &[u8]) -> Vec<u8> {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18) as usize & 63]);
        out.push(T[(n >> 12) as usize & 63]);
        out.push(if c.len() > 1 { T[(n >> 6) as usize & 63] } else { b'=' });
        out.push(if c.len() > 2 { T[n as usize & 63] } else { b'=' });
    }
    out
}
