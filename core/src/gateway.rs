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

#![allow(unused_imports)]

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

} // verus!

/// The header the gateway writes after the handler's status line.
pub const CLOSE: &[u8] = b"Connection: close\r\n";
