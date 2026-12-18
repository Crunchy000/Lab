//! Verified WebSocket connections through the shared gateway (RFC 6455;
//! `guest/linux/relay`, `CAPABI.md`, "WebSockets").
//!
//! When a tenant's handler answers a WebSocket handshake with `101`, the
//! verified `gateway::Conn` hands the connection and that request's link
//! on (`Then::Upgrade`), and a `Session` decides everything from then on.
//! It is a translator, frame for frame, between the client's WebSocket
//! frames and plain records on the handler's link:
//!
//! ```text
//!   record = (FIN << 7 | opcode) (1 byte), length (4 bytes, big-endian), payload
//! ```
//!
//! with the opcodes of RFC 6455 (0 continuation, 1 text, 2 binary, 8
//! close). Each data or close frame of the client's becomes one record, its
//! payload unmasked; each record of the handler's becomes one frame. The
//! gateway answers pings itself, sends its own (`idle`) so that a balancer
//! with an idle timeout (an ALB's 60 s) never sees a quiet connection,
//! keeps the close handshake, and enforces the limits: a message at most
//! `MAX_MSG` bytes (1009), control frames whole and at most 125 (1002),
//! client frames masked and server frames not, no reserved bits (no
//! extensions are taken), fragments only in order. Payloads stream through:
//! the gateway holds at most a frame's header and a control frame's 125
//! bytes for a connection, never a message. It does not check that text is
//! UTF-8; the runtime's library does, and closes with 1007.
//!
//! Proven here, for every byte string either side sends:
//!
//! * **No panic, no read outside the input, no overflow**, and what a
//!   session holds stays within those bounds.
//! * **A client frame header is read as RFC 6455 5.2 lays it out**
//!   (`client_hdr`, `hdr_ok`): FIN, the reserved bits, the opcode, the mask
//!   bit, a 7-bit, 16-bit or 64-bit length (in the fewest bytes), the
//!   masking key; and taken only if masked, with no reserved bit, a known
//!   opcode, and a control frame whole and at most 125 bytes.
//! * **Unmasking is RFC 6455 5.3** (`unmask_into`): payload byte `j` of a
//!   frame is its byte `j` XOR the key's byte `j mod 4`, across any split
//!   of the payload into pieces.
//! * **What the gateway writes is framed as the spec says**: a server
//!   frame's header (`frame_hdr`: FIN, opcode, no mask, the length in the
//!   fewest bytes) and a record's header (`rec_hdr`), each the exact bytes;
//!   a handler's record header is read back the same way (`handler_hdr`).
//! * **Each frame's payload goes whole, in order**: the record (or frame)
//!   for a frame of `n` bytes says `n`, and exactly `n` payload bytes follow
//!   it before the next header (`Session`'s invariant, `wf`), so neither
//!   side can make the gateway emit bytes that the other reads as a header
//!   of its choosing.
//! * **A clean close never follows a cut frame**: whenever a session ends
//!   with `Close`, no frame to the client is part way through
//!   (`frame_part` is None); one that is ends with a reset.
//!
//! Which tenant a session talks to is not this file's business: a session
//! has one link, the one the verified `gateway::Conn` opened for the
//! handshake's own Host, and no way to name another.

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

use crate::gateway::{Step, Then};

verus! {

/// The largest message, in either direction (Workers' limit too).
pub const MAX_MSG: u64 = 1048576;
/// The largest control frame's payload (RFC 6455 5.5).
pub const MAX_CTL: u64 = 125;
/// A record's header: FIN and opcode, then the length in 4 bytes.
pub const REC_HDR: usize = 5;

/// Close codes the gateway sends (RFC 6455 7.4.1).
pub const NORMAL: u16 = 1000;
pub const GOING_AWAY: u16 = 1001;
pub const PROTOCOL: u16 = 1002;
pub const TOO_BIG: u16 = 1009;
pub const INTERNAL: u16 = 1011;

// ------------------------------------------------ the client's frames --

pub open spec fn op_of(b0: u8) -> u8 {
    b0 % 16
}

pub open spec fn fin_of(b0: u8) -> bool {
    b0 >= 128
}

/// RSV1 to RSV3.
pub open spec fn rsv_of(b0: u8) -> u8 {
    ((b0 / 16) % 8) as u8
}

/// Continuation, text, binary, close, ping, pong.
pub open spec fn known_op(op: u8) -> bool {
    op <= 2 || (8 <= op <= 10)
}

pub open spec fn control(op: u8) -> bool {
    op >= 8
}

/// The 7-bit length.
pub open spec fn len7(s: Seq<u8>) -> int {
    (s[1] % 128) as int
}

/// The header's length with its 4-byte masking key: a 7-bit length, or
/// 126 and 16 bits, or 127 and 64 bits.
pub open spec fn hdr_len(s: Seq<u8>) -> int {
    if len7(s) < 126 { 6 } else if len7(s) == 126 { 8 } else { 14 }
}

/// Bytes `i..i+2` and `i..i+8` as unsigned big-endian numbers.
pub open spec fn be2(s: Seq<u8>, i: int) -> nat {
    s[i] as nat * 256 + s[i + 1] as nat
}

pub open spec fn be8(s: Seq<u8>, i: int) -> nat {
    ((((((s[i] as nat * 256 + s[i + 1] as nat) * 256 + s[i + 2] as nat) * 256 + s[i + 3] as nat) * 256
        + s[i + 4] as nat) * 256 + s[i + 5] as nat) * 256 + s[i + 6] as nat) * 256 + s[i + 7] as nat
}

/// The payload's length.
pub open spec fn pay_len(s: Seq<u8>) -> nat {
    if len7(s) < 126 { len7(s) as nat } else if len7(s) == 126 { be2(s, 2) } else { be8(s, 2) }
}

/// A client frame's header the gateway takes, whole at the start of `s`
/// (its masking key the last 4 of its `hdr_len` bytes).
pub open spec fn hdr_ok(s: Seq<u8>) -> bool {
    &&& s.len() >= 2 && s.len() >= hdr_len(s)
    // Masked (5.3), no extension in use (5.2), an opcode RFC 6455 defines.
    &&& s[1] >= 128
    &&& rsv_of(s[0]) == 0
    &&& known_op(op_of(s[0]))
    // The length in the fewest bytes (5.2).
    &&& len7(s) == 126 ==> pay_len(s) >= 126
    &&& len7(s) == 127 ==> pay_len(s) >= 65536
    // A control frame is whole and short (5.5).
    &&& control(op_of(s[0])) ==> fin_of(s[0]) && len7(s) <= 125
}

pub enum Hdr {
    /// Not a whole header yet (fewer bytes than it needs).
    More,
    /// A whole header of `hl` bytes, for `n` payload bytes.
    Ok { hl: usize, n: u64 },
    /// Refused: close with this code.
    Bad(u16),
}

/// The client's frame header at the start of `s` (`hdr_ok`), and its
/// payload's length if at most `MAX_MSG` (else 1009).
pub fn client_hdr(s: &[u8]) -> (r: Hdr)
    ensures
        match r {
            Hdr::Ok { hl, n } => hdr_ok(s@) && hl == hdr_len(s@) && n == pay_len(s@) && n <= MAX_MSG,
            Hdr::More => s@.len() < 2 || s@.len() < hdr_len(s@),
            Hdr::Bad(_) => true,
        },
{
    if s.len() < 2 {
        return Hdr::More;
    }
    let b0 = s[0];
    let b1 = s[1];
    if b1 < 128 || (b0 / 16) % 8 != 0 {
        return Hdr::Bad(PROTOCOL);
    }
    let op = b0 % 16;
    if !(op <= 2 || (op >= 8 && op <= 10)) {
        return Hdr::Bad(PROTOCOL);
    }
    let l7 = b1 % 128;
    if op >= 8 && (b0 < 128 || l7 > 125) {
        return Hdr::Bad(PROTOCOL);
    }
    let hl: usize = if l7 < 126 { 6 } else if l7 == 126 { 8 } else { 14 };
    if s.len() < hl {
        return Hdr::More;
    }
    let n: u64 = if l7 < 126 {
        l7 as u64
    } else if l7 == 126 {
        let v = s[2] as u64 * 256 + s[3] as u64;
        if v < 126 {
            return Hdr::Bad(PROTOCOL);
        }
        v
    } else {
        if s[2] >= 128 {
            // The most significant bit must be 0 (5.2).
            return Hdr::Bad(PROTOCOL);
        }
        if s[2] != 0 || s[3] != 0 || s[4] != 0 || s[5] != 0 || s[6] != 0 {
            return Hdr::Bad(TOO_BIG);
        }
        let v = s[7] as u64 * 65536 + s[8] as u64 * 256 + s[9] as u64;
        assert(v == be8(s@, 2));
        if v < 65536 {
            return Hdr::Bad(PROTOCOL);
        }
        v
    };
    if n > MAX_MSG {
        return Hdr::Bad(TOO_BIG);
    }
    Hdr::Ok { hl, n }
}

/// The payload bytes `b`, from offset `pos` of a frame's payload,
/// unmasked with `key` (RFC 6455 5.3).
pub open spec fn unmasked(b: Seq<u8>, key: Seq<u8>, pos: int) -> Seq<u8> {
    Seq::new(b.len(), |i: int| b[i] ^ key[(pos + i) % 4])
}

/// `b[i..j]`, payload from offset `pos` of its frame, unmasked onto `out`.
pub fn unmask_into(out: &mut Vec<u8>, b: &[u8], i: usize, j: usize, key: &[u8; 4], pos: u64)
    requires
        i <= j <= b@.len(),
        pos + (j - i) <= u64::MAX,
    ensures
        final(out)@ == old(out)@ + unmasked(b@.subrange(i as int, j as int), key@, pos as int),
{
    let ghost o = out@;
    let mut k = i;
    while k < j
        invariant
            i <= k <= j,
            j <= b@.len(),
            pos + (j - i) <= u64::MAX,
            out@ == o + unmasked(b@.subrange(i as int, k as int), key@, pos as int),
        decreases j - k,
    {
        let m = ((pos + (k - i) as u64) % 4) as usize;
        out.push(b[k] ^ key[m]);
        k += 1;
        assert(out@ =~= o + unmasked(b@.subrange(i as int, k as int), key@, pos as int));
    }
}

/// Unmasking in pieces is unmasking the whole (5.3 is per byte offset).
pub proof fn lemma_unmask_split(a: Seq<u8>, b: Seq<u8>, key: Seq<u8>, pos: int)
    ensures
        unmasked(a, key, pos) + unmasked(b, key, pos + a.len()) == unmasked(a + b, key, pos),
{
    assert(unmasked(a, key, pos) + unmasked(b, key, pos + a.len()) =~= unmasked(a + b, key, pos));
}

// ------------------------------------------- what the gateway writes --

/// A frame's first byte: FIN, no reserved bit, the opcode.
pub open spec fn b0_of(fin: bool, op: u8) -> u8 {
    ((if fin { 128int } else { 0int }) + op) as u8
}

/// A server frame's header for `n` payload bytes (`n` below 2^24): not
/// masked, the length in the fewest bytes (5.2).
pub open spec fn frame_hdr(fin: bool, op: u8, n: nat) -> Seq<u8> {
    let b0 = b0_of(fin, op);
    if n < 126 {
        seq![b0, n as u8]
    } else if n < 65536 {
        seq![b0, 126u8, (n / 256) as u8, (n % 256) as u8]
    } else {
        seq![b0, 127u8, 0u8, 0u8, 0u8, 0u8, 0u8, (n / 65536) as u8, ((n / 256) % 256) as u8, (n % 256) as u8]
    }
}

/// A server frame (`frame_hdr`, then the payload).
pub open spec fn frame(fin: bool, op: u8, p: Seq<u8>) -> Seq<u8> {
    frame_hdr(fin, op, p.len()) + p
}

/// A record's header for `n` payload bytes.
pub open spec fn rec_hdr(fin: bool, op: u8, n: nat) -> Seq<u8> {
    seq![b0_of(fin, op), ((n / 16777216) % 256) as u8, ((n / 65536) % 256) as u8, ((n / 256) % 256) as u8, (n % 256) as u8]
}

pub open spec fn rec(fin: bool, op: u8, p: Seq<u8>) -> Seq<u8> {
    rec_hdr(fin, op, p.len()) + p
}

fn b0(fin: bool, op: u8) -> (r: u8)
    requires
        op < 16,
    ensures
        r == b0_of(fin, op),
{
    if fin { 128 + op } else { op }
}

/// A server frame's header onto `out`.
pub fn push_frame_hdr(out: &mut Vec<u8>, fin: bool, op: u8, n: u64)
    requires
        op < 16,
        n <= MAX_MSG,
    ensures
        final(out)@ == old(out)@ + frame_hdr(fin, op, n as nat),
{
    let ghost o = out@;
    out.push(b0(fin, op));
    if n < 126 {
        out.push(n as u8);
    } else if n < 65536 {
        out.push(126);
        out.push((n / 256) as u8);
        out.push((n % 256) as u8);
    } else {
        out.push(127);
        out.push(0);
        out.push(0);
        out.push(0);
        out.push(0);
        out.push(0);
        out.push((n / 65536) as u8);
        out.push(((n / 256) % 256) as u8);
        out.push((n % 256) as u8);
    }
    assert(out@ =~= o + frame_hdr(fin, op, n as nat));
}

/// A record's header onto `out`.
pub fn push_rec_hdr(out: &mut Vec<u8>, fin: bool, op: u8, n: u64)
    requires
        op < 16,
        n <= MAX_MSG,
    ensures
        final(out)@ == old(out)@ + rec_hdr(fin, op, n as nat),
{
    let ghost o = out@;
    out.push(b0(fin, op));
    out.push(((n / 16777216) % 256) as u8);
    out.push(((n / 65536) % 256) as u8);
    out.push(((n / 256) % 256) as u8);
    out.push((n % 256) as u8);
    assert(out@ =~= o + rec_hdr(fin, op, n as nat));
}

/// `b[i..j]` onto `out`.
fn append(out: &mut Vec<u8>, b: &[u8], i: usize, j: usize)
    requires
        i <= j <= b@.len(),
    ensures
        final(out)@ == old(out)@ + b@.subrange(i as int, j as int),
{
    let ghost o = out@;
    let s = vstd::slice::slice_subrange(b, i, j);
    out.extend_from_slice(s);
    assert forall|k: int| 0 <= k < out@.len() implies #[trigger] out@[k] == (o + b@.subrange(i as int, j as int))[k] by {
        if k >= o.len() {
            assert(cloned::<u8>(s@[k - o.len()], out@[k]));
        }
    }
    assert(out@ =~= o + b@.subrange(i as int, j as int));
}

// ---------------------------------------------- the handler's records --

/// Bytes `i..i+4` as an unsigned big-endian number.
pub open spec fn be4(s: Seq<u8>, i: int) -> nat {
    ((s[i] as nat * 256 + s[i + 1] as nat) * 256 + s[i + 2] as nat) * 256 + s[i + 3] as nat
}

/// A record header the gateway takes from a handler: no reserved bit, a
/// data or close opcode, at most `MAX_MSG` bytes, a close whole and at
/// most 125.
pub open spec fn rec_ok(s: Seq<u8>) -> bool {
    let op = (s[0] % 128) as u8;
    &&& s.len() >= REC_HDR
    &&& op <= 2 || op == 8
    &&& be4(s, 1) <= MAX_MSG
    &&& op == 8 ==> fin_of(s[0]) && be4(s, 1) <= MAX_CTL
}

/// A handler's record header at the start of `s` (`rec_ok`): its FIN,
/// opcode and length, or None if refused. Only for `REC_HDR` bytes.
pub fn handler_hdr(s: &[u8]) -> (r: Option<(bool, u8, u64)>)
    requires
        s@.len() >= REC_HDR,
    ensures
        r matches Some((fin, op, n)) ==> rec_ok(s@) && fin == fin_of(s@[0]) && op == s@[0] % 128
            && n == be4(s@, 1) && s@[0] == b0_of(fin, op),
{
    let fin = s[0] >= 128;
    let op = s[0] % 128;
    if !(op <= 2 || op == 8) {
        return None;
    }
    if s[1] != 0 || s[2] > 16 {
        return None;
    }
    let n = s[2] as u64 * 65536 + s[3] as u64 * 256 + s[4] as u64;
    assert(n == be4(s@, 1));
    if n > MAX_MSG || (op == 8 && (!fin || n > MAX_CTL)) {
        return None;
    }
    Some((fin, op, n))
}

/// A close code an endpoint may send (RFC 6455 7.4): 1000 to 1003, 1007
/// to 1014, 3000 to 4999.
pub open spec fn code_ok(c: int) -> bool {
    (1000 <= c <= 1003) || (1007 <= c <= 1014) || (3000 <= c <= 4999)
}

/// A close frame's payload: empty, or a code `code_ok` and a reason.
pub fn close_ok(p: &[u8]) -> (r: bool)
    ensures
        r == (p@.len() == 0 || (p@.len() >= 2 && code_ok(p@[0] as int * 256 + p@[1] as int))),
{
    if p.len() == 0 {
        return true;
    }
    if p.len() < 2 {
        return false;
    }
    let c = p[0] as u32 * 256 + p[1] as u32;
    (c >= 1000 && c <= 1003) || (c >= 1007 && c <= 1014) || (c >= 3000 && c <= 4999)
}

/// A close frame's payload with `code` and no reason.
fn code_bytes(code: u16) -> (r: [u8; 2]) {
    [(code / 256) as u8, (code % 256) as u8]
}

// ------------------------------------------------ one direction's flow --

proof fn lemma_encs_is(rec_dir: bool, xs: Seq<(bool, u8, Seq<u8>)>)
    ensures
        encs(rec_dir, xs) == (if rec_dir { recs(xs) } else { frames(xs) }),
    decreases xs.len(),
{
    if xs.len() > 0 {
        lemma_encs_is(rec_dir, xs.drop_last());
    }
}

/// Records, one after another.
pub open spec fn recs(xs: Seq<(bool, u8, Seq<u8>)>) -> Seq<u8>
    decreases xs.len(),
{
    if xs.len() == 0 { Seq::empty() } else { recs(xs.drop_last()) + rec(xs.last().0, xs.last().1, xs.last().2) }
}

/// Server frames, one after another.
pub open spec fn frames(xs: Seq<(bool, u8, Seq<u8>)>) -> Seq<u8>
    decreases xs.len(),
{
    if xs.len() == 0 { Seq::empty() } else { frames(xs.drop_last()) + frame(xs.last().0, xs.last().1, xs.last().2) }
}

/// A record (to the handler) or a server frame (to the client).
pub open spec fn enc(rec_dir: bool, f: bool, o: u8, p: Seq<u8>) -> Seq<u8> {
    if rec_dir { rec(f, o, p) } else { frame(f, o, p) }
}

pub open spec fn enc_hdr(rec_dir: bool, f: bool, o: u8, n: nat) -> Seq<u8> {
    if rec_dir { rec_hdr(f, o, n) } else { frame_hdr(f, o, n) }
}

/// Records or frames, one after another.
pub open spec fn encs(rec_dir: bool, xs: Seq<(bool, u8, Seq<u8>)>) -> Seq<u8>
    decreases xs.len(),
{
    if xs.len() == 0 { Seq::empty() } else { encs(rec_dir, xs.drop_last()) + enc(rec_dir, xs.last().0, xs.last().1, xs.last().2) }
}

proof fn lemma_encs_push(rec_dir: bool, xs: Seq<(bool, u8, Seq<u8>)>, x: (bool, u8, Seq<u8>))
    ensures
        encs(rec_dir, xs.push(x)) == encs(rec_dir, xs) + enc(rec_dir, x.0, x.1, x.2),
{
    assert(xs.push(x).drop_last() =~= xs);
}

proof fn lemma_encs_cat(rec_dir: bool, xs: Seq<(bool, u8, Seq<u8>)>, ys: Seq<(bool, u8, Seq<u8>)>)
    ensures
        encs(rec_dir, xs + ys) == encs(rec_dir, xs) + encs(rec_dir, ys),
    decreases ys.len(),
{
    if ys.len() == 0 {
        assert(xs + ys =~= xs);
    } else {
        lemma_encs_cat(rec_dir, xs, ys.drop_last());
        assert((xs + ys).drop_last() =~= xs + ys.drop_last());
        assert((xs + ys).last() == ys.last());
    }
}

/// `a1` is `a0` and more, and `g1` is `g0` and the same more.
pub open spec fn grew(a0: Seq<u8>, a1: Seq<u8>, g0: Seq<u8>, g1: Seq<u8>) -> bool {
    &&& a0.len() <= a1.len()
    &&& a1.subrange(0, a0.len() as int) == a0
    &&& g1 == g0 + a1.subrange(a0.len() as int, a1.len() as int)
}

proof fn lemma_grew_same(a: Seq<u8>, g: Seq<u8>)
    ensures
        grew(a, a, g, g),
{
    assert(a.subrange(0, a.len() as int) =~= a);
    assert(g + a.subrange(a.len() as int, a.len() as int) =~= g);
}

proof fn lemma_grew_add(a: Seq<u8>, d: Seq<u8>, g: Seq<u8>)
    ensures
        grew(a, a + d, g, g + d),
{
    assert((a + d).subrange(0, a.len() as int) =~= a);
    assert((a + d).subrange(a.len() as int, (a + d).len() as int) =~= d);
}

proof fn lemma_grew_trans(a0: Seq<u8>, a1: Seq<u8>, a2: Seq<u8>, g0: Seq<u8>, g1: Seq<u8>, g2: Seq<u8>)
    requires
        grew(a0, a1, g0, g1),
        grew(a1, a2, g1, g2),
    ensures
        grew(a0, a2, g0, g2),
{
    assert(a2.subrange(0, a0.len() as int) =~= a1.subrange(0, a0.len() as int));
    assert(a2.subrange(a0.len() as int, a2.len() as int) =~=
        a1.subrange(a0.len() as int, a1.len() as int) + a2.subrange(a1.len() as int, a2.len() as int));
    assert(g2 =~= g0 + a2.subrange(a0.len() as int, a2.len() as int));
}

/// `g1` is the base and `a1`, given `g0` is the base and `a0`.
proof fn lemma_grew_base(base: Seq<u8>, a0: Seq<u8>, a1: Seq<u8>, g0: Seq<u8>, g1: Seq<u8>)
    requires
        g0 == base + a0,
        grew(a0, a1, g0, g1),
    ensures
        g1 == base + a1,
{
    assert(a1 =~= a0 + a1.subrange(a0.len() as int, a1.len() as int));
    assert(g1 =~= base + a1);
}

/// The most control-frame bytes held for the client while a handler's
/// data frame is part way through (a pong, the gateway's ping, its close).
pub const MAX_PEND: usize = 1024;

/// One direction: the frames (or records) coming in, the one under way,
/// and what was passed on, as records to the handler (`rec_dir`, from the
/// client's frames) or as frames to the client (from the handler's
/// records). A payload streams through; a control frame's is held whole.
pub struct In {
    rec_dir: bool,
    /// The header so far; once whole (`pay`), its FIN, opcode, length,
    /// masking key (zero for records), the payload bytes seen and still
    /// to come, and whether it is passed on.
    hdr: Vec<u8>,
    pay: bool,
    fin: bool,
    op: u8,
    n: u64,
    key: [u8; 4],
    pos: u64,
    left: u64,
    fwd: bool,
    /// A control frame's (or close record's) payload so far.
    ctl: Vec<u8>,
    /// A data message is part way (its last frame to come); its bytes.
    frag: bool,
    msg: u64,
    /// Control frames held while a data frame passed on is part way.
    pend: Vec<u8>,
    /// Everything passed on: whole ones, then the payload so far of the
    /// one under way; the ones held.
    all: Ghost<Seq<u8>>,
    whole: Ghost<Seq<(bool, u8, Seq<u8>)>>,
    cur: Ghost<Seq<u8>>,
    pwhole: Ghost<Seq<(bool, u8, Seq<u8>)>>,
}

impl In {
    pub closed spec fn wf(self) -> bool {
        &&& self.hdr@.len() <= 14
        &&& self.msg <= MAX_MSG
        &&& self.pend@.len() <= MAX_PEND
        &&& self.pay ==> {
            &&& self.hdr@.len() == 0 && self.op < 16 && known_op(self.op)
            &&& self.n <= MAX_MSG && self.pos + self.left == self.n
            &&& control(self.op) ==> self.n <= MAX_CTL && self.ctl@.len() == self.pos && !self.fwd
            &&& self.fwd ==> self.cur@.len() == self.pos && self.op <= 2
        }
        &&& !(self.pay && control(self.op)) ==> self.ctl@.len() == 0
        &&& self.all@ == encs(self.rec_dir, self.whole@) + (if self.pay && self.fwd {
                enc_hdr(self.rec_dir, self.fin, self.op, self.n as nat) + self.cur@ } else { Seq::empty() })
        &&& self.pend@ == encs(false, self.pwhole@)
        &&& !(self.pay && self.fwd) ==> self.pend@.len() == 0
        &&& self.rec_dir ==> self.pend@.len() == 0
        &&& self.pend@.len() == 0 ==> self.pwhole@.len() == 0
    }

    /// Between calls: a header part way is short of whole, a payload
    /// under way has bytes to come.
    pub closed spec fn settled(self) -> bool {
        &&& self.pay ==> self.left > 0
        &&& !self.pay ==> self.hdr@.len() < (if self.rec_dir { 14int } else { REC_HDR as int })
    }

    /// Mid-way through passing a frame (or record) on.
    pub closed spec fn mid(self) -> bool {
        self.pay && self.fwd
    }

    fn new(rec_dir: bool) -> (r: In)
        ensures
            r.wf(), r.settled(), r.rec_dir == rec_dir, !r.mid(), r.all@.len() == 0,
            r.whole@.len() == 0,
    {
        let r = In {
            rec_dir, hdr: Vec::new(), pay: false, fin: false, op: 0, n: 0, key: [0; 4], pos: 0, left: 0, fwd: false,
            ctl: Vec::new(), frag: false, msg: 0, pend: Vec::new(),
            all: Ghost(Seq::empty()), whole: Ghost(Seq::empty()), cur: Ghost(Seq::empty()), pwhole: Ghost(Seq::empty()),
        };
        assert(r.all@ =~= encs(rec_dir, r.whole@));
        assert(r.pend@ =~= encs(false, r.pwhole@));
        r
    }

    fn mid_exec(&self) -> (r: bool)
        ensures
            r == self.mid(),
    {
        self.pay && self.fwd
    }

    /// A header's whole: a frame (or record) with these starts, its
    /// payload passed on (`fwd`, a data one) or not. Its order among the
    /// fragments and the message's size checked first: false if refused.
    fn start(&mut self, out: &mut Vec<u8>, fin: bool, op: u8, n: u64, key: [u8; 4], fwd: bool) -> (r: u16)
        requires
            old(self).wf(),
            !old(self).pay,
            op < 16 && known_op(op),
            n <= MAX_MSG,
            control(op) ==> n <= MAX_CTL && !fwd,
        ensures
            final(self).wf(),
            final(self).rec_dir == old(self).rec_dir,
            r == 0 ==> final(self).pay && final(self).left == n && final(self).op == op && final(self).fwd == fwd,
            r != 0 ==> !final(self).pay && final(self).hdr@ == old(self).hdr@,
            grew(old(out)@, final(out)@, old(self).all@, final(self).all@),
    {
        let ghost o = out@;
        if op < 8 {
            // Fragments in order (5.4), a message within the limit.
            if (op == 0 && !self.frag) || (op != 0 && self.frag) {
                proof { lemma_grew_same(o, self.all@); }
                return PROTOCOL;
            }
            if n > MAX_MSG - self.msg {
                proof { lemma_grew_same(o, self.all@); }
                return TOO_BIG;
            }
            self.msg = self.msg + n;
        }
        if fwd {
            if self.rec_dir {
                push_rec_hdr(out, fin, op, n);
            } else {
                push_frame_hdr(out, fin, op, n);
            }
            proof {
                let hd = enc_hdr(self.rec_dir, fin, op, n as nat);
                lemma_grew_add(o, hd, self.all@);
                self.all@ = self.all@ + hd;
            }
        } else {
            proof { lemma_grew_same(o, self.all@); }
        }
        self.hdr.clear();
        self.pay = true;
        self.fin = fin;
        self.op = op;
        self.n = n;
        self.key = key;
        self.pos = 0;
        self.left = n;
        self.fwd = fwd;
        self.cur = Ghost(Seq::empty());
        assert(self.all@ =~= encs(self.rec_dir, self.whole@) + (if self.pay && self.fwd {
            enc_hdr(self.rec_dir, self.fin, self.op, self.n as nat) + self.cur@ } else { Seq::empty() }));
        0
    }

    /// Payload bytes `b[i..j]`: unmasked and passed on, held (a control
    /// frame's), or dropped.
    fn feed(&mut self, out: &mut Vec<u8>, b: &[u8], i: usize, j: usize)
        requires
            old(self).wf(),
            old(self).pay,
            i <= j <= b@.len(),
            j - i <= old(self).left,
        ensures
            final(self).wf(),
            final(self).rec_dir == old(self).rec_dir,
            final(self).pay && final(self).op == old(self).op && final(self).fwd == old(self).fwd,
            final(self).left == old(self).left - (j - i),
            final(self).hdr@ == old(self).hdr@,
            grew(old(out)@, final(out)@, old(self).all@, final(self).all@),
    {
        let ghost o = out@;
        if self.op >= 8 {
            unmask_into(&mut self.ctl, b, i, j, &self.key, self.pos);
            proof { lemma_grew_same(o, self.all@); }
        } else if self.fwd {
            unmask_into(out, b, i, j, &self.key, self.pos);
            proof {
                let u = unmasked(b@.subrange(i as int, j as int), self.key@, self.pos as int);
                lemma_grew_add(o, u, self.all@);
                self.cur@ = self.cur@ + u;
                self.all@ = self.all@ + u;
            }
        } else {
            proof { lemma_grew_same(o, self.all@); }
        }
        self.pos = self.pos + (j - i) as u64;
        self.left = self.left - (j - i) as u64;
        assert(self.all@ =~= encs(self.rec_dir, self.whole@) + (if self.pay && self.fwd {
            enc_hdr(self.rec_dir, self.fin, self.op, self.n as nat) + self.cur@ } else { Seq::empty() }));
    }

    /// The frame (or record) under way is whole: its opcode, and a control
    /// one's payload. A data one passed on is whole in `all` now, and
    /// what was held goes out after it.
    fn end(&mut self, out: &mut Vec<u8>) -> (r: (u8, Vec<u8>))
        requires
            old(self).wf(),
            old(self).pay && old(self).left == 0,
        ensures
            final(self).wf(),
            final(self).rec_dir == old(self).rec_dir,
            !final(self).pay,
            final(self).hdr@ == old(self).hdr@,
            r.0 == old(self).op,
            control(r.0) ==> r.1@.len() <= MAX_CTL,
            grew(old(out)@, final(out)@, old(self).all@, final(self).all@),
    {
        let ghost o = out@;
        let op = self.op;
        let mut p: Vec<u8> = Vec::new();
        core::mem::swap(&mut p, &mut self.ctl);
        if op < 8 {
            if self.fin {
                self.frag = false;
                self.msg = 0;
            } else {
                self.frag = true;
            }
        }
        if self.fwd {
            proof {
                lemma_encs_push(self.rec_dir, self.whole@, (self.fin, self.op, self.cur@));
                self.whole@ = self.whole@.push((self.fin, self.op, self.cur@));
            }
            // Control frames held for the client go out now.
            let ghost before = self.all@;
            let ghost pw = self.pwhole@;
            append(out, self.pend.as_slice(), 0, self.pend.len());
            proof {
                assert(self.pend@.subrange(0, self.pend@.len() as int) =~= self.pend@);
                lemma_grew_add(o, self.pend@, before);
                // Records never hold anything; frames held are frames.
                if self.rec_dir {
                    assert(pw =~= Seq::<(bool, u8, Seq<u8>)>::empty());
                }
                assert(encs(self.rec_dir, pw) == encs(false, pw));
                lemma_encs_cat(self.rec_dir, self.whole@, pw);
                self.whole@ = self.whole@ + pw;
                self.all@ = self.all@ + self.pend@;
            }
            self.pend.clear();
            self.pwhole = Ghost(Seq::empty());
        } else {
            proof { lemma_grew_same(o, self.all@); }
        }
        self.pay = false;
        self.fwd = false;
        (op, p)
    }

    /// A header byte.
    fn push_hdr(&mut self, b: u8)
        requires
            old(self).wf(),
            !old(self).pay,
            old(self).hdr@.len() < 14,
        ensures
            final(self).wf(),
            final(self).rec_dir == old(self).rec_dir,
            !final(self).pay,
            final(self).hdr@ == old(self).hdr@.push(b),
            final(self).all@ == old(self).all@,
    {
        self.hdr.push(b);
    }

    fn hdr_bytes(&self) -> (r: &[u8])
        ensures
            r@ == self.hdr@,
    {
        self.hdr.as_slice()
    }

    /// A whole control frame (or close record) of `p`: now, or, mid-way
    /// through a frame for the client, held until that frame is whole.
    /// False if it could not be held.
    fn whole(&mut self, out: &mut Vec<u8>, op: u8, p: &[u8]) -> (r: bool)
        requires
            old(self).wf(),
            op == 8 || op == 9 || op == 10,
            p@.len() <= MAX_CTL,
            old(self).rec_dir ==> !old(self).mid(),
        ensures
            final(self).wf(),
            final(self).rec_dir == old(self).rec_dir,
            final(self).pay == old(self).pay && final(self).left == old(self).left && final(self).fwd == old(self).fwd,
            final(self).hdr@ == old(self).hdr@ && final(self).op == old(self).op,
            grew(old(out)@, final(out)@, old(self).all@, final(self).all@),
            !old(self).mid() ==> r,
    {
        let ghost o = out@;
        if self.mid_exec() {
            if self.pend.len() + 2 + p.len() > MAX_PEND {
                proof { lemma_grew_same(o, self.all@); }
                return false;
            }
            let ghost pd = self.pend@;
            push_frame_hdr(&mut self.pend, true, op, p.len() as u64);
            append(&mut self.pend, p, 0, p.len());
            proof {
                assert(p@.subrange(0, p@.len() as int) =~= p@);
                assert(self.pend@ =~= pd + frame(true, op, p@));
                lemma_encs_push(false, self.pwhole@, (true, op, p@));
                self.pwhole@ = self.pwhole@.push((true, op, p@));
                lemma_grew_same(o, self.all@);
            }
            return true;
        }
        if self.rec_dir {
            push_rec_hdr(out, true, op, p.len() as u64);
        } else {
            push_frame_hdr(out, true, op, p.len() as u64);
        }
        append(out, p, 0, p.len());
        proof {
            assert(p@.subrange(0, p@.len() as int) =~= p@);
            let e = enc(self.rec_dir, true, op, p@);
            assert(out@ =~= o + e);
            lemma_grew_add(o, e, self.all@);
            lemma_encs_push(self.rec_dir, self.whole@, (true, op, p@));
            self.whole@ = self.whole@.push((true, op, p@));
            self.all@ = self.all@ + e;
        }
        true
    }
}

/// What a step leads to.
pub enum End {
    /// Go on.
    Go,
    /// Shut the link and wait (the client's close is answered once the
    /// handler's frame part way through is whole).
    Shut,
    /// Shut the link and close.
    Close,
    /// Fail the connection with this code.
    Fail(u16),
    Reset,
}

/// One WebSocket, from the handshake on (see above). The driver hands it
/// what the client and the handler send, and the time; it answers with a
/// `gateway::Step` to carry out: bytes for the handler, a shut of the
/// link's sending side, bytes for the client, then `Wait`, `Close` or
/// `Reset` (no other `Then`).
pub struct Session {
    /// The client's frames, as records to the handler; the handler's
    /// records, as frames to the client.
    c: In,
    h: In,
    /// A close frame went to the client; the client's came (the gateway
    /// closes once its answer is out); the link's sending side is shut;
    /// the handler closed its link; a ping is out with nothing from the
    /// client since; nothing more.
    sent_close: bool,
    closing: bool,
    h_shut: bool,
    h_done: bool,
    pinged: bool,
    done: bool,
}

impl Session {
    /// The invariant: each direction's (`In::wf`), and, while the session
    /// goes on, each settled between calls.
    pub closed spec fn inv(self) -> bool {
        &&& self.c.wf() && self.c.rec_dir
        &&& self.h.wf() && !self.h.rec_dir
        &&& !self.done ==> self.c.settled() && self.h.settled()
        &&& self.closing ==> self.sent_close && self.h_shut
    }

    /// Everything the handler was sent, and the client.
    pub closed spec fn sent_to_handler(self) -> Seq<u8> {
        self.c.all@
    }

    pub closed spec fn sent_to_client(self) -> Seq<u8> {
        self.h.all@
    }

    /// The whole records the handler was sent, the whole frames the client
    /// was sent.
    pub closed spec fn records(self) -> Seq<(bool, u8, Seq<u8>)> {
        self.c.whole@
    }

    pub closed spec fn frames_sent(self) -> Seq<(bool, u8, Seq<u8>)> {
        self.h.whole@
    }

    /// The record part way through to the handler, and the frame to the
    /// client: FIN, opcode, length, the payload so far.
    pub closed spec fn rec_part(self) -> Option<(bool, u8, nat, Seq<u8>)> {
        if self.c.pay && self.c.fwd { Some((self.c.fin, self.c.op, self.c.n as nat, self.c.cur@)) } else { None }
    }

    pub closed spec fn frame_part(self) -> Option<(bool, u8, nat, Seq<u8>)> {
        if self.h.pay && self.h.fwd { Some((self.h.fin, self.h.op, self.h.n as nat, self.h.cur@)) } else { None }
    }

    pub closed spec fn is_done(self) -> bool {
        self.done
    }

    /// The story: the handler was sent whole records, in order, then at
    /// most one part way, whose payload so far is no longer than its
    /// header says; the client likewise whole frames, then at most one.
    pub proof fn lemma_story(self)
        requires
            self.inv(),
        ensures
            self.sent_to_handler() == recs(self.records()) + match self.rec_part() {
                Some((f, o, n, p)) => rec_hdr(f, o, n) + p,
                None => Seq::empty(),
            },
            self.rec_part() matches Some((f, o, n, p)) ==> p.len() <= n && n <= MAX_MSG && o <= 2,
            self.sent_to_client() == frames(self.frames_sent()) + match self.frame_part() {
                Some((f, o, n, p)) => frame_hdr(f, o, n) + p,
                None => Seq::empty(),
            },
            self.frame_part() matches Some((f, o, n, p)) ==> p.len() <= n && n <= MAX_MSG && o <= 2,
    {
        lemma_encs_is(true, self.c.whole@);
        lemma_encs_is(false, self.h.whole@);
    }

    pub fn new() -> (r: Session)
        ensures
            r.inv(),
            r.sent_to_handler().len() == 0,
            r.sent_to_client().len() == 0,
    {
        Session {
            c: In::new(true), h: In::new(false),
            sent_close: false, closing: false, h_shut: false, h_done: false, pinged: false, done: false,
        }
    }

    /// Whether to read from the client, and from the handler.
    pub fn wants_client(&self) -> bool {
        !self.done && !self.closing
    }

    pub fn wants_handler(&self) -> bool {
        !self.done && !self.h_done
    }

    /// Waiting for the client's close frame (the close timeout applies,
    /// not the ping interval).
    pub fn awaiting_close(&self) -> bool {
        self.sent_close
    }

    fn reset(&mut self) -> (r: Step)
        requires
            old(self).inv(),
        ensures
            r.then is Reset,
            r.to_handler@.len() == 0 && r.to_client@.len() == 0,
            final(self).done,
            final(self).inv(),
            final(self).c == old(self).c && final(self).h == old(self).h,
    {
        self.done = true;
        Step { to_handler: Vec::new(), shut_handler: false, to_client: Vec::new(), then: Then::Reset }
    }

    /// The session is over: close once `th` and `tc` are written, unless a
    /// frame to the client is part way through (then a reset: a client is
    /// never left with a cut frame and a clean close).
    fn ended(&mut self, th: Vec<u8>, tc: Vec<u8>, shut: bool) -> (r: Step)
        requires
            old(self).inv(),
            old(self).done,
        ensures
            final(self).inv(),
            final(self).done,
            final(self).c == old(self).c && final(self).h == old(self).h,
            r.then is Close || r.then is Reset,
            r.then is Close ==> final(self).frame_part() is None && r.to_handler == th && r.to_client == tc,
            r.then is Reset ==> r.to_handler@.len() == 0 && r.to_client@.len() == 0,
    {
        if self.h.mid_exec() {
            return self.reset();
        }
        Step { to_handler: th, shut_handler: shut, to_client: tc, then: Then::Close }
    }

    /// Fail the WebSocket (RFC 6455 7.1.7): a close frame with `code`
    /// (unless one went), the link shut, the end; or Reset, if a frame to
    /// the client is part way through.
    fn fail(&mut self, code: u16, tc: &mut Vec<u8>) -> (r: Then)
        requires
            old(self).c.wf() && old(self).c.rec_dir && old(self).h.wf() && !old(self).h.rec_dir,
            old(self).closing ==> old(self).sent_close && old(self).h_shut,
        ensures
            final(self).c == old(self).c,
            final(self).inv(),
            final(self).done,
            r is Close || r is Reset,
            r is Close ==> final(self).h_shut && grew(old(tc)@, final(tc)@, old(self).h.all@, final(self).h.all@),
    {
        if self.h.mid_exec() {
            self.done = true;
            return Then::Reset;
        }
        if !self.sent_close {
            let cb = code_bytes(code);
            self.h.whole(tc, 8, &cb);
            self.sent_close = true;
        } else {
            proof { lemma_grew_same(tc@, self.h.all@); }
        }
        self.h_shut = true;
        self.done = true;
        Then::Close
    }

    /// One step through the client's bytes `b` from `i`: a header byte,
    /// or payload bytes; the new `i`, and what it led to.
    fn client_step(&mut self, b: &[u8], i: usize, th: &mut Vec<u8>, tc: &mut Vec<u8>) -> (r: (usize, End))
        requires
            old(self).inv(),
            i < b@.len(),
            !old(self).done && !old(self).closing,
        ensures
            final(self).c.wf() && final(self).c.rec_dir && final(self).h.wf() && !final(self).h.rec_dir,
            final(self).h.settled(),
            i < r.0 <= b@.len(),
            grew(old(th)@, final(th)@, old(self).c.all@, final(self).c.all@),
            grew(old(tc)@, final(tc)@, old(self).h.all@, final(self).h.all@),
            r.1 is Go ==> final(self).inv() && !final(self).done && !final(self).closing,
            r.1 is Shut ==> final(self).inv() && !final(self).done && final(self).closing,
            r.1 is Close ==> final(self).inv() && final(self).done && final(self).h_shut,
            r.1 is Reset ==> final(self).inv() && final(self).done,
            final(self).closing ==> final(self).sent_close && final(self).h_shut,
            final(self).h_done == old(self).h_done,
    {
        let mut i = i;
        if !self.c.pay {
            self.c.push_hdr(b[i]);
            i += 1;
            match client_hdr(self.c.hdr_bytes()) {
                Hdr::More => {
                    proof {
                        lemma_grew_same(th@, self.c.all@);
                        lemma_grew_same(tc@, self.h.all@);
                    }
                    return (i, End::Go);
                },
                Hdr::Bad(code) => {
                    proof {
                        lemma_grew_same(th@, self.c.all@);
                        lemma_grew_same(tc@, self.h.all@);
                    }
                    return (i, End::Fail(code));
                },
                Hdr::Ok { hl, n } => {
                    let hd = self.c.hdr_bytes();
                    let b0 = hd[0];
                    let op = b0 % 16;
                    let fin = b0 >= 128;
                    let key: [u8; 4] = [hd[hl - 4], hd[hl - 3], hd[hl - 2], hd[hl - 1]];
                    // Data goes on unless the handler is done with it, or
                    // the gateway has closed (5.5.1: it may still come).
                    let fwd = op < 8 && !self.h_shut && !self.sent_close;
                    let code = self.c.start(th, fin, op, n, key, fwd);
                    if code != 0 {
                        proof { lemma_grew_same(tc@, self.h.all@); }
                        return (i, End::Fail(code));
                    }
                },
            }
        } else {
            let avail = b.len() - i;
            let k: usize = if self.c.left < avail as u64 { self.c.left as usize } else { avail };
            self.c.feed(th, b, i, i + k);
            i += k;
        }
        if self.c.left > 0 {
            proof { lemma_grew_same(tc@, self.h.all@); }
            return (i, End::Go);
        }
        let ghost (t1, g1) = (th@, self.c.all@);
        let (op, p) = self.c.end(th);
        proof { lemma_grew_trans(old(th)@, t1, th@, old(self).c.all@, g1, self.c.all@); }
        if op < 8 {
            proof { lemma_grew_same(tc@, self.h.all@); }
            return (i, End::Go);
        }
        if op == 9 {
            // A ping: answered with its payload (5.5.2), unless closing. A
            // client pinging faster than a handler's frame goes out gets
            // fewer pongs (`MAX_PEND`).
            if !self.sent_close {
                self.h.whole(tc, 10, p.as_slice());
            } else {
                proof { lemma_grew_same(tc@, self.h.all@); }
            }
            return (i, End::Go);
        }
        if op == 10 {
            proof { lemma_grew_same(tc@, self.h.all@); }
            return (i, End::Go);
        }
        // A close (5.5.1): a code an endpoint may send, or none.
        if !close_ok(p.as_slice()) {
            proof { lemma_grew_same(tc@, self.h.all@); }
            return (i, End::Fail(PROTOCOL));
        }
        // The handler gets it as a record, then the link's end.
        if !self.h_shut {
            let ghost (t2, g2) = (th@, self.c.all@);
            self.c.whole(th, 8, p.as_slice());
            proof { lemma_grew_trans(old(th)@, t2, th@, old(self).c.all@, g2, self.c.all@); }
            self.h_shut = true;
        }
        if self.sent_close {
            // The answer to the gateway's own close: the handshake is done.
            self.done = true;
            proof { lemma_grew_same(tc@, self.h.all@); }
            return (i, End::Close);
        }
        // Answered with the same code (5.5.1), then the TCP close; held
        // until a handler's frame part way through is whole.
        let mut echo: Vec<u8> = Vec::new();
        if p.len() >= 2 {
            echo.push(p[0]);
            echo.push(p[1]);
        }
        self.sent_close = true;
        self.closing = true;
        if !self.h.whole(tc, 8, echo.as_slice()) {
            self.done = true;
            return (i, End::Reset);
        }
        if self.h.mid_exec() {
            return (i, End::Shut);
        }
        self.done = true;
        (i, End::Close)
    }

    /// Bytes from the client.
    #[verifier::loop_isolation(false)]
    pub fn client(&mut self, b: &[u8]) -> (r: Step)
        requires
            old(self).inv(),
        ensures
            r.then is Close ==> final(self).frame_part() is None,
            final(self).inv(),
            r.then is Wait || r.then is Close || r.then is Reset,
            !(r.then is Reset) ==> final(self).sent_to_handler() == old(self).sent_to_handler() + r.to_handler@,
            !(r.then is Reset) ==> final(self).sent_to_client() == old(self).sent_to_client() + r.to_client@,
            r.then is Close ==> final(self).is_done(),
    {
        if self.done || self.closing {
            return self.reset();
        }
        self.pinged = false;
        let mut th: Vec<u8> = Vec::new();
        let mut tc: Vec<u8> = Vec::new();
        let ghost th0 = self.c.all@;
        let ghost tc0 = self.h.all@;
        let mut i: usize = 0;
        while i < b.len()
            invariant
                self.inv(),
                i <= b.len(),
                self.c.all@ == th0 + th@,
                self.h.all@ == tc0 + tc@,
                !self.done && !self.closing,
            decreases b.len() - i,
        {
            let ghost (a, c, ga, gc) = (th@, tc@, self.c.all@, self.h.all@);
            let (j, e) = self.client_step(b, i, &mut th, &mut tc);
            proof {
                lemma_grew_base(th0, a, th@, ga, self.c.all@);
                lemma_grew_base(tc0, c, tc@, gc, self.h.all@);
            }
            i = j;
            match e {
                End::Go => {},
                End::Shut => {
                    return Step { to_handler: th, shut_handler: true, to_client: tc, then: Then::Wait };
                },
                End::Close => {
                    return self.ended(th, tc, true);
                },
                End::Fail(code) => {
                    let ghost (c2, g2) = (tc@, self.h.all@);
                    let t = self.fail(code, &mut tc);
                    proof { if t is Close { lemma_grew_base(tc0, c2, tc@, g2, self.h.all@); } }
                    if matches!(t, Then::Close) {
                        return self.ended(th, tc, true);
                    }
                    return self.reset();
                },
                End::Reset => {
                    return self.reset();
                },
            }
        }
        Step { to_handler: th, shut_handler: false, to_client: tc, then: Then::Wait }
    }

    /// One step through the handler's bytes `b` from `i`.
    fn handler_step(&mut self, b: &[u8], i: usize, tc: &mut Vec<u8>) -> (r: (usize, End))
        requires
            old(self).inv(),
            i < b@.len(),
            !old(self).done && !old(self).h_done,
        ensures
            final(self).c == old(self).c,
            final(self).h.wf() && !final(self).h.rec_dir,
            i < r.0 <= b@.len(),
            grew(old(tc)@, final(tc)@, old(self).h.all@, final(self).h.all@),
            r.1 is Go ==> final(self).inv() && !final(self).done,
            r.1 is Close ==> final(self).inv() && final(self).done && final(self).h_shut,
            !(r.1 is Shut) && !(r.1 is Reset),
            final(self).closing == old(self).closing && final(self).h_shut == old(self).h_shut,
            final(self).closing ==> final(self).sent_close && final(self).h_shut,
            final(self).h_done == old(self).h_done,
    {
        let mut i = i;
        if !self.h.pay {
            self.h.push_hdr(b[i]);
            i += 1;
            if self.h.hdr_bytes().len() < REC_HDR {
                proof { lemma_grew_same(tc@, self.h.all@); }
                return (i, End::Go);
            }
            match handler_hdr(self.h.hdr_bytes()) {
                None => {
                    proof { lemma_grew_same(tc@, self.h.all@); }
                    return (i, End::Fail(INTERNAL));
                },
                Some((fin, op, n)) => {
                    // A handler's data goes on unless the gateway closed.
                    let fwd = op != 8 && !self.sent_close;
                    if self.h.start(tc, fin, op, n, [0u8; 4], fwd) != 0 {
                        return (i, End::Fail(INTERNAL));
                    }
                },
            }
        } else {
            let avail = b.len() - i;
            let k: usize = if self.h.left < avail as u64 { self.h.left as usize } else { avail };
            self.h.feed(tc, b, i, i + k);
            i += k;
        }
        if self.h.left > 0 {
            return (i, End::Go);
        }
        let ghost (t1, g1) = (tc@, self.h.all@);
        let (op, p) = self.h.end(tc);
        proof { lemma_grew_trans(old(tc)@, t1, tc@, old(self).h.all@, g1, self.h.all@); }
        if op < 8 {
            // The client's close, held behind this frame, is out now.
            if self.closing {
                self.done = true;
                return (i, End::Close);
            }
            return (i, End::Go);
        }
        // The handler's close (op 8): to the client, unless one went.
        if !close_ok(p.as_slice()) {
            return (i, End::Fail(INTERNAL));
        }
        if !self.sent_close {
            let ghost (t2, g2) = (tc@, self.h.all@);
            self.h.whole(tc, 8, p.as_slice());
            proof { lemma_grew_trans(old(tc)@, t2, tc@, old(self).h.all@, g2, self.h.all@); }
            self.sent_close = true;
        }
        if self.closing {
            self.done = true;
            return (i, End::Close);
        }
        (i, End::Go)
    }

    /// Bytes from the handler.
    #[verifier::loop_isolation(false)]
    pub fn handler(&mut self, b: &[u8]) -> (r: Step)
        requires
            old(self).inv(),
        ensures
            r.then is Close ==> final(self).frame_part() is None,
            final(self).inv(),
            r.then is Wait || r.then is Close || r.then is Reset,
            !(r.then is Reset) ==> final(self).sent_to_handler() == old(self).sent_to_handler() + r.to_handler@,
            !(r.then is Reset) ==> final(self).sent_to_client() == old(self).sent_to_client() + r.to_client@,
            r.then is Close ==> final(self).is_done(),
    {
        if self.done || self.h_done {
            return self.reset();
        }
        let mut tc: Vec<u8> = Vec::new();
        let ghost tc0 = self.h.all@;
        let mut i: usize = 0;
        while i < b.len()
            invariant
                self.inv(),
                i <= b.len(),
                self.c == old(self).c,
                self.h.all@ == tc0 + tc@,
                !self.done && !self.h_done,
            decreases b.len() - i,
        {
            let ghost (c, gc) = (tc@, self.h.all@);
            let (j, e) = self.handler_step(b, i, &mut tc);
            proof { lemma_grew_base(tc0, c, tc@, gc, self.h.all@); }
            i = j;
            match e {
                End::Go => {},
                End::Close => {
                    return self.ended(Vec::new(), tc, false);
                },
                End::Fail(code) => {
                    let ghost (c2, g2) = (tc@, self.h.all@);
                    let t = self.fail(code, &mut tc);
                    proof { if t is Close { lemma_grew_base(tc0, c2, tc@, g2, self.h.all@); } }
                    if matches!(t, Then::Close) {
                        return self.ended(Vec::new(), tc, true);
                    }
                    return self.reset();
                },
                _ => {
                    return self.reset();
                },
            }
        }
        Step { to_handler: Vec::new(), shut_handler: false, to_client: tc, then: Then::Wait }
    }

    /// The handler's link ended (closed, failed, or its run crashed). A
    /// handler that closes the socket sends a close record first, so an
    /// end without one is 1011 to the client (unless a close went), or a
    /// reset if a frame to the client was part way. Then the client's
    /// close is waited for (at once closed, if a record was cut short).
    pub fn handler_eof(&mut self) -> (r: Step)
        requires
            old(self).inv(),
        ensures
            r.then is Close ==> final(self).frame_part() is None,
            final(self).inv(),
            r.then is Wait || r.then is Close || r.then is Reset,
            !(r.then is Reset) ==> final(self).sent_to_handler() == old(self).sent_to_handler() + r.to_handler@,
            !(r.then is Reset) ==> final(self).sent_to_client() == old(self).sent_to_client() + r.to_client@,
            r.then is Close ==> final(self).is_done(),
    {
        if self.done || self.h_done {
            return self.reset();
        }
        self.h_done = true;
        if self.h.mid_exec() {
            return self.reset();
        }
        let cut = self.h.pay || self.h.hdr_bytes().len() > 0;
        let code = INTERNAL;
        let mut tc: Vec<u8> = Vec::new();
        let ghost g0 = self.h.all@;
        let shut = !self.h_shut;
        self.h_shut = true;
        if !self.sent_close {
            let cb = code_bytes(code);
            self.h.whole(&mut tc, 8, &cb);
            self.sent_close = true;
            assert(tc@.subrange(0, 0) =~= Seq::<u8>::empty());
            assert(self.h.all@ =~= g0 + tc@);
        } else {
            assert(self.h.all@ =~= g0 + tc@);
        }
        assert(self.c.all@ =~= old(self).c.all@ + Seq::<u8>::empty());
        if self.closing || cut {
            self.done = true;
            return Step { to_handler: Vec::new(), shut_handler: shut, to_client: tc, then: Then::Close };
        }
        Step { to_handler: Vec::new(), shut_handler: shut, to_client: tc, then: Then::Wait }
    }

    /// The client is done sending (or gone): the link's end, and close.
    pub fn client_eof(&mut self) -> (r: Step)
        requires
            old(self).inv(),
        ensures
            r.then is Close ==> final(self).frame_part() is None,
            final(self).inv(),
            r.then is Close || r.then is Reset,
            final(self).sent_to_handler() == old(self).sent_to_handler(),
            final(self).sent_to_client() == old(self).sent_to_client(),
            r.to_handler@.len() == 0 && r.to_client@.len() == 0,
            final(self).is_done(),
    {
        // A frame to the client part way through: a reset, not a close
        // after a cut frame (the fuzzer's find: a client's close held
        // behind a handler's frame, then the timeout).
        if self.done || self.h.mid_exec() {
            return self.reset();
        }
        let shut = !self.h_shut;
        self.h_shut = true;
        self.done = true;
        Step { to_handler: Vec::new(), shut_handler: shut, to_client: Vec::new(), then: Then::Close }
    }

    /// Nothing from the client for the ping interval: a ping (5.5.2), so
    /// that a balancer's idle timeout never sees a quiet connection; after
    /// a whole interval with no answer, the client is gone (reset).
    pub fn idle(&mut self) -> (r: Step)
        requires
            old(self).inv(),
        ensures
            r.then is Close ==> final(self).frame_part() is None,
            final(self).inv(),
            r.then is Wait || r.then is Close || r.then is Reset,
            !(r.then is Reset) ==> final(self).sent_to_handler() == old(self).sent_to_handler() + r.to_handler@,
            !(r.then is Reset) ==> final(self).sent_to_client() == old(self).sent_to_client() + r.to_client@,
            r.then is Close ==> final(self).is_done(),
    {
        if self.done || self.pinged {
            return self.reset();
        }
        if self.sent_close {
            return self.timeout();
        }
        let mut tc: Vec<u8> = Vec::new();
        let ghost g0 = self.h.all@;
        let none: [u8; 0] = [];
        self.h.whole(&mut tc, 9, &none);
        self.pinged = true;
        assert(tc@.subrange(0, 0) =~= Seq::<u8>::empty());
        assert(self.h.all@ =~= g0 + tc@);
        assert(self.c.all@ =~= old(self).c.all@ + Seq::<u8>::empty());
        Step { to_handler: Vec::new(), shut_handler: false, to_client: tc, then: Then::Wait }
    }

    /// The client did not answer the gateway's close in time: close.
    pub fn timeout(&mut self) -> (r: Step)
        requires
            old(self).inv(),
        ensures
            r.then is Close ==> final(self).frame_part() is None,
            final(self).inv(),
            r.then is Close || r.then is Reset,
            final(self).sent_to_handler() == old(self).sent_to_handler(),
            final(self).sent_to_client() == old(self).sent_to_client(),
            r.to_handler@.len() == 0 && r.to_client@.len() == 0,
            final(self).is_done(),
    {
        self.client_eof()
    }
}

} // verus!
