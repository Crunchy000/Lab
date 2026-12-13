//! Signed log requests from registry tenants: single-use nonces, and the
//! check that a request was signed by the tenant's own key over one.
//!
//! A tenant of a shared runtime (a line of its registry file) has no process
//! of its own, so no control task of its own either. It reads its log
//! through a control task it shares with others (`guest/linux/control`),
//! and that task must not be able to read it on its own say-so. So the core
//! checks the tenant's signature itself, against the key on the tenant's
//! line, over a nonce the core gave the relaying task:
//!
//! ```text
//!   0   8  magic "LABTLG01"
//!   8  16  nonce    (one the core gave the relaying task: TNONCE)
//!  24   8  cursor   (u64; the log byte to start from, 0: the oldest kept)
//!  32  64  name     (the tenant's name in the registry, zero-padded)
//!  96   .  HSS/LMS signature by the tenant's key over the 96 bytes before it
//! ```
//!
//! Proven, for every table, request and time:
//!
//! * **A nonce works once.** `take` answers true exactly when the caller was
//!   given that nonce (by `give`) less than `TTL_US` ago; and afterwards no
//!   slot holds it, for anyone, whatever it answered
//!   (`lemma_no_replay`). Every other nonce is left as it was.
//! * **The request names the nonce it spends.** `authorize` spends exactly
//!   the nonce in the signed bytes (`nonce_of`), before it checks the
//!   signature, so each nonce buys one try, good or bad; and it answers
//!   true only if the caller held that nonce and `lms::hss_verify` accepts
//!   the signature over the request's first `HDR` bytes, nonce included.
//!
//! What is not proven here: that `hss_verify` computes RFC 8554 (tested
//! against the RFC's vectors, `src/lms.rs`), that the nonces are
//! unpredictable (the core draws them from the entropy device), and that
//! the core looks up the right tenant's key for the name (`guest/core.rs`,
//! `Core::tlogs`). Who may read once a request is authorized is the
//! verified gate `envelope::may_read_tenant_log`.

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// Nonces outstanding at once (the oldest is dropped for a new one).
pub const SLOTS: usize = 32;
/// A nonce is good for this long after the core gave it.
pub const TTL_US: u64 = 60_000_000;
/// The signed part of a request.
pub const HDR: usize = 96;
pub const NAME_AT: usize = 32;
pub const NAME_MAX: usize = 64;

#[derive(Clone, Copy)]
pub struct Grant {
    pub nonce: u128,
    pub caller: u8,
    pub at_us: u64,
}

/// The nonces given and not yet used.
pub struct Nonces {
    live: Vec<Option<Grant>>,
    next: usize,
}

pub open spec fn fresh(g: Grant, caller: u8, nonce: u128, now: u64) -> bool {
    &&& g.nonce == nonce
    &&& g.caller == caller
    &&& g.at_us <= now
    &&& now - g.at_us < TTL_US
}

/// The nonce in a request's bytes: bytes 8 to 24, little-endian.
pub open spec fn nonce_of(b: Seq<u8>) -> u128 {
    (b[8] as u128) | ((b[9] as u128) << 8u128) | ((b[10] as u128) << 16u128) | ((b[11] as u128) << 24u128)
        | ((b[12] as u128) << 32u128) | ((b[13] as u128) << 40u128) | ((b[14] as u128) << 48u128)
        | ((b[15] as u128) << 56u128) | ((b[16] as u128) << 64u128) | ((b[17] as u128) << 72u128)
        | ((b[18] as u128) << 80u128) | ((b[19] as u128) << 88u128) | ((b[20] as u128) << 96u128)
        | ((b[21] as u128) << 104u128) | ((b[22] as u128) << 112u128) | ((b[23] as u128) << 120u128)
}

impl Nonces {
    pub closed spec fn slots(self) -> Seq<Option<Grant>> {
        self.live@
    }

    pub closed spec fn wf(self) -> bool {
        &&& self.live@.len() == SLOTS
        &&& self.next < SLOTS
    }

    /// Does `caller` hold `nonce`: given to it less than `TTL_US` before
    /// `now`, and not used?
    pub open spec fn holds(self, caller: u8, nonce: u128, now: u64) -> bool {
        exists|i: int| 0 <= i < self.slots().len() && #[trigger] self.slots()[i] is Some && fresh(self.slots()[i]->Some_0, caller, nonce, now)
    }

    /// Is `nonce` in any slot, for anyone, fresh or not?
    pub open spec fn live(self, nonce: u128) -> bool {
        exists|i: int| 0 <= i < self.slots().len() && #[trigger] self.slots()[i] is Some && self.slots()[i]->Some_0.nonce == nonce
    }

    pub fn new() -> (r: Nonces)
        ensures
            r.wf(),
            forall|n: u128| !r.live(n),
    {
        let mut live: Vec<Option<Grant>> = Vec::new();
        let mut i: usize = 0;
        while i < SLOTS
            invariant
                i <= SLOTS,
                live@.len() == i,
                forall|j: int| 0 <= j < i ==> live@[j] is None,
            decreases SLOTS - i,
        {
            live.push(None);
            i += 1;
        }
        Nonces { live, next: 0 }
    }

    /// Give `nonce` to `caller` at `now` (in place of the oldest, if every
    /// slot is taken).
    pub fn give(&mut self, caller: u8, nonce: u128, now: u64)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).holds(caller, nonce, now),
    {
        let at = self.next;
        self.live[at] = Some(Grant { nonce, caller, at_us: now });
        self.next = if at + 1 < SLOTS { at + 1 } else { 0 };
        assert(self.slots()[at as int] is Some && fresh(self.slots()[at as int]->Some_0, caller, nonce, now));
    }

    /// Use `nonce` for `caller` at `now`: true if `caller` held it. Whatever
    /// the answer, no slot holds `nonce` afterwards; every other slot is as
    /// it was.
    pub fn take(&mut self, caller: u8, nonce: u128, now: u64) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            r == old(self).holds(caller, nonce, now),
            !final(self).live(nonce),
            forall|i: int| 0 <= i < SLOTS && !(old(self).slots()[i] is Some && old(self).slots()[i]->Some_0.nonce == nonce)
                ==> #[trigger] final(self).slots()[i] == old(self).slots()[i],
    {
        let ghost before = self.slots();
        let mut r = false;
        let mut i: usize = 0;
        while i < SLOTS
            invariant
                self.wf(),
                before.len() == SLOTS,
                before == old(self).slots(),
                i <= SLOTS,
                r == exists|j: int| 0 <= j < i && #[trigger] before[j] is Some && fresh(before[j]->Some_0, caller, nonce, now),
                forall|j: int| 0 <= j < i ==> !(#[trigger] self.slots()[j] is Some && self.slots()[j]->Some_0.nonce == nonce),
                forall|j: int| i <= j < SLOTS ==> #[trigger] self.slots()[j] == before[j],
                forall|j: int| 0 <= j < i && !(before[j] is Some && before[j]->Some_0.nonce == nonce) ==> #[trigger] self.slots()[j] == before[j],
            decreases SLOTS - i,
        {
            assert(self.slots()[i as int] == before[i as int]);
            assert(self.live@[i as int] == before[i as int]);
            if let Some(g) = self.live[i] {
                if g.nonce == nonce {
                    if g.caller == caller && g.at_us <= now && now - g.at_us < TTL_US {
                        r = true;
                        assert(before[i as int] is Some && fresh(before[i as int]->Some_0, caller, nonce, now));
                    } else {
                        assert(!fresh(before[i as int]->Some_0, caller, nonce, now));
                    }
                    self.live[i] = None;
                } else {
                    assert(!fresh(before[i as int]->Some_0, caller, nonce, now));
                }
            }
            proof {
                assert forall|j: int| 0 <= j < i + 1 && #[trigger] before[j] is Some && fresh(before[j]->Some_0, caller, nonce, now)
                    implies j < i || j == i by {}
            }
            i += 1;
        }
        proof {
            if old(self).holds(caller, nonce, now) {
                let j = choose|j: int| 0 <= j < old(self).slots().len() && #[trigger] old(self).slots()[j] is Some
                    && fresh(old(self).slots()[j]->Some_0, caller, nonce, now);
                assert(before[j] is Some && fresh(before[j]->Some_0, caller, nonce, now));
            }
            if r {
                let j = choose|j: int| 0 <= j < SLOTS && #[trigger] before[j] is Some && fresh(before[j]->Some_0, caller, nonce, now);
                assert(old(self).slots()[j] is Some);
            }
            if self.live(nonce) {
                let j = choose|j: int| 0 <= j < self.slots().len() && #[trigger] self.slots()[j] is Some && self.slots()[j]->Some_0.nonce == nonce;
                assert(false);
            }
        }
        r
    }
}

/// After a nonce is taken, nobody holds it: a request is never accepted twice.
pub proof fn lemma_no_replay(n: Nonces, caller: u8, nonce: u128, now: u64)
    requires
        !n.live(nonce),
    ensures
        !n.holds(caller, nonce, now),
{
    if n.holds(caller, nonce, now) {
        let j = choose|j: int| 0 <= j < n.slots().len() && #[trigger] n.slots()[j] is Some && fresh(n.slots()[j]->Some_0, caller, nonce, now);
        assert(n.slots()[j] is Some && n.slots()[j]->Some_0.nonce == nonce);
    }
}

/// The nonce of a request (`nonce_of`).
pub fn nonce_exec(b: &[u8]) -> (r: u128)
    requires
        b@.len() >= 24,
    ensures
        r == nonce_of(b@),
{
    (b[8] as u128) | ((b[9] as u128) << 8u128) | ((b[10] as u128) << 16u128) | ((b[11] as u128) << 24u128)
        | ((b[12] as u128) << 32u128) | ((b[13] as u128) << 40u128) | ((b[14] as u128) << 48u128)
        | ((b[15] as u128) << 56u128) | ((b[16] as u128) << 64u128) | ((b[17] as u128) << 72u128)
        | ((b[18] as u128) << 80u128) | ((b[19] as u128) << 88u128) | ((b[20] as u128) << 96u128)
        | ((b[21] as u128) << 104u128) | ((b[22] as u128) << 112u128) | ((b[23] as u128) << 120u128)
}

/// Is `b` a well-formed request: the magic, then a name of 1 to 64 bytes
/// of `a-z`, `0-9` and `-` padded with zeros, then a signature? Its name's
/// length, if so.
pub fn parse(b: &[u8]) -> (r: Option<usize>)
    ensures
        r matches Some(n) ==> b@.len() > HDR && 1 <= n <= NAME_MAX,
{
    if b.len() <= HDR {
        return None;
    }
    if b[0] != 0x4c || b[1] != 0x41 || b[2] != 0x42 || b[3] != 0x54 || b[4] != 0x4c || b[5] != 0x47 || b[6] != 0x30 || b[7] != 0x31 {
        return None; // "LABTLG01"
    }
    let mut n: usize = 0;
    while n < NAME_MAX && b[NAME_AT + n] != 0
        invariant
            n <= NAME_MAX,
            b@.len() > HDR,
        decreases NAME_MAX - n,
    {
        let c = b[NAME_AT + n];
        if !((0x61 <= c && c <= 0x7a) || (0x30 <= c && c <= 0x39) || c == 0x2d) {
            return None;
        }
        n += 1;
    }
    if n == 0 {
        return None;
    }
    let mut j = n;
    while j < NAME_MAX
        invariant
            j <= NAME_MAX,
            b@.len() > HDR,
        decreases NAME_MAX - j,
    {
        if b[NAME_AT + j] != 0 {
            return None;
        }
        j += 1;
    }
    Some(n)
}

/// May `caller` act on request `b` for the tenant whose public key is
/// `key`? Spends the request's nonce first (one try per nonce), then checks
/// the tenant's signature over the request's first `HDR` bytes.
pub fn authorize(nonces: &mut Nonces, caller: u8, b: &[u8], key: &[u8], now: u64) -> (r: bool)
    requires
        old(nonces).wf(),
        b@.len() > HDR,
    ensures
        final(nonces).wf(),
        r ==> old(nonces).holds(caller, nonce_of(b@), now),
        !final(nonces).live(nonce_of(b@)),
{
    let nonce = nonce_exec(b);
    let held = nonces.take(caller, nonce, now);
    held && crate::lms::hss_verify(key, b, HDR, b.len() - HDR, b, 0, HDR)
}

} // verus!
