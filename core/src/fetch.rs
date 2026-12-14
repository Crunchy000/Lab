//! Verified policy for tenants' outgoing requests (`fetch_open`, call 88:
//! `CAPABI.md`, "Outgoing requests"). The glue is `guest/cap.rs` (the
//! call), `guest/links.rs` (the tagged link to the egress task) and
//! `guest/netstack.rs` (the frames the egress task sends).
//!
//! Proven here, for every argument:
//!
//! * **A run makes at most its tenant's number of requests for each
//!   request it serves.** `Fetches` counts a run's grants since it last
//!   accepted a request (`start`, with the tenant's `fetch=`); a grant is
//!   given only while that count is below the cap and fewer than
//!   `MAX_OPEN` of its requests are open, and each grant counts one. A
//!   task that never accepted a request (a template, a builder, a layer
//!   setting up, any task with no `fetch=`) has a cap of 0 and is granted
//!   none. (`wf`, `take`, `start`.)
//! * **The egress task connects only to public addresses.** `public_dest`
//!   holds exactly when the address is in none of the special-purpose
//!   ranges of RFC 6890 and its successors (this network, private,
//!   shared, loopback, link-local and with it the cloud metadata address,
//!   the IETF and documentation blocks, benchmarking, 6to4 relay,
//!   multicast, reserved and broadcast), not in the machine's own network,
//!   not in any range the operator denies (`deny=`, a provider's own
//!   public ranges say), and the port is one of `PORTS`. So a request can
//!   reach no tenant's handler, no internal service and no other machine
//!   of ours, even through a name that resolves to one of them, and even
//!   if the egress task, which parses what the internet sends, is taken
//!   over: the core checks every connection it opens (`netstack.rs`).
//!
//! No panic, no overflow, no index out of bounds.

#![allow(unused_imports)]

use vstd::prelude::*;

verus! {

/// The most of a run's requests open at once (Cloudflare's six
/// connections per invocation).
pub const MAX_OPEN: u32 = 6;

/// The most requests a tenant may be given per request it serves.
pub const MAX_CAP: u32 = 10_000;

/// A run's outgoing requests: `used` of `cap` since it last accepted a
/// request.
pub struct Fetches {
    cap: u32,
    used: u32,
}

pub enum Take {
    /// One more request: counted.
    Granted,
    /// The run has made all its tenant allows for this request (or may
    /// make none).
    Spent,
    /// `MAX_OPEN` of its requests are open.
    Busy,
}

impl Fetches {
    pub closed spec fn pcap(self) -> u32 { self.cap }
    pub closed spec fn pused(self) -> u32 { self.used }

    pub closed spec fn wf(self) -> bool {
        self.used <= self.cap && self.cap <= MAX_CAP
    }

    /// A task that may make none: every task until it accepts a request.
    pub fn none() -> (r: Fetches)
        ensures
            r.wf(),
            r.pcap() == 0,
            r.pused() == 0,
    {
        Fetches { cap: 0, used: 0 }
    }

    /// The run accepted a request of a tenant whose line allows `cap` (at
    /// most `MAX_CAP`): its count starts again.
    pub fn start(&mut self, cap: u32)
        ensures
            final(self).wf(),
            final(self).pcap() == if cap <= MAX_CAP { cap } else { MAX_CAP },
            final(self).pused() == 0,
    {
        self.cap = if cap <= MAX_CAP { cap } else { MAX_CAP };
        self.used = 0;
    }

    /// One more request, with `open` of the run's open now.
    pub fn take(&mut self, open: u32) -> (r: Take)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).pcap() == old(self).pcap(),
            r is Granted <==> (old(self).pused() < old(self).pcap() && open < MAX_OPEN),
            r is Granted ==> final(self).pused() == old(self).pused() + 1,
            !(r is Granted) ==> final(self).pused() == old(self).pused(),
            r is Spent <==> old(self).pused() >= old(self).pcap(),
    {
        if self.used >= self.cap {
            return Take::Spent;
        }
        if open >= MAX_OPEN {
            return Take::Busy;
        }
        self.used = self.used + 1;
        Take::Granted
    }

    /// One granted that was not made after all (the egress task's backlog
    /// was full): it does not count.
    pub fn give_back(&mut self)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).pcap() == old(self).pcap(),
            final(self).pused() == if old(self).pused() > 0 { (old(self).pused() - 1) as u32 } else { 0u32 },
    {
        if self.used > 0 {
            self.used = self.used - 1;
        }
    }

    /// What its tenant allows it for the request it serves.
    pub fn cap(&self) -> (r: u32)
        ensures
            r == self.pcap(),
    {
        self.cap
    }

    /// How many it has made since its last `start`.
    pub fn used(&self) -> (r: u32)
        ensures
            r == self.pused(),
    {
        self.used
    }
}

/// The ports a request may go to.
pub const PORTS: [u16; 4] = [80, 443, 8080, 8443];

pub open spec fn port_ok(p: u16) -> bool {
    p == 80 || p == 443 || p == 8080 || p == 8443
}

/// `ip` (big-endian as a number: 10.0.0.1 is 0x0a00_0001) is in a
/// special-purpose range.
pub open spec fn reserved(ip: u32) -> bool {
    ||| ip >> 24u32 == 0u32 // 0.0.0.0/8, this network
    ||| ip >> 24u32 == 10u32 // 10.0.0.0/8, private
    ||| ip >> 22u32 == 0x191u32 // 100.64.0.0/10, shared (carrier NAT)
    ||| ip >> 24u32 == 127u32 // 127.0.0.0/8, loopback
    ||| ip >> 16u32 == 0xa9feu32 // 169.254.0.0/16, link-local (cloud metadata)
    ||| ip >> 20u32 == 0xac1u32 // 172.16.0.0/12, private
    ||| ip >> 8u32 == 0xc0_0000u32 // 192.0.0.0/24, IETF protocol assignments
    ||| ip >> 8u32 == 0xc0_0002u32 // 192.0.2.0/24, documentation
    ||| ip >> 8u32 == 0xc0_5863u32 // 192.88.99.0/24, 6to4 relay anycast
    ||| ip >> 16u32 == 0xc0a8u32 // 192.168.0.0/16, private
    ||| ip >> 17u32 == 0x6309u32 // 198.18.0.0/15, benchmarking
    ||| ip >> 8u32 == 0xc6_3364u32 // 198.51.100.0/24, documentation
    ||| ip >> 8u32 == 0xcb_0071u32 // 203.0.113.0/24, documentation
    ||| ip >> 28u32 >= 0xeu32 // 224.0.0.0/4 multicast, 240.0.0.0/4 reserved, broadcast
}

/// `ip` is in network `net`/`prefix` (a prefix over 32 counts as 32; 0 is
/// every address).
pub open spec fn in_net(ip: u32, net: u32, prefix: u8) -> bool {
    if prefix == 0 {
        true
    } else {
        let s: u32 = if prefix >= 32 { 0u32 } else { (32 - prefix) as u32 };
        ip >> s == net >> s
    }
}

pub open spec fn denied(ip: u32, deny: Seq<(u32, u8)>) -> bool {
    exists|k: int| #![trigger deny[k]] 0 <= k < deny.len() && in_net(ip, deny[k].0, deny[k].1)
}

pub open spec fn public_spec(ip: u32, port: u16, own: u32, own_prefix: u8, deny: Seq<(u32, u8)>) -> bool {
    &&& port_ok(port)
    &&& !reserved(ip)
    &&& !in_net(ip, own, own_prefix)
    &&& !denied(ip, deny)
}

fn is_reserved(ip: u32) -> (r: bool)
    ensures
        r == reserved(ip),
{
    ip >> 24u32 == 0u32 || ip >> 24u32 == 10u32 || ip >> 22u32 == 0x191u32 || ip >> 24u32 == 127u32
        || ip >> 16u32 == 0xa9feu32 || ip >> 20u32 == 0xac1u32 || ip >> 8u32 == 0xc0_0000u32
        || ip >> 8u32 == 0xc0_0002u32 || ip >> 8u32 == 0xc0_5863u32 || ip >> 16u32 == 0xc0a8u32
        || ip >> 17u32 == 0x6309u32 || ip >> 8u32 == 0xc6_3364u32 || ip >> 8u32 == 0xcb_0071u32
        || ip >> 28u32 >= 0xeu32
}

pub fn is_in_net(ip: u32, net: u32, prefix: u8) -> (r: bool)
    ensures
        r == in_net(ip, net, prefix),
{
    if prefix == 0 {
        true
    } else {
        let s: u32 = if prefix >= 32 { 0u32 } else { (32 - prefix) as u32 };
        ip >> s == net >> s
    }
}

/// May the egress task open a connection to `ip`:`port`? Its own address
/// is `own`/`own_prefix`; `deny` the ranges the operator denies.
pub fn public_dest(ip: u32, port: u16, own: u32, own_prefix: u8, deny: &[(u32, u8)]) -> (r: bool)
    ensures
        r == public_spec(ip, port, own, own_prefix, deny@),
{
    if !(port == 80 || port == 443 || port == 8080 || port == 8443) {
        return false;
    }
    if is_reserved(ip) || is_in_net(ip, own, own_prefix) {
        return false;
    }
    let mut k: usize = 0;
    while k < deny.len()
        invariant
            k <= deny@.len(),
            forall|m: int| #![trigger deny@[m]] 0 <= m < k ==> !in_net(ip, deny@[m].0, deny@[m].1),
        decreases deny@.len() - k,
    {
        let (n, p) = deny[k];
        if is_in_net(ip, n, p) {
            assert(in_net(ip, deny@[k as int].0, deny@[k as int].1));
            return false;
        }
        k += 1;
    }
    true
}

} // verus!
