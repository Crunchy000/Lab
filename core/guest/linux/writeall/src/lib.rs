//! Write-all, read-one, for any set of nodes that each hold everything:
//! replicated SQLite (`../sqlrep`, one primary) and the object store
//! (`../objstore`, no leader) both use it. No I/O here: the programs
//! carry the messages, this decides.
//!
//! * **A write** is acknowledged only once every node of the set holds it
//!   durably. A node that is down stops writes until it comes back or a
//!   person removes it (`Set::remove`); nothing removes a node on its own.
//! * **A read** is answered by any one node, from its own disk, but only
//!   while it holds a **lease**: a recent word from another node that it is
//!   still in the set, so that no write can have been acknowledged without
//!   it. A node cut off from the others stops answering reads once its
//!   lease runs out (`lease`, 1 s by default), and a node being removed is
//!   only left out of writes after every lease it was granted has run out.
//! * **A removed node rejoins by itself**: once it is back and has caught up
//!   (`Set::join`, then `Set::joined`), writes wait for it again and it is
//!   granted leases again.
//!
//! A lease is timed from when its holder *sent* the request the grant
//! answers (`Holder`), and the granter counts it as lasting from when it
//! sent the grant, which is later: so the granter's view always outlasts
//! the holder's, whatever the network's delays. Clocks are only compared
//! with themselves (`Instant`); their rates may differ by up to an eighth
//! (`margin`).

pub mod nodes;

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Where one other node stands, as this node sees it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    /// In the set: every write waits for it, and it may be granted a lease.
    In,
    /// Coming back: every write waits for it from now on, but it is
    /// granted no lease until it has everything this node had when it
    /// started joining (`gen`, the caller's measure: a log position, or a
    /// count of catch-ups).
    Joining(u64),
    /// Being removed by hand: writes still wait for it until every lease
    /// this node granted it has run out (`until`).
    Removing(Instant),
    /// This node's leases to it have run out. Writes still wait for it
    /// until every other node of the set agrees (`Set::tick`), so a lease
    /// it holds from one of them can never outlive its place in the set.
    Expired,
    /// Out of the set: writes do not wait for it, and it is granted nothing.
    Out,
}

impl State {
    pub fn name(&self) -> &'static str {
        match self {
            State::In => "in",
            State::Joining(_) => "joining",
            State::Removing(_) => "removing",
            State::Expired => "expired",
            State::Out => "out",
        }
    }

    /// The node may be counted as having left (`Set::tick`'s `agree`).
    pub fn leaving(&self) -> bool {
        matches!(self, State::Expired | State::Out)
    }
}

/// The other nodes, by index (the caller's order), as this node sees them.
pub struct Set {
    pub lease: Duration,
    pub state: Vec<State>,
    /// When this node last sent each one a lease.
    last_grant: Vec<Option<Instant>>,
}

impl Set {
    /// `n` other nodes, every one in the set: a node starts by waiting for
    /// all of them, so that a restart can never drop one.
    pub fn new(n: usize, lease: Duration) -> Set {
        Set { lease, state: vec![State::In; n], last_grant: vec![None; n] }
    }

    /// Allowance for clocks that run at different rates.
    pub fn margin(&self) -> Duration {
        self.lease / 8
    }

    /// After a change of leader (a new term), how long a node must stop
    /// counting towards new writes: the old leader's lease, and any lease
    /// it granted on the strength of its own, both run out by then.
    pub fn settle(&self) -> Duration {
        2 * (self.lease + self.margin())
    }

    /// Writes wait for node `i`.
    pub fn required(&self, i: usize) -> bool {
        self.state[i] != State::Out
    }

    /// Node `i` may be granted a lease.
    pub fn grantable(&self, i: usize) -> bool {
        self.state[i] == State::In
    }

    /// A lease was just sent to node `i`.
    pub fn granted(&mut self, i: usize, now: Instant) {
        self.last_grant[i] = Some(now);
    }

    /// A person removes node `i`: no lease is granted from now on, and once
    /// the last one has run out (and every other node agrees), writes stop
    /// waiting for it. False if it is already out or leaving.
    pub fn remove(&mut self, i: usize, now: Instant) -> bool {
        match self.state[i] {
            State::In | State::Joining(_) => {
                let until = self.last_grant[i].map_or(now, |g| g + self.lease + self.margin());
                self.state[i] = State::Removing(until.max(now));
                true
            }
            _ => false,
        }
    }

    /// Move removals on: `Removing` past its time becomes `Expired`, and
    /// `Expired` becomes `Out` once `agree(i)` (every other node still in
    /// the set has `i` expired or out too; always true where one node
    /// decides alone). Returns the nodes that just left the set.
    pub fn tick(&mut self, now: Instant, agree: impl Fn(usize) -> bool) -> Vec<usize> {
        let mut out = Vec::new();
        for i in 0..self.state.len() {
            if let State::Removing(until) = self.state[i] {
                if now >= until {
                    self.state[i] = State::Expired;
                }
            }
            if self.state[i] == State::Expired && agree(i) {
                self.state[i] = State::Out;
                out.push(i);
            }
        }
        out
    }

    /// Node `i` is back and nearly level: writes wait for it from now on.
    /// `gen`: what it must reach before it is granted a lease. False if it
    /// was not out or expired. From `Expired` too: back before every other
    /// node let it go, it may be joining or in on another already, and
    /// would then never be `Out` here; writes here never left it out, so
    /// joining from there is as safe.
    pub fn join(&mut self, i: usize, gen: u64) -> bool {
        if matches!(self.state[i], State::Out | State::Expired) {
            self.state[i] = State::Joining(gen);
            return true;
        }
        false
    }

    /// Node `i` has reached `gen`: if it was joining at or below that, it
    /// is in the set again. True if it just came in.
    pub fn joined(&mut self, i: usize, gen: u64) -> bool {
        if let State::Joining(g) = self.state[i] {
            if gen >= g {
                self.state[i] = State::In;
                return true;
            }
        }
        false
    }

    /// The set as JSON: `[{"i":0,"state":"in"},...]`, with `name(i)` for
    /// each node's name.
    pub fn json(&self, name: impl Fn(usize) -> String) -> String {
        let v: Vec<String> = (0..self.state.len()).map(|i| format!("{{\"node\":{},\"state\":\"{}\"}}", name(i), self.state[i].name())).collect();
        format!("[{}]", v.join(","))
    }
}

/// The side that holds a lease from one other node: when it sent each
/// request (a sequence number of the caller's) that a grant may answer.
#[derive(Default)]
pub struct Holder {
    sent: VecDeque<(u64, Instant)>,
    until: Option<Instant>,
}

impl Holder {
    /// Request `seq` is being sent now. Older requests than a lease are
    /// dropped (a grant answering them would be over already).
    pub fn sent(&mut self, seq: u64, now: Instant, lease: Duration) {
        while self.sent.front().is_some_and(|&(_, t)| now.duration_since(t) > lease) {
            self.sent.pop_front();
        }
        self.sent.push_back((seq, now));
    }

    /// A grant answering request `seq` (sequence numbers only grow): the
    /// lease lasts until `lease` after that request was sent.
    pub fn granted(&mut self, seq: u64, lease: Duration) {
        while let Some(&(s, t)) = self.sent.front() {
            if s > seq {
                break;
            }
            self.sent.pop_front();
            if s == seq {
                let u = t + lease;
                self.until = Some(self.until.map_or(u, |x| x.max(u)));
                break;
            }
        }
    }

    pub fn valid(&self, now: Instant) -> bool {
        self.until.is_some_and(|u| now < u)
    }

    pub fn until(&self) -> Option<Instant> {
        self.until
    }

    /// Forget every lease and request (the granter changed).
    pub fn clear(&mut self) {
        self.sent.clear();
        self.until = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const L: Duration = Duration::from_millis(1000);

    #[test]
    fn everyone_starts_in() {
        let s = Set::new(2, L);
        assert!(s.required(0) && s.required(1) && s.grantable(0));
    }

    #[test]
    fn removal_waits_for_the_last_lease_and_for_agreement() {
        let t = Instant::now();
        let mut s = Set::new(2, L);
        s.granted(0, t);
        assert!(s.remove(0, t + Duration::from_millis(10)));
        assert!(!s.grantable(0), "no lease once removal starts");
        assert!(s.required(0), "writes still wait while a lease may be held");
        assert!(s.tick(t + L, |_| true).is_empty());
        assert!(s.required(0));
        // Past the lease and its margin: expired, out only once others agree.
        let later = t + L + s.margin() + Duration::from_millis(1);
        assert!(s.tick(later, |_| false).is_empty());
        assert_eq!(s.state[0], State::Expired);
        assert!(s.required(0));
        assert_eq!(s.tick(later, |_| true), vec![0]);
        assert!(!s.required(0));
    }

    #[test]
    fn never_granted_leaves_at_once() {
        let t = Instant::now();
        let mut s = Set::new(1, L);
        s.remove(0, t);
        assert_eq!(s.tick(t, |_| true), vec![0]);
    }

    #[test]
    fn rejoin_waits_for_the_generation() {
        let t = Instant::now();
        let mut s = Set::new(1, L);
        s.remove(0, t);
        s.tick(t, |_| true);
        assert!(!s.joined(0, 100), "an out node does not come in without joining");
        assert!(s.join(0, 50));
        assert!(s.required(0) && !s.grantable(0));
        assert!(!s.joined(0, 49));
        assert!(s.joined(0, 50));
        assert!(s.grantable(0));
        assert!(!s.join(0, 60), "only an out or expired node joins");
    }

    /// Back before the others let it go: expired here, never out here
    /// (another node already took it back), it still joins.
    #[test]
    fn an_expired_node_that_is_back_joins() {
        let t = Instant::now();
        let mut s = Set::new(1, L);
        s.granted(0, t);
        s.remove(0, t);
        assert!(!s.join(0, 5), "not while a lease it was granted may run");
        let later = t + L + s.margin() + Duration::from_millis(1);
        assert!(s.tick(later, |_| false).is_empty());
        assert_eq!(s.state[0], State::Expired);
        assert!(s.join(0, 5));
        assert!(s.required(0) && !s.grantable(0));
        assert!(s.joined(0, 5) && s.grantable(0));
        assert!(s.tick(later, |_| true).is_empty(), "in again: not taken out");
    }

    #[test]
    fn a_lease_runs_from_the_request() {
        let t = Instant::now();
        let mut h = Holder::default();
        h.sent(1, t, L);
        h.sent(2, t + Duration::from_millis(300), L);
        assert!(!h.valid(t));
        h.granted(1, L);
        assert!(h.valid(t + Duration::from_millis(999)));
        assert!(!h.valid(t + L));
        // A grant for a later request extends it; an older one is ignored.
        h.granted(2, L);
        assert!(h.valid(t + Duration::from_millis(1299)));
        h.granted(1, L);
        assert!(!h.valid(t + Duration::from_millis(1300)));
        h.clear();
        assert!(!h.valid(t));
    }

    #[test]
    fn old_requests_are_dropped() {
        let t = Instant::now();
        let mut h = Holder::default();
        for k in 0..100u64 {
            h.sent(k, t + Duration::from_millis(k * 100), L);
        }
        assert!(h.sent.len() <= 12);
    }
}
