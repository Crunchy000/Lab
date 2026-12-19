//! The lease and the log against a store that keeps S3's rules for
//! conditional puts, first case by case, then in a simulation: several
//! nodes on clocks that run at different rates, their store calls
//! interleaved at random, failing before or after they take effect, nodes
//! cut off from the store and restarted with nothing in memory.

use std::boxed::Box;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::string::{String, ToString};
use std::task::{Context, Poll, Waker};
use std::vec::Vec;
use std::{format, vec};

use crate::lease::{self, Body, Claim, Lease};
use crate::log::{self, Error, Log};
use crate::rec::{key_seq, log_key, snap_key, Kind, Record, Snapshot};
use crate::{Cond, Env, PutErr};

// ---------------------------------------------------------------- the world

struct World {
    /// Name: (bytes, ETag).
    objects: BTreeMap<String, (Vec<u8>, String)>,
    etags: u64,
    /// Real time, ms.
    clock: u64,
    rng: u64,
    /// Chances, in thousandths, that a call fails before it takes effect,
    /// and that it takes effect and then fails.
    fail_before: u64,
    fail_after: u64,
    /// Chance, in thousandths, that an answer comes back late (up to 3 s
    /// after the call took effect): the network, or a long pause.
    slow_answer: u64,
    /// Whether a sleep moves the clock on itself (case by case), or waits
    /// for the simulation to (`false`).
    auto_clock: bool,
    /// Per node: cut off from the store until this real time.
    cut: Vec<u64>,
    /// How many times a call yields before it takes effect, at most.
    yields: u64,
    /// Reads so far.
    gets: u64,
}

impl World {
    fn new(seed: u64) -> World {
        World { objects: BTreeMap::new(), etags: 0, clock: 1_000, rng: seed | 1, fail_before: 0, fail_after: 0, slow_answer: 0, auto_clock: true, cut: vec![0; 16], yields: 0, gets: 0 }
    }
    fn rand(&mut self, n: u64) -> u64 {
        // xorshift64*
        self.rng ^= self.rng >> 12;
        self.rng ^= self.rng << 25;
        self.rng ^= self.rng >> 27;
        self.rng.wrapping_mul(0x2545_f491_4f6c_dd1d) % n.max(1)
    }
    fn put(&mut self, key: &str, body: &[u8], cond: Cond<'_>) -> Result<String, PutErr> {
        let cur = self.objects.get(key).map(|(_, e)| e.clone());
        let ok = match (cond, &cur) {
            (Cond::Absent, None) => true,
            (Cond::Match(e), Some(c)) => e == c,
            _ => false,
        };
        if !ok {
            return Err(PutErr::Conflict);
        }
        self.etags += 1;
        let etag = format!("\"{}\"", self.etags);
        self.objects.insert(key.to_string(), (body.to_vec(), etag.clone()));
        Ok(etag)
    }
    fn list(&self, prefix: &str, after: Option<&str>) -> Vec<String> {
        self.objects.keys().filter(|k| k.starts_with(prefix) && after.map_or(true, |a| k.as_str() > a)).cloned().collect()
    }
    /// The payloads of the log under `prefix`, read straight from the map.
    fn history(&self, prefix: &str) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut seq = 1;
        while let Some((b, _)) = self.objects.get(&log_key(prefix, seq)) {
            let r = Record::decode(b, "").unwrap();
            if r.kind == Kind::Data {
                out.push(r.payload);
            }
            seq += 1;
        }
        out
    }
}

type W = Rc<RefCell<World>>;

/// One node's view: its clock runs at `rate` thousandths of real time,
/// from `base`.
#[derive(Clone)]
struct NodeEnv {
    w: W,
    node: usize,
    base: u64,
    rate: u64,
}

impl NodeEnv {
    fn new(w: &W, node: usize) -> NodeEnv {
        NodeEnv { w: w.clone(), node, base: 0, rate: 1000 }
    }
    /// A time on this node's clock, in real time.
    fn real(&self, t: u64) -> u64 {
        t.saturating_sub(self.base) * 1000 / self.rate
    }
}

/// Pending a few times (another node's calls may go first), then done.
struct Yield(u64);

impl Future for Yield {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 == 0 {
            Poll::Ready(())
        } else {
            self.0 -= 1;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

impl NodeEnv {
    /// Wait a little, then do `f` to the world, unless the call fails first.
    async fn call<T>(&self, f: impl FnOnce(&mut World) -> Result<T, String>) -> Result<T, String> {
        let n = {
            let mut w = self.w.borrow_mut();
            let y = w.yields;
            w.rand(y + 1)
        };
        Yield(n).await;
        let mut w = self.w.borrow_mut();
        if w.cut[self.node] > w.clock {
            return Err("cut off".into());
        }
        let fb = w.fail_before;
        if w.rand(1000) < fb {
            return Err("failed before".into());
        }
        let r = f(&mut w)?;
        let fa = w.fail_after;
        let failed = w.rand(1000) < fa;
        let sa = w.slow_answer;
        let late = if w.rand(1000) < sa { w.clock + w.rand(3_000) } else { 0 };
        drop(w);
        while self.w.borrow().clock < late {
            Yield(1).await;
        }
        if failed {
            return Err("failed after taking effect".into());
        }
        Ok(r)
    }
}

impl Env for NodeEnv {
    fn now_ms(&self) -> u64 {
        self.base + self.w.borrow().clock * self.rate / 1000
    }
    async fn sleep_ms(&self, ms: u64) {
        let until = self.now_ms() + ms;
        if self.w.borrow().auto_clock {
            self.w.borrow_mut().clock += ms;
        }
        while self.now_ms() < until {
            Yield(1).await;
        }
    }
    async fn get(&self, key: &str) -> Result<Option<(Vec<u8>, String)>, String> {
        self.call(|w| {
            w.gets += 1;
            Ok(w.objects.get(key).cloned())
        })
        .await
    }
    async fn put(&self, key: &str, body: &[u8], cond: Cond<'_>) -> Result<String, PutErr> {
        let mut conflict = false;
        let r = self
            .call(|w| match w.put(key, body, cond) {
                Ok(e) => Ok(e),
                Err(PutErr::Conflict) => {
                    conflict = true;
                    Err("conflict".into())
                }
                Err(PutErr::Other(e)) => Err(e),
            })
            .await;
        match r {
            Ok(e) => Ok(e),
            Err(_) if conflict => Err(PutErr::Conflict),
            Err(e) => Err(PutErr::Other(e)),
        }
    }
    async fn list(&self, prefix: &str, after: Option<&str>) -> Result<Vec<String>, String> {
        self.call(|w| Ok(w.list(prefix, after))).await
    }
}

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = Box::pin(f);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..1_000_000 {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
    panic!("never finished");
}

fn cfg() -> lease::Config {
    lease::Config { lease_ms: 9_000 }
}

/// Step `l` at real time `t` (moving the world's clock there), wanting it.
fn step(w: &W, env: &NodeEnv, l: &mut Lease, t: u64, want: bool) {
    w.borrow_mut().clock = t;
    let _ = block_on(l.step(env, want));
}

const DB: &str = "db/app/";

// ------------------------------------------------------------- case by case

#[test]
fn objects_round_trip() {
    let r = Record { kind: Kind::Data, epoch: 7, seq: 3, prev: [9; 32], payload: b"frames".to_vec() };
    assert_eq!(Record::decode(&r.encode(), "x").unwrap(), r);
    let s = Record { kind: Kind::Start, epoch: 8, seq: 4, prev: [1; 32], payload: vec![] };
    assert_eq!(Record::decode(&s.encode(), "x").unwrap(), s);
    let n = Snapshot { epoch: 2, seq: 10, head: [3; 32], image: vec![5; 4096] };
    assert_eq!(Snapshot::decode(&n.encode(), "x").unwrap(), n);
    // One flipped bit anywhere is caught.
    let b = r.encode();
    for i in 0..b.len() {
        let mut c = b.clone();
        c[i] ^= 4;
        assert!(Record::decode(&c, "x").is_err(), "bit at {i}");
    }
    assert!(Record::decode(&n.encode(), "x").is_err());
    assert!(Snapshot::decode(&r.encode(), "x").is_err());
    // Names sort as their numbers do.
    assert!(log_key(DB, 9) < log_key(DB, 10));
    assert_eq!(key_seq(&log_key(DB, 12345)), Some(12345));
    assert_eq!(key_seq("db/app/log/12"), None);
    let body = Body { owner: "n1-ab".into(), epoch: 4, renewal: 99, lease_ms: 9000, addr: None, zone: None };
    assert_eq!(Body::parse(&body.encode()), Some(body.clone()));
    assert_eq!(Body::parse(b"owner=x epoch=1"), None);
    // The owner's address for other nodes' batches: kept, and only an
    // address and a port.
    let with = Body { addr: Some("10.0.3.7:8091".into()), ..body };
    assert_eq!(with.encode(), b"owner=n1-ab epoch=4 renewal=99 lease_ms=9000 addr=10.0.3.7:8091\n");
    assert_eq!(Body::parse(&with.encode()), Some(with));
    for bad in ["10.0.3.7", "10.0.3:8091", "10.0.3.7.1:8091", "10.0.3.256:8091", "10.0.3.7:0", "10.0.3.7:65536", "10.0.3.7:+1", "10.0.3.07a:1", "host:8091", "10.0.3.7:8091 "] {
        assert_eq!(Body::parse(format!("owner=x epoch=1 renewal=0 lease_ms=9 addr={bad}").as_bytes()), None, "{bad}");
    }
    assert_eq!(Body::parse(b"owner=x epoch=1 renewal=0 lease_ms=9 addr=1.2.3.4:5 addr=1.2.3.4:5"), None, "addr twice");
    // The owner's zone: kept, and only a zone's name.
    let z = Body { zone: Some("use1-az4".into()), ..Body::parse(b"owner=x epoch=1 renewal=0 lease_ms=9 addr=1.2.3.4:5").unwrap() };
    assert_eq!(z.encode(), b"owner=x epoch=1 renewal=0 lease_ms=9 addr=1.2.3.4:5 zone=use1-az4\n");
    assert_eq!(Body::parse(&z.encode()), Some(z));
    for bad in ["", "a b", "a_b", "use1-az4.x", &"z".repeat(33)] {
        assert_eq!(Body::parse(format!("owner=x epoch=1 renewal=0 lease_ms=9 zone={bad}").as_bytes()), None, "{bad}");
    }
    assert_eq!(lease::parse_addr("192.168.0.1:443"), Some(([192, 168, 0, 1], 443)));
}

#[test]
fn a_lease_is_taken_renewed_and_taken_over_only_once_it_runs_out() {
    let w: W = Rc::new(RefCell::new(World::new(1)));
    let (ea, eb) = (NodeEnv::new(&w, 0), NodeEnv::new(&w, 1));
    let mut a = Lease::new("app3", "a", cfg()).with_addr(Some("10.0.0.1:8091".into()));
    let mut b = Lease::new("app3", "b", cfg()).with_addr(Some("10.0.0.2:8091".into()));
    // No one wants it: no one takes it.
    step(&w, &ea, &mut a, 1_000, false);
    assert_eq!(a.serving(1_000), None);
    assert_eq!(a.elsewhere(), None, "no lease: no one holds it");
    assert!(w.borrow().objects.is_empty());
    // A wants it: epoch 1.
    a.wake();
    step(&w, &ea, &mut a, 1_000, true);
    assert_eq!(a.serving(1_000), Some(1));
    assert_eq!(a.elsewhere(), None, "its own lease is not elsewhere");
    assert_eq!(Body::parse(&w.borrow().objects["db/app3/lease"].0).unwrap().owner, "a");
    // B wants it too, and watches it renewed: never takes it, and sees A
    // there, at A's address, the whole time.
    for t in (1_000..40_000).step_by(1_000) {
        step(&w, &ea, &mut a, t, true);
        step(&w, &eb, &mut b, t, true);
        assert_eq!(a.serving(t), Some(1), "{}", a.status(t));
        assert_eq!(b.serving(t), None);
        assert_eq!(b.elsewhere(), Some(lease::Owner { node: "a".into(), epoch: 1, addr: Some("10.0.0.1:8091".into()), zone: None }), "{}", b.status(t));
    }
    // A stops (dead). A counts itself the owner until 7/8 of a lease after
    // it sent its last renewal; B takes over only a whole lease after it
    // first saw that renewal.
    let last = 39_000;
    let a_until = a.valid_until().unwrap();
    assert!(a_until <= last + 9_000 - 1_125);
    let mut took = None;
    // The last time B saw A there, before it took the shard.
    let mut seen_a = 0;
    for t in (last..last + 20_000).step_by(100) {
        step(&w, &eb, &mut b, t, true);
        if b.elsewhere().is_some_and(|o| o.node == "a") {
            seen_a = t;
        }
        if b.serving(t).is_some() {
            took = Some(t);
            break;
        }
    }
    let took = took.unwrap();
    // B saw A there for most of a lease after A stopped, and no longer
    // once A's lease ran out by B's clock (a lease that ran out is no
    // one's), which is before B took it.
    assert!(seen_a >= last + 5_000 && seen_a < took && seen_a < last + 9_000 + 3_000, "B saw A until {seen_a}, took it at {took}");
    assert!(took >= a_until, "B at {took}, A until {a_until}");
    assert!(took <= last + 9_000 + 3_000 + 100, "B took {took}");
    assert_eq!(b.serving(took), Some(2));
    // A comes back: its renewal finds B's lease, and it stops.
    step(&w, &ea, &mut a, took + 1, true);
    assert_eq!(a.serving(took + 1), None);
    assert!(a.status(took + 1).contains("owner b epoch 2"), "{}", a.status(took + 1));
    assert_eq!(a.elsewhere(), Some(lease::Owner { node: "b".into(), epoch: 2, addr: Some("10.0.0.2:8091".into()), zone: None }));
}

/// A node that reads a lease only when asked (the db task, for a shard it
/// does not hold): its last read names the owner for as long as it does
/// not read again, and a takeover still waits for a whole lease of the
/// same version by its own clock, counted from when it first read it.
#[test]
fn a_lease_read_only_when_asked_names_its_owner_and_is_taken_only_after_a_lease() {
    let w: W = Rc::new(RefCell::new(World::new(4)));
    let (ea, eb) = (NodeEnv::new(&w, 0), NodeEnv::new(&w, 1));
    let mut a = Lease::new("app", "a", cfg()).with_addr(Some("10.0.0.1:8091".into()));
    let mut b = Lease::new("app", "b", cfg());
    assert!(!b.busy(), "nothing to do for a lease it does not hold");
    step(&w, &ea, &mut a, 1_000, true);
    assert!(a.busy(), "the owner renews");
    // B reads once, at 2 000, and not again for a minute while A renews.
    b.wake();
    step(&w, &eb, &mut b, 2_000, false);
    let reads = w.borrow().gets;
    for t in (2_000..60_000).step_by(1_000) {
        step(&w, &ea, &mut a, t, true);
        assert_eq!(b.elsewhere().map(|o| o.node), Some("a".into()), "B's view at {t}: its last read");
    }
    assert_eq!(w.borrow().gets, reads, "B read nothing meanwhile");
    // A stops at 59 000. C, which wants nothing, reads it at 60 000 and
    // again at 70 000: the same version for a whole lease, so no one's.
    let ec = NodeEnv::new(&w, 2);
    let mut c = Lease::new("app", "c", cfg());
    for t in [60_000, 70_000] {
        c.wake();
        step(&w, &ec, &mut c, t, false);
    }
    assert_eq!(c.elsewhere(), None, "a lease seen unchanged for a whole lease is no one's");
    assert_eq!(c.serving(70_000), None, "and C, wanting nothing, took nothing");
    // B is asked at 71 000: the version it reads now is new to it, so it
    // waits a whole lease from now, then takes it.
    let mut took = None;
    for t in (71_000..100_000).step_by(100) {
        step(&w, &eb, &mut b, t, true);
        if b.serving(t).is_some() {
            took = Some(t);
            break;
        }
    }
    let took = took.unwrap();
    assert!(took >= 71_000 + 9_000 && took <= 71_000 + 9_000 + 3_100, "B took it at {took}");
    assert!(took >= a.valid_until().unwrap(), "after A stopped counting itself the owner");
    assert_eq!(b.serving(took), Some(2));
}

#[test]
fn a_released_lease_is_taken_at_once() {
    let w: W = Rc::new(RefCell::new(World::new(2)));
    let (ea, eb) = (NodeEnv::new(&w, 0), NodeEnv::new(&w, 1));
    let mut a = Lease::new("app", "a", cfg());
    let mut b = Lease::new("app", "b", cfg());
    step(&w, &ea, &mut a, 1_000, true);
    step(&w, &eb, &mut b, 1_000, true);
    block_on(a.release(&ea)).unwrap();
    assert_eq!(a.serving(1_001), None);
    step(&w, &eb, &mut b, 4_000, true);
    assert_eq!(b.serving(4_000), Some(2));
}

/// The owner's run is gone, and this node knows it: another db task
/// answered at its address (`owner_gone`), or the lease names this node's
/// own address but an earlier run. The lease is taken at once, not a lease
/// later; told about another node than the lease's, or with no proof, the
/// whole lease is waited out.
#[test]
fn a_lease_whose_owner_is_provably_gone_is_taken_at_once() {
    let w: W = Rc::new(RefCell::new(World::new(5)));
    let (ea, eb) = (NodeEnv::new(&w, 0), NodeEnv::new(&w, 1));
    let mut a = Lease::new("app", "a-1", cfg()).with_addr(Some("10.0.0.1:8091".into()));
    let mut b = Lease::new("app", "b-1", cfg()).with_addr(Some("10.0.0.2:8091".into()));
    step(&w, &ea, &mut a, 1_000, true);
    // B reads it at 2 000: A's.
    b.wake();
    step(&w, &eb, &mut b, 2_000, true);
    assert_eq!(b.elsewhere().map(|o| o.node), Some("a-1".into()));
    // Told that another run than the lease's is gone: nothing changes.
    b.owner_gone("a-0");
    b.owner_gone("b-1");
    step(&w, &eb, &mut b, 2_100, true);
    assert_eq!(b.serving(2_100), None, "{}", b.status(2_100));
    assert_eq!(b.elsewhere().map(|o| o.node), Some("a-1".into()));
    // A stops at 2 000; a new run of it answers at its address at 2 500.
    b.owner_gone("a-1");
    assert_eq!(b.elsewhere(), None, "a gone owner is no one to send batches to");
    step(&w, &eb, &mut b, 2_500, true);
    assert_eq!(b.serving(2_500), Some(2), "taken at once: {}", b.status(2_500));

    // B stops; its machine's next run, at the same address, takes the
    // lease at once: the lease names its address and not it.
    let mut b2 = Lease::new("app", "b-2", cfg()).with_addr(Some("10.0.0.2:8091".into()));
    b2.wake();
    step(&w, &eb, &mut b2, 3_000, true);
    assert_eq!(b2.serving(3_000), Some(3), "{}", b2.status(3_000));
    // C, elsewhere, with no proof: it waits the lease out.
    let ec = NodeEnv::new(&w, 2);
    let mut c = Lease::new("app", "c-1", cfg()).with_addr(Some("10.0.0.3:8091".into()));
    let mut took = None;
    for t in (3_100..30_000).step_by(100) {
        step(&w, &ec, &mut c, t, true);
        if c.serving(t).is_some() {
            took = Some(t);
            break;
        }
    }
    let took = took.unwrap();
    assert!(took >= 3_100 + 9_000 && took >= b2.valid_until().unwrap(), "C took it at {took}");
}

/// One node warms up: of the nodes waiting for a lease to run out, the one
/// whose claim stored (`db/NAME/next`) warms, and takes it when it runs out;
/// the others give it one more lease. At the next takeover the claim, for an
/// older epoch, is replaced.
#[test]
fn one_waiting_node_warms_up_and_goes_first() {
    let w: W = Rc::new(RefCell::new(World::new(6)));
    let (ea, eb, ec) = (NodeEnv::new(&w, 0), NodeEnv::new(&w, 1), NodeEnv::new(&w, 2));
    let mut a = Lease::new("app", "a", cfg());
    let mut b = Lease::new("app", "b", cfg());
    let mut c = Lease::new("app", "c", cfg());
    step(&w, &ea, &mut a, 1_000, true);
    // A stops. B, then C, want it from 2 000.
    let (mut tb, mut tc) = (None, None);
    for t in (2_000..40_000).step_by(100) {
        step(&w, &eb, &mut b, t, tb.is_none());
        step(&w, &ec, &mut c, t, tc.is_none());
        if t == 5_000 {
            assert!(!b.warming() && !w.borrow().objects.contains_key("db/app/next"), "no claim before A has missed a renewal");
        }
        if t == 6_200 {
            assert!(b.warming() && !c.warming(), "B's claim stored first: {} / {}", b.status(t), c.status(t));
            assert_eq!(Claim::parse(&w.borrow().objects["db/app/next"].0), Some(Claim { node: "b".into(), epoch: 1 }));
        }
        tb = tb.or(b.serving(t).map(|_| t));
        tc = tc.or(c.serving(t).map(|_| t));
        if tb.is_some() {
            break;
        }
    }
    let tb = tb.unwrap();
    assert!(tc.is_none() && tb >= 2_000 + 9_000 && tb <= 2_000 + 9_000 + 3_100, "B took it at {tb}, C {tc:?}");
    assert!(!b.warming(), "it serves now");
    // B stops in turn. C, alone, claims for epoch 2 over B's stale claim,
    // warms, and takes it a lease after it first read B's last renewal.
    let (mut took, mut warm) = (None, None);
    for t in (tb + 100..tb + 30_000).step_by(100) {
        step(&w, &ec, &mut c, t, true);
        warm = warm.or(c.warming().then_some(t));
        if c.serving(t).is_some() {
            took = Some(t);
            break;
        }
    }
    let took = took.unwrap();
    assert!(warm.is_some_and(|t| t + 4_000 < took), "C warmed from {warm:?}, took it at {took}");
    assert!(took <= tb + 100 + 9_000 + 3_100, "C took it at {took}");
    assert_eq!(Claim::parse(&w.borrow().objects["db/app/next"].0), Some(Claim { node: "c".into(), epoch: 2 }));

    // With B's claim for epoch 3 there and B gone, C waits a lease more.
    let mut d = Lease::new("app", "d", cfg());
    let ed = NodeEnv::new(&w, 3);
    let t0 = took + 100;
    w.borrow_mut().objects.get_mut("db/app/next").unwrap().0 = Claim { node: "b".into(), epoch: 3 }.encode();
    let mut td = None;
    for t in (t0..t0 + 40_000).step_by(100) {
        step(&w, &ed, &mut d, t, true);
        if d.serving(t).is_some() {
            td = Some(t);
            break;
        }
    }
    let td = td.unwrap();
    assert!(td >= t0 + 2 * 9_000 && td <= t0 + 2 * 9_000 + 3_100, "D took it at {td}");
}

/// A standby: its own lease beside the database's, one holder at a time,
/// no warm-up claims of its own; holding the database's warm-up claim for
/// the owner's epoch, it takes the database first when the owner stops,
/// and a node that wants it meanwhile waits a lease more.
#[test]
fn a_standby_holds_its_own_lease_and_goes_first() {
    let w: W = Rc::new(RefCell::new(World::new(9)));
    let (ea, es, et, ec) = (NodeEnv::new(&w, 0), NodeEnv::new(&w, 1), NodeEnv::new(&w, 2), NodeEnv::new(&w, 3));
    let mut a = Lease::new("app", "a", cfg()).with_zone(Some("z1".into()));
    step(&w, &ea, &mut a, 1_000, true);
    let mut sl = Lease::standby("app", "s", cfg()).with_zone(Some("z2".into()));
    let mut tl = Lease::standby("app", "t", cfg()).with_zone(Some("z3".into()));
    step(&w, &es, &mut sl, 1_000, true);
    step(&w, &et, &mut tl, 1_000, true);
    assert_eq!(sl.serving(1_000), Some(1), "S stands by");
    assert_eq!(tl.serving(1_000), None);
    assert_eq!(tl.elsewhere().map(|o| (o.node, o.zone)), Some(("s".into(), Some("z2".into()))));
    assert!(!w.borrow().objects.contains_key("db/app/next"), "a standby's lease makes no claim");
    assert_eq!(Body::parse(&w.borrow().objects["db/app/lease"].0).unwrap().zone.as_deref(), Some("z1"));
    // S watches the database's lease and claims its warm-up for A's epoch.
    let mut s = Lease::new("app", "s", cfg()).with_zone(Some("z2".into()));
    step(&w, &es, &mut s, 1_000, true);
    assert_eq!(s.seen().map(|b| b.zone.clone()), Some(Some("z1".into())));
    block_on(s.claim_now(&es));
    assert!(s.warming());
    // A stops after 1 000. S and C want it: S takes it a lease after it
    // first read A's last renewal; C would have waited a lease more.
    let mut c = Lease::new("app", "c", cfg());
    let (mut ts, mut tc) = (None, None);
    for t in (1_100..40_000).step_by(100) {
        step(&w, &es, &mut sl, t, true);
        step(&w, &es, &mut s, t, true);
        step(&w, &ec, &mut c, t, true);
        ts = ts.or(s.serving(t).map(|_| t));
        tc = tc.or(c.serving(t).map(|_| t));
        if ts.is_some() {
            break;
        }
    }
    let ts = ts.unwrap();
    assert!(tc.is_none() && ts <= 1_000 + 9_000 + 3_100, "S took it at {ts}, C {tc:?}");
    assert_eq!(s.serving(ts), Some(2));
    // S gives it up idle. T, standing by and wanting it only as a standby
    // (live_only), never takes a database given up: the next request does.
    block_on(s.release(&es)).unwrap();
    let mut t = Lease::new("app", "t", cfg());
    t.live_only(true);
    for x in (ts + 100..ts + 30_000).step_by(1_000) {
        step(&w, &et, &mut t, x, true);
        assert_eq!(t.serving(x), None, "{}", t.status(x));
    }
    t.live_only(false);
    step(&w, &et, &mut t, ts + 31_000, true);
    assert_eq!(t.serving(ts + 31_000), Some(3), "wanted by a request: taken at once");
}

#[test]
fn a_renewal_that_stored_but_was_not_answered_is_recognised() {
    let w: W = Rc::new(RefCell::new(World::new(3)));
    let ea = NodeEnv::new(&w, 0);
    let mut a = Lease::new("app", "a", cfg());
    step(&w, &ea, &mut a, 1_000, true);
    // Every call now takes effect and then fails.
    w.borrow_mut().fail_after = 1000;
    step(&w, &ea, &mut a, 4_000, true);
    w.borrow_mut().fail_after = 0;
    // Still the owner on the strength of the renewal at 1 000 ...
    assert_eq!(a.serving(4_100), Some(1));
    // ... and the retry finds its own renewal there, and counts from 4 000.
    step(&w, &ea, &mut a, 4_800, true);
    assert_eq!(a.serving(4_800), Some(1));
    assert_eq!(a.valid_until(), Some(4_000 + 9_000 - 1_125));
}

fn open(env: &NodeEnv, epoch: u64) -> Result<(Log, log::Restored), Error> {
    block_on(Log::open(env, DB, epoch, log::Config::default()))
}

#[test]
fn a_new_owner_seals_the_log_and_the_old_one_is_refused() {
    let w: W = Rc::new(RefCell::new(World::new(4)));
    let (ea, eb) = (NodeEnv::new(&w, 0), NodeEnv::new(&w, 1));
    let (mut la, r) = open(&ea, 1).unwrap();
    assert!(r.image.is_none() && r.payloads.is_empty());
    for i in 0..5u8 {
        block_on(la.append(&ea, vec![i])).unwrap();
    }
    // B takes over: it holds A's five, and seals.
    let (mut lb, r) = open(&eb, 2).unwrap();
    assert_eq!(r.payloads, (0..5u8).map(|i| vec![i]).collect::<Vec<_>>());
    assert_eq!(lb.last(), 7); // A's start, five, B's start
    // A, not knowing, commits: refused.
    assert_eq!(block_on(la.append(&ea, vec![99])), Err(Error::Deposed));
    block_on(lb.append(&eb, vec![5])).unwrap();
    assert_eq!(w.borrow().history(DB), (0..6u8).map(|i| vec![i]).collect::<Vec<_>>());
    // A's reseal under a later epoch finds the log moved on.
    assert_eq!(block_on(la.reseal(&ea, 3)), Ok(false));
    // B's reseal, with no one else writing, keeps what it holds.
    assert_eq!(block_on(lb.reseal(&eb, 4)), Ok(true));
    block_on(lb.append(&eb, vec![6])).unwrap();
    assert_eq!(Record::decode(&w.borrow().objects[&log_key(DB, lb.last())].0, "").unwrap().epoch, 4);
}

#[test]
fn an_old_owners_commit_that_stored_late_is_kept_and_the_seal_goes_after_it() {
    let w: W = Rc::new(RefCell::new(World::new(5)));
    let (ea, eb) = (NodeEnv::new(&w, 0), NodeEnv::new(&w, 1));
    let quick = log::Config { put_deadline_ms: 0, seal_tries: 16 };
    let (mut la, _) = block_on(Log::open(&ea, DB, 1, quick)).unwrap();
    block_on(la.append(&ea, b"one".to_vec())).unwrap();
    // A's next commit stores, but A never hears (and gives up on it).
    w.borrow_mut().fail_after = 1000;
    let mut la2 = la.clone();
    assert!(matches!(block_on(la2.append(&ea, b"two".to_vec())), Err(Error::Unknown(_))));
    w.borrow_mut().fail_after = 0;
    // B sees it: a stored record is history, answered or not.
    let (_, r) = open(&eb, 2).unwrap();
    assert_eq!(r.payloads, vec![b"one".to_vec(), b"two".to_vec()]);
    // A retrying the same commit finds its own bytes and is answered ...
    let mut la3 = la.clone();
    block_on(la3.append(&ea, b"two".to_vec())).unwrap();
    // ... but its next is refused.
    assert_eq!(block_on(la3.append(&ea, b"three".to_vec())), Err(Error::Deposed));
}

/// A node warming up restores while the owner still writes; before it
/// serves it reads what came since, then seals: it holds every record, and
/// the old owner's next commit is refused.
#[test]
fn a_database_restored_while_its_owner_writes_catches_up_before_its_seal() {
    let w: W = Rc::new(RefCell::new(World::new(7)));
    let (ea, eb) = (NodeEnv::new(&w, 0), NodeEnv::new(&w, 1));
    let (mut la, _) = open(&ea, 1).unwrap();
    for i in 0..3u8 {
        block_on(la.append(&ea, vec![i])).unwrap();
    }
    let (mut lb, mut r) = block_on(Log::restore(&eb, DB, log::Config::default())).unwrap();
    assert_eq!(r.payloads.len(), 3);
    assert_eq!(w.borrow().history(DB).len(), 3, "a restore writes nothing");
    // A commits 3 to 24 meanwhile: more than a window of reads.
    for i in 3..25u8 {
        block_on(la.append(&ea, vec![i])).unwrap();
    }
    r.payloads.clear();
    block_on(lb.catch_up(&eb, &mut r)).unwrap();
    assert_eq!(r.payloads, (3..25u8).map(|i| vec![i]).collect::<Vec<_>>());
    // Nothing new: nothing more.
    block_on(lb.catch_up(&eb, &mut r)).unwrap();
    assert_eq!(r.payloads.len(), 22);
    // One more slips in before the seal: the seal steps past it.
    block_on(la.append(&ea, vec![25])).unwrap();
    block_on(lb.seal(&eb, 2, &mut r)).unwrap();
    assert_eq!(r.payloads.last(), Some(&vec![25]));
    assert_eq!(block_on(la.append(&ea, vec![99])), Err(Error::Deposed));
    block_on(lb.append(&eb, vec![26])).unwrap();
    assert_eq!(w.borrow().history(DB), (0..27u8).map(|i| vec![i]).collect::<Vec<_>>());
}

/// A standby follows the owner's log by number: nothing new costs one
/// read; a burst is read in growing windows; a damaged record is refused.
#[test]
fn a_standby_follows_the_log_by_number() {
    let w: W = Rc::new(RefCell::new(World::new(8)));
    let (ea, eb) = (NodeEnv::new(&w, 0), NodeEnv::new(&w, 1));
    let (mut la, _) = open(&ea, 1).unwrap();
    block_on(la.append(&ea, vec![0])).unwrap();
    let (mut lb, mut r) = block_on(Log::restore(&eb, DB, log::Config::default())).unwrap();
    r.payloads.clear();
    let gets = w.borrow().gets;
    assert_eq!(block_on(lb.follow(&eb, &mut r)), Ok(0));
    assert_eq!(w.borrow().gets, gets + 1, "nothing new: one read");
    for i in 1..40u8 {
        block_on(la.append(&ea, vec![i])).unwrap();
    }
    assert_eq!(block_on(lb.follow(&eb, &mut r)), Ok(39));
    assert_eq!(r.payloads, (1..40u8).map(|i| vec![i]).collect::<Vec<_>>());
    block_on(la.append(&ea, vec![40])).unwrap();
    assert_eq!(block_on(lb.follow(&eb, &mut r)), Ok(1));
    // Then it takes over: nothing more to read, and its seal stores.
    block_on(lb.seal(&eb, 2, &mut r)).unwrap();
    assert_eq!(block_on(la.append(&ea, vec![99])), Err(Error::Deposed));
    // One swapped for another history's: refused.
    let k = log_key(DB, lb.last() + 1);
    let other = Record { kind: Kind::Data, epoch: 9, seq: lb.last() + 1, prev: [0; 32], payload: vec![] };
    w.borrow_mut().objects.insert(k, (other.encode(), "\"x\"".into()));
    assert!(matches!(block_on(lb.follow(&eb, &mut r)), Err(Error::Broken(_))));
}

#[test]
fn the_seal_steps_past_records_an_old_owner_adds_meanwhile() {
    let w: W = Rc::new(RefCell::new(World::new(6)));
    let (ea, eb) = (NodeEnv::new(&w, 0), NodeEnv::new(&w, 1));
    let (mut la, _) = open(&ea, 1).unwrap();
    block_on(la.append(&ea, b"a1".to_vec())).unwrap();
    // B lists, then A writes two more before B's seal lands: B's put at
    // each number finds A's record, takes it, and goes on.
    let a = Rc::new(RefCell::new((la, 0)));
    struct Race {
        inner: NodeEnv,
        a: Rc<RefCell<(Log, u32)>>,
        ea: NodeEnv,
    }
    impl Env for Race {
        fn now_ms(&self) -> u64 {
            self.inner.now_ms()
        }
        async fn sleep_ms(&self, ms: u64) {
            self.inner.sleep_ms(ms).await
        }
        async fn get(&self, k: &str) -> Result<Option<(Vec<u8>, String)>, String> {
            self.inner.get(k).await
        }
        async fn list(&self, p: &str, a: Option<&str>) -> Result<Vec<String>, String> {
            self.inner.list(p, a).await
        }
        async fn put(&self, k: &str, b: &[u8], c: Cond<'_>) -> Result<String, PutErr> {
            let n = {
                let mut a = self.a.borrow_mut();
                a.1 += 1;
                a.1
            };
            if n <= 2 {
                let mut log = self.a.borrow().0.clone();
                block_on(log.append(&self.ea, format!("a{}", n + 1).into_bytes())).unwrap();
                self.a.borrow_mut().0 = log;
            }
            self.inner.put(k, b, c).await
        }
    }
    let race = Race { inner: eb.clone(), a: a.clone(), ea: ea.clone() };
    let (mut lb, r) = block_on(Log::open(&race, DB, 2, log::Config::default())).unwrap();
    assert_eq!(r.payloads, vec![b"a1".to_vec(), b"a2".to_vec(), b"a3".to_vec()]);
    let mut la = a.borrow().0.clone();
    assert_eq!(block_on(la.append(&ea, b"a4".to_vec())), Err(Error::Deposed));
    block_on(lb.append(&eb, b"b1".to_vec())).unwrap();
    assert_eq!(w.borrow().history(DB).len(), 4);
}

#[test]
fn restore_uses_the_newest_good_snapshot_and_names_what_is_broken() {
    let w: W = Rc::new(RefCell::new(World::new(7)));
    let e = NodeEnv::new(&w, 0);
    let (mut l, _) = open(&e, 1).unwrap();
    for i in 0..4u8 {
        block_on(l.append(&e, vec![i])).unwrap();
    }
    block_on(l.snapshot(&e, b"after 0..4".to_vec())).unwrap();
    let first = l.last();
    for i in 4..6u8 {
        block_on(l.append(&e, vec![i])).unwrap();
    }
    block_on(l.snapshot(&e, b"after 0..6".to_vec())).unwrap();
    let second = l.last();
    block_on(l.append(&e, vec![6])).unwrap();

    let (_, r) = open(&e, 2).unwrap();
    assert_eq!((r.image.as_deref(), r.base, r.payloads.clone()), (Some(&b"after 0..6"[..]), second, vec![vec![6]]));
    // The newest snapshot damaged: the one before, and more of the log.
    w.borrow_mut().objects.get_mut(&snap_key(DB, second)).unwrap().0[60] ^= 1;
    let (_, r) = open(&e, 3).unwrap();
    assert_eq!((r.image.as_deref(), r.base), (Some(&b"after 0..4"[..]), first));
    assert_eq!(r.payloads, vec![vec![4], vec![5], vec![6]]);
    // A damaged record past the snapshot: named.
    let k = log_key(DB, first + 2);
    w.borrow_mut().objects.get_mut(&k).unwrap().0[70] ^= 1;
    assert_eq!(open(&e, 4).err(), Some(Error::Broken(format!("{k}: damaged (its SHA-256 does not match)"))));
    // A missing one: named.
    w.borrow_mut().objects.remove(&k);
    assert_eq!(open(&e, 4).err(), Some(Error::Broken(format!("{k}: missing (the next is {})", log_key(DB, first + 3)))));
    // A record swapped for one of another history: does not follow.
    let other = Record { kind: Kind::Data, epoch: 9, seq: first + 2, prev: [0; 32], payload: vec![] };
    w.borrow_mut().objects.insert(k.clone(), (other.encode(), "\"x\"".into()));
    assert_eq!(open(&e, 4).err(), Some(Error::Broken(format!("{k}: does not follow the record before it"))));
}

// --------------------------------------------------------------- simulation

/// What the nodes did, for the checks.
#[derive(Default)]
struct Shared {
    /// Each node's run: until when (real time) it counts itself the owner.
    owner_until: Vec<Option<u64>>,
    /// Commits answered, in the order they were answered.
    acked: Vec<Vec<u8>>,
    /// Reads answered: (real time, what the node held), checked against
    /// the store's history at that moment.
    reads: u64,
    /// Each node's run now (its name), as the db task at its address would
    /// answer another node's batch.
    runs: Vec<String>,
    /// Takeovers without waiting out the lease (a gone run).
    early: u64,
}

async fn node(env: NodeEnv, run: u64, sh: Rc<RefCell<Shared>>, lease_ms: u64) {
    let me = format!("n{}-{run}", env.node);
    let addr = |n: usize| format!("10.0.0.{n}:8091");
    let mut lease = Lease::new("app", &me, lease::Config { lease_ms }).with_addr(Some(addr(env.node)));
    sh.borrow_mut().runs[env.node] = me.clone();
    let mut db: Option<(Log, Vec<Vec<u8>>)> = None;
    let mut n = 0u64;
    let lcfg = log::Config { put_deadline_ms: 2_000, seal_tries: 16 };
    loop {
        // The owner the lease names, asked: if another run answers at its
        // address, that one is gone.
        if let Some(o) = lease.elsewhere() {
            let n = (0..sh.borrow().runs.len()).find(|&n| o.addr.as_deref() == Some(addr(n).as_str()));
            if n.is_some_and(|n| sh.borrow().runs[n] != o.node) {
                lease.owner_gone(&o.node);
                sh.borrow_mut().early += 1;
            }
        }
        let _ = lease.step(&env, true).await;
        sh.borrow_mut().owner_until[env.node] = lease.valid_until().map(|t| env.real(t));
        if let Some(epoch) = lease.serving(env.now_ms()) {
            // The database, under this epoch.
            if let Some((log, _)) = &mut db {
                if log.epoch() != epoch {
                    match log.reseal(&env, epoch).await {
                        Ok(true) => {}
                        _ => db = None,
                    }
                }
            }
            if db.is_none() {
                if let Ok((log, r)) = Log::open(&env, DB, epoch, lcfg).await {
                    assert!(r.image.is_none());
                    db = Some((log, r.payloads));
                }
            }
            // A read, answered at once if still the owner: it must show
            // the store's whole history (nothing newer is anywhere).
            if let Some((_, held)) = &db {
                if lease.serving(env.now_ms()) == Some(epoch) {
                    let w = env.w.borrow();
                    assert_eq!(held, &w.history(DB), "{me} read at {} under epoch {epoch}", w.clock);
                    sh.borrow_mut().reads += 1;
                }
            }
            // A commit.
            if let Some((log, held)) = &mut db {
                if lease.serving(env.now_ms()) == Some(epoch) {
                    let p = format!("{me}/{n}").into_bytes();
                    n += 1;
                    match log.append(&env, p.clone()).await {
                        Ok(()) => {
                            held.push(p.clone());
                            assert_eq!(held, &env.w.borrow().history(DB), "{me} answered a commit");
                            sh.borrow_mut().acked.push(p);
                        }
                        Err(_) => db = None,
                    }
                }
            }
        }
        let t = env.w.borrow_mut().rand(400);
        env.sleep_ms(t).await;
    }
}

fn simulate(seed: u64, nodes: usize, steps: u64) -> (u64, u64, usize, u64) {
    let w: W = Rc::new(RefCell::new(World::new(seed)));
    {
        let mut w = w.borrow_mut();
        w.fail_before = 30;
        w.fail_after = 30;
        w.auto_clock = false;
        w.slow_answer = 20;
        w.yields = 3;
    }
    let lease_ms = 3_000;
    let sh = Rc::new(RefCell::new(Shared { owner_until: vec![None; nodes], runs: vec![String::new(); nodes], ..Default::default() }));
    let mut envs = Vec::new();
    let mut runs: Vec<Pin<Box<dyn Future<Output = ()>>>> = Vec::new();
    let mut run = 0;
    for i in 0..nodes {
        let mut e = NodeEnv::new(&w, i);
        // Rates within 6% of real time, either way: under an eighth apart.
        e.rate = 940 + w.borrow_mut().rand(121);
        e.base = w.borrow_mut().rand(1_000_000);
        runs.push(Box::pin(node(e.clone(), run, sh.clone(), lease_ms)));
        envs.push(e);
        run += 1;
    }
    let mut cx = Context::from_waker(Waker::noop());
    let mut takeovers = 0;
    let mut last_owner = None;
    for _ in 0..steps {
        let (i, dt, ev) = {
            let mut w = w.borrow_mut();
            (w.rand(nodes as u64) as usize, w.rand(20), w.rand(10_000))
        };
        w.borrow_mut().clock += dt;
        let now = w.borrow().clock;
        match ev {
            // A node restarts with nothing in memory.
            0..=2 => {
                sh.borrow_mut().owner_until[i] = None;
                runs[i] = Box::pin(node(envs[i].clone(), run, sh.clone(), lease_ms));
                run += 1;
            }
            // A node is cut off from the store for a while (alive, its
            // clock running, thinking it may still own the shard).
            3..=5 => {
                let mut w = w.borrow_mut();
                let d = w.rand(4 * lease_ms);
                w.cut[i] = now + d;
            }
            _ => {}
        }
        let _ = runs[i].as_mut().poll(&mut cx);
        // At most one node counts itself the owner at any real moment.
        let sh = sh.borrow();
        let owners: Vec<usize> = (0..nodes).filter(|&n| sh.owner_until[n].is_some_and(|t| t > now)).collect();
        assert!(owners.len() <= 1, "seed {seed}: nodes {owners:?} both own the shard at {now}");
        if let Some(&o) = owners.first() {
            if last_owner.is_some_and(|l| l != o) {
                takeovers += 1;
            }
            last_owner = Some(o);
        }
    }
    // Every answered commit is in the history, in the order answered.
    let e = NodeEnv::new(&w, 15);
    {
        let mut w = w.borrow_mut();
        w.fail_before = 0;
        w.fail_after = 0;
        w.slow_answer = 0;
        w.yields = 0;
    }
    let (_, r) = open(&e, u64::MAX).unwrap();
    let acked = sh.borrow().acked.clone();
    let mut at = 0;
    for p in &acked {
        let i = r.payloads[at..].iter().position(|x| x == p).unwrap_or_else(|| panic!("seed {seed}: an answered commit is lost"));
        at += i + 1;
    }
    let (reads, early) = (sh.borrow().reads, sh.borrow().early);
    (acked.len() as u64, reads, takeovers, early)
}

#[test]
fn simulation_one_owner_at_a_time_and_no_answered_commit_lost() {
    let mut totals = (0, 0, 0, 0);
    for seed in 1..=40 {
        let (a, r, t, e) = simulate(seed * 7919, 3, 60_000);
        totals = (totals.0 + a, totals.1 + r, totals.2 + t, totals.3 + e);
    }
    std::println!("40 runs: {} commits answered, {} reads, {} takeovers, {} owners found gone", totals.0, totals.1, totals.2, totals.3);
    // The runs did something: commits, reads, takeovers, and owners found
    // gone by their addresses.
    assert!(totals.0 > 1_000 && totals.1 > 1_000 && totals.2 > 40 && totals.3 > 10, "{totals:?}");
}
