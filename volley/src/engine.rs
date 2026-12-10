//! The per-core engine. A worker is one process pinned to one core, running
//! one current-thread tokio loop with every virtual user (VU) of that
//! worker as a local task. Nothing is shared between workers.
//!
//! Two kinds of VU run here: a declared scenario (steps the engine loops
//! through natively, calling a hook only where a step has one), and, from
//! `py.rs`, a Python user class whose coroutines the engine drives.

use crate::http::Resp;
use crate::proto::{Dialer, Link, Prepared};
use crate::stats::Stats;
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::time::Duration;
use tokio::time::Instant;

// ---------------------------------------------------------------- templates

/// A string with `${name}` placeholders, filled from the VU's variables.
#[derive(Clone, Debug)]
pub struct Tpl(Vec<Seg>);

#[derive(Clone, Debug)]
enum Seg {
    Lit(String),
    Var(String),
}

impl Tpl {
    pub fn parse(s: &str) -> Tpl {
        let mut segs = Vec::new();
        let mut rest = s;
        while let Some(i) = rest.find("${") {
            match rest[i + 2..].find('}') {
                Some(j) => {
                    if i > 0 {
                        segs.push(Seg::Lit(rest[..i].to_string()));
                    }
                    segs.push(Seg::Var(rest[i + 2..i + 2 + j].to_string()));
                    rest = &rest[i + 3 + j..];
                }
                None => break,
            }
        }
        if !rest.is_empty() {
            segs.push(Seg::Lit(rest.to_string()));
        }
        Tpl(segs)
    }

    pub fn is_static(&self) -> bool {
        self.0.iter().all(|s| matches!(s, Seg::Lit(_)))
    }

    pub fn render(&self, vars: &Vars) -> String {
        let mut out = String::new();
        for s in &self.0 {
            match s {
                Seg::Lit(l) => out.push_str(l),
                Seg::Var(v) => out.push_str(vars.get(v).unwrap_or("")),
            }
        }
        out
    }
}

/// A VU's variables: few, so a vector beats a map.
#[derive(Default, Clone)]
pub struct Vars(Vec<(String, String)>);

impl Vars {
    pub fn get(&self, k: &str) -> Option<&str> {
        self.0.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
    }
    pub fn set(&mut self, k: &str, v: String) {
        match self.0.iter_mut().find(|(n, _)| n == k) {
            Some(e) => e.1 = v,
            None => self.0.push((k.to_string(), v)),
        }
    }
}

// ---------------------------------------------------------------- scenario

/// Called with a response; returns variables to set. Only steps with a
/// hook keep the response's headers and body.
pub type Hook = Rc<dyn Fn(&Resp) -> Result<Vec<(String, String)>, String>>;

pub struct Step {
    pub method: String,
    pub path: Tpl,
    pub headers: Vec<(String, Tpl)>,
    pub body: Option<Tpl>,
    pub name: String,
    pub expect: Option<Vec<u16>>,
    pub hook: Option<Hook>,
    pub think: f64,
}

pub struct Task {
    pub weight: u32,
    pub steps: Vec<Step>,
}

pub struct Scenario {
    pub on_start: Vec<Step>,
    pub tasks: Vec<Task>,
    /// Think time after each task, uniform in [a, b] seconds.
    pub think: Option<(f64, f64)>,
}

impl Scenario {
    pub fn single(method: &str, path: &str, headers: Vec<(String, String)>, body: Option<String>) -> Scenario {
        Scenario {
            on_start: vec![],
            tasks: vec![Task {
                weight: 1,
                steps: vec![Step {
                    method: method.to_string(),
                    path: Tpl::parse(path),
                    headers: headers.into_iter().map(|(k, v)| (k, Tpl::parse(&v))).collect(),
                    body: body.map(|b| Tpl::parse(&b)),
                    name: format!("{method} {path}"),
                    expect: None,
                    hook: None,
                    think: 0.0,
                }],
            }],
            think: None,
        }
    }
}

/// A step ready to send on one worker: serialized once if it has no
/// placeholders, and its stats slot looked up once.
struct ReadyStep {
    prepared: Option<Prepared>,
    name_id: usize,
}

// ---------------------------------------------------------------- worker context

pub struct Ctx {
    pub dialer: Dialer,
    pub stats: RefCell<Stats>,
    pub worker: usize,
    pub start: Cell<Instant>,
    pub deadline: Cell<Instant>,
    pub timeout: Duration,
    /// Open model: one iteration starts every `interval`, on a fixed
    /// schedule shared by this worker's VUs.
    pub interval: Option<Duration>,
    pub phase: f64,
    next_slot: Cell<u64>,
    /// Script tracebacks printed so far by this worker (a few are enough).
    #[cfg_attr(not(any(feature = "python", feature = "js")), allow(dead_code))]
    pub printed: Cell<usize>,
}

impl Ctx {
    pub fn new(dialer: Dialer, worker: usize, workers: usize, timeout: Duration, rate: Option<f64>) -> Ctx {
        let now = Instant::now();
        Ctx {
            dialer,
            stats: RefCell::new(Stats::new()),
            worker,
            start: Cell::new(now),
            deadline: Cell::new(now),
            timeout,
            interval: rate.filter(|r| *r > 0.0).map(|r| Duration::from_secs_f64(1.0 / r)),
            phase: worker as f64 / workers.max(1) as f64,
            next_slot: Cell::new(0),
            printed: Cell::new(0),
        }
    }

    /// Start the clock: the test runs from now for `d`.
    pub fn begin(&self, d: Duration) {
        let now = Instant::now();
        self.start.set(now);
        self.deadline.set(now + d);
    }

    /// Wait for the next iteration's turn. `None`: the test is over.
    /// `Some(Some(t))`: open model, the iteration was due at `t`, and its
    /// first request's latency counts from `t` (so a slow server cannot
    /// hide its latency by holding back the generator).
    pub async fn next_iteration(&self) -> Option<Option<Instant>> {
        match self.interval {
            None => (Instant::now() < self.deadline.get()).then_some(None),
            Some(iv) => {
                let i = self.next_slot.get();
                self.next_slot.set(i + 1);
                let t = self.start.get() + iv.mul_f64(i as f64 + self.phase);
                if t >= self.deadline.get() {
                    return None;
                }
                // tokio's timer ticks in whole milliseconds: sleep to within
                // one of the slot, then yield until it, so a slot starts on
                // time rather than up to a millisecond late.
                if t > Instant::now() + Duration::from_millis(1) {
                    tokio::time::sleep_until(t - Duration::from_millis(1)).await;
                }
                while Instant::now() < t {
                    tokio::task::yield_now().await;
                }
                let lag = Instant::now().saturating_duration_since(t);
                self.stats.borrow_mut().lag.saturating_record(lag.as_micros() as u64 + 1);
                Some(Some(t))
            }
        }
    }

    pub fn name_id(&self, name: &str) -> usize {
        self.stats.borrow_mut().name_id(name)
    }
}

/// One VU's connection, reopened when the server closes it.
pub struct Session {
    pub ctx: Rc<Ctx>,
    link: Option<Link>,
    /// Set by an open-model iteration; consumed by its first request.
    pub due: Option<Instant>,
    timer: Pin<Box<tokio::time::Sleep>>,
}

pub enum SendError {
    Failed,
}

impl Session {
    pub fn new(ctx: Rc<Ctx>) -> Session {
        Session { ctx, link: None, due: None, timer: Box::pin(tokio::time::sleep_until(Instant::now())) }
    }

    /// Move the connection's timer to at least one timeout from now. One
    /// timer per connection, moved only when it gets within one timeout of
    /// now, rather than a new timer per request: a request times out after
    /// between 1 and 1.5 timeouts.
    fn arm(&mut self) {
        let now = Instant::now();
        if self.timer.deadline() < now + self.ctx.timeout {
            self.timer.as_mut().reset(now + self.ctx.timeout + self.ctx.timeout / 2);
        }
    }

    /// Send one request and record it. `expect`: statuses that count as
    /// success (default: anything below 400).
    pub async fn send(&mut self, p: &Prepared, keep: bool, name_id: usize, expect: Option<&[u16]>) -> Result<Resp, SendError> {
        if self.link.as_ref().is_some_and(|l| !l.usable()) {
            self.link = None;
        }
        if self.link.is_none() {
            self.arm();
            let r = tokio::select! {
                biased;
                r = self.ctx.dialer.link() => r,
                _ = &mut self.timer => Err("timeout".into()),
            };
            match r {
                Ok(l) => self.link = Some(l),
                Err(e) => {
                    self.ctx.stats.borrow_mut().error(Some(name_id), format!("connect: {e}"));
                    // Do not spin on a refused connect.
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    return Err(SendError::Failed);
                }
            }
        }
        let t0 = self.due.take().unwrap_or_else(Instant::now);
        self.arm();
        let link = self.link.as_mut().unwrap();
        let r = tokio::select! {
            biased;
            r = link.send(&self.ctx.dialer, p, keep) => r,
            _ = &mut self.timer => Err("timeout".into()),
        };
        match r {
            Ok(r) => {
                let us = t0.elapsed().as_micros() as u64;
                let failed = match expect {
                    Some(e) => !e.contains(&r.status),
                    None => r.status >= 400,
                };
                self.ctx.stats.borrow_mut().record(name_id, us, r.status, r.wire_bytes, failed);
                if !r.keep_alive {
                    self.link = None;
                }
                Ok(r)
            }
            Err(e) => {
                self.link = None;
                let e = if e == "timeout" { e } else { format!("request: {e}") };
                self.ctx.stats.borrow_mut().error(Some(name_id), e);
                Err(SendError::Failed)
            }
        }
    }
}

/// Pick an index by weight.
pub fn pick(rng: &mut fastrand::Rng, cumulative: &[u32]) -> usize {
    let total = *cumulative.last().unwrap();
    if cumulative.len() == 1 {
        return 0;
    }
    let x = rng.u32(0..total);
    cumulative.partition_point(|&c| c <= x)
}

pub fn cumulative(weights: impl Iterator<Item = u32>) -> Vec<u32> {
    let mut acc = 0;
    weights.map(|w| {
        acc += w.max(1);
        acc
    }).collect()
}

pub async fn think(range: Option<(f64, f64)>, rng: &mut fastrand::Rng) {
    if let Some((a, b)) = range {
        let s = if b > a { a + rng.f64() * (b - a) } else { a };
        if s > 0.0 {
            tokio::time::sleep(Duration::from_secs_f64(s)).await;
        }
    }
}

// ---------------------------------------------------------------- runners

pub type VuFuture = Pin<Box<dyn Future<Output = ()>>>;

/// Makes the VUs of one worker. `vu` is the VU's number across all workers.
pub trait VuRunner {
    fn vu(&self, ctx: Rc<Ctx>, vu: usize) -> VuFuture;
}

/// Runs a declared scenario natively.
pub struct ScenarioRunner {
    sc: Rc<Scenario>,
    on_start: Rc<Vec<ReadyStep>>,
    tasks: Rc<Vec<Vec<ReadyStep>>>,
    cumulative: Rc<Vec<u32>>,
}

impl ScenarioRunner {
    pub fn new(sc: Scenario, ctx: &Ctx) -> Result<ScenarioRunner, String> {
        let ready = |s: &Step| -> Result<ReadyStep, String> {
            let fixed = s.path.is_static() && s.headers.iter().all(|(_, v)| v.is_static()) && s.body.as_ref().is_none_or(|b| b.is_static());
            Ok(ReadyStep {
                prepared: if fixed { Some(prepare(s, &Vars::default(), &ctx.dialer.authority)?) } else { None },
                name_id: ctx.name_id(&s.name),
            })
        };
        let on_start = sc.on_start.iter().map(ready).collect::<Result<_, _>>()?;
        let tasks = sc.tasks.iter().map(|t| t.steps.iter().map(ready).collect::<Result<_, _>>()).collect::<Result<_, _>>()?;
        let cumulative = cumulative(sc.tasks.iter().map(|t| t.weight));
        Ok(ScenarioRunner { sc: Rc::new(sc), on_start: Rc::new(on_start), tasks: Rc::new(tasks), cumulative: Rc::new(cumulative) })
    }
}

fn prepare(s: &Step, vars: &Vars, authority: &str) -> Result<Prepared, String> {
    Prepared::new(
        &s.method,
        &s.path.render(vars),
        authority,
        s.headers.iter().map(|(k, t)| (k.clone(), t.render(vars))).collect(),
        s.body.as_ref().map(|b| b.render(vars).into_bytes()),
    )
}

async fn run_step(sess: &mut Session, s: &Step, r: &ReadyStep, vars: &mut Vars) -> Result<(), SendError> {
    let built;
    let p = match &r.prepared {
        Some(p) => p,
        None => {
            built = match prepare(s, vars, &sess.ctx.dialer.authority) {
                Ok(p) => p,
                Err(e) => {
                    sess.ctx.stats.borrow_mut().error(Some(r.name_id), e);
                    return Err(SendError::Failed);
                }
            };
            &built
        }
    };
    let resp = sess.send(p, s.hook.is_some(), r.name_id, s.expect.as_deref()).await?;
    if let Some(h) = &s.hook {
        match h(&resp) {
            Ok(kv) => {
                for (k, v) in kv {
                    vars.set(&k, v);
                }
            }
            Err(e) => {
                sess.ctx.stats.borrow_mut().error(Some(r.name_id), format!("hook: {e}"));
                return Err(SendError::Failed);
            }
        }
    }
    if s.think > 0.0 {
        tokio::time::sleep(Duration::from_secs_f64(s.think)).await;
    }
    Ok(())
}

impl VuRunner for ScenarioRunner {
    fn vu(&self, ctx: Rc<Ctx>, vu: usize) -> VuFuture {
        let sc = self.sc.clone();
        let on_start = self.on_start.clone();
        let tasks = self.tasks.clone();
        let cum = self.cumulative.clone();
        Box::pin(async move {
            let mut rng = fastrand::Rng::with_seed(vu as u64 * 0x9E37_79B9_7F4A_7C15 + 1);
            let mut vars = Vars::default();
            vars.set("vu", vu.to_string());
            vars.set("worker", ctx.worker.to_string());
            let templated = tasks.iter().flatten().any(|r| r.prepared.is_none());
            let mut sess = Session::new(ctx.clone());
            for (s, r) in sc.on_start.iter().zip(on_start.iter()) {
                if run_step(&mut sess, s, r, &mut vars).await.is_err() {
                    break;
                }
            }
            let mut iter: u64 = 0;
            while let Some(due) = ctx.next_iteration().await {
                sess.due = due;
                if templated {
                    vars.set("iter", iter.to_string());
                }
                let t = pick(&mut rng, &cum);
                for (s, r) in sc.tasks[t].steps.iter().zip(tasks[t].iter()) {
                    if run_step(&mut sess, s, r, &mut vars).await.is_err() {
                        break;
                    }
                }
                ctx.stats.borrow_mut().iterations += 1;
                iter += 1;
                think(sc.think, &mut rng).await;
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates() {
        let t = Tpl::parse("/u/${vu}/x?t=${token}&q={json}");
        let mut v = Vars::default();
        v.set("vu", "7".into());
        v.set("token", "abc".into());
        assert!(!t.is_static());
        assert_eq!(t.render(&v), "/u/7/x?t=abc&q={json}");
        assert!(Tpl::parse(r#"{"a": 1}"#).is_static());
        assert_eq!(Tpl::parse("${open").render(&v), "${open");
    }

    #[test]
    fn weighted_pick() {
        let c = cumulative([8, 2].into_iter());
        let mut rng = fastrand::Rng::with_seed(1);
        let n = (0..10_000).filter(|_| pick(&mut rng, &c) == 0).count();
        assert!((7700..8300).contains(&n), "{n}");
    }
}
