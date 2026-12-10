//! JavaScript scripting through QuickJS (rquickjs). One QuickJS runtime per
//! worker, one context per VU, so module-level state is per VU as in k6.
//!
//! JavaScript never does HTTP. `http.get()` returns a promise and queues
//! the request on its VU; the VU's driver sends it with the engine, then
//! settles the promise and runs the jobs that follow, until the iteration's
//! promise settles. Nothing in JavaScript waits on anything but the engine.

use crate::engine::{self, Ctx as ECtx, Hook, Scenario, ScenarioRunner, Session, Step, Task, Tpl, VuFuture, VuRunner};
use crate::http::Resp;
use crate::proto::Prepared;
use crate::ws::{Msg, Ws};
use rquickjs::class::Trace;
use rquickjs::promise::PromiseState;
use rquickjs::loader::{Loader, Resolver};
use rquickjs::prelude::Opt;
use rquickjs::{
    ArrayBuffer, CaughtError, CatchResultExt, Class, Context, Ctx, Function, JsLifetime, Module, Object, Persistent, Promise, Runtime,
    TypedArray, Value,
};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

const PRELUDE: &str = include_str!("volley.js");
const MAX_TRACEBACKS: usize = 3;

type Saved = Persistent<Function<'static>>;

// ---------------------------------------------------------------- response

#[derive(Trace, JsLifetime)]
#[rquickjs::class(rename = "Response")]
pub struct JsResponse {
    #[qjs(skip_trace)]
    status: u16,
    #[qjs(skip_trace)]
    headers: Vec<(String, Vec<u8>)>,
    #[qjs(skip_trace)]
    body: Vec<u8>,
    #[qjs(skip_trace)]
    elapsed: f64,
    #[qjs(skip_trace)]
    error: Option<String>,
}

#[rquickjs::methods]
impl JsResponse {
    #[qjs(get)]
    pub fn status(&self) -> u16 {
        self.status
    }
    #[qjs(get)]
    pub fn ok(&self) -> bool {
        self.error.is_none() && self.status < 400
    }
    /// The body as text.
    #[qjs(get)]
    pub fn body(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    #[qjs(get)]
    pub fn elapsed(&self) -> f64 {
        self.elapsed
    }
    #[qjs(get)]
    pub fn error(&self) -> Option<String> {
        self.error.clone()
    }
    #[qjs(get)]
    pub fn headers<'js>(&self, ctx: Ctx<'js>) -> rquickjs::Result<Object<'js>> {
        let o = Object::new(ctx)?;
        for (k, v) in &self.headers {
            o.set(k.to_ascii_lowercase(), String::from_utf8_lossy(v).into_owned())?;
        }
        Ok(o)
    }
    pub fn json<'js>(&self, ctx: Ctx<'js>) -> rquickjs::Result<Value<'js>> {
        ctx.json_parse(self.body.clone())
    }
}

fn response(r: Result<Resp, ()>, elapsed: f64) -> JsResponse {
    match r {
        Ok(r) => JsResponse { status: r.status, headers: r.headers, body: r.body, elapsed, error: None },
        Err(()) => JsResponse { status: 0, headers: vec![], body: vec![], elapsed, error: Some("request failed".into()) },
    }
}

// ---------------------------------------------------------------- queued work

enum Op {
    Request { prepared: Prepared, name: String, expect: Option<Vec<u16>> },
    Sleep(f64),
    WsConnect { path: String, headers: Vec<(String, String)>, name: String },
    WsSend { id: usize, msg: Msg },
    WsRecv { id: usize },
    WsRequest { id: usize, msg: Msg },
    WsClose { id: usize },
}

struct Pending {
    op: Op,
    resolve: Persistent<Function<'static>>,
    reject: Persistent<Function<'static>>,
}

type Queue = Rc<RefCell<VecDeque<Pending>>>;

fn queue_op<'js>(ctx: &Ctx<'js>, q: &Queue, op: Op) -> rquickjs::Result<Promise<'js>> {
    let (p, resolve, reject) = Promise::new(ctx)?;
    q.borrow_mut().push_back(Pending { op, resolve: Persistent::save(ctx, resolve), reject: Persistent::save(ctx, reject) });
    Ok(p)
}

fn msg_from<'js>(v: &Value<'js>) -> rquickjs::Result<Msg> {
    if let Some(s) = v.as_string() {
        return Ok(Msg::Text(s.to_string()?));
    }
    if let Some(b) = ArrayBuffer::from_value(v.clone()) {
        // The bytes are copied before any JavaScript runs again.
        if let Some(bytes) = unsafe { b.as_bytes() } {
            return Ok(Msg::Binary(bytes.to_vec()));
        }
    }
    if let Ok(t) = TypedArray::<u8>::from_value(v.clone()) {
        if let Some(bytes) = unsafe { t.as_bytes() } {
            return Ok(Msg::Binary(bytes.to_vec()));
        }
    }
    Err(rquickjs::Exception::throw_type(v.ctx(), "a WebSocket message is a string, ArrayBuffer or Uint8Array"))
}

/// `[[name, value], ...]` (or undefined) as pairs.
fn pairs(v: Option<Value<'_>>) -> rquickjs::Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    let Some(v) = v else { return Ok(out) };
    if v.is_undefined() || v.is_null() {
        return Ok(out);
    }
    let arr: Vec<Vec<String>> = v.get()?;
    for p in arr {
        if let [k, val] = &p[..] {
            out.push((k.clone(), val.clone()));
        }
    }
    Ok(out)
}

/// A number n as (n, n), or [lo, hi].
fn range(v: Value<'_>) -> Option<(f64, f64)> {
    if let Some(n) = v.as_number() {
        return Some((n, n));
    }
    let a: Vec<f64> = v.get().ok()?;
    match a[..] {
        [lo, hi] => Some((lo, hi)),
        _ => None,
    }
}

/// `[weight, x]`.
fn weighted<'js>(v: Value<'js>) -> Option<(u32, Value<'js>)> {
    let a = v.as_array()?;
    if a.len() != 2 {
        return None;
    }
    Some((a.get::<f64>(0).ok()? as u32, a.get(1).ok()?))
}

/// The engine's functions, as globals of one context. `vu`: the VU's
/// number across all workers.
fn install<'js>(ctx: &Ctx<'js>, q: Queue, authority: Rc<str>, vu: usize, worker: usize) -> rquickjs::Result<()> {
    let g = ctx.globals();
    g.set("__VU", vu)?;
    // console.log and friends, to stderr (stdout carries the worker's results).
    let console = Object::new(ctx.clone())?;
    for level in ["log", "info", "warn", "error", "debug"] {
        console.set(
            level,
            Function::new(ctx.clone(), move |args: rquickjs::prelude::Rest<Value<'js>>| {
                let parts: Vec<String> = args
                    .0
                    .iter()
                    .map(|v| match v.as_string() {
                        Some(s) => s.to_string().unwrap_or_default(),
                        None => v.ctx().json_stringify(v.clone()).ok().flatten().and_then(|s| s.to_string().ok()).unwrap_or_else(|| format!("{v:?}")),
                    })
                    .collect();
                eprintln!("{}", parts.join(" "));
            })?,
        )?;
    }
    g.set("console", console)?;
    g.set("__WORKER", worker)?;
    {
        let q = q.clone();
        g.set(
            "__volley_request",
            Function::new(
                ctx.clone(),
                move |ctx: Ctx<'js>,
                      method: String,
                      path: String,
                      headers: Opt<Value<'js>>,
                      body: Opt<Option<String>>,
                      name: Opt<Option<String>>,
                      expect: Opt<Option<Vec<u16>>>|
                      -> rquickjs::Result<Promise<'js>> {
                    let name = name.0.flatten().unwrap_or_else(|| format!("{method} {path}"));
                    let prepared = Prepared::new(&method, &path, &authority, pairs(headers.0)?, body.0.flatten().map(String::into_bytes))
                        .map_err(|e| rquickjs::Exception::throw_type(&ctx, &e))?;
                    queue_op(&ctx, &q, Op::Request { prepared, name, expect: expect.0.flatten() })
                },
            )?,
        )?;
    }
    {
        let q = q.clone();
        g.set(
            "__volley_sleep",
            Function::new(ctx.clone(), move |ctx: Ctx<'js>, secs: f64| queue_op(&ctx, &q, Op::Sleep(secs)))?,
        )?;
    }
    g.set(
        "__volley_ws",
        Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, op: String, id: usize, a: Opt<Value<'js>>, headers: Opt<Value<'js>>, name: Opt<Option<String>>| -> rquickjs::Result<Promise<'js>> {
                let arg = || a.0.clone().ok_or_else(|| rquickjs::Exception::throw_type(&ctx, "missing argument"));
                let op = match op.as_str() {
                    "connect" => {
                        let path: String = arg()?.get()?;
                        Op::WsConnect { name: name.0.flatten().unwrap_or_else(|| path.clone()), path, headers: pairs(headers.0)? }
                    }
                    "send" => Op::WsSend { id, msg: msg_from(&arg()?)? },
                    "request" => Op::WsRequest { id, msg: msg_from(&arg()?)? },
                    "recv" => Op::WsRecv { id },
                    "close" => Op::WsClose { id },
                    _ => return Err(rquickjs::Exception::throw_type(&ctx, "unknown WebSocket operation")),
                };
                queue_op(&ctx, &q, op)
            },
        )?,
    )?;
    Ok(())
}

fn describe(e: CaughtError<'_>) -> (String, String) {
    match &e {
        CaughtError::Exception(ex) => {
            let name: String = ex.get::<_, String>("name").unwrap_or_else(|_| "Error".into());
            let msg = ex.message().unwrap_or_default();
            let stack = ex.stack().unwrap_or_default();
            (format!("js {name}"), format!("{name}: {msg}\n{stack}"))
        }
        CaughtError::Value(v) => ("js throw".into(), format!("thrown: {v:?}")),
        CaughtError::Error(err) => ("js error".into(), err.to_string()),
    }
}

/// A new context for one VU with the script evaluated in it; returns the
/// module's exports.
fn instantiate(rt: &Runtime, src: &str, file: &str, q: Queue, authority: Rc<str>, vu: usize, worker: usize) -> Result<(Context, Persistent<Object<'static>>), String> {
    let context = Context::full(rt).map_err(|e| e.to_string())?;
    let exports = context.with(|ctx| -> Result<Persistent<Object<'static>>, String> {
        install(&ctx, q, authority, vu, worker).map_err(|e| e.to_string())?;
        let run = || -> rquickjs::Result<Object<'_>> {
            let (m, p) = Module::declare(ctx.clone(), file, src)?.eval()?;
            p.finish::<()>()?;
            m.namespace()
        };
        let ns = run().catch(&ctx).map_err(|e| describe(e).1)?;
        Ok(Persistent::save(&ctx, ns))
    })?;
    Ok((context, exports))
}

/// Resolves `volley` to the prelude and `./x.js` or `../x.js` against the
/// importing file.
struct Resolve;

impl Resolver for Resolve {
    fn resolve<'js>(&mut self, _: &Ctx<'js>, base: &str, name: &str, _: Option<rquickjs::loader::ImportAttributes<'js>>) -> rquickjs::Result<String> {
        if name == "volley" {
            return Ok(name.into());
        }
        if name.starts_with("./") || name.starts_with("../") || name.starts_with('/') {
            let dir = Path::new(base).parent().unwrap_or(Path::new("."));
            let p = dir.join(name);
            if let Ok(c) = p.canonicalize() {
                return Ok(c.display().to_string());
            }
        }
        Err(rquickjs::Error::new_resolving(base, name))
    }
}

/// Loads the prelude in every context that imports it (rquickjs's
/// BuiltinLoader hands a module out only once per runtime), and files.
struct Load;

impl Loader for Load {
    fn load<'js>(&mut self, ctx: &Ctx<'js>, name: &str, _: Option<rquickjs::loader::ImportAttributes<'js>>) -> rquickjs::Result<Module<'js, rquickjs::module::Declared>> {
        if name == "volley" {
            return Module::declare(ctx.clone(), name, PRELUDE);
        }
        match std::fs::read(name) {
            Ok(src) => Module::declare(ctx.clone(), name, src),
            Err(_) => Err(rquickjs::Error::new_loading(name)),
        }
    }
}

fn new_runtime() -> Result<Runtime, String> {
    let rt = Runtime::new().map_err(|e| e.to_string())?;
    rt.set_loader(Resolve, Load);
    Ok(rt)
}

// ---------------------------------------------------------------- loading

pub fn load(path: &Path, ectx: &ECtx, worker: usize) -> Result<Rc<dyn VuRunner>, String> {
    let src = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let file = path.canonicalize().unwrap_or_else(|_| path.to_path_buf()).display().to_string();
    let rt = new_runtime()?;
    let authority: Rc<str> = Rc::from(ectx.dialer.authority.as_str());
    // A first context, to see what the script exports. A declared scenario
    // keeps it for its hooks.
    let probe_q: Queue = Rc::new(RefCell::new(VecDeque::new()));
    let (probe, exports) = instantiate(&rt, &src, &file, probe_q, authority.clone(), usize::MAX, worker)?;
    enum Kind {
        Declared(Scenario),
        Users { tasks: Vec<(u32, String)>, think: Option<(f64, f64)> },
    }
    let kind = probe.with(|ctx| -> Result<Kind, String> {
        let ns = exports.clone().restore(&ctx).map_err(|e| e.to_string())?;
        let sc: Value = ns.get("scenario").map_err(|e| e.to_string())?;
        if let Some(o) = sc.as_object() {
            if o.get::<_, bool>("__volley_scenario").unwrap_or(false) {
                return scenario_from_js(&ctx, o, &probe).map(Kind::Declared).map_err(|e| e.to_string());
            }
        }
        let options: Option<Object> = ns.get("options").ok();
        let think = options.and_then(|o| o.get::<_, Value>("thinkTime").ok()).and_then(range);
        let tasks_v: Value = ns.get("tasks").map_err(|e| e.to_string())?;
        if let Some(arr) = tasks_v.as_array() {
            let mut tasks = Vec::new();
            for (i, t) in arr.iter::<Value>().enumerate() {
                let t = t.map_err(|e| e.to_string())?;
                let (w, f) = weighted(t).ok_or_else(|| format!("tasks[{i}] must be [weight, async function]"))?;
                if !f.is_function() {
                    return Err(format!("tasks[{i}] must be [weight, async function]"));
                }
                tasks.push((w, format!("tasks.{i}")));
            }
            if tasks.is_empty() {
                return Err("`tasks` is empty".into());
            }
            return Ok(Kind::Users { tasks, think });
        }
        let d: Value = ns.get("default").map_err(|e| e.to_string())?;
        if d.is_function() {
            return Ok(Kind::Users { tasks: vec![(1, "default".into())], think });
        }
        Err("the script exports neither `scenario` (from volley's scenario()) nor a default async function or `tasks`".into())
    })?;
    match kind {
        Kind::Declared(sc) => {
            let r = ScenarioRunner::new(sc, ectx)?;
            // The probe context runs the hooks: keep it (and the runtime) alive.
            std::mem::forget(probe);
            std::mem::forget(rt);
            Ok(Rc::new(r))
        }
        Kind::Users { tasks, think } => {
            drop(exports);
            drop(probe);
            let cum = engine::cumulative(tasks.iter().map(|t| t.0));
            Ok(Rc::new(JsRunner {
                rt: Rc::new(rt),
                src: Rc::from(src.as_str()),
                file: Rc::from(file.as_str()),
                authority,
                tasks: Rc::new(tasks.into_iter().map(|t| t.1).collect()),
                cum: Rc::new(cum),
                think,
                worker,
            }))
        }
    }
}

fn scenario_from_js<'js>(ctx: &Ctx<'js>, o: &Object<'js>, probe: &Context) -> rquickjs::Result<Scenario> {
    let steps = |v: Value<'js>| -> rquickjs::Result<Vec<Step>> {
        let mut out = Vec::new();
        let arr = v.as_array().cloned().ok_or_else(|| rquickjs::Exception::throw_type(ctx, "steps must be an array"))?;
        for s in arr.iter::<Object>() {
            let s = s?;
            let extract: Value = s.get("extract")?;
            let hook: Option<Hook> = if extract.is_function() {
                let f = Persistent::save(ctx, extract.as_function().unwrap().clone());
                let c = probe.clone();
                Some(Rc::new(move |r: &Resp| call_hook(&c, &f, r)) as Hook)
            } else {
                None
            };
            let headers = pairs(Some(s.get("headers")?))?;
            let body: Option<String> = s.get("body")?;
            let method: String = s.get("method")?;
            out.push(Step {
                method,
                path: Tpl::parse(&s.get::<_, String>("path")?),
                headers: headers.into_iter().map(|(k, v)| (k, Tpl::parse(&v))).collect(),
                body: body.map(|b| Tpl::parse(&b)),
                name: s.get("name")?,
                expect: s.get("expect")?,
                hook,
                think: s.get("think")?,
            });
        }
        Ok(out)
    };
    let mut tasks = Vec::new();
    let tv: Value = o.get("tasks")?;
    for t in tv.as_array().cloned().unwrap().iter::<Value>() {
        let (w, st) = weighted(t?).ok_or_else(|| rquickjs::Exception::throw_type(ctx, "a task is [weight, steps]"))?;
        tasks.push(Task { weight: w, steps: steps(st)? });
    }
    let think = range(o.get("think")?);
    Ok(Scenario { on_start: steps(o.get("onStart")?)?, tasks, think })
}

fn call_hook(c: &Context, f: &Persistent<Function<'static>>, r: &Resp) -> Result<Vec<(String, String)>, String> {
    c.with(|ctx| {
        let f = f.clone().restore(&ctx).map_err(|e| e.to_string())?;
        let resp = JsResponse { status: r.status, headers: r.headers.clone(), body: r.body.clone(), elapsed: 0.0, error: None };
        let out: Value = f.call((Class::instance(ctx.clone(), resp).map_err(|e| e.to_string())?,)).catch(&ctx).map_err(|e| describe(e).1)?;
        if out.is_undefined() || out.is_null() {
            return Ok(vec![]);
        }
        let o = out.as_object().ok_or("an extract hook must return an object or nothing")?;
        let mut v = Vec::new();
        for kv in o.props::<String, Value>() {
            let (k, val) = kv.map_err(|e| e.to_string())?;
            let s = match val.as_string() {
                Some(s) => s.to_string().map_err(|e| e.to_string())?,
                None => ctx.json_stringify(val).ok().flatten().and_then(|s| s.to_string().ok()).unwrap_or_default(),
            };
            v.push((k, s));
        }
        Ok(v)
    })
}

// ---------------------------------------------------------------- users

struct JsRunner {
    rt: Rc<Runtime>,
    src: Rc<str>,
    file: Rc<str>,
    authority: Rc<str>,
    /// Export paths: "default" or "tasks.<i>".
    tasks: Rc<Vec<String>>,
    cum: Rc<Vec<u32>>,
    think: Option<(f64, f64)>,
    worker: usize,
}

fn export_fn<'js>(ns: &Object<'js>, path: &str) -> rquickjs::Result<Function<'js>> {
    match path.strip_prefix("tasks.") {
        Some(i) => {
            let t: rquickjs::Array = ns.get("tasks")?;
            let pair: rquickjs::Array = t.get(i.parse::<usize>().unwrap())?;
            pair.get(1)
        }
        None => ns.get(path),
    }
}

impl VuRunner for JsRunner {
    fn vu(&self, ectx: Rc<ECtx>, vu: usize) -> VuFuture {
        let rt = self.rt.clone();
        let (src, file, authority) = (self.src.clone(), self.file.clone(), self.authority.clone());
        let tasks = self.tasks.clone();
        let cum = self.cum.clone();
        let think = self.think;
        let worker = self.worker;
        Box::pin(async move {
            let q: Queue = Rc::new(RefCell::new(VecDeque::new()));
            let (context, exports) = match instantiate(&rt, &src, &file, q.clone(), authority, vu, worker) {
                Ok(x) => x,
                Err(e) => {
                    eprintln!("volley: worker {worker}: {e}");
                    ectx.stats.borrow_mut().error(None, "js: script".into());
                    return;
                }
            };
            let fns = context.with(|ctx| -> rquickjs::Result<(Vec<Saved>, Option<Saved>)> {
                let ns = exports.clone().restore(&ctx)?;
                let f = tasks.iter().map(|t| export_fn(&ns, t).map(|f| Persistent::save(&ctx, f))).collect::<rquickjs::Result<Vec<_>>>()?;
                let on_start: Value = ns.get("onStart")?;
                Ok((f, on_start.as_function().map(|f| Persistent::save(&ctx, f.clone()))))
            });
            let Ok((fns, on_start)) = fns else {
                ectx.stats.borrow_mut().error(None, "js: exports".into());
                return;
            };
            let mut rng = fastrand::Rng::with_seed(vu as u64 * 0x9E37_79B9_7F4A_7C15 + 11);
            let mut d = Driver { sess: Session::new(ectx.clone()), q, context, sockets: Vec::new() };
            if let Some(f) = &on_start {
                if !d.run(f).await {
                    return;
                }
            }
            while let Some(due) = ectx.next_iteration().await {
                d.sess.due = due;
                let t = engine::pick(&mut rng, &cum);
                if !d.run(&fns[t]).await {
                    return;
                }
                ectx.stats.borrow_mut().iterations += 1;
                engine::think(think, &mut rng).await;
            }
        })
    }
}

struct Driver {
    sess: Session,
    q: Queue,
    context: Context,
    sockets: Vec<Option<Ws>>,
}

/// How a queued promise is settled.
enum Settle {
    Response(JsResponse),
    Undefined,
    Null,
    Int(i32),
    Text(String),
    Binary(Vec<u8>),
    Reject(String),
}

impl Settle {
    fn apply(self, ctx: &Ctx<'_>, p: Pending) -> rquickjs::Result<()> {
        let v = match self {
            Settle::Reject(e) => {
                let err = rquickjs::Exception::from_message(ctx.clone(), &e)?;
                return p.reject.restore(ctx)?.call::<_, ()>((err,));
            }
            Settle::Response(r) => Class::instance(ctx.clone(), r)?.into_value(),
            Settle::Undefined => Value::new_undefined(ctx.clone()),
            Settle::Null => Value::new_null(ctx.clone()),
            Settle::Int(i) => Value::new_int(ctx.clone(), i),
            Settle::Text(t) => rquickjs::String::from_str(ctx.clone(), &t)?.into_value(),
            Settle::Binary(b) => ArrayBuffer::new(ctx.clone(), b)?.into_value(),
        };
        p.resolve.restore(ctx)?.call::<_, ()>((v,))
    }
}

impl Driver {
    fn fail(&mut self, kind: String, detail: String) {
        let ctx = &self.sess.ctx;
        if ctx.printed.get() < MAX_TRACEBACKS {
            ctx.printed.set(ctx.printed.get() + 1);
            eprintln!("volley: worker {}: {detail}", ctx.worker);
        }
        ctx.stats.borrow_mut().error(None, kind);
    }

    /// Call one exported function and drive it until its promise settles.
    /// false: the VU cannot go on (its promise waits on something volley
    /// does not run).
    async fn run(&mut self, f: &Persistent<Function<'static>>) -> bool {
        let started = self.context.with(|ctx| -> Result<Option<Persistent<Promise<'static>>>, (String, String)> {
            let f = f.clone().restore(&ctx).map_err(|e| ("js error".to_string(), e.to_string()))?;
            let v: Value = f.call(()).catch(&ctx).map_err(describe)?;
            Ok(v.into_promise().map(|p| Persistent::save(&ctx, p)))
        });
        let promise = match started {
            Ok(Some(p)) => p,
            Ok(None) => return true, // not async: it ran already
            Err((k, d)) => {
                self.fail(k, d);
                return true;
            }
        };
        // Each turn: settle what the engine just did, run the jobs that
        // follow, look at the iteration's promise: one entry into QuickJS.
        let mut done: Option<(Settle, Pending)> = None;
        loop {
            let state = self.context.with(|ctx| -> Result<PromiseState, (String, String)> {
                if let Some((s, p)) = done.take() {
                    s.apply(&ctx, p).map_err(|e| ("js error".to_string(), e.to_string()))?;
                }
                ctx.drain_jobs().map_err(|e| ("js error".to_string(), e.to_string()))?;
                let p = promise.clone().restore(&ctx).map_err(|e| ("js error".to_string(), e.to_string()))?;
                match p.state() {
                    PromiseState::Rejected => {
                        let r: rquickjs::Result<Value> = p.result().unwrap();
                        Err(describe(r.catch(&ctx).err().unwrap_or(CaughtError::Error(rquickjs::Error::Unknown))))
                    }
                    s => Ok(s),
                }
            });
            match state {
                Ok(PromiseState::Resolved) => return true,
                Ok(_) => {}
                Err((k, d)) => {
                    self.fail(k, d);
                    return true;
                }
            }
            let next = self.q.borrow_mut().pop_front();
            let Some(mut p) = next else {
                self.fail(
                    "js stalled".into(),
                    "a VU awaited something other than volley's requests, WebSockets or sleep(), and stops".into(),
                );
                return false;
            };
            let op = std::mem::replace(&mut p.op, Op::Sleep(0.0));
            let s = self.perform(op).await;
            done = Some((s, p));
        }
    }

    async fn perform(&mut self, op: Op) -> Settle {
        let ctx = self.sess.ctx.clone();
        match op {
            Op::Request { prepared, name, expect } => {
                let id = ctx.name_id(&name);
                let t0 = std::time::Instant::now();
                let r = self.sess.send(&prepared, true, id, expect.as_deref()).await.map_err(|_| ());
                Settle::Response(response(r, t0.elapsed().as_secs_f64()))
            }
            Op::Sleep(s) => {
                if s > 0.0 {
                    tokio::time::sleep(Duration::from_secs_f64(s)).await;
                }
                Settle::Undefined
            }
            Op::WsConnect { path, headers, name } => match Ws::connect(&ctx, &path, &headers, &name).await {
                Ok(w) => {
                    self.sockets.push(Some(w));
                    let id = self.sockets.len() - 1;
                    Settle::Int(id as i32)
                }
                Err(e) => Settle::Reject(e),
            },
            Op::WsSend { id, msg } => match self.sockets.get_mut(id).and_then(|s| s.as_mut()) {
                None => Settle::Reject("the WebSocket is closed".into()),
                Some(w) => match w.send(&ctx, msg).await {
                    Ok(()) => Settle::Undefined,
                    Err(e) => {
                        self.sockets[id] = None;
                        Settle::Reject(e)
                    }
                },
            },
            Op::WsRecv { id } | Op::WsRequest { id, .. } if self.sockets.get(id).is_none_or(|s| s.is_none()) => {
                let _ = id;
                Settle::Null
            }
            Op::WsRecv { id } => {
                let r = self.sockets[id].as_mut().unwrap().recv(&ctx).await;
                self.ws_reply(id, r)
            }
            Op::WsRequest { id, msg } => {
                let r = self.sockets[id].as_mut().unwrap().request(&ctx, msg).await;
                self.ws_reply(id, r)
            }
            Op::WsClose { id } => {
                if let Some(mut w) = self.sockets.get_mut(id).and_then(|s| s.take()) {
                    w.close().await;
                }
                Settle::Undefined
            }
        }
    }

    fn ws_reply(&mut self, id: usize, r: Result<Option<Msg>, String>) -> Settle {
        match r {
            Ok(Some(Msg::Text(t))) => Settle::Text(t),
            Ok(Some(Msg::Binary(b))) => Settle::Binary(b),
            Ok(None) => {
                self.sockets[id] = None;
                Settle::Null
            }
            Err(e) => {
                self.sockets[id] = None;
                Settle::Reject(e)
            }
        }
    }
}
