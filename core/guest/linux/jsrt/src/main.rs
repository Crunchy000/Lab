//! jsrt (Cargo.toml): quickjs-ng without std, one thread, one poll loop.
//!
//! Two modes, by what the task was granted:
//!
//! * **Serve** (fd 3 is a listener, `listen=NAME`): the module's default
//!   export is a Workers-style handler, `{ fetch(request, env, ctx) }`.
//!   Each connection the gateway opens carries one HTTP/1.1 request; it
//!   becomes a `Request`, the handler's `Response` (or a promise of one) is
//!   written back with its own framing, and the connection is closed.
//!   Requests run concurrently: while one awaits a timer, others are
//!   answered.
//! * **Script** (no listener): the module runs, then its timers and
//!   promises, and the task exits when nothing is left (1 if the module
//!   threw).
//!
//! The Web APIs (console, timers, Headers, Request, Response,
//! TextEncoder, ...) are in prelude.js, over the
//! few natives below. Limits: 120 connections at once, a request head of
//! 16 KiB and a body of 1 MiB (http.rs), 10 s of running JavaScript for
//! any one entry into it (the interrupt handler), and 30 s for a handler's
//! response (504 after).
#![no_std]
#![no_main]

extern crate alloc;

mod http;
mod node;
mod libc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::cell::RefCell;
use core::ffi::{c_char, c_int, c_void};
use core::sync::atomic::{AtomicU64, Ordering};
use rquickjs::function::Opt;
use rquickjs::{qjs, Array, Context, Ctx, Exception, Function, Module, Object, Runtime, TypedArray, Value};

/// The heap: wasi-libc's malloc (dlmalloc over the core's mem_map).
struct Malloc;

unsafe impl GlobalAlloc for Malloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if l.align() <= 16 {
            libc::malloc(l.size()) as *mut u8
        } else {
            libc::aligned_alloc(l.align(), l.size().next_multiple_of(l.align())) as *mut u8
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, _: Layout) {
        libc::free(p as *mut c_void)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        if l.align() <= 16 {
            return libc::realloc(p as *mut c_void, n) as *mut u8;
        }
        let q = self.alloc(Layout::from_size_align_unchecked(n, l.align()));
        if !q.is_null() {
            core::ptr::copy_nonoverlapping(p, q, l.size().min(n));
            self.dealloc(p, l);
        }
        q
    }
}

#[global_allocator]
static HEAP: Malloc = Malloc;

/// A panic is a crash: say why, then trap (the core restarts the task if
/// its `restarts=` allows).
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    libc::write_all(2, alloc::format!("jsrt: panic: {}\n", info.message()).as_bytes());
    unsafe { libc::abort() }
}

const PRELUDE: &str = include_str!("prelude.js");
const APP: &str = include_str!(concat!(env!("OUT_DIR"), "/app.js"));

const LISTENER: c_int = 3;
const MAX_CONNS: usize = 120;
/// A clone with no connections ends after this long without one (as
/// linux/dispatch does), so a run the core keeps for more (`reuse=N`)
/// still gives its slot back.
const CLONE_IDLE_MS: u64 = 1_000;
/// Running JavaScript, per entry (a request, a timer, the module), in ms
/// (JSRT_RUN_MS in the environment).
static RUN_MS: AtomicU64 = AtomicU64::new(10_000);
/// A request from its first byte to its response, in ms (JSRT_REQUEST_MS).
static REQUEST_MS: AtomicU64 = AtomicU64::new(30_000);
/// The JavaScript heap, in MiB (JSRT_HEAP_MB).
const HEAP_MB: u64 = 24;
const STACK: usize = 512 * 1024;

/// One thread: these are only touched from it.
struct Global<T>(T);
unsafe impl<T> Sync for Global<T> {}

/// While JavaScript runs, the time it must stop by (0: no limit); the
/// interrupt handler reads it.
static RUN_UNTIL: AtomicU64 = AtomicU64::new(0);
/// Responses the handler gave (`respond`), for the loop to send; true for
/// a 101 that makes its connection a WebSocket (`upgrade`).
static RESPONSES: Global<RefCell<Vec<(u32, Vec<u8>, bool)>>> = Global(RefCell::new(Vec::new()));
/// What WebSockets send (`wsSend`: records), and those that end
/// (`wsEnd`), for the loop to write.
static WS_OUT: Global<RefCell<Vec<(u32, Vec<u8>, bool)>>> = Global(RefCell::new(Vec::new()));
/// A record from the gateway is at most this (src/ws.rs: a message of
/// 1 MiB and its 5-byte header).
const WS_MAX: usize = (1 << 20) + 5;
/// Outgoing requests the handler started (`fetchStart`): (id, the
/// descriptor, the request's bytes), for the loop to take.
static FETCH_NEW: Global<RefCell<Vec<(u32, c_int, Vec<u8>)>>> = Global(RefCell::new(Vec::new()));
static FETCH_ID: AtomicU64 = AtomicU64::new(1);
/// The most of an answer a fetch() holds (JSRT_FETCH_MB).
static FETCH_MAX: AtomicU64 = AtomicU64::new(32 << 20);

/// An outgoing request under way: its request written, then the egress
/// task's answer read to its end.
struct Out {
    id: u32,
    fd: c_int,
    out: Vec<u8>,
    sent: usize,
    inb: Vec<u8>,
}

/// Promises rejected with no handler yet (by address), and why. A handler
/// attached in the same turn takes one off; what is left once the
/// microtasks have run is reported.
static REJECTED: Global<RefCell<Vec<(usize, String)>>> = Global(RefCell::new(Vec::new()));

#[derive(PartialEq)]
enum St {
    /// Reading the request.
    Reading,
    /// The handler has it.
    Waiting,
    /// Sending the response, then closing.
    Writing,
    /// A WebSocket (the handler's 101 sent first): records both ways, no
    /// deadline, until either side ends it.
    Socket,
}

struct Conn {
    id: u32,
    fd: c_int,
    st: St,
    inb: Vec<u8>,
    out: Vec<u8>,
    sent: usize,
    deadline: u64,
    /// A WebSocket that is done: its last records, then the close.
    ending: bool,
}

fn log(s: &str) {
    libc::write_all(2, s.as_bytes());
}

/// An exception's message and stack, for the console.
fn describe(v: &Value) -> String {
    if let Some(e) = v.as_object().and_then(|o| Exception::from_object(o.clone())) {
        let msg = e.message().unwrap_or_default();
        let stack = e.stack().unwrap_or_default();
        let name: String = e.get("name").unwrap_or_else(|_| String::from("Error"));
        return alloc::format!("{name}: {msg}\n{stack}");
    }
    if let Some(o) = v.as_object() {
        // An error-like object, such as a DOMException.
        if let Ok(msg) = o.get::<_, String>("message") {
            let name: String = o.get("name").unwrap_or_else(|_| String::from("Error"));
            return alloc::format!("{name}: {msg}");
        }
    }
    match v.as_string() {
        Some(s) => s.to_string().unwrap_or_default(),
        None => alloc::format!("{v:?}"),
    }
}

/// Run `f` under the time limit, reporting what it throws.
fn enter<'js, R>(ctx: &Ctx<'js>, what: &str, f: impl FnOnce() -> rquickjs::Result<R>) -> Option<R> {
    RUN_UNTIL.store(libc::now_ms() + RUN_MS.load(Ordering::Relaxed), Ordering::Relaxed);
    let r = f();
    RUN_UNTIL.store(0, Ordering::Relaxed);
    match r {
        Ok(v) => Some(v),
        Err(rquickjs::Error::Exception) => {
            log(&alloc::format!("jsrt: {what}: {}\n", describe(&ctx.catch())));
            None
        }
        Err(e) => {
            log(&alloc::format!("jsrt: {what}: {e}\n"));
            None
        }
    }
}

/// Run the microtasks (promise reactions) until there are none.
fn drain(ctx: &Ctx) {
    let rt = unsafe { qjs::JS_GetRuntime(ctx.as_raw().as_ptr()) };
    loop {
        RUN_UNTIL.store(libc::now_ms() + RUN_MS.load(Ordering::Relaxed), Ordering::Relaxed);
        let mut c = core::ptr::null_mut();
        let r = unsafe { qjs::JS_ExecutePendingJob(rt, &mut c) };
        RUN_UNTIL.store(0, Ordering::Relaxed);
        if r == 0 {
            break;
        }
        if r < 0 {
            log(&alloc::format!("jsrt: a promise job threw: {}\n", describe(&ctx.catch())));
        }
    }
    for (_, why) in core::mem::take(&mut *REJECTED.0.borrow_mut()) {
        log(&alloc::format!("jsrt: unhandled rejection: {}\n", why));
    }
}

/// The natives prelude.js builds on.
fn natives<'js>(ctx: &Ctx<'js>) -> rquickjs::Result<Object<'js>> {
    let n = Object::new(ctx.clone())?;
    n.set(
        "print",
        Function::new(ctx.clone(), |fd: i32, s: rquickjs::Coerced<String>| {
            libc::write_all(if fd == 2 { 2 } else { 1 }, s.0.as_bytes());
        })?,
    )?;
    n.set("now", Function::new(ctx.clone(), || libc::now_ns() as f64 / 1e6)?)?;
    n.set(
        "utf8Encode",
        Function::new(ctx.clone(), |ctx: Ctx<'js>, s: String| TypedArray::<u8>::new(ctx, s.into_bytes()))?,
    )?;
    n.set(
        "utf8Decode",
        Function::new(
            ctx.clone(),
            |ctx: Ctx<'js>, a: TypedArray<'js, u8>, fatal: Opt<bool>, keep_bom: Opt<bool>| -> rquickjs::Result<String> {
                let Some(b) = (unsafe { a.as_bytes() }) else { return Err(Exception::throw_type(&ctx, "detached buffer")) };
                let b = if !keep_bom.0.unwrap_or(false) && b.starts_with(b"\xef\xbb\xbf") { &b[3..] } else { b };
                if fatal.0.unwrap_or(false) {
                    match core::str::from_utf8(b) {
                        Ok(s) => Ok(String::from(s)),
                        Err(_) => Err(Exception::throw_type(&ctx, "The encoded data was not valid UTF-8")),
                    }
                } else {
                    Ok(String::from_utf8_lossy(b).into_owned())
                }
            },
        )?,
    )?;
    n.set(
        "respond",
        Function::new(
            ctx.clone(),
            |id: u32, status: u16, text: String, hs: Array<'js>, body: Option<TypedArray<'js, u8>>| -> rquickjs::Result<()> {
                let mut headers = Vec::new();
                for p in hs.iter::<Array>() {
                    let p = p?;
                    headers.push((p.get::<String>(0)?, p.get::<String>(1)?));
                }
                let b = body.as_ref().and_then(|b| unsafe { b.as_bytes() }).unwrap_or(&[]);
                RESPONSES.0.borrow_mut().push((id, http::response(status, &text, &headers, b), false));
                Ok(())
            },
        )?,
    )?;
    n.set(
        "upgrade",
        Function::new(ctx.clone(), |id: u32, hs: Array<'js>| -> rquickjs::Result<()> {
            let mut headers = Vec::new();
            for p in hs.iter::<Array>() {
                let p = p?;
                headers.push((p.get::<String>(0)?, p.get::<String>(1)?));
            }
            RESPONSES.0.borrow_mut().push((id, http::switching(&headers), true));
            Ok(())
        })?,
    )?;
    n.set(
        "wsSend",
        Function::new(ctx.clone(), |id: u32, rec: TypedArray<'js, u8>| {
            let b = unsafe { rec.as_bytes() }.unwrap_or(&[]).to_vec();
            WS_OUT.0.borrow_mut().push((id, b, false));
        })?,
    )?;
    n.set(
        "wsEnd",
        Function::new(ctx.clone(), |id: u32| {
            WS_OUT.0.borrow_mut().push((id, Vec::new(), true));
        })?,
    )?;
    n.set(
        "fetchStart",
        Function::new(ctx.clone(), |wire: TypedArray<'js, u8>, service: Opt<i32>| -> f64 {
            let b = unsafe { wire.as_bytes() }.unwrap_or(&[]).to_vec();
            // An outgoing request (to the egress task), an object call (1,
            // to the objects task) or a database call (2, to the db task):
            // the same link, and the same answer.
            let open = match service.0 {
                Some(1) => libc::obj_open(),
                Some(2) => libc::db_open(),
                _ => libc::fetch_open(),
            };
            match open {
                Ok(fd) => {
                    let id = (FETCH_ID.fetch_add(1, Ordering::Relaxed) & 0x7fff_ffff).max(1) as u32;
                    FETCH_NEW.0.borrow_mut().push((id, fd, b));
                    id as f64
                }
                Err(e) => -(e as f64),
            }
        })?,
    )?;
    n.set(
        "callStart",
        Function::new(ctx.clone(), |name: String, wire: TypedArray<'js, u8>| -> f64 {
            let b = unsafe { wire.as_bytes() }.unwrap_or(&[]).to_vec();
            match libc::call_open(name.as_bytes()) {
                Ok(fd) => {
                    let id = (FETCH_ID.fetch_add(1, Ordering::Relaxed) & 0x7fff_ffff).max(1) as u32;
                    FETCH_NEW.0.borrow_mut().push((id, fd, b));
                    id as f64
                }
                Err(e) => -(e as f64),
            }
        })?,
    )?;
    n.set("env", env_object(ctx, &libc::env())?)?;
    Ok(n)
}

/// The handler's `env`: the task's environment.
fn env_object<'js>(ctx: &Ctx<'js>, env: &[(String, String)]) -> rquickjs::Result<Object<'js>> {
    let o = Object::new(ctx.clone())?;
    for (k, v) in env {
        o.set(k.as_str(), v.as_str())?;
    }
    Ok(o)
}

/// Where a tenant's module is: `JSRT_MODULE` in its environment, else
/// this, beneath a directory it was given (`dir=HOST::/app:ro`).
const MODULE_PATH: &str = "/app/app.js";
/// The most a module file may hold.
const MODULE_MAX: usize = 8 << 20;

/// A module file's source, or why not.
fn read_module(path: &str) -> Result<String, String> {
    let bytes = libc::read_file(path, MODULE_MAX).map_err(|e| alloc::format!("{path}: errno {e}"))?;
    String::from_utf8(bytes).map_err(|_| alloc::format!("{path}: not UTF-8"))
}

/// The tenant's module: its path and source. From `JSRT_MODULE` (a path)
/// or `MODULE_PATH`; outside a layer (`need` false), a task with neither
/// file runs the module built in (`APP`).
fn module_source(env: &[(String, String)], need: bool) -> Option<(String, String)> {
    let named = env.iter().find(|(k, _)| k == "JSRT_MODULE").map(|(_, v)| v.clone());
    let path = named.clone().unwrap_or_else(|| String::from(MODULE_PATH));
    match read_module(&path) {
        Ok(src) => Some((normalize(&path), src)),
        Err(_) if named.is_none() && !need => Some((String::from("app.js"), String::from(APP))),
        Err(e) => {
            log(&alloc::format!("jsrt: the module: {e}\n"));
            None
        }
    }
}

/// `path` with `.` and `..` folded away, from `/`. (The core resolves the
/// same way beneath a directory, never above it; this only names modules.)
fn normalize(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    let mut p = String::new();
    for s in out {
        p.push('/');
        p.push_str(s);
    }
    if p.is_empty() {
        p.push('/');
    }
    p
}

/// Imports: a path (`./x.js`, `../x.js`, `/app/x.js`) names a file, from
/// the importing module's directory; any other name (`node:buffer`,
/// `buffer`) is one of the modules declared at start-up.
struct Files;

impl rquickjs::loader::Resolver for Files {
    fn resolve<'js>(&mut self, ctx: &Ctx<'js>, base: &str, name: &str, _: Option<rquickjs::loader::ImportAttributes<'js>>) -> rquickjs::Result<String> {
        // A stale exception: rquickjs's ArrayBuffer::from_object (LLRT's
        // byte helpers, any TypedArray argument) leaves quickjs-ng's
        // "ArrayBuffer object expected" pending when it answers None, and
        // the engine takes a pending exception after this call as the
        // import's failure. None can be real here: the engine stops at a
        // real one before resolving.
        if unsafe { qjs::JS_HasException(ctx.as_raw().as_ptr()) } {
            drop(ctx.catch());
        }
        Ok(if name.starts_with('/') {
            normalize(name)
        } else if name.starts_with("./") || name.starts_with("../") {
            let dir = base.rsplit_once('/').map_or("", |(d, _)| d);
            normalize(&alloc::format!("{dir}/{name}"))
        } else {
            String::from(name)
        })
    }
}

impl rquickjs::loader::Loader for Files {
    fn load<'js>(&mut self, ctx: &Ctx<'js>, name: &str, _: Option<rquickjs::loader::ImportAttributes<'js>>) -> rquickjs::Result<Module<'js, rquickjs::module::Declared>> {
        if !name.starts_with('/') {
            return Err(Exception::throw_reference(ctx, &alloc::format!("no module {name}")));
        }
        let src = read_module(name).map_err(|e| Exception::throw_reference(ctx, &alloc::format!("cannot import {e}")))?;
        Module::declare(ctx.clone(), name, src)
    }
}

/// The limits from the environment.
/// (The heap limit through the engine itself: a layer sets it inside
/// `Context::with`, which holds the `Runtime`.)
fn limits(rt: *mut qjs::JSRuntime, env: &[(String, String)]) {
    RUN_MS.store(env_num(env, "JSRT_RUN_MS", RUN_MS.load(Ordering::Relaxed)), Ordering::Relaxed);
    REQUEST_MS.store(env_num(env, "JSRT_REQUEST_MS", REQUEST_MS.load(Ordering::Relaxed)), Ordering::Relaxed);
    unsafe { qjs::JS_SetMemoryLimit(rt, (env_num(env, "JSRT_HEAP_MB", HEAP_MB).min(1 << 20) << 20) as _) };
}

/// A number from the environment, else `default`.
fn env_num(env: &[(String, String)], name: &str, default: u64) -> u64 {
    env.iter().find(|(k, _)| k == name).and_then(|(_, v)| v.parse().ok()).unwrap_or(default)
}

#[no_mangle]
pub extern "C" fn main(_argc: c_int, _argv: *const *const c_char) -> c_int {
    let rt = Runtime::new().expect("a runtime");
    let env = libc::env();
    rt.set_memory_limit((env_num(&env, "JSRT_HEAP_MB", HEAP_MB).min(1 << 20) as usize) << 20);
    RUN_MS.store(env_num(&env, "JSRT_RUN_MS", RUN_MS.load(Ordering::Relaxed)), Ordering::Relaxed);
    REQUEST_MS.store(env_num(&env, "JSRT_REQUEST_MS", REQUEST_MS.load(Ordering::Relaxed)), Ordering::Relaxed);
    FETCH_MAX.store(env_num(&env, "JSRT_FETCH_MB", 32).min(1 << 12) << 20, Ordering::Relaxed);
    rt.set_max_stack_size(STACK);
    rt.set_loader(Files, Files);
    rt.set_interrupt_handler(Some(Box::new(|| {
        let u = RUN_UNTIL.load(Ordering::Relaxed);
        u != 0 && libc::now_ms() > u
    })));
    rt.set_host_promise_rejection_tracker(Some(Box::new(|_ctx, p, reason, handled| {
        let id = unsafe { qjs::JS_VALUE_GET_PTR(p.as_raw()) } as usize;
        let mut r = REJECTED.0.borrow_mut();
        if handled {
            r.retain(|(k, _)| *k != id);
        } else {
            r.push((id, describe(&reason)));
        }
    })));
    let cx = Context::full(&rt).expect("a context");
    let listening = libc::is_socket(LISTENER);
    cx.with(|ctx| {
        // LLRT's Buffer, URL and crypto (globals), then the prelude: a function of the
        // natives, giving the loop's hooks; then the modules a handler may
        // import by name.
        let hooks = enter(&ctx, "the prelude", || {
            llrt_lite::buffer::init(&ctx)?;
            llrt_lite::url::init(&ctx)?;
            llrt_lite::exceptions::init(&ctx)?;
            llrt_lite::crypto::init(&ctx)?;
            llrt_lite::events::init(&ctx)?;
            let f: Function = ctx.eval(PRELUDE)?;
            let hooks = f.call::<_, Object>((natives(&ctx)?,))?;
            for name in ["buffer", "node:buffer"] {
                Module::declare_def::<llrt_lite::buffer::BufferModule, _>(ctx.clone(), name)?;
            }
            for name in ["url", "node:url"] {
                Module::declare_def::<llrt_lite::url::UrlModule, _>(ctx.clone(), name)?;
            }
            for name in ["crypto", "node:crypto"] {
                Module::declare_def::<llrt_lite::crypto::CryptoModule, _>(ctx.clone(), name)?;
            }
            for name in ["zlib", "node:zlib"] {
                Module::declare_def::<llrt_lite::zlib::ZlibModule, _>(ctx.clone(), name)?;
            }
            for name in ["events", "node:events"] {
                Module::declare_def::<llrt_lite::events::EventsModule, _>(ctx.clone(), name)?;
            }
            for name in ["string_decoder", "node:string_decoder"] {
                Module::declare_def::<llrt_lite::string_decoder::StringDecoderModule, _>(ctx.clone(), name)?;
            }
            node::declare(&ctx)?;
            Ok(hooks)
        })
        .unwrap_or_else(|| unsafe { libc::exit(70) });

        if listening {
            // A tenant's own handler: serve it.
            let Some((name, src)) = module_source(&env, false) else { unsafe { libc::exit(1) } };
            serve_module(&ctx, &hooks, &name, src)
        }
        // No listener. A shared base (`template=NAME shared=1`) freezes
        // here, set up for no tenant: the engine, the native modules, the
        // prelude and the Node modules. Each layer (`clone_of=NAME
        // template=TENANT listen=TENANT`) resumes here with its own
        // arguments, environment and listener, loads its tenant's module
        // and freezes again (serve_module); its clones serve from there.
        // Any other task is told INVAL: a script, run to the end.
        unsafe { qjs::JS_RunGC(qjs::JS_GetRuntime(ctx.as_raw().as_ptr())) };
        if libc::task_freeze() == 0 {
            let args = libc::args_now();
            let tenant = args.get(1).cloned().unwrap_or_else(|| String::from("tenant"));
            let env = libc::env_now();
            unsafe { libc::__wasilibc_rescan_preopens() };
            limits(unsafe { qjs::JS_GetRuntime(ctx.as_raw().as_ptr()) }, &env);
            log(&alloc::format!("jsrt: a layer of the shared base, for {tenant}\n"));
            let ok = enter(&ctx, "the layer", || {
                hooks.get::<_, Function>("reseed")?.call::<_, ()>(())?;
                hooks.get::<_, Function>("setEnv")?.call::<_, ()>((env_object(&ctx, &env)?,))
            });
            if ok.is_none() {
                unsafe { libc::exit(70) }
            }
            if !libc::is_socket(LISTENER) {
                log("jsrt: a layer with no listener on fd 3 (listen=NAME)\n");
                unsafe { libc::exit(1) }
            }
            let Some((name, src)) = module_source(&env, true) else { unsafe { libc::exit(1) } };
            serve_module(&ctx, &hooks, &name, src)
        }
        let Some((name, src)) = module_source(&env, false) else { unsafe { libc::exit(1) } };
        let ok = enter(&ctx, "the module", || Module::declare(ctx.clone(), name.as_str(), src)?.eval());
        drain(&ctx);
        let Some((_, p)) = ok else { unsafe { libc::exit(1) } };
        if let Some(Err(_)) = p.result::<Value>() {
            log(&alloc::format!("jsrt: the module: {}\n", describe(&ctx.catch())));
            unsafe { libc::exit(1) }
        }
        script_loop(&ctx, &hooks)
    })
}

/// Run the tenant's module, check its handler, and serve it. A template
/// (`template=NAME`) freezes once that is done, after a collection so
/// its clones copy less; each clone resumes there, reseeds Math.random,
/// answers the connection it was started for and exits (serve_loop).
fn serve_module<'js>(ctx: &Ctx<'js>, hooks: &Object<'js>, name: &str, src: String) -> ! {
    let ok = enter(ctx, "the module", || Module::declare(ctx.clone(), name, src)?.eval());
    drain(ctx);
    let Some((m, p)) = ok else { unsafe { libc::exit(1) } };
    if let Some(Err(_)) = p.result::<Value>() {
        log(&alloc::format!("jsrt: the module: {}\n", describe(&ctx.catch())));
        unsafe { libc::exit(1) }
    }
    let has = enter(ctx, "the handler", || {
        let app: Value = m.namespace()?.get("default")?;
        hooks.get::<_, Function>("init")?.call::<_, bool>((app,))
    });
    if has != Some(true) {
        log("jsrt: the module's default export has no fetch(request, env, ctx)\n");
        unsafe { libc::exit(1) }
    }
    unsafe { qjs::JS_RunGC(qjs::JS_GetRuntime(ctx.as_raw().as_ptr())) };
    let clone = libc::task_freeze() == 0;
    if clone {
        enter(ctx, "reseeding", || hooks.get::<_, Function>("reseed")?.call::<_, ()>(()));
    }
    serve_loop(ctx, hooks, clone)
}

/// The next timer's delay in ms (None: no timers).
fn next_timer(ctx: &Ctx, hooks: &Object) -> Option<u64> {
    let d = enter(ctx, "timers", || hooks.get::<_, Function>("next")?.call::<_, f64>(()))?;
    if d < 0.0 {
        return None;
    }
    let c = d as u64;
    Some(if (c as f64) < d { c + 1 } else { c })
}

/// Fire the timers that are due, a bounded number, each followed by its
/// microtasks.
fn run_timers(ctx: &Ctx, hooks: &Object) {
    for _ in 0..1000 {
        let fired = enter(ctx, "a timer", || hooks.get::<_, Function>("tick")?.call::<_, bool>(()));
        drain(ctx);
        if fired != Some(true) {
            break;
        }
    }
}

fn script_loop(ctx: &Ctx, hooks: &Object) -> ! {
    loop {
        drain(ctx);
        let Some(d) = next_timer(ctx, hooks) else { unsafe { libc::exit(0) } };
        if d > 0 {
            unsafe { libc::poll(core::ptr::null_mut(), 0, d.min(i32::MAX as u64) as c_int) };
        }
        run_timers(ctx, hooks);
    }
}

/// When the loop must next look at a connection: its deadline, or for one
/// being written (a slow reader), that much again before it is dropped.
fn due(c: &Conn) -> u64 {
    match c.st {
        St::Writing => c.deadline + REQUEST_MS.load(Ordering::Relaxed),
        St::Socket => u64::MAX,
        _ => c.deadline,
    }
}

/// Poll entries at and past this are outgoing requests.
const FETCH_BASE: usize = 1 << 20;

/// An outgoing request's descriptor is ready: write what is left of the
/// request, or read what the egress task has sent. At its end (or on an
/// error) the descriptor is closed and marked -1.
fn fetch_io(f: &mut Out, buf: &mut [u8]) {
    if f.sent < f.out.len() {
        let rest = &f.out[f.sent..];
        let k = unsafe { libc::write(f.fd, rest.as_ptr() as *const c_void, rest.len()) };
        if k > 0 {
            f.sent += k as usize;
        } else if libc::errno() != libc::EAGAIN {
            // The other end takes no more: it may have answered before
            // reading it all (a refusal: too large). Read what it wrote;
            // a link with nothing on it ends there.
            f.sent = f.out.len();
        }
        return;
    }
    loop {
        let k = unsafe { libc::read(f.fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
        if k > 0 {
            f.inb.extend_from_slice(&buf[..k as usize]);
            if f.inb.len() > FETCH_MAX.load(Ordering::Relaxed) as usize + (1 << 20) {
                return;
            }
        } else {
            if k == 0 || libc::errno() != libc::EAGAIN {
                unsafe { libc::close(f.fd) };
                f.fd = -1;
            }
            return;
        }
    }
}

/// `clone`: a clone of a frozen template or layer. It serves the
/// connections the core gives its run (one with `reuse=1`, up to N with
/// `reuse=N`) and exits once the listener hangs up (the run is spent) and
/// its connections are done, or after CLONE_IDLE_MS with none.
fn serve_loop<'js>(ctx: &Ctx<'js>, hooks: &Object<'js>, clone: bool) -> ! {
    if unsafe { libc::fcntl(LISTENER, libc::F_SETFL, libc::O_NONBLOCK) } != 0 {
        panic!("fd 3 would not take O_NONBLOCK: errno {}", libc::errno());
    }
    if !clone {
        log("jsrt: serving fetch() on the connections of fd 3 (quickjs-ng, WASI preview 1 only)\n");
    }
    let mut conns: Vec<Conn> = Vec::new();
    let mut fetches: Vec<Out> = Vec::new();
    let mut fds: Vec<libc::pollfd> = Vec::new();
    let mut who: Vec<usize> = Vec::new();
    let mut buf = alloc::vec![0u8; 16 * 1024];
    let mut next_id: u32 = 1;
    let mut spent = false;
    let mut busy_at = libc::now_ms();
    loop {
        fds.clear();
        who.clear();
        let room = conns.len() < MAX_CONNS;
        if room {
            fds.push(libc::pollfd { fd: LISTENER, events: libc::POLLIN, revents: 0 });
            who.push(usize::MAX);
        }
        fetches.extend(FETCH_NEW.0.borrow_mut().drain(..).map(|(id, fd, out)| Out { id, fd, out, sent: 0, inb: Vec::new() }));
        for (i, f) in fetches.iter().enumerate() {
            fds.push(libc::pollfd { fd: f.fd, events: if f.sent < f.out.len() { libc::POLLOUT } else { libc::POLLIN }, revents: 0 });
            who.push(FETCH_BASE + i);
        }
        for (i, c) in conns.iter().enumerate() {
            let ev = match c.st {
                St::Reading => libc::POLLIN,
                St::Writing => libc::POLLOUT,
                St::Waiting => continue,
                St::Socket => {
                    let w = if c.sent < c.out.len() { libc::POLLOUT } else { 0 };
                    let r = if c.ending { 0 } else { libc::POLLIN };
                    if w | r == 0 {
                        continue;
                    }
                    w | r
                }
            };
            fds.push(libc::pollfd { fd: c.fd, events: ev, revents: 0 });
            who.push(i);
        }
        let now = libc::now_ms();
        let mut wait = next_timer(ctx, hooks);
        for c in &conns {
            let d = due(c).saturating_sub(now);
            wait = Some(wait.map_or(d, |w| w.min(d)));
        }
        if clone && conns.is_empty() {
            let d = (busy_at + CLONE_IDLE_MS).saturating_sub(now);
            wait = Some(wait.map_or(d, |w| w.min(d)));
        }
        let t = wait.map_or(-1, |w| w.min(i32::MAX as u64) as c_int);
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len(), t) };
        if n < 0 && libc::errno() != libc::EINTR {
            panic!("poll failed: errno {}", libc::errno());
        }
        let now = libc::now_ms();
        let mut ready: Vec<(u32, http::Request)> = Vec::new();
        // Records from the gateway to WebSockets, and those it ended.
        let mut records: Vec<(u32, u8, Vec<u8>)> = Vec::new();
        let mut gone: Vec<u32> = Vec::new();
        for (p, &i) in fds.iter().zip(who.iter()) {
            if p.revents == 0 {
                continue;
            }
            if (FETCH_BASE..usize::MAX).contains(&i) {
                if let Some(f) = fetches.get_mut(i - FETCH_BASE) {
                    fetch_io(f, &mut buf);
                }
                continue;
            }
            if i == usize::MAX {
                if p.revents & libc::POLLHUP != 0 {
                    spent = true;
                }
                while conns.len() < MAX_CONNS {
                    let mut sa = libc::sockaddr { sa_family: 0, sa_data: [0; 14] };
                    let mut len = core::mem::size_of::<libc::sockaddr>() as u32;
                    let fd = unsafe { libc::accept4(LISTENER, &mut sa, &mut len, libc::SOCK_NONBLOCK) };
                    if fd < 0 {
                        break;
                    }
                    conns.push(Conn { id: next_id, fd, st: St::Reading, inb: Vec::new(), out: Vec::new(), sent: 0, deadline: now + REQUEST_MS.load(Ordering::Relaxed), ending: false });
                    next_id = next_id.wrapping_add(1).max(1);
                }
                continue;
            }
            let c = &mut conns[i];
            if p.revents & libc::POLLNVAL != 0 {
                if c.st == St::Socket {
                    if !c.ending {
                        gone.push(c.id);
                    }
                    c.ending = true;
                } else {
                    c.st = St::Writing;
                }
                c.out.clear();
                c.sent = 0;
                continue;
            }
            if c.st == St::Socket && !c.ending && p.revents & (libc::POLLIN | libc::POLLHUP) != 0 {
                let mut eof = false;
                loop {
                    let k = unsafe { libc::read(c.fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
                    if k > 0 {
                        c.inb.extend_from_slice(&buf[..k as usize]);
                        if c.inb.len() > 2 * WS_MAX {
                            break;
                        }
                    } else {
                        eof = k == 0 || libc::errno() != libc::EAGAIN;
                        break;
                    }
                }
                let mut at = 0;
                while c.inb.len() - at >= 5 {
                    let n = u32::from_be_bytes([c.inb[at + 1], c.inb[at + 2], c.inb[at + 3], c.inb[at + 4]]) as usize;
                    if n + 5 > WS_MAX {
                        // Not the gateway's: end it.
                        eof = true;
                        break;
                    }
                    if c.inb.len() - at < 5 + n {
                        break;
                    }
                    records.push((c.id, c.inb[at], c.inb[at + 5..at + 5 + n].to_vec()));
                    at += 5 + n;
                }
                c.inb.drain(..at);
                if eof {
                    gone.push(c.id);
                    c.ending = true;
                }
                continue;
            }
            if c.st == St::Reading {
                let mut eof = false;
                loop {
                    let k = unsafe { libc::read(c.fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
                    if k > 0 {
                        c.inb.extend_from_slice(&buf[..k as usize]);
                        if c.inb.len() > http::MAX_HEAD + http::MAX_BODY {
                            break;
                        }
                    } else {
                        eof = k == 0 || libc::errno() != libc::EAGAIN;
                        break;
                    }
                }
                match http::parse(&c.inb) {
                    http::Parse::More if !eof => {}
                    http::Parse::More => {
                        // Half a request, and the peer is gone.
                        c.st = St::Writing;
                    }
                    http::Parse::Refuse(s) => {
                        c.out = http::plain(s, "refused\n");
                        c.st = St::Writing;
                    }
                    http::Parse::Done(r) => {
                        c.inb = Vec::new();
                        c.st = St::Waiting;
                        ready.push((c.id, r));
                    }
                }
            }
        }

        // Outgoing requests answered (or failed): to the handler.
        let max = FETCH_MAX.load(Ordering::Relaxed) as usize;
        let mut k = 0;
        while k < fetches.len() {
            let f = &fetches[k];
            let eof = f.fd < 0;
            let d = fetchproto::parse_down(&f.inb, eof, max);
            if matches!(d, fetchproto::Down::More) && !eof && f.inb.len() <= max + fetchproto::MAX_RESPONSE_HEAD + 64 * 1024 {
                k += 1;
                continue;
            }
            let f = fetches.swap_remove(k);
            // Closed first: the run's open count is the core's.
            if f.fd >= 0 {
                unsafe { libc::close(f.fd) };
            }
            let d = if matches!(d, fetchproto::Down::More) { fetchproto::Down::Err(String::from(fetchproto::code::HTTP_RESPONSE_BODY_SIZE)) } else { d };
            enter(ctx, "fetch()", || match d {
                fetchproto::Down::Done { status, fields, body } => {
                    let hs = Array::new(ctx.clone())?;
                    for (i, (k, v)) in fields.into_iter().enumerate() {
                        let p = Array::new(ctx.clone())?;
                        p.set(0, k)?;
                        p.set(1, v)?;
                        hs.set(i, p)?;
                    }
                    let body = TypedArray::<u8>::new(ctx.clone(), body)?;
                    hooks.get::<_, Function>("fetched")?.call::<_, ()>((f.id, status, hs, body))
                }
                fetchproto::Down::Err(c) => hooks.get::<_, Function>("fetchFailed")?.call::<_, ()>((f.id, c)),
                fetchproto::Down::More => Ok(()),
            });
            drain(ctx);
        }

        // The new requests, to the handler.
        for (id, r) in ready {
            let ok = enter(ctx, "the handler", || {
                let hs = Array::new(ctx.clone())?;
                for (i, (k, v)) in r.headers.into_iter().enumerate() {
                    let p = Array::new(ctx.clone())?;
                    p.set(0, k)?;
                    p.set(1, v)?;
                    hs.set(i, p)?;
                }
                let body = TypedArray::<u8>::new(ctx.clone(), r.body)?;
                hooks.get::<_, Function>("serve")?.call::<_, ()>((id, r.method, r.target, hs, body))
            });
            drain(ctx);
            if ok.is_none() {
                RESPONSES.0.borrow_mut().push((id, http::plain(500, "internal error\n"), false));
            }
        }
        // WebSockets' records, in order, and their ends.
        for (id, b0, payload) in records {
            enter(ctx, "a WebSocket", || {
                let p = TypedArray::<u8>::new(ctx.clone(), payload)?;
                hooks.get::<_, Function>("wsRecord")?.call::<_, ()>((id, b0, p))
            });
            drain(ctx);
        }
        for id in gone {
            enter(ctx, "a WebSocket", || hooks.get::<_, Function>("wsGone")?.call::<_, ()>((id,)));
            drain(ctx);
        }
        run_timers(ctx, hooks);

        // The responses, and the requests that took too long.
        let rs = core::mem::take(&mut *RESPONSES.0.borrow_mut());
        for (id, bytes, upgrade) in rs {
            if let Some(c) = conns.iter_mut().find(|c| c.id == id && c.st == St::Waiting) {
                c.out = bytes;
                c.sent = 0;
                c.st = if upgrade { St::Socket } else { St::Writing };
            }
        }
        let ws = core::mem::take(&mut *WS_OUT.0.borrow_mut());
        for (id, bytes, end) in ws {
            if let Some(c) = conns.iter_mut().find(|c| c.id == id && c.st == St::Socket) {
                if c.sent == c.out.len() {
                    c.out.clear();
                    c.sent = 0;
                }
                c.out.extend_from_slice(&bytes);
                c.ending |= end;
            }
        }
        let now = libc::now_ms();
        for c in conns.iter_mut() {
            if c.deadline <= now && c.st != St::Writing && c.st != St::Socket {
                if c.st == St::Waiting {
                    c.out = http::plain(504, "the handler did not answer in time\n");
                }
                c.sent = 0;
                c.st = St::Writing;
            }
        }
        for c in conns.iter_mut().filter(|c| c.st == St::Writing || c.st == St::Socket) {
            while c.sent < c.out.len() {
                let rest = &c.out[c.sent..];
                let k = unsafe { libc::write(c.fd, rest.as_ptr() as *const c_void, rest.len()) };
                if k > 0 {
                    c.sent += k as usize;
                } else {
                    if libc::errno() != libc::EAGAIN {
                        // The peer is gone: nothing more to send.
                        c.sent = c.out.len();
                    }
                    break;
                }
            }
        }
        conns.retain(|c| {
            let done = match c.st {
                St::Writing => c.sent >= c.out.len() || due(c) <= now,
                St::Socket => c.ending && c.sent >= c.out.len(),
                _ => false,
            };
            if done {
                unsafe {
                    libc::shutdown(c.fd, libc::SHUT_WR);
                    libc::close(c.fd);
                }
            }
            !done
        });
        if !conns.is_empty() {
            busy_at = now;
        }
        if clone && conns.is_empty() && (spent || now.saturating_sub(busy_at) >= CLONE_IDLE_MS) {
            unsafe { libc::exit(0) }
        }
    }
}
