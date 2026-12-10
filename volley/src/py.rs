//! Python scripting. Each worker process embeds its own CPython, so each
//! core has its own interpreter and lock, and nothing waits on another core.
//!
//! Python never does HTTP. A task is a coroutine; when it awaits a request
//! the coroutine yields the request object to the engine, which sends it on
//! the VU's connection and resumes the coroutine with the response. A
//! response's headers and body are copied into Python only when read.

use crate::engine::{self, Ctx, Hook, Scenario, ScenarioRunner, Session, Step, Task, Tpl, VuFuture, VuRunner};
use crate::http::Resp;
use crate::proto::Prepared;
use pyo3::exceptions::{PyStopIteration, PyTypeError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList, PyModule, PyTuple};
use std::ffi::CString;
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

const VOLLEY_PY: &str = include_str!("volley.py");

// ---------------------------------------------------------------- native classes

/// An awaitable request: yields itself to the engine once, then returns
/// the response the engine put in it.
#[pyclass(name = "Request", module = "_volley", unsendable)]
pub struct PyRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
    name: Option<String>,
    expect: Option<Vec<u16>>,
    response: Option<Py<PyAny>>,
}

#[pymethods]
impl PyRequest {
    #[new]
    #[pyo3(signature = (method, path, headers=None, body=None, name=None, expect=None))]
    fn new(
        method: String,
        path: String,
        headers: Option<Vec<(String, String)>>,
        body: Option<Vec<u8>>,
        name: Option<String>,
        expect: Option<Vec<u16>>,
    ) -> Self {
        PyRequest { method, path, headers: headers.unwrap_or_default(), body, name, expect, response: None }
    }

    fn __await__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__(mut slf: PyRefMut<'_, Self>) -> PyResult<Option<Py<PyAny>>> {
        match slf.response.take() {
            Some(r) => Err(PyStopIteration::new_err((r,))),
            None => {
                let py = slf.py();
                let me: Py<PyRequest> = slf.into();
                Ok(Some(me.into_any().clone_ref(py)))
            }
        }
    }

    fn __repr__(&self) -> String {
        format!("<volley request {} {}>", self.method, self.path)
    }
}

/// `await volley.sleep(s)`: the engine sleeps, Python does not.
#[pyclass(name = "Sleep", module = "_volley", unsendable)]
pub struct PySleep {
    secs: f64,
    done: bool,
}

#[pymethods]
impl PySleep {
    #[new]
    fn new(secs: f64) -> Self {
        PySleep { secs, done: false }
    }
    fn __await__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }
    fn __next__(mut slf: PyRefMut<'_, Self>) -> Option<Py<PyAny>> {
        if slf.done {
            None
        } else {
            slf.done = true;
            let py = slf.py();
            let me: Py<PySleep> = slf.into();
            Some(me.into_any().clone_ref(py))
        }
    }
}

/// A WebSocket operation, awaitable like a request.
#[derive(Clone)]
enum WsKind {
    Connect { path: String, headers: Vec<(String, String)>, name: String },
    Send { id: usize, msg: WsMsg },
    Recv { id: usize },
    Request { id: usize, msg: WsMsg },
    Close { id: usize },
}

#[derive(Clone)]
enum WsMsg {
    Text(String),
    Binary(Vec<u8>),
}

#[pyclass(name = "WsOp", module = "_volley", unsendable)]
pub struct PyWsOp {
    kind: WsKind,
    result: Option<Py<PyAny>>,
    error: Option<PyErr>,
    done: bool,
}

#[pymethods]
impl PyWsOp {
    #[staticmethod]
    #[pyo3(signature = (path, headers=None, name=None))]
    fn connect(path: String, headers: Option<Vec<(String, String)>>, name: Option<String>) -> Self {
        let name = name.unwrap_or_else(|| path.clone());
        PyWsOp { kind: WsKind::Connect { path, headers: headers.unwrap_or_default(), name }, result: None, error: None, done: false }
    }
    fn __await__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }
    fn __next__(mut slf: PyRefMut<'_, Self>) -> PyResult<Option<Py<PyAny>>> {
        if slf.done {
            if let Some(e) = slf.error.take() {
                return Err(e);
            }
            let py = slf.py();
            let r = slf.result.take().unwrap_or_else(|| py.None());
            return Err(PyStopIteration::new_err((r,)));
        }
        let py = slf.py();
        let me: Py<PyWsOp> = slf.into();
        Ok(Some(me.into_any().clone_ref(py)))
    }
}

fn ws_msg(m: &Bound<'_, PyAny>) -> PyResult<WsMsg> {
    if let Ok(s) = m.extract::<String>() {
        Ok(WsMsg::Text(s))
    } else if let Ok(b) = m.extract::<Vec<u8>>() {
        Ok(WsMsg::Binary(b))
    } else {
        Err(PyTypeError::new_err("a WebSocket message is str or bytes"))
    }
}

/// An open WebSocket of one VU. Its traffic is the engine's.
#[pyclass(name = "WebSocket", module = "_volley", unsendable)]
pub struct PyWebSocket {
    id: usize,
}

#[pymethods]
impl PyWebSocket {
    /// `await ws.send(msg)`: str is a text message, bytes a binary one.
    fn send(&self, msg: &Bound<'_, PyAny>) -> PyResult<PyWsOp> {
        Ok(PyWsOp { kind: WsKind::Send { id: self.id, msg: ws_msg(msg)? }, result: None, error: None, done: false })
    }
    /// `await ws.recv()`: the next text (str) or binary (bytes) message,
    /// or None once closed.
    fn recv(&self) -> PyWsOp {
        PyWsOp { kind: WsKind::Recv { id: self.id }, result: None, error: None, done: false }
    }
    /// `await ws.request(msg)`: send, then wait for the next message; the
    /// round trip is recorded like a request.
    fn request(&self, msg: &Bound<'_, PyAny>) -> PyResult<PyWsOp> {
        Ok(PyWsOp { kind: WsKind::Request { id: self.id, msg: ws_msg(msg)? }, result: None, error: None, done: false })
    }
    fn close(&self) -> PyWsOp {
        PyWsOp { kind: WsKind::Close { id: self.id }, result: None, error: None, done: false }
    }
}

#[pyclass(name = "Response", module = "_volley", unsendable)]
pub struct PyResponse {
    #[pyo3(get)]
    status: u16,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
    /// Seconds from send to the end of the response.
    #[pyo3(get)]
    elapsed: f64,
    /// Set when no response came (connect failure, reset, timeout).
    #[pyo3(get)]
    error: Option<String>,
}

#[pymethods]
impl PyResponse {
    #[getter]
    fn status_code(&self) -> u16 {
        self.status
    }
    #[getter]
    fn ok(&self) -> bool {
        self.error.is_none() && self.status < 400
    }
    #[getter]
    fn content<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.body)
    }
    #[getter]
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    #[getter]
    fn headers<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(py);
        for (k, v) in &self.headers {
            d.set_item(k.to_ascii_lowercase(), String::from_utf8_lossy(v))?;
        }
        Ok(d)
    }
    fn json<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        py.import("json")?.getattr("loads")?.call1((PyBytes::new(py, &self.body),))
    }
    fn __repr__(&self) -> String {
        match &self.error {
            Some(e) => format!("<Response error {e}>"),
            None => format!("<Response [{}]>", self.status),
        }
    }
}

impl PyResponse {
    fn from_resp(r: Resp, elapsed: f64) -> PyResponse {
        PyResponse { status: r.status, headers: r.headers, body: r.body, elapsed, error: None }
    }
}

#[pymodule]
fn _volley(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyRequest>()?;
    m.add_class::<PySleep>()?;
    m.add_class::<PyResponse>()?;
    m.add_class::<PyWsOp>()?;
    m.add_class::<PyWebSocket>()?;
    Ok(())
}

// ---------------------------------------------------------------- loading

fn fmt_err(py: Python<'_>, e: &PyErr) -> String {
    let tb = e
        .traceback(py)
        .and_then(|t| t.format().ok())
        .unwrap_or_default();
    format!("{tb}{e}")
}

/// Load a script in this worker's interpreter and make its runner.
pub fn load(path: &Path, ctx: &Ctx, worker: usize) -> Result<Rc<dyn VuRunner>, String> {
    pyo3::append_to_inittab!(_volley);
    Python::initialize();
    let src = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    Python::attach(|py| -> Result<Rc<dyn VuRunner>, String> {
        let r = (|| -> PyResult<Rc<dyn VuRunner>> {
            let sys = py.import("sys")?;
            // stdout carries the worker's protocol: a script's prints go to stderr.
            sys.setattr("stdout", sys.getattr("stderr")?)?;
            if let Some(dir) = path.parent() {
                let d = if dir.as_os_str().is_empty() { ".".into() } else { dir.display().to_string() };
                sys.getattr("path")?.call_method1("insert", (0, d))?;
            }
            let volley = PyModule::from_code(py, &CString::new(VOLLEY_PY)?, c"volley.py", c"volley")?;
            sys.getattr("modules")?.set_item("volley", &volley)?;
            let file = CString::new(path.display().to_string())?;
            let m = PyModule::from_code(py, &CString::new(src)?, &file, c"__volley_script__")?;
            m.setattr("__volley_worker__", worker)?;

            let scenario_cls = volley.getattr("Scenario")?;
            if let Ok(sc) = m.getattr("scenario") {
                if sc.is_instance(&scenario_cls)? {
                    let compiled = sc.call_method0("_compile")?;
                    let sc = scenario_from_py(&compiled)?;
                    let r = ScenarioRunner::new(sc, ctx).map_err(PyTypeError::new_err)?;
                    return Ok(Rc::new(r) as Rc<dyn VuRunner>);
                }
            }
            let user = volley.getattr("User")?;
            let mut classes = Vec::new();
            for (_, v) in m.dict().iter() {
                if v.is_instance_of::<pyo3::types::PyType>() && !v.is(&user) && v.cast::<pyo3::types::PyType>()?.is_subclass(&user)? {
                    classes.push(v);
                }
            }
            if classes.is_empty() {
                return Err(PyTypeError::new_err(
                    "the script defines neither `scenario = volley.Scenario(...)` nor a volley.User subclass",
                ));
            }
            let collect = volley.getattr("_tasks")?;
            let mut users = Vec::new();
            for c in classes {
                let tasks: Vec<(u32, String)> = collect.call1((&c,))?.extract()?;
                let weight: u32 = c.getattr("weight")?.extract()?;
                let wt = c.getattr("wait_time")?;
                let wait = if wt.is_none() {
                    Wait::None
                } else if wt.hasattr("_volley_between")? {
                    Wait::Between(wt.getattr("lo")?.extract()?, wt.getattr("hi")?.extract()?)
                } else {
                    Wait::Call
                };
                let has_on_start = !c.getattr("on_start")?.is(&user.getattr("on_start")?);
                users.push(UserClass {
                    cls: c.clone().unbind(),
                    weight,
                    cum: engine::cumulative(tasks.iter().map(|t| t.0)),
                    tasks: tasks.into_iter().map(|t| t.1).collect(),
                    wait,
                    has_on_start,
                });
            }
            let client = volley.getattr("Client")?.unbind();
            let cum = engine::cumulative(users.iter().map(|u| u.weight));
            Ok(Rc::new(PyRunner { users: Rc::new(users), cum: Rc::new(cum), client: Rc::new(client) }) as Rc<dyn VuRunner>)
        })();
        r.map_err(|e| fmt_err(py, &e))
    })
}

fn scenario_from_py(c: &Bound<'_, PyAny>) -> PyResult<Scenario> {
    let steps = |l: Bound<'_, PyAny>| -> PyResult<Vec<Step>> {
        let mut v = Vec::new();
        for s in l.cast::<PyList>()?.iter() {
            let d = s.cast::<PyDict>()?;
            let get = |k: &str| -> PyResult<Bound<'_, PyAny>> { Ok(d.get_item(k)?.unwrap()) };
            let headers: Vec<(String, String)> = get("headers")?.extract()?;
            let body: Option<String> = get("body")?.extract()?;
            let extract = get("extract")?;
            let hook: Option<Hook> = if extract.is_none() {
                None
            } else {
                let f = extract.unbind();
                Some(Rc::new(move |r: &Resp| call_hook(&f, r)) as Hook)
            };
            v.push(Step {
                method: get("method")?.extract()?,
                path: Tpl::parse(&get("path")?.extract::<String>()?),
                headers: headers.into_iter().map(|(k, v)| (k, Tpl::parse(&v))).collect(),
                body: body.map(|b| Tpl::parse(&b)),
                name: get("name")?.extract()?,
                expect: get("expect")?.extract()?,
                hook,
                think: get("think")?.extract()?,
            });
        }
        Ok(v)
    };
    let d = c.cast::<PyDict>()?;
    let mut tasks = Vec::new();
    for t in d.get_item("tasks")?.unwrap().cast::<PyList>()?.iter() {
        let t = t.cast::<PyTuple>()?;
        tasks.push(Task { weight: t.get_item(0)?.extract()?, steps: steps(t.get_item(1)?)? });
    }
    Ok(Scenario {
        on_start: steps(d.get_item("on_start")?.unwrap())?,
        tasks,
        think: d.get_item("think")?.unwrap().extract()?,
    })
}

/// A declared step's `extract` hook: the only Python a scenario runs.
fn call_hook(f: &Py<PyAny>, r: &Resp) -> Result<Vec<(String, String)>, String> {
    Python::attach(|py| {
        let resp = PyResponse { status: r.status, headers: r.headers.clone(), body: r.body.clone(), elapsed: 0.0, error: None };
        let out = f.bind(py).call1((resp,)).map_err(|e| fmt_err(py, &e))?;
        if out.is_none() {
            return Ok(vec![]);
        }
        let d = out.cast::<PyDict>().map_err(|_| "an extract hook must return a dict or None".to_string())?;
        let mut v = Vec::new();
        for (k, val) in d.iter() {
            let k = k.str().map_err(|e| e.to_string())?.to_string();
            let val = val.str().map_err(|e| e.to_string())?.to_string();
            v.push((k, val));
        }
        Ok(v)
    })
}

// ---------------------------------------------------------------- user classes

enum Wait {
    None,
    Between(f64, f64),
    Call,
}

struct UserClass {
    cls: Py<PyAny>,
    weight: u32,
    tasks: Vec<String>,
    cum: Vec<u32>,
    wait: Wait,
    has_on_start: bool,
}

struct PyRunner {
    users: Rc<Vec<UserClass>>,
    cum: Rc<Vec<u32>>,
    client: Rc<Py<PyAny>>,
}

/// What a coroutine handed back to the engine.
enum Yielded {
    Request { prepared: Prepared, name_id: usize, expect: Option<Vec<u16>>, req: Py<PyRequest> },
    Sleep(f64),
    Ws(WsKind, Py<PyWsOp>),
    Done,
    Error(String),
}

const MAX_TRACEBACKS: usize = 3;

async fn drive(sess: &mut Session, coro: Py<PyAny>, printed: &mut usize, sockets: &mut Vec<Option<crate::ws::Ws>>) {
    let authority = sess.ctx.dialer.authority.clone();
    loop {
        let y = Python::attach(|py| {
            let c = coro.bind(py);
            match c.call_method1(pyo3::intern!(py, "send"), (py.None(),)) {
                Ok(obj) => {
                    if let Ok(r) = obj.cast::<PyRequest>() {
                        let rq = r.borrow();
                        let name = match &rq.name {
                            Some(n) => n.clone(),
                            None => format!("{} {}", rq.method, rq.path),
                        };
                        match Prepared::new(&rq.method, &rq.path, &authority, rq.headers.clone(), rq.body.clone()) {
                            Err(e) => Yielded::Error(e),
                            Ok(prepared) => Yielded::Request {
                            prepared,
                            name_id: sess.ctx.name_id(&name),
                            expect: rq.expect.clone(),
                            req: r.clone().unbind(),
                        },
                        }
                    } else if let Ok(s) = obj.cast::<PySleep>() {
                        Yielded::Sleep(s.borrow().secs)
                    } else if let Ok(w) = obj.cast::<PyWsOp>() {
                        Yielded::Ws(w.borrow().kind.clone(), w.clone().unbind())
                    } else {
                        Yielded::Error(format!(
                            "a task awaited {}: only volley requests, WebSockets and volley.sleep() can be awaited",
                            obj.repr().map(|r| r.to_string()).unwrap_or_default()
                        ))
                    }
                }
                Err(e) if e.is_instance_of::<PyStopIteration>(py) => Yielded::Done,
                Err(e) => {
                    let t = e.get_type(py).name().map(|n| n.to_string()).unwrap_or_default();
                    if *printed < MAX_TRACEBACKS {
                        *printed += 1;
                        eprintln!("volley: worker {}: {}", sess.ctx.worker, fmt_err(py, &e));
                    }
                    Yielded::Error(format!("python {t}"))
                }
            }
        });
        match y {
            Yielded::Done => return,
            Yielded::Error(e) => {
                sess.ctx.stats.borrow_mut().error(None, e);
                return;
            }
            Yielded::Ws(kind, op) => {
                let r = ws_op(sess, kind, sockets).await;
                Python::attach(|py| {
                    let v: PyResult<Py<PyAny>> = match r {
                        WsOut::None => Ok(py.None()),
                        WsOut::Socket(id) => Py::new(py, PyWebSocket { id }).map(|o| o.into_any()),
                        WsOut::Msg(WsMsg::Text(t)) => Ok(t.into_pyobject(py).unwrap().into_any().unbind()),
                        WsOut::Msg(WsMsg::Binary(b)) => Ok(PyBytes::new(py, &b).into_any().unbind()),
                        WsOut::Failed(e) => Err(pyo3::exceptions::PyConnectionError::new_err(e)),
                    };
                    let mut o = op.borrow_mut(py);
                    o.done = true;
                    // An error is raised inside the coroutine, at its await.
                    match v {
                        Ok(v) => o.result = Some(v),
                        Err(e) => o.error = Some(e),
                    }
                });
            }
            Yielded::Sleep(s) => {
                if s > 0.0 {
                    tokio::time::sleep(Duration::from_secs_f64(s)).await;
                }
            }
            Yielded::Request { prepared, name_id, expect, req } => {
                let t0 = std::time::Instant::now();
                let r = sess.send(&prepared, true, name_id, expect.as_deref()).await;
                let elapsed = t0.elapsed().as_secs_f64();
                Python::attach(|py| {
                    let resp = match r {
                        Ok(r) => PyResponse::from_resp(r, elapsed),
                        Err(_) => PyResponse { status: 0, headers: vec![], body: vec![], elapsed, error: Some("request failed".into()) },
                    };
                    let obj = Py::new(py, resp).map(|o| o.into_any());
                    if let Ok(o) = obj {
                        req.borrow_mut(py).response = Some(o);
                    }
                });
            }
        }
    }
}

impl VuRunner for PyRunner {
    fn vu(&self, ctx: Rc<Ctx>, vu: usize) -> VuFuture {
        let users = self.users.clone();
        let cum = self.cum.clone();
        let client = self.client.clone();
        Box::pin(async move {
            let mut rng = fastrand::Rng::with_seed(vu as u64 * 0x9E37_79B9_7F4A_7C15 + 7);
            let uc = &users[engine::pick(&mut rng, &cum)];
            let mut printed = 0;
            let made = Python::attach(|py| -> PyResult<(Py<PyAny>, Vec<Py<PyAny>>)> {
                let c = client.bind(py).call0()?;
                let u = uc.cls.bind(py).call1((c, vu))?;
                let methods = uc.tasks.iter().map(|t| u.getattr(t.as_str()).map(|m| m.unbind())).collect::<PyResult<Vec<_>>>()?;
                Ok((u.unbind(), methods))
            });
            let (user, methods) = match made {
                Ok(x) => x,
                Err(e) => {
                    Python::attach(|py| eprintln!("volley: cannot make a user: {}", fmt_err(py, &e)));
                    ctx.stats.borrow_mut().error(None, "python: user __init__".into());
                    return;
                }
            };
            let mut sess = Session::new(ctx.clone());
            let mut sockets = Vec::new();
            if uc.has_on_start {
                if let Some(c) = start(&user, None, &ctx, &mut printed) {
                    drive(&mut sess, c, &mut printed, &mut sockets).await;
                }
            }
            while let Some(due) = ctx.next_iteration().await {
                sess.due = due;
                let t = engine::pick(&mut rng, &uc.cum);
                if let Some(c) = start(&user, Some(&methods[t]), &ctx, &mut printed) {
                    drive(&mut sess, c, &mut printed, &mut sockets).await;
                }
                ctx.stats.borrow_mut().iterations += 1;
                match uc.wait {
                    Wait::None => {}
                    Wait::Between(a, b) => engine::think(Some((a, b)), &mut rng).await,
                    Wait::Call => {
                        let s = Python::attach(|py| {
                            let u = user.bind(py);
                            u.getattr("wait_time").and_then(|w| w.call0()).and_then(|v| v.extract::<f64>()).unwrap_or(0.0)
                        });
                        engine::think(Some((s, s)), &mut rng).await;
                    }
                }
            }
        })
    }
}

/// Call a task method (or on_start) and return its coroutine, if any.
fn start(user: &Py<PyAny>, method: Option<&Py<PyAny>>, ctx: &Ctx, printed: &mut usize) -> Option<Py<PyAny>> {
    Python::attach(|py| {
        let r = match method {
            Some(m) => m.bind(py).call0(),
            None => user.bind(py).call_method0("on_start"),
        };
        match r {
            Ok(c) if c.hasattr(pyo3::intern!(py, "send")).unwrap_or(false) => Some(c.unbind()),
            Ok(_) => None, // a plain function: it ran already
            Err(e) => {
                let t = e.get_type(py).name().map(|n| n.to_string()).unwrap_or_default();
                if *printed < MAX_TRACEBACKS {
                    *printed += 1;
                    eprintln!("volley: worker {}: {}", ctx.worker, fmt_err(py, &e));
                }
                ctx.stats.borrow_mut().error(None, format!("python {t}"));
                None
            }
        }
    })
}

enum WsOut {
    None,
    Socket(usize),
    Msg(WsMsg),
    Failed(String),
}

async fn ws_op(sess: &mut Session, kind: WsKind, sockets: &mut Vec<Option<crate::ws::Ws>>) -> WsOut {
    use crate::ws::Ws;
    let ctx = sess.ctx.clone();
    let get = |sockets: &mut Vec<Option<Ws>>, id: usize| -> Option<usize> { sockets.get(id).and_then(|s| s.as_ref()).map(|_| id) };
    match kind {
        WsKind::Connect { path, headers, name } => match Ws::connect(&ctx, &path, &headers, &name).await {
            Ok(w) => {
                sockets.push(Some(w));
                WsOut::Socket(sockets.len() - 1)
            }
            Err(e) => WsOut::Failed(e),
        },
        WsKind::Send { id, msg } | WsKind::Request { id, msg } if get(sockets, id).is_none() => {
            let _ = msg;
            WsOut::Failed("the WebSocket is closed".into())
        }
        WsKind::Send { id, msg } => match sockets[id].as_mut().unwrap().send(&ctx, msg_out(msg)).await {
            Ok(()) => WsOut::None,
            Err(e) => {
                sockets[id] = None;
                WsOut::Failed(e)
            }
        },
        WsKind::Request { id, msg } => match sockets[id].as_mut().unwrap().request(&ctx, msg_out(msg)).await {
            Ok(Some(m)) => WsOut::Msg(msg_in(m)),
            Ok(None) => {
                sockets[id] = None;
                WsOut::None
            }
            Err(e) => {
                sockets[id] = None;
                WsOut::Failed(e)
            }
        },
        WsKind::Recv { id } => match sockets.get_mut(id).and_then(|s| s.as_mut()) {
            None => WsOut::None,
            Some(w) => match w.recv(&ctx).await {
                Ok(Some(m)) => WsOut::Msg(msg_in(m)),
                Ok(None) => {
                    sockets[id] = None;
                    WsOut::None
                }
                Err(e) => {
                    sockets[id] = None;
                    WsOut::Failed(e)
                }
            },
        },
        WsKind::Close { id } => {
            if let Some(mut w) = sockets.get_mut(id).and_then(|s| s.take()) {
                w.close().await;
            }
            WsOut::None
        }
    }
}

fn msg_out(m: WsMsg) -> crate::ws::Msg {
    match m {
        WsMsg::Text(t) => crate::ws::Msg::Text(t),
        WsMsg::Binary(b) => crate::ws::Msg::Binary(b),
    }
}

fn msg_in(m: crate::ws::Msg) -> WsMsg {
    match m {
        crate::ws::Msg::Text(t) => WsMsg::Text(t),
        crate::ws::Msg::Binary(b) => WsMsg::Binary(b),
    }
}
