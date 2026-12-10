//! volley: a fast HTTP load generator.
//!
//! The coordinator (this process) starts one worker process per core. Each
//! worker pins itself to its core and runs one current-thread tokio loop
//! with its share of the virtual users; nothing is shared between workers.
//! Workers record into their own histograms and send them back once, at
//! the end, where they are merged.
//!
//! Scripts are Python (`--script`), but Python never touches HTTP: the
//! engine owns connections, parsing, timing and stats, and a script's
//! `client.get()` hands the request to it.

#[cfg(feature = "core")]
use apptcp as _;

mod engine;
mod http;
#[cfg(feature = "js")]
mod js;
mod proto;
#[cfg(feature = "python")]
mod py;
mod report;
mod server;
mod stats;
#[cfg(any(feature = "python", feature = "js"))]
mod ws;

use clap::{Args, Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::rc::Rc;
use std::time::Duration;

#[derive(Parser)]
#[command(name = "volley", version, about = "A fast HTTP load generator: one pinned event loop per core, scripted in Python")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run a load test against a URL.
    Run(Box<RunArgs>),
    /// Serve a small fast target to test against.
    Serve(ServeArgs),
    /// Merge the `volley-part` lines of `run --part` processes into one
    /// report. Reads the files named (a console log will do), or stdin.
    Merge(MergeArgs),
}

#[derive(Args)]
struct MergeArgs {
    files: Vec<PathBuf>,
    /// Also write the results as JSON to this file.
    #[arg(long)]
    json: Option<PathBuf>,
}

#[derive(Args, Serialize, Deserialize, Clone, Debug)]
pub struct RunArgs {
    /// Base URL (http://host:port/path). With a script, its paths are relative to the host.
    pub url: String,
    /// Connections in all, one per virtual user, spread across the workers.
    #[arg(short = 'c', long, default_value_t = 64)]
    pub connections: usize,
    /// How long to run: 10s, 2m, 500ms.
    #[arg(short = 'd', long, default_value = "10s", value_parser = parse_duration)]
    pub duration: Duration,
    /// Worker processes (default: one per CPU, or one per --cpus entry).
    #[arg(short = 'w', long)]
    pub workers: Option<usize>,
    /// CPUs to pin the workers to, e.g. 0,1 (one worker each).
    #[arg(long, value_delimiter = ',')]
    pub cpus: Vec<usize>,
    /// Do not pin workers to CPUs.
    #[arg(long)]
    pub no_pin: bool,
    /// Open model: start this many iterations per second in all, on a fixed
    /// schedule, whatever the server's latency. Without it, each VU starts its
    /// next iteration when the last one ends (closed model).
    #[arg(short = 'R', long)]
    pub rate: Option<f64>,
    /// A script. Python (.py): a `scenario` (declared once, looped natively)
    /// or `volley.User` classes with async tasks. JavaScript (.js, .mjs): an
    /// exported `scenario`, or a default async function (one iteration).
    #[arg(short = 's', long)]
    pub script: Option<PathBuf>,
    /// Method, without a script.
    #[arg(short = 'X', long, default_value = "GET")]
    pub method: String,
    /// Header "Name: value", without a script; repeatable.
    #[arg(short = 'H', long = "header")]
    pub headers: Vec<String>,
    /// Request body, without a script.
    #[arg(long)]
    pub body: Option<String>,
    /// HTTP version: 1 (HTTP/1.1), 2 (HTTP/2; h2c on http://), 3 (HTTP/3, https:// only).
    #[arg(long = "http", value_enum, default_value = "1")]
    pub proto: proto::Proto,
    /// HTTP/1.1 client: volley's own, or hyper's.
    #[arg(long, value_enum, default_value = "volley")]
    pub h1: proto::H1Client,
    /// Do not verify the server's TLS certificate.
    #[arg(short = 'k', long)]
    pub insecure: bool,
    /// Per-request timeout.
    #[arg(long, default_value = "30s", value_parser = parse_duration)]
    pub timeout: Duration,
    /// Also write the results as JSON to this file.
    #[arg(long)]
    pub json: Option<PathBuf>,
    /// Run this long first, unrecorded (connections opened, caches warm).
    #[arg(long, default_value = "0s", value_parser = parse_duration)]
    pub warmup: Duration,
    /// Run only part I of N (counting from 0) in this process, with no
    /// worker processes: its share of the connections and of the rate. It
    /// prints one `volley-part` line for `volley merge`. For machines with
    /// no fork, such as the isolation core, where each part is a process
    /// pinned to its own core.
    #[arg(long, value_parser = parse_part)]
    pub part: Option<(usize, usize)>,
}

pub fn parse_part(s: &str) -> Result<(usize, usize), String> {
    let (i, n) = s.split_once('/').ok_or(format!("bad part {s}: want I/N, such as 0/4"))?;
    let (i, n): (usize, usize) = (i.trim().parse().map_err(|_| format!("bad part {s}"))?, n.trim().parse().map_err(|_| format!("bad part {s}"))?);
    if n == 0 || i >= n {
        return Err(format!("bad part {s}: want I < N"));
    }
    Ok((i, n))
}

#[derive(Args)]
struct ServeArgs {
    #[arg(short = 'p', long, default_value_t = 8080)]
    port: u16,
    #[arg(long, default_value = "127.0.0.1")]
    bind: String,
    /// Threads (default: one per CPU, or one per --cpus entry).
    #[arg(short = 'w', long)]
    workers: Option<usize>,
    /// CPUs to pin the threads to, e.g. 2,3.
    #[arg(long, value_delimiter = ',')]
    cpus: Vec<usize>,
    /// TLS with a self-signed certificate (HTTP/1.1 and HTTP/2), and
    /// HTTP/3 on the same port number over UDP.
    #[arg(long)]
    tls: bool,
}

pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    let (num, mul) = if let Some(n) = s.strip_suffix("ms") {
        (n, 0.001)
    } else if let Some(n) = s.strip_suffix('s') {
        (n, 1.0)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60.0)
    } else if let Some(n) = s.strip_suffix('h') {
        (n, 3600.0)
    } else {
        (s, 1.0)
    };
    let v: f64 = num.trim().parse().map_err(|_| format!("bad duration: {s}"))?;
    if v < 0.0 {
        return Err(format!("bad duration: {s}"));
    }
    Ok(Duration::from_secs_f64(v * mul))
}

pub fn pin_to(cpu: usize) {
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut set);
        if libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) != 0 {
            eprintln!("volley: could not pin to cpu {cpu}: {}", std::io::Error::last_os_error());
        }
    }
}

fn raise_nofile() {
    unsafe {
        let mut r: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) == 0 && r.rlim_cur < r.rlim_max {
            r.rlim_cur = r.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &r);
        }
    }
}

fn ncpus() -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1)
}

/// What the coordinator tells one worker.
#[derive(Serialize, Deserialize)]
struct WorkerJob {
    args: RunArgs,
    index: usize,
    workers: usize,
    conns: usize,
    vu_base: usize,
    rate: Option<f64>,
    cpu: Option<usize>,
}

impl WorkerJob {
    /// Worker `i` of `n`: its share of the connections (and their VU
    /// numbers) and of the rate.
    fn new(a: &RunArgs, i: usize, n: usize, cpu: Option<usize>) -> WorkerJob {
        let share = |k: usize| a.connections / n + usize::from(k < a.connections % n);
        let vu_base = (0..i).map(share).sum();
        WorkerJob { args: a.clone(), index: i, workers: n, conns: share(i), vu_base, rate: a.rate.map(|r| r / n as f64), cpu }
    }
}

/// What `run --part` prints, one line, for `volley merge`.
#[derive(Serialize, Deserialize)]
struct Part {
    args: RunArgs,
    index: usize,
    workers: usize,
    stats: stats::WireStats,
}

const PART_TAG: &str = "volley-part ";

pub struct ParsedUrl {
    pub addr: SocketAddr,
    /// host[:port] as written, for Host and :authority.
    pub authority: String,
    /// The host alone, for TLS server names.
    pub hostname: String,
    pub https: bool,
    pub path: String,
}

pub fn parse_url(u: &str) -> Result<ParsedUrl, String> {
    let url = url::Url::parse(u).map_err(|e| format!("bad url {u}: {e}"))?;
    let https = match url.scheme() {
        "http" => false,
        "https" => true,
        s => return Err(format!("want http:// or https://, not {s}://")),
    };
    let h = url.host_str().ok_or("url has no host")?.to_string();
    let port = url.port_or_known_default().unwrap_or(80);
    let addr = (h.trim_matches(|c| c == '[' || c == ']'), port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve {h}: {e}"))?
        .next()
        .ok_or(format!("cannot resolve {h}"))?;
    let authority = match url.port() {
        Some(p) => format!("{h}:{p}"),
        None => h.clone(),
    };
    let mut path = url.path().to_string();
    if let Some(q) = url.query() {
        path.push('?');
        path.push_str(q);
    }
    Ok(ParsedUrl { addr, authority, hostname: h, https, path })
}

fn main() {
    if std::env::var_os("VOLLEY_WORKER").is_some() {
        std::process::exit(worker_main());
    }
    let cli = Cli::parse();
    let code = match cli.cmd {
        Cmd::Run(a) if a.part.is_some() => run_part(*a),
        Cmd::Run(a) => coordinate(*a),
        Cmd::Merge(m) => merge(m),
        Cmd::Serve(s) => {
            let addr: SocketAddr = match format!("{}:{}", s.bind, s.port).parse() {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("volley serve: bad address: {e}");
                    std::process::exit(2);
                }
            };
            raise_nofile();
            let cpus: Vec<Option<usize>> = if !s.cpus.is_empty() {
                s.cpus.iter().map(|&c| Some(c)).collect()
            } else {
                let n = s.workers.unwrap_or_else(ncpus);
                (0..n).map(|i| if s.workers.is_none() { Some(i % ncpus()) } else { None }).collect()
            };
            match server::serve(addr, cpus, s.tls) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("volley serve: {e}");
                    1
                }
            }
        }
    };
    std::process::exit(code);
}

fn coordinate(a: RunArgs) -> i32 {
    if let Err(e) = parse_url(&a.url) {
        eprintln!("volley: {e}");
        return 2;
    }
    let mut n = if !a.cpus.is_empty() { a.cpus.len() } else { a.workers.unwrap_or_else(ncpus) };
    n = n.clamp(1, a.connections.max(1));
    let cpus: Vec<Option<usize>> = (0..n)
        .map(|i| {
            if a.no_pin {
                None
            } else if !a.cpus.is_empty() {
                Some(a.cpus[i])
            } else {
                Some(i % ncpus())
            }
        })
        .collect();

    let exe = std::env::current_exe().expect("current_exe");
    let mut children = Vec::new();
    for (i, cpu) in cpus.iter().enumerate() {
        let job = WorkerJob::new(&a, i, n, *cpu);
        let mut ch = Command::new(&exe)
            .env("VOLLEY_WORKER", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn worker");
        let mut stdin = ch.stdin.take().unwrap();
        writeln!(stdin, "{}", serde_json::to_string(&job).unwrap()).unwrap();
        let out = BufReader::new(ch.stdout.take().unwrap());
        children.push((ch, stdin, out));
    }

    // Every worker loads its script and resolves the target first; the
    // clock starts for all of them at once.
    let mut failed = false;
    for (_, _, out) in children.iter_mut() {
        let mut line = String::new();
        let _ = out.read_line(&mut line);
        if line.trim() != "ready" {
            let msg = line.trim().strip_prefix("error ").unwrap_or(line.trim());
            if !failed {
                eprintln!("volley: worker failed to start: {}", if msg.is_empty() { "it exited" } else { msg });
            }
            failed = true;
        }
    }
    if failed {
        for (mut ch, _, _) in children {
            let _ = ch.kill();
            let _ = ch.wait();
        }
        return 1;
    }
    for (_, stdin, _) in children.iter_mut() {
        let _ = writeln!(stdin, "go");
        let _ = stdin.flush();
    }

    let mut merged = stats::Merged::new();
    let mut ok = true;
    for (mut ch, _, mut out) in children {
        let mut line = String::new();
        let _ = out.read_line(&mut line);
        match line.trim().strip_prefix("result ").map(serde_json::from_str::<stats::WireStats>) {
            Some(Ok(w)) => merged.add(&w),
            _ => {
                eprintln!("volley: a worker sent no result: {}", line.trim());
                ok = false;
            }
        }
        let _ = ch.wait();
    }
    report::print(&a, n, &cpus, &merged);
    if let Some(p) = &a.json {
        if let Err(e) = std::fs::write(p, report::json(&a, n, &merged)) {
            eprintln!("volley: cannot write {}: {e}", p.display());
        }
    }
    if ok {
        0
    } else {
        1
    }
}

fn worker_main() -> i32 {
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
    }
    let stdin = std::io::stdin();
    let mut line = String::new();
    stdin.lock().read_line(&mut line).unwrap_or(0);
    let job: WorkerJob = match serde_json::from_str(&line) {
        Ok(j) => j,
        Err(e) => {
            println!("error bad job: {e}");
            return 2;
        }
    };
    let ready = || {
        println!("ready");
        let mut go = String::new();
        std::io::stdin().lock().read_line(&mut go).unwrap_or(0);
        go.trim() == "go"
    };
    match run_job(&job, ready) {
        Ok(Some(w)) => {
            println!("result {}", serde_json::to_string(&w).unwrap());
            let _ = std::io::stdout().flush();
            // Leave now: the scripting runtimes need not be torn down VU by VU.
            std::process::exit(0)
        }
        Ok(None) => 1,
        Err(m) => {
            println!("error {}", m.replace('\n', " | "));
            2
        }
    }
}

/// `run --part I/N`: one worker, in this process.
fn run_part(a: RunArgs) -> i32 {
    let (i, n) = a.part.unwrap();
    let cpu = if a.no_pin { None } else { a.cpus.get(i).or(a.cpus.first()).copied() };
    let job = WorkerJob::new(&a, i, n, cpu);
    match run_job(&job, || true) {
        Ok(Some(w)) => {
            let part = Part { args: a, index: i, workers: n, stats: w };
            // One write of the whole line: parts on other cores print to
            // the same console, and a write is never split between them.
            let line = format!("{PART_TAG}{}\n", serde_json::to_string(&part).unwrap());
            let out = std::io::stdout();
            let mut out = out.lock();
            let _ = out.write_all(line.as_bytes());
            let _ = out.flush();
            std::process::exit(0)
        }
        Ok(None) => 1,
        Err(m) => {
            eprintln!("volley: part {i}/{n}: {m}");
            2
        }
    }
}

fn merge(m: MergeArgs) -> i32 {
    let mut text = String::new();
    if m.files.is_empty() {
        use std::io::Read;
        let _ = std::io::stdin().read_to_string(&mut text);
    } else {
        for f in &m.files {
            match std::fs::read(f) {
                Ok(b) => text.push_str(&String::from_utf8_lossy(&b)),
                Err(e) => {
                    eprintln!("volley merge: {}: {e}", f.display());
                    return 2;
                }
            }
        }
    }
    let mut parts: Vec<Part> = Vec::new();
    for line in text.lines() {
        let Some(at) = line.find(PART_TAG) else { continue };
        match serde_json::from_str::<Part>(line[at + PART_TAG.len()..].trim()) {
            Ok(p) => parts.push(p),
            Err(e) => eprintln!("volley merge: a part line that does not parse: {e}"),
        }
    }
    let Some(first) = parts.first() else {
        eprintln!("volley merge: no volley-part lines");
        return 1;
    };
    let (a, n) = (first.args.clone(), first.workers);
    let mut seen = vec![false; n];
    let mut merged = stats::Merged::new();
    for p in &parts {
        if p.workers != n || p.index >= n || seen[p.index] {
            eprintln!("volley merge: part {}/{} does not fit with {n} parts (or came twice); left out", p.index, p.workers);
            continue;
        }
        seen[p.index] = true;
        merged.add(&p.stats);
    }
    let missing: Vec<String> = seen.iter().enumerate().filter(|(_, s)| !**s).map(|(i, _)| i.to_string()).collect();
    report::print(&a, n, &[], &merged);
    if let Some(p) = &m.json {
        if let Err(e) = std::fs::write(p, report::json(&a, n, &merged)) {
            eprintln!("volley merge: cannot write {}: {e}", p.display());
        }
    }
    if missing.is_empty() {
        0
    } else {
        eprintln!("volley merge: parts missing: {} of {n}", missing.join(", "));
        1
    }
}

/// One worker's run: load, then `ready` (false: give up), then the test.
/// `Ok(None)`: not started.
fn run_job(job: &WorkerJob, ready: impl FnOnce() -> bool) -> Result<Option<stats::WireStats>, String> {
    if let Some(c) = job.cpu {
        pin_to(c);
    }
    raise_nofile();
    let a = &job.args;
    let url = parse_url(&a.url)?;
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let local = tokio::task::LocalSet::new();
    let _guard = rt.enter();

    let dialer = proto::Dialer::new(url.addr, url.authority.clone(), &url.hostname, url.https, a.proto, a.h1, a.insecure)?;
    let ctx = Rc::new(engine::Ctx::new(dialer, job.index, job.workers, a.timeout, job.rate));

    let runner: Rc<dyn engine::VuRunner> = match &a.script {
        None => {
            let mut headers = Vec::new();
            for h in &a.headers {
                match h.split_once(':') {
                    Some((k, v)) => headers.push((k.trim().to_string(), v.trim().to_string())),
                    None => return Err(format!("bad header {h:?}, want \"Name: value\"")),
                }
            }
            let sc = engine::Scenario::single(&a.method.to_uppercase(), &url.path, headers, a.body.clone());
            Rc::new(engine::ScenarioRunner::new(sc, &ctx)?)
        }
        Some(p) if matches!(p.extension().and_then(|e| e.to_str()), Some("js" | "mjs")) => {
            #[cfg(feature = "js")]
            {
                js::load(p, &ctx, job.index)?
            }
            #[cfg(not(feature = "js"))]
            return Err("this build of volley has no JavaScript (built without the `js` feature)".into());
        }
        Some(p) => {
            #[cfg(feature = "python")]
            {
                py::load(p, &ctx, job.index)?
            }
            #[cfg(not(feature = "python"))]
            return Err(format!("this build of volley has no Python (built without the `python` feature): {}", p.display()));
        }
    };

    if !ready() {
        return Ok(None);
    }

    ctx.begin(a.warmup + a.duration);
    let start = ctx.start.get();
    let deadline = ctx.deadline.get();
    // Every VU is polled from one task: a wakeup goes straight to the VU,
    // with no task scheduling in between. (The LocalSet is for helper tasks,
    // such as an HTTP/2 connection's driver.)
    let mut vus: futures_util::stream::FuturesUnordered<_> = (0..job.conns).map(|i| runner.vu(ctx.clone(), job.vu_base + i)).collect();
    let warm = a.warmup;
    let c2 = ctx.clone();
    local.block_on(&rt, async {
        use futures_util::StreamExt;
        // After the warm-up, start counting again from zero.
        let reset = async move {
            if !warm.is_zero() {
                tokio::time::sleep_until(start + warm).await;
                c2.stats.borrow_mut().reset();
            }
            std::future::pending::<()>().await
        };
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {}
            _ = async { while vus.next().await.is_some() {} } => {}
            _ = reset => {}
        }
    });
    // Dropping the loop drops every VU, and any request still in flight.
    drop(vus);
    drop(local);
    let w = ctx.stats.borrow().to_wire();
    Ok(Some(w))
}

#[cfg(test)]
mod tests {
    use super::*;

    impl RunArgs {
        fn parse_from_test(argv: &[&str]) -> RunArgs {
            #[derive(Parser)]
            struct T {
                #[command(flatten)]
                a: RunArgs,
            }
            T::parse_from(argv).a
        }
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("10s").unwrap(), Duration::from_secs(10));
        assert_eq!(parse_duration("250ms").unwrap(), Duration::from_millis(250));
        assert_eq!(parse_duration("2m").unwrap(), Duration::from_secs(120));
        assert_eq!(parse_duration("3").unwrap(), Duration::from_secs(3));
        assert!(parse_duration("x").is_err());
    }

    #[test]
    fn parts() {
        assert_eq!(parse_part("1/4").unwrap(), (1, 4));
        assert!(parse_part("4/4").is_err());
        assert!(parse_part("0/0").is_err());
        assert!(parse_part("x").is_err());
        let a = RunArgs::parse_from_test(&["volley", "http://127.0.0.1:1/", "-c", "10"]);
        let jobs: Vec<WorkerJob> = (0..3).map(|i| WorkerJob::new(&a, i, 3, None)).collect();
        assert_eq!(jobs.iter().map(|j| (j.conns, j.vu_base)).collect::<Vec<_>>(), vec![(4, 0), (3, 4), (3, 7)]);
    }

    #[test]
    fn urls() {
        let u = parse_url("http://127.0.0.1:8080/a?b=1").unwrap();
        assert_eq!(u.authority, "127.0.0.1:8080");
        assert!(!u.https);
        assert_eq!(u.path, "/a?b=1");
        assert_eq!(parse_url("http://127.0.0.1").unwrap().path, "/");
        assert!(parse_url("https://127.0.0.1").unwrap().https);
        assert!(parse_url("ftp://127.0.0.1").is_err());
    }
}
