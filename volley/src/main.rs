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
    Run(RunArgs),
    /// Serve a small fast target to test against.
    Serve(ServeArgs),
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
        Cmd::Run(a) => coordinate(a),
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
    let mut vu_base = 0;
    for (i, cpu) in cpus.iter().enumerate() {
        let conns = a.connections / n + usize::from(i < a.connections % n);
        let job = WorkerJob { args: a.clone(), index: i, workers: n, conns, vu_base, rate: a.rate.map(|r| r / n as f64), cpu: *cpu };
        vu_base += conns;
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
    if let Some(c) = job.cpu {
        pin_to(c);
    }
    raise_nofile();
    let a = &job.args;
    let fail = |m: String| {
        println!("error {}", m.replace('\n', " | "));
        2
    };
    let url = match parse_url(&a.url) {
        Ok(u) => u,
        Err(e) => return fail(e),
    };
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let local = tokio::task::LocalSet::new();
    let _guard = rt.enter();

    let dialer = match proto::Dialer::new(url.addr, url.authority.clone(), &url.hostname, url.https, a.proto, a.h1, a.insecure) {
        Ok(d) => d,
        Err(e) => return fail(e),
    };
    let ctx = Rc::new(engine::Ctx::new(
        dialer,
        job.index,
        job.workers,
        a.timeout,
        job.rate,
    ));

    let runner: Rc<dyn engine::VuRunner> = match &a.script {
        None => {
            let mut headers = Vec::new();
            for h in &a.headers {
                match h.split_once(':') {
                    Some((k, v)) => headers.push((k.trim().to_string(), v.trim().to_string())),
                    None => return fail(format!("bad header {h:?}, want \"Name: value\"")),
                }
            }
            let sc = engine::Scenario::single(&a.method.to_uppercase(), &url.path, headers, a.body.clone());
            match engine::ScenarioRunner::new(sc, &ctx) {
                Ok(r) => Rc::new(r),
                Err(e) => return fail(e),
            }
        }
        Some(p) if matches!(p.extension().and_then(|e| e.to_str()), Some("js" | "mjs")) => {
            #[cfg(feature = "js")]
            match js::load(p, &ctx, job.index) {
                Ok(r) => r,
                Err(e) => return fail(e),
            }
            #[cfg(not(feature = "js"))]
            return fail("this build of volley has no JavaScript (built without the `js` feature)".into());
        }
        Some(p) => {
            #[cfg(feature = "python")]
            match py::load(p, &ctx, job.index) {
                Ok(r) => r,
                Err(e) => return fail(e),
            }
            #[cfg(not(feature = "python"))]
            return fail(format!("this build of volley has no Python (built without the `python` feature): {}", p.display()));
        }
    };

    println!("ready");
    let mut go = String::new();
    stdin.lock().read_line(&mut go).unwrap_or(0);
    if go.trim() != "go" {
        return 1;
    }

    ctx.begin(a.duration);
    let deadline = ctx.deadline.get();
    // Every VU is polled from one task: a wakeup goes straight to the VU,
    // with no task scheduling in between. (The LocalSet is for helper tasks,
    // such as an HTTP/2 connection's driver.)
    let mut vus: futures_util::stream::FuturesUnordered<_> = (0..job.conns).map(|i| runner.vu(ctx.clone(), job.vu_base + i)).collect();
    local.block_on(&rt, async {
        use futures_util::StreamExt;
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {}
            _ = async { while vus.next().await.is_some() {} } => {}
        }
    });
    // Dropping the loop drops every VU, and any request still in flight.
    drop(local);
    let w = ctx.stats.borrow().to_wire();
    println!("result {}", serde_json::to_string(&w).unwrap());
    let _ = std::io::stdout().flush();
    // Leave now: the scripting runtimes need not be torn down VU by VU.
    std::process::exit(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("10s").unwrap(), Duration::from_secs(10));
        assert_eq!(parse_duration("250ms").unwrap(), Duration::from_millis(250));
        assert_eq!(parse_duration("2m").unwrap(), Duration::from_secs(120));
        assert_eq!(parse_duration("3").unwrap(), Duration::from_secs(3));
        assert!(parse_duration("x").is_err());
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
