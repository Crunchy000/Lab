//! `objects s3://BUCKET[/PREFIX]?endpoint=A.B.C.D:PORT[&region=R]
//! [max_mib=N]` (Cargo.toml): the machine's objects task (`role=objects`,
//! `CAPABI.md`, "Object storage"), a capability task.
//!
//! Each run whose tenant may use object storage (`obj=` on its line) opens a
//! link here with `obj_open`; the core has written its tag (the tenant's
//! number and name) before the run holds the link. The run writes one call
//! (`objproto`: a get, head, put, delete or listing of a key); this task
//! puts the key beneath that tenant's own prefix,
//!
//! ```text
//! s3://BUCKET/PREFIX/T/KEY     T: the tenant's number, from the core's tag
//! ```
//!
//! makes the call on the store over its own TCP (`s3cap`, signed with
//! SigV4 over the verified SHA-256) at the one address its `out=` names,
//! and writes back the answer (`objproto::answer`, read by a runtime as a
//! `fetch()`'s is). Every registry line with the same `tenant=` shares that
//! space; no tenant reaches another's, whatever it writes: the tenant comes
//! only from the core's tag, a key is checked (`objproto::key_ok`: no
//! empty, `.` or `..` part, so not even a store that resolves them leaves
//! the prefix), and a listing keeps only the keys beneath it.
//!
//! The store's keys come from `AWS_ACCESS_KEY_ID` and
//! `AWS_SECRET_ACCESS_KEY` (an `env=` file under this task's own
//! `/secrets/T/`). No tenant holds them, and this task parses nothing from
//! the internet: only the runs' calls (strictly, `objproto`, fuzzed) and
//! the store's answers.
//!
//! It logs each call as `tenant T NAME: METHOD -> status`, never its key,
//! which may carry a tenant's secrets. Limits: `max_mib` (8 by default) an
//! object, 32 calls at once and 8 for one tenant (429 past them), 30 s for
//! the store to answer, 30 s for a run to write its call.

#![no_std]
#![no_main]

extern crate alloc;

extern crate caprt;

caprt::entry!("objects", main);

use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;

use caprt::exec::{self, Exec};
use caprt::link::Link;
use caprt::net;
use caprt::rt::{self, now_us, Global};
use objproto::{Call, Cond, Parse};
use s3cap::s3::S3;

/// The listener (`listen=`), the first descriptor after stdio.
const LISTENER: u32 = 3;
/// How long a run has to write its call.
const CALL_S: u64 = 30;
/// Calls under way at once, and for one tenant.
const MAX_ACTIVE: usize = 32;
const MAX_TENANT: usize = 8;

struct Cfg {
    store: S3,
    max_body: usize,
}

/// Links taken from the listener, for the main loop to start a task on.
static NEW: Global<Vec<Link>> = Global::new(Vec::new());
/// Calls under way: (tenant, count).
static ACTIVE: Global<Vec<(u8, usize)>> = Global::new(Vec::new());

fn main() {
    let args = rt::args();
    let mut url = None;
    let mut max_mib = 8usize;
    for a in args.iter().skip(1) {
        let bad = || -> ! {
            rt::print(format!("objects: {a}: not a word it takes (s3://BUCKET[/PREFIX]?endpoint=A.B.C.D:PORT[&region=R] max_mib=N)\n").as_bytes());
            capabi::proc_exit(2)
        };
        if a.starts_with("s3://") {
            url = Some(a.clone());
        } else if let Some(v) = a.strip_prefix("max_mib=") {
            max_mib = v.parse().ok().filter(|&n| (1..=64).contains(&n)).unwrap_or_else(|| bad());
        } else if a == "role=objects" {
            // The core's (links_setup), and so on its argv too.
        } else {
            bad();
        }
    }
    let Some(url) = url else {
        rt::print(b"objects: give the store, s3://BUCKET[/PREFIX]?endpoint=A.B.C.D:PORT\n");
        capabi::proc_exit(2);
    };
    let store = match S3::parse(&url, rt::env) {
        Ok(s) => s,
        Err(e) => {
            rt::print(format!("objects: {e}\n").as_bytes());
            capabi::proc_exit(2);
        }
    };
    let netfd = match capabi::net_open() {
        Ok(fd) => fd,
        Err(e) => {
            rt::print(format!("objects: no network descriptor (tcp=own): {}\n", rt::errno_name(e)).as_bytes());
            capabi::proc_exit(2);
        }
    };
    if let Err(e) = net::Stack::start(netfd, 0) {
        rt::print(format!("objects: network: {}\n", rt::errno_name(e)).as_bytes());
        capabi::proc_exit(2);
    }
    rt::print(format!("objects: taking object calls on its listener; each tenant T's objects beneath {}T/ at {}; at most {max_mib} MiB an object\n", store.prefix(), store.host()).as_bytes());
    let cfg = Rc::new(Cfg { store, max_body: max_mib << 20 });
    let mut ex = Exec::new();
    ex.spawn(async {
        loop {
            match Link::accept(LISTENER).await {
                Ok(l) => NEW.with(|q| q.push(l)),
                Err(e) => {
                    rt::print(format!("objects: accept: {}\n", rt::errno_name(e)).as_bytes());
                    exec::sleep_until(now_us() + 100_000).await;
                }
            }
        }
    });
    let mut take = true;
    loop {
        net::with(|st| st.drive(take));
        let ran = ex.run();
        let new: Vec<Link> = NEW.with(core::mem::take);
        let started = !new.is_empty();
        for l in new {
            ex.spawn(serve(cfg.clone(), l));
        }
        if ran || started {
            take = false;
            continue;
        }
        let until = net::with(|st| st.next_us());
        take = exec::wait(netfd, until);
        take |= until <= now_us();
    }
}

/// A call under way for tenant `t`: counted while it lives.
struct Slot(u8);

impl Slot {
    fn take(t: u8) -> Option<Slot> {
        ACTIVE.with(|a| {
            let all: usize = a.iter().map(|&(_, n)| n).sum();
            let mine = a.iter().find(|&&(x, _)| x == t).map_or(0, |&(_, n)| n);
            if all >= MAX_ACTIVE || mine >= MAX_TENANT {
                return None;
            }
            match a.iter_mut().find(|(x, _)| *x == t) {
                Some((_, n)) => *n += 1,
                None => a.push((t, 1)),
            }
            Some(Slot(t))
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        ACTIVE.with(|a| {
            if let Some((_, n)) = a.iter_mut().find(|(x, _)| *x == self.0) {
                *n -= 1;
            }
            a.retain(|&(_, n)| n > 0);
        });
    }
}

/// Read some of the link into `inb`; false at its end or past `until`.
async fn more(link: &Link, inb: &mut Vec<u8>, until: u64) -> bool {
    let mut b = alloc::vec![0u8; 64 << 10];
    match exec::deadline(until, link.read(&mut b)).await {
        Some(Ok(n)) if n > 0 => {
            inb.extend_from_slice(&b[..n]);
            true
        }
        _ => false,
    }
}

async fn serve(cfg: Rc<Cfg>, link: Link) {
    let t0 = now_us();
    let until = t0 + CALL_S * 1_000_000;
    let mut inb: Vec<u8> = Vec::new();
    // The core's tag: whose call this is.
    let (tenant, name, at) = loop {
        match objproto::tag(&inb) {
            Some(Ok(x)) => break x,
            Some(Err(())) => {
                rt::print(b"objects: a link without the core's tag: dropped\n");
                return;
            }
            None => {
                if !more(&link, &mut inb, until).await {
                    return;
                }
            }
        }
    };
    let call = loop {
        match objproto::parse_call(&inb[at..], cfg.max_body) {
            Parse::Done(c, _) => break c,
            Parse::Bad(status, why) => {
                rt::print(format!("objects: tenant {tenant} {name}: refused its call ({status}): {why}\n").as_bytes());
                let _ = link.write_all(&objproto::refusal(status, why)).await;
                link.shutdown();
                return;
            }
            Parse::More => {
                if !more(&link, &mut inb, until).await {
                    return;
                }
            }
        }
    };
    drop(inb);
    let what = call.what();
    let Some(_slot) = Slot::take(tenant) else {
        rt::print(format!("objects: tenant {tenant} {name}: {what}: too many at once\n").as_bytes());
        let _ = link.write_all(&objproto::refusal(429, "too many object calls at once")).await;
        link.shutdown();
        return;
    };
    let ans = make(&cfg, tenant, call).await;
    let status = ans.get(9..12).and_then(|s| core::str::from_utf8(s).ok()).unwrap_or("?");
    rt::print(format!("objects: tenant {tenant} {name}: {what} -> {status}, {} bytes in {} ms\n", ans.len(), (now_us() - t0) / 1000).as_bytes());
    let _ = link.write_all(&ans).await;
    link.shutdown();
}

/// The fields of an object, from the store's answer.
fn fields_of<'a>(r: &'a s3cap::s3::Response, size: &'a str) -> Vec<(&'static str, &'a str)> {
    let mut f = alloc::vec![("size", size)];
    for (ours, theirs) in [("etag", "etag"), ("content-type", "content-type"), ("last-modified", "last-modified")] {
        if let Some(v) = r.header(theirs) {
            f.push((ours, v));
        }
    }
    f
}

/// Why the store could not be asked, or did not answer as it should.
fn unreachable(e: &str) -> Vec<u8> {
    if e.ends_with("an answer too large") {
        return objproto::refusal(413, "the object is larger than the objects task takes (max_mib=)");
    }
    objproto::refusal(503, "the object store did not answer; try again")
}

fn odd(st: u16) -> Vec<u8> {
    objproto::refusal(502, &format!("the object store answered {st}"))
}

/// Make `call` on the store for tenant `t`: the answer for the run.
async fn make(cfg: &Cfg, t: u8, call: Call) -> Vec<u8> {
    let s = &cfg.store;
    // Every key beneath the tenant's own prefix (`T/`, beneath the store's).
    let key = |k: &str| format!("{t}/{k}");
    match call {
        Call::Get { key: k } => match s.object("GET", &key(&k), &[], b"", cfg.max_body).await {
            Ok(r) if r.status == 200 => {
                let size = format!("{}", r.body.len());
                objproto::answer(200, &fields_of(&r, &size), &r.body)
            }
            Ok(r) if r.status == 404 => objproto::refusal(404, "no such object"),
            Ok(r) => odd(r.status),
            Err(e) => unreachable(&e),
        },
        Call::Head { key: k } => match s.object("HEAD", &key(&k), &[], b"", 0).await {
            Ok(r) if r.status == 200 => {
                let size = String::from(r.header("content-length").unwrap_or("0"));
                objproto::answer(200, &fields_of(&r, &size), b"")
            }
            Ok(r) if r.status == 404 => objproto::refusal(404, "no such object"),
            Ok(r) => odd(r.status),
            Err(e) => unreachable(&e),
        },
        Call::Put { key: k, body, content_type, cond } => {
            let mut extra: Vec<(String, String)> = Vec::new();
            if let Some(ct) = content_type {
                extra.push((String::from("content-type"), ct));
            }
            match cond {
                Cond::Any => {}
                Cond::Match(e) => extra.push((String::from("if-match"), e)),
                Cond::Absent => extra.push((String::from("if-none-match"), String::from("*"))),
            }
            match s.object("PUT", &key(&k), &extra, &body, 64 << 10).await {
                Ok(r) if matches!(r.status, 200 | 201 | 204) => {
                    let size = format!("{}", body.len());
                    let mut f = alloc::vec![("size", size.as_str())];
                    if let Some(e) = r.header("etag") {
                        f.push(("etag", e));
                    }
                    objproto::answer(200, &f, b"")
                }
                Ok(r) if r.status == 412 || r.status == 409 => objproto::refusal(412, "the object is not as the condition asked"),
                Ok(r) => odd(r.status),
                Err(e) => unreachable(&e),
            }
        }
        Call::Delete { key: k } => match s.object("DELETE", &key(&k), &[], b"", 64 << 10).await {
            // Gone, whether it was there or not (S3's 204 either way).
            Ok(r) if matches!(r.status, 200 | 204 | 404) => objproto::answer(204, &[], b""),
            Ok(r) => odd(r.status),
            Err(e) => unreachable(&e),
        },
        Call::List { prefix, after, limit, delimiter } => {
            let mine = format!("{}{t}/", s.prefix());
            let mut q = alloc::vec![
                (String::from("list-type"), String::from("2")),
                (String::from("prefix"), format!("{mine}{prefix}")),
                (String::from("max-keys"), format!("{limit}")),
            ];
            if let Some(a) = after {
                q.push((String::from("start-after"), format!("{mine}{a}")));
            }
            if delimiter {
                q.push((String::from("delimiter"), String::from("/")));
            }
            match s.bucket_get(&q).await {
                Ok(r) if r.status == 200 => match core::str::from_utf8(&r.body).ok().and_then(|x| objproto::parse_listing(x, &mine).ok()) {
                    Some(l) => objproto::answer(200, &[("content-type", "application/json")], objproto::list_json(&l).as_bytes()),
                    None => objproto::refusal(502, "the object store's listing was not one this task reads"),
                },
                Ok(r) => odd(r.status),
                Err(e) => unreachable(&e),
            }
        }
    }
}
