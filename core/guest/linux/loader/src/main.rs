//! loader: the machine's code loader. Registry tenants whose code comes
//! from object storage (`code=` on their line) get it from here: on a
//! tenant's first request the core says it is wanted (`core_codewant`),
//! and this task reads the tenant's manifest, fetches the zip it names,
//! checks it and hands its files to the core (`core_code`), which builds
//! the tenant's layer from them. It then reads the manifest again every
//! `check_s` seconds, and hands over a new version when there is one; the
//! core drops the layer built from the old once no run uses it.
//!
//! ```text
//! loader s3://BUCKET[/PREFIX]?endpoint=A.B.C.D:PORT [check_s=5] [poll_ms=20] [cache_mib=32] [max_mib=16] [unpacked_mib=64] [keys=tenants]
//!        abi=cap role=loader tcp=own out=A.B.C.D:PORT dir=/etc::/etc:ro env=/secrets/T/loader.env heap=KiB
//! ```
//!
//! A capability task (`abi=cap`, `../caprt`): every system call it makes
//! is one of the capability ABI's. The store is reached over its own TCP,
//! only at the address its `out=` names, with keys from an `env=` file (a
//! read-only key does: it only reads). Only a process the operator's
//! command line names `role=loader` may make the two calls (the verified
//! gate, `envelope::may_install_code_exec`), and the role grants nothing
//! else: no log, no LOAD (`lemma_loader_only_code`). The code the core
//! holds is kept in this task's share of the core's heap (`heap=`): that
//! is the budget for every tenant's code together.
//!
//! **Checks.** The store is not trusted: whoever can write it (the deploy
//! service's keys are enough) could otherwise make every node run any code
//! as any tenant, with its secrets. So the version the manifest names must
//! have its signed record (`tenant/NAME/V.sig`, `codezip::msg`): the head
//! of the message the tenant sent, and its signature, which must verify
//! against the tenant's own key (the `key=` on its line of the registry
//! file, read beneath the first directory granted, `dir=`, for each check,
//! as the deploy service reads it) with the same verified HSS/LMS
//! (`src/lms.rs`), and name this tenant, this version and the manifest's
//! SHA-256. A manifest naming a version below the one the core holds for
//! the tenant (an old signed record replayed, to roll it back) is refused.
//! A tenant with no `key=` gets no code from the store. Then the zip must
//! be what the manifest names (its SHA-256, the
//! verified one, against the hash in its name and the manifest), pass the
//! deploy service's own check again (`codezip::zip::check`: names,
//! methods, sizes), and unpack to exactly its headers' sizes and CRC-32s
//! (`codezip::zip::unpack`). The core parses the files once more
//! (`vfs::Tree::parse`: every name its own normal form).
//!
//! **Cache.** Zips fetched are kept here, by hash, up to `cache_mib`, so a
//! tenant whose code the core let go (another's took its room) is handed
//! it again without a fetch, and a rollback to a recent version is quick.

#![no_std]
#![no_main]

extern crate alloc;

#[macro_use]
extern crate caprt;

caprt::entry!("loader", main);

#[path = "../../../../src/sha256.rs"]
#[allow(dead_code, unused_imports, unused_variables)]
mod sha256;
#[path = "../../../../src/lms.rs"]
#[allow(dead_code, unused_imports)]
mod lms;

use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

use capabi::nr;
use caprt::exec;
use caprt::rt::{self, errno_name, now_us};
use codezip::msg::{self, Manifest};
use s3cap::s3;

const MAX_MANIFEST: usize = 4 << 10;
/// The largest signed record read: the head and a signature (the deploy
/// service takes none longer).
const MAX_SIGNED: usize = msg::HDR + (64 << 10);
/// The first directory granted (`dir=`): after stdio, as the task has no
/// listener.
const KEYS_DIR: u32 = 3;
/// After a fetch that failed, or a tenant with nothing deployed: how long
/// before it is tried again.
const RETRY_US: u64 = 2_000_000;
/// Fetches at once.
const MAX_FETCHES: usize = 4;

struct Config {
    store: s3::S3,
    check_us: u64,
    cache_bytes: usize,
    max_zip: usize,
    max_unpacked: u64,
    /// The registry file, beneath descriptor `KEYS_DIR`.
    keys: String,
}

/// The whole of the registry file (at most 1 MiB, as the core reads it).
fn read_keys_file(path: &str) -> Result<Vec<u8>, String> {
    let fd = capabi::path_open_ro(KEYS_DIR, path.as_bytes()).map_err(|e| format!("{path}: {}", errno_name(e)))?;
    let mut out = Vec::new();
    let mut b = alloc::vec![0u8; 64 << 10];
    loop {
        match capabi::fd_read(fd, &mut b) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&b[..n]),
            Err(e) => {
                let _ = capabi::fd_close(fd);
                return Err(format!("{path}: {}", errno_name(e)));
            }
        }
        if out.len() > 1 << 20 {
            let _ = capabi::fd_close(fd);
            return Err(format!("{path}: over 1 MiB"));
        }
    }
    let _ = capabi::fd_close(fd);
    Ok(out)
}

/// Did tenant `name` sign manifest `m`? Its signed record for `m`'s version
/// must name it, that version and that SHA-256, and verify against its
/// key in the registry file. The reason, if not.
async fn signed_by_tenant(cfg: &Config, name: &str, m: &Manifest) -> Result<(), String> {
    let keys = read_keys_file(&cfg.keys).map_err(|e| format!("cannot read the tenants' keys: {e}"))?;
    let Some(key) = msg::registry_key::<{ lms::HSS_PK }>(&keys, name) else {
        return Err(String::from("no key= on its line of the registry file: no code from the store runs without its signature"));
    };
    let skey = msg::sig_key(name, m.version);
    let rec = match cfg.store.get(&skey, MAX_SIGNED).await {
        Ok(Some((b, _))) => b,
        Ok(None) => return Err(format!("version {} has no signed record ({skey}): not deployed through the deploy service", m.version)),
        Err(e) => return Err(format!("its signed record: {e}")),
    };
    let (h, signed, sig) = msg::parse_signed(&rec, cfg.max_zip as u64).map_err(|why| format!("its signed record for version {}: {why}", m.version))?;
    if h.name != name || h.version != m.version || h.sha256 != m.sha256 {
        return Err(format!("its signed record for version {} names {} version {}, not what the manifest names", m.version, h.name, h.version));
    }
    if !lms::hss_verify(&key, sig, 0, sig.len(), signed, 0, signed.len()) {
        return Err(format!("version {} is not signed by its key", m.version));
    }
    Ok(())
}

/// What this task knows of one tenant (by its line in the registry file).
#[derive(Default)]
struct Tenant {
    fetching: bool,
    /// Not before (µs).
    next_us: u64,
    /// When its manifest was last read.
    checked_us: u64,
    /// The manifest's version and hash last handed over (or found to be
    /// what the core holds).
    seen: Option<(u64, [u8; 32])>,
}

struct State {
    tenants: Vec<Tenant>,
    /// Zips by hash, oldest first.
    cache: Vec<([u8; 32], Rc<Vec<u8>>)>,
    fetches: usize,
}

impl State {
    fn tenant(&mut self, line: usize) -> &mut Tenant {
        while self.tenants.len() <= line {
            self.tenants.push(Tenant::default());
        }
        &mut self.tenants[line]
    }

    fn cached(&mut self, h: &[u8; 32]) -> Option<Rc<Vec<u8>>> {
        let i = self.cache.iter().position(|(k, _)| k == h)?;
        let e = self.cache.remove(i);
        let z = e.1.clone();
        self.cache.push(e);
        Some(z)
    }

    fn keep(&mut self, h: [u8; 32], z: Rc<Vec<u8>>, max: usize) {
        if z.len() > max || self.cache.iter().any(|(k, _)| *k == h) {
            return;
        }
        self.cache.push((h, z));
        while self.cache.iter().map(|(_, z)| z.len()).sum::<usize>() > max && !self.cache.is_empty() {
            self.cache.remove(0);
        }
    }
}

/// One record of `core_codewant`.
struct Want {
    line: u32,
    flags: u32,
    version: u64,
    sha256: [u8; 32],
    name: String,
}

fn wants(buf: &mut [u8]) -> Vec<Want> {
    let n = match capabi::core_codewant(buf) {
        Ok(n) => n.min(buf.len()),
        Err(nr::EPERM) => {
            say!("loader: the core refused: this process needs role=loader");
            capabi::proc_exit(1);
        }
        Err(e) => {
            say!("loader: the core said {} to core_codewant", errno_name(e));
            return Vec::new();
        }
    };
    buf[..n]
        .chunks_exact(nr::CODE_REC)
        .map(|r| Want {
            line: u32::from_le_bytes(r[0..4].try_into().unwrap_or([0; 4])),
            flags: u32::from_le_bytes(r[4..8].try_into().unwrap_or([0; 4])),
            version: u64::from_le_bytes(r[8..16].try_into().unwrap_or([0; 8])),
            sha256: r[16..48].try_into().unwrap_or([0; 32]),
            name: r[48..112].iter().take_while(|&&c| c != 0).map(|&c| c as char).collect(),
        })
        .collect()
}

enum Outcome {
    /// Handed over, or the core holds it already.
    Done(u64, [u8; 32]),
    /// Nothing deployed for it.
    Nothing,
    Failed(String),
}

/// Read `name`'s manifest; unless the core holds what it names (`held`),
/// fetch the zip, check it, unpack it and hand it to the core.
async fn fetch(cfg: &Config, st: &RefCell<State>, line: u32, name: &str, held: Option<(u64, [u8; 32])>, seen: Option<(u64, [u8; 32])>) -> Outcome {
    let t0 = now_us();
    let m = match cfg.store.get(&msg::manifest_key(name), MAX_MANIFEST).await {
        Ok(Some((b, _))) => match Manifest::parse(&b) {
            Some(m) => m,
            None => return Outcome::Failed(String::from("its manifest is malformed")),
        },
        Ok(None) => return Outcome::Nothing,
        Err(e) => return Outcome::Failed(format!("its manifest: {e}")),
    };
    let now = (m.version, m.sha256);
    // Never back: the deploy service only ever moves a manifest to a higher
    // version (a rollback too), so a lower one is an old record replayed.
    let floor = held.map_or(0, |(v, _)| v).max(seen.map_or(0, |(v, _)| v));
    if m.version < floor {
        return Outcome::Failed(format!("its manifest names version {}, below version {floor}, which this node has run: refused", m.version));
    }
    // The core holds this code already (or the same bytes under another
    // version: a layer from them is as good).
    if held.is_some_and(|(_, h)| h == m.sha256) || seen == Some(now) && held.is_some() {
        return Outcome::Done(m.version, m.sha256);
    }
    let hx = msg::hex(&m.sha256);
    if let Err(why) = signed_by_tenant(cfg, name, &m).await {
        return Outcome::Failed(why);
    }
    let cached = st.borrow_mut().cached(&m.sha256);
    let (zip, from) = match cached {
        Some(z) => (z, "the cache"),
        None => match cfg.store.get(&msg::zip_key(name, &m.sha256), cfg.max_zip).await {
            Ok(Some((z, _))) => (Rc::new(z), "the store"),
            Ok(None) => return Outcome::Failed(format!("zip {hx}, which its manifest names, is not in the store")),
            Err(e) => return Outcome::Failed(format!("zip {hx}: {e}")),
        },
    };
    let t_get = now_us();
    if s3cap::sha256(&[&zip]) != m.sha256 {
        return Outcome::Failed(format!("zip {hx} is not what its name says (SHA-256)"));
    }
    let entries = match codezip::zip::check(&zip, cfg.max_unpacked) {
        Ok(e) => e,
        Err(why) => return Outcome::Failed(format!("zip {hx}: {why}")),
    };
    let files = match codezip::zip::unpack(&zip, &entries, cfg.max_unpacked, |d, n| miniz_oxide::inflate::decompress_to_vec_with_limit(d, n).ok()) {
        Ok(f) => f,
        Err(why) => return Outcome::Failed(format!("zip {hx}: {why}")),
    };
    st.borrow_mut().keep(m.sha256, zip.clone(), cfg.cache_bytes);
    let t_unpack = now_us();
    match capabi::core_code(line, m.version, &m.sha256, &files) {
        Ok(()) => {
            say!(
                "loader: {name}: version {} ({} files, {} KiB, sha256 {}...) handed to the core: {} us from {from}, {} us to check and unpack, {} us to hand over",
                m.version,
                entries.iter().filter(|e| !e.dir).count(),
                files.len() / 1024,
                &hx[..12],
                t_get.saturating_sub(t0),
                t_unpack.saturating_sub(t_get),
                now_us().saturating_sub(t_unpack)
            );
            Outcome::Done(m.version, m.sha256)
        }
        Err(nr::ENOMEM) => Outcome::Failed(String::from("the core has no room for it now (every tenant's code together is over this task's heap= or tenant_heap= share)")),
        Err(e) => Outcome::Failed(format!("the core refused it ({})", errno_name(e))),
    }
}

fn main() {
    let args = rt::args();
    let usage = "loader: usage: loader s3://BUCKET[/PREFIX]?endpoint=A.B.C.D:PORT [check_s=5] [poll_ms=20] [cache_mib=32] [max_mib=16] [unpacked_mib=64] [keys=tenants]";
    let (mut store, mut check_s, mut poll_ms, mut cache_mib, mut max_mib, mut unpacked_mib) = (None, 5u64, 20u64, 32usize, 16usize, 64u64);
    let mut keys = String::from("tenants");
    for a in args.iter().skip(1) {
        let num = |v: &str| v.parse::<u64>().ok().filter(|&n| n > 0 && n <= 1 << 20);
        if let Some(v) = a.strip_prefix("check_s=") {
            check_s = num(v).unwrap_or(check_s);
        } else if let Some(v) = a.strip_prefix("poll_ms=") {
            poll_ms = num(v).unwrap_or(poll_ms);
        } else if let Some(v) = a.strip_prefix("cache_mib=") {
            cache_mib = v.parse().unwrap_or(cache_mib);
        } else if let Some(v) = a.strip_prefix("max_mib=") {
            max_mib = num(v).map_or(max_mib, |n| n.min(1024) as usize);
        } else if let Some(v) = a.strip_prefix("unpacked_mib=") {
            unpacked_mib = num(v).map_or(unpacked_mib, |n| n.min(1024));
        } else if let Some(v) = a.strip_prefix("keys=") {
            keys = String::from(v.trim_start_matches('/'));
        } else if a.starts_with("s3://") {
            store = Some(a.clone());
        }
    }
    let Some(store) = store else {
        say!("{usage}");
        capabi::proc_exit(2);
    };
    if let Err(e) = read_keys_file(&keys) {
        say!("loader: the tenants' keys: {e} (give dir=HOST::GUEST:ro and keys=PATH beneath it: no code runs without its tenant's signature)");
        capabi::proc_exit(2);
    }
    let store = match s3::S3::parse(&store, rt::env) {
        Ok(s) => s,
        Err(e) => {
            say!("loader: {e}");
            capabi::proc_exit(2);
        }
    };
    let fd = match capabi::net_open().and_then(|fd| caprt::net::Stack::start(fd, 0).map(|()| fd)) {
        Ok(fd) => fd,
        Err(e) => {
            say!("loader: no network of its own (tcp=own): {}", errno_name(e));
            capabi::proc_exit(1);
        }
    };
    say!("loader: tenants' code from {} on their first request, each version's signature checked against its tenant's key, their manifests read again every {check_s} s; zips cached up to {cache_mib} MiB", store.host());
    let cfg = Rc::new(Config { store, check_us: check_s * 1_000_000, cache_bytes: cache_mib << 20, max_zip: max_mib << 20, max_unpacked: unpacked_mib << 20, keys });
    let st = Rc::new(RefCell::new(State { tenants: Vec::new(), cache: Vec::new(), fetches: 0 }));
    let mut ex = exec::Exec::new();
    let spawner = Rc::new(RefCell::new(Vec::<(u32, String, Option<(u64, [u8; 32])>, Option<(u64, [u8; 32])>)>::new()));
    {
        let (cfg, st, spawner) = (cfg.clone(), st.clone(), spawner.clone());
        ex.spawn(async move {
            let mut buf = alloc::vec![0u8; nr::CODE_REC * 1024];
            loop {
                let now = now_us();
                for w in wants(&mut buf) {
                    let line = w.line as usize;
                    let held = (w.flags & nr::CODE_HELD != 0).then_some((w.version, w.sha256));
                    let mut s = st.borrow_mut();
                    if s.fetches >= MAX_FETCHES {
                        break;
                    }
                    let t = s.tenant(line);
                    if t.fetching || now < t.next_us {
                        continue;
                    }
                    let wanted = w.flags & nr::CODE_WANTED != 0;
                    let due = held.is_some() && now.saturating_sub(t.checked_us) >= cfg.check_us;
                    if !(wanted || due) {
                        continue;
                    }
                    t.fetching = true;
                    t.checked_us = now;
                    let seen = t.seen;
                    s.fetches += 1;
                    spawner.borrow_mut().push((w.line, w.name, held, seen));
                }
                exec::sleep_until(now_us().saturating_add(poll_ms * 1000)).await;
            }
        });
    }
    // `MAX_FETCHES` workers take the fetches, so a slow store answer for
    // one tenant holds up no other.
    for _ in 0..MAX_FETCHES {
        let (cfg, st, spawner) = (cfg.clone(), st.clone(), spawner.clone());
        ex.spawn(async move {
            loop {
                let job = spawner.borrow_mut().pop();
                let Some((line, name, held, seen)) = job else {
                    exec::sleep_until(now_us().saturating_add(poll_ms * 1000)).await;
                    continue;
                };
                let out = fetch(&cfg, &st, line, &name, held, seen).await;
                let mut s = st.borrow_mut();
                s.fetches = s.fetches.saturating_sub(1);
                let t = s.tenant(line as usize);
                t.fetching = false;
                match out {
                    Outcome::Done(v, h) => t.seen = Some((v, h)),
                    Outcome::Nothing => {
                        t.next_us = now_us().saturating_add(RETRY_US);
                        say!("loader: {name}: no code deployed (no manifest in the store)");
                    }
                    Outcome::Failed(why) => {
                        t.next_us = now_us().saturating_add(RETRY_US);
                        say!("loader: {name}: {why}; trying again in {} s", RETRY_US / 1_000_000);
                    }
                }
            }
        });
    }
    // Its TCP listens on nothing: connections out only.
    exec::run_net(&mut ex, fd, |_, _| {})
}
