//! The tenant registry: tenants loaded on their first request, and dropped
//! once idle (`ROADMAP.md`, layered templates).
//!
//! A shared runtime (`template=NAME shared=1 tenants=PATH`) names a file of
//! tenants, one a line:
//!
//! ```text
//! NAME tenant=T [reuse=N] [pool=MiB] [layer=MiB] [tenant_cpu=PCT] [task_cpu=PCT] [run_cpu_ms=MS] [fetch=N] [call=NAME,...] [obj=N] [db=SHARD] [tmp=KiB] [key=HEX] [code=GUEST] [env=PATH]... [dir=HOST::GUEST:ro]... ARG...
//! ```
//!
//! `code=GUEST` (an absolute path, `/app` say): the tenant's code comes from
//! object storage, not from the machine's image. The machine's code loader
//! (`role=loader`, `guest/linux/loader`) fetches it on the tenant's first
//! request and hands it to the core (`core_code`); its layer sees it,
//! read-only, as directory GUEST. Until the core holds it, a connection for
//! the tenant is asked to wait (`claim`, the gateway's retry), and the
//! loader is told it is wanted (`core_codewant`). New code replaces the
//! old for the next layer; the layer built from the old is dropped once no
//! run uses it (`Core::registry_sweep`).
//!
//! `fetch=N`: each request the tenant serves may make N outgoing requests
//! through the machine's egress task (`fetch_open`, `src/fetch.rs`); none
//! without it.
//!
//! `call=NAME,...`: each request the tenant serves may call these other
//! functions (`call_open`, call 90), up to `nr::CALL_MAX` times, through
//! the egress task, which routes each call to NAME's layer and retries it
//! while NAME cannot take it yet. Each NAME is a line of this file with
//! the same `tenant=`: a function calls only its own tenant's functions.
//! `obj=N`: each request the tenant serves may make N object calls (a get,
//! put, head, delete or listing) to its tenant's own space in object
//! storage, through the machine's objects task (`obj_open`, counted as
//! `fetch=` is); none without it. Every line with the same `tenant=` shares
//! that space.
//! `db=SHARD`: the function has its own SQL database (`SQLSHARD.md`), in
//! shard SHARD (0 to 4095), and each request it serves may make
//! `nr::DB_MAX` database calls through the machine's db task (`db_open`);
//! none without it. The database is the function's alone, by its name;
//! the shard is also in its host name (`NAME.sSHARD.DOMAIN`), which the
//! balancer routes to the node holding that shard's lease.
//!
//! `tmp=KiB`: each run of the tenant has its own empty `/tmp` of up to
//! that much, writable (`guest/tmp.rs`), gone when the run ends.
//!
//! `key=` is the tenant's HSS/LMS public key (60 bytes, 120 hex digits,
//! `bundle keygen` writes one): a request for its log signed by that key may
//! reach the core through any control task (`Core::tlogs`, `tlog.rs`).
//!
//! `tenant_cpu=` caps the CPU all of the tenant's requests use together,
//! `task_cpu=` each request's run on its own, both in percent of one core;
//! `run_cpu_ms=` ends a run that has used that much CPU (`cpu.rs`). A runner
//! or builder's CPU is charged to the tenant whose layer it runs.
//!
//! None of them has a process of its own. The first connection the gateway
//! opens to NAME (`links::connect`, from a gateway with `link=@RUNTIME`)
//! gives it a layer id (`MAX_PROCS..MAX_IDS`) and a listener, and asks a
//! builder slot (`builder=RUNTIME`) to build its layer: a clone of the
//! runtime, with ARG... as its arguments and the tenant's own `env=` files,
//! that loads the tenant's code and freezes. The layer's page map,
//! registers and record then move from the builder to the id (`Core::
//! frozen_now`), and the builder is free for the next. Each request for
//! NAME then runs in a runner slot (`runner=RUNTIME`): any parked one,
//! bound for that run to the layer (`crate::clone_take`). A layer no run
//! has used for `idle_ms=` (on the runtime's command line, 30 s by default)
//! is dropped (`Core::registry_sweep`): its listener goes, its frames go back
//! to the runtime's pool, and its id is free; the next request builds it
//! again.
//!
//! So tenants on a machine are bounded by memory (a layer is the pages it
//! wrote, a few MiB for a small app), not by process slots: those are the
//! builders and runners, shared by every tenant, as many as requests run at
//! once.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::percore::BootOnce;
use crate::regids::{self, Ids};
use crate::rt::Locked;

/// Template ids: `0..MAX_PROCS` are process slots, the rest the layers of
/// registry tenants (`MAX_IDS - MAX_PROCS` of them loaded at once).
pub const MAX_IDS: usize = 64;

/// A tenant's caps when its line sets none: its layer (its code and what
/// it set up) and each of its runs may each hold up to 64 MiB of the
/// runtime's pool, so the two together reach the runtime's window, 128
/// MiB by default (`crate::DEFAULT_UNITS`), as much as a Workers isolate.
/// They are caps, not reservations: an idle tenant holds only the pages
/// its layer wrote, and the pool (`pool=` on the runtime) is what the
/// machine sets aside for all of them.
pub const DEFAULT_POOL_MIB: u64 = 64;
pub const DEFAULT_LAYER_MIB: u64 = 64;

/// One tenant of the registry file.
pub struct Entry {
    pub name: String,
    pub tenant: u8,
    /// `reuse=`: connections a run of its layer takes (1: a fresh clone each).
    pub reuse: u32,
    /// `pool=`: the most each of its runs may hold of the runtime's pool,
    /// MiB (`DEFAULT_POOL_MIB` if not given).
    pub pool_mib: u64,
    /// `layer=`: the most its layer may hold, MiB (`DEFAULT_LAYER_MIB`).
    pub layer_mib: u64,
    pub env: Vec<String>,
    /// `dir=HOST::GUEST:ro`: directories its layer reads (`crate::parse_dir`).
    pub dirs: Vec<(String, String)>,
    /// `tenant_cpu=`: percent of one core for all its runs together (the
    /// smallest of the lines with its tenant number).
    pub tenant_cpu: Option<u64>,
    /// `task_cpu=`: percent of one core for each run.
    pub task_cpu: Option<u64>,
    /// `run_cpu_ms=`: the most CPU one run may use.
    pub run_cpu_ms: Option<u64>,
    /// `key=`: its public key, for signed requests for its log.
    pub key: Option<[u8; KEY]>,
    /// `code=GUEST`: its code comes from the code loader, shown as GUEST.
    pub code: Option<String>,
    /// `fetch=N`: the outgoing requests each of its runs may make for each
    /// request it serves (`fetch_open`; 0, none, if not given).
    pub fetch: u32,
    /// `call=NAME,...`: the functions each of its runs may call
    /// (`call_open`), each of its own tenant (empty: none).
    pub call: Vec<String>,
    /// `obj=N`: the object calls each of its runs may make for each
    /// request it serves (`obj_open`; 0, none, if not given).
    pub obj: u32,
    /// `db=SHARD`: its database's shard (`db_open`; none if not given).
    pub db: Option<u32>,
    /// `tmp=KiB`: each run's ephemeral `/tmp` (0, none, if not given).
    pub tmp_kib: u32,
    /// Its layer's arguments.
    pub args: Vec<String>,
}

/// A tenant's public key: an HSS/LMS key, 60 bytes.
pub const KEY: usize = 60;

/// `HEX` as a public key, if it is one.
fn key_of(hex: &str) -> Option<[u8; KEY]> {
    let b = hex.as_bytes();
    if b.len() != 2 * KEY {
        return None;
    }
    let mut k = [0u8; KEY];
    for (i, d) in k.iter_mut().enumerate() {
        let pair = core::str::from_utf8(b.get(2 * i..2 * i + 2)?).ok()?;
        *d = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(k)
}

pub struct Registry {
    /// The shared runtime (a process slot).
    pub base: usize,
    pub entries: Vec<Entry>,
    pub idle_us: u64,
    /// Per entry: when its last build failed (0: never). Its requests are
    /// refused for `RETRY_US` after, not built again each time.
    pub failed_at: Vec<AtomicU64>,
    /// Per entry: when a connection first found no code held for it
    /// (`code=`; 0: none waits).
    pub want_at: Vec<AtomicU64>,
    /// Per entry: the core holds its code (`CODE`).
    pub has_code: Vec<core::sync::atomic::AtomicBool>,
}

/// How long a tenant whose layer failed to build is refused.
pub const RETRY_US: u64 = 10_000_000;

static REG: BootOnce<Registry> = BootOnce::new();

pub fn get() -> Option<&'static Registry> {
    REG.get()
}

pub fn set(r: Registry) {
    let n = u32::try_from(r.entries.len()).unwrap_or(0).min(regids::NONE - 1);
    IDS.set(Ids::new(MAX_IDS, crate::MAX_PROCS.min(MAX_IDS), n));
    CODE.set(r.entries.iter().map(|_| None).collect());
    LAYER_CODE.set((0..MAX_IDS).map(|_| None).collect());
    REG.set(r);
}

/// A registry tenant's code, as the code loader handed it over.
pub struct Code {
    pub version: u64,
    pub sha256: [u8; 32],
    pub tree: Arc<crate::vfs::Tree>,
}

/// Per entry: the code the core holds for it (`code=`), the next layer's.
static CODE: Locked<Vec<Option<Arc<Code>>>> = Locked::new();
/// Per layer id: the code its layer was built from (taken when the id was
/// claimed), shown to the layer and its runs.
static LAYER_CODE: Locked<Vec<Option<Arc<Code>>>> = Locked::new();
/// Per layer id: newer code came for its tenant after it was claimed; it is
/// dropped once no run uses it (`Core::registry_sweep`).
pub static STALE: [core::sync::atomic::AtomicBool; MAX_IDS] = [const { core::sync::atomic::AtomicBool::new(false) }; MAX_IDS];
/// The most bytes of code the core holds for all tenants together (the
/// code loader's heap share, less a margin: the code is allocated there).
pub static CODE_BUDGET: AtomicU64 = AtomicU64::new(0);

/// The code entry `i` holds now.
pub fn code_of(i: usize) -> Option<Arc<Code>> {
    CODE.lock()?.get(i)?.clone()
}

/// The code layer id `s` was claimed with.
pub fn layer_code(s: usize) -> Option<Arc<Code>> {
    LAYER_CODE.lock()?.get(s)?.clone()
}

fn set_layer_code(s: usize, c: Option<Arc<Code>>) {
    // Dropped outside the lock: the last reference frees the tree.
    let old = LAYER_CODE.lock().and_then(|mut v| v.get_mut(s).map(|x| core::mem::replace(x, c)));
    drop(old);
}

/// Id `s`'s layer is gone: its code with it (if no other holds it).
pub fn layer_code_release(s: usize) {
    set_layer_code(s, None);
    if let Some(a) = STALE.get(s) {
        a.store(false, Ordering::Relaxed);
    }
}

/// Install `code` for entry `i`, within `CODE_BUDGET`: code held for
/// tenants with no layer is let go first, as needed. The layer ids of `i`
/// whose layer was claimed with other code are marked `STALE`. False (and
/// nothing changed) if it does not fit.
pub fn install(i: usize, code: Code) -> bool {
    let Some(r) = get() else { return false };
    let budget = CODE_BUDGET.load(Ordering::Relaxed);
    // Which entries have a layer id (claimed, building, ready, dropping).
    let mut with_layer: Vec<bool> = r.entries.iter().map(|_| false).collect();
    if let Some(ids) = IDS.lock() {
        for s in crate::MAX_PROCS.min(MAX_IDS)..MAX_IDS {
            if let Some(x) = ids.entry(s).and_then(|e| with_layer.get_mut(e as usize)) {
                *x = true;
            }
        }
    }
    let sha = code.sha256;
    let mut gone: Vec<Arc<Code>> = Vec::new();
    {
        let Some(mut held) = CODE.lock() else { return false };
        let size_of = |c: &Option<Arc<Code>>| c.as_ref().map_or(0u64, |c| c.tree.size());
        let mut total: u64 = held.iter().fold(0u64, |a, c| a.saturating_add(size_of(c))).saturating_sub(held.get(i).map_or(0, size_of));
        let need = code.tree.size();
        // Choose what to let go first; change nothing unless it all fits.
        let mut evict: Vec<usize> = Vec::new();
        for j in 0..held.len() {
            if total.saturating_add(need) <= budget {
                break;
            }
            let idle = j != i && !with_layer.get(j).copied().unwrap_or(true) && r.want_at.get(j).is_none_or(|a| a.load(Ordering::Relaxed) == 0);
            let sz = held.get(j).map_or(0, size_of);
            if idle && sz > 0 {
                total = total.saturating_sub(sz);
                evict.push(j);
            }
        }
        if total.saturating_add(need) > budget {
            return false;
        }
        for j in evict {
            if let Some(c) = held.get_mut(j).and_then(Option::take) {
                if let Some(h) = r.has_code.get(j) {
                    h.store(false, Ordering::Relaxed);
                }
                gone.push(c);
            }
        }
        match held.get_mut(i) {
            Some(x) => *x = Some(Arc::new(code)),
            None => return false,
        }
    }
    drop(gone);
    if let Some(h) = r.has_code.get(i) {
        h.store(true, Ordering::Relaxed);
    }
    if let Some(w) = r.want_at.get(i) {
        w.store(0, Ordering::Relaxed);
    }
    // Layers of `i` from other code: dropped once unused.
    for s in crate::MAX_PROCS.min(MAX_IDS)..MAX_IDS {
        if index_of(s) == Some(i) && layer_code(s).is_none_or(|c| c.sha256 != sha) {
            if let Some(a) = STALE.get(s) {
                a.store(true, Ordering::Relaxed);
            }
        }
    }
    true
}


/// Parse a registry file. Names are 1 to 64 bytes of `a-z`, `0-9` and `-`
/// (a Host's first label), each once.
pub fn parse(text: &str) -> Result<Vec<Entry>, String> {
    let mut out: Vec<Entry> = Vec::new();
    // A counter of our own, not enumerate (whose add is checked).
    let mut at = 0usize;
    for line in text.lines() {
        at = at.saturating_add(1);
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut words = line.split_whitespace();
        let Some(name) = words.next() else { continue };
        if name.is_empty() || name.len() > 64 || !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return Err(alloc::format!("line {at}: {name} is not a tenant name (1 to 64 of a-z, 0-9, -)"));
        }
        if out.iter().any(|e| e.name == name) {
            return Err(alloc::format!("line {at}: {name} twice"));
        }
        let mut e = Entry { name: String::from(name), tenant: 0, reuse: 1, pool_mib: DEFAULT_POOL_MIB, layer_mib: DEFAULT_LAYER_MIB, env: Vec::new(), dirs: Vec::new(), tenant_cpu: None, task_cpu: None, run_cpu_ms: None, key: None, code: None, fetch: 0, call: Vec::new(), obj: 0, db: None, tmp_kib: 0, args: Vec::new() };
        let mut tenant = None;
        for w in words {
            let num = |v: &str| v.parse::<u64>().ok().filter(|&x| x > 0).ok_or_else(|| alloc::format!("line {at}: {w} is not a number above 0"));
            if let Some(v) = w.strip_prefix("tenant=") {
                tenant = Some(v.parse::<u8>().map_err(|_| alloc::format!("line {at}: tenant={v} is not 0 to 255"))?);
            } else if let Some(v) = w.strip_prefix("reuse=") {
                e.reuse = u32::try_from(num(v)?).unwrap_or(u32::MAX);
            } else if let Some(v) = w.strip_prefix("pool=") {
                e.pool_mib = num(v)?.min(1 << 20);
            } else if let Some(v) = w.strip_prefix("layer=") {
                e.layer_mib = num(v)?.min(1 << 20);
            } else if let Some(v) = w.strip_prefix("tenant_cpu=") {
                e.tenant_cpu = Some(num(v)?.min(100 * 64));
            } else if let Some(v) = w.strip_prefix("task_cpu=") {
                e.task_cpu = Some(num(v)?.min(100 * 64));
            } else if let Some(v) = w.strip_prefix("run_cpu_ms=") {
                e.run_cpu_ms = Some(num(v)?.min(1 << 32));
            } else if let Some(v) = w.strip_prefix("tmp=") {
                e.tmp_kib = v.parse::<u32>().ok().filter(|&n| (1..=crate::TMP_MAX_KIB).contains(&n)).ok_or_else(|| alloc::format!("line {at}: tmp={v} is not 1 to {} (KiB)", crate::TMP_MAX_KIB))?;
            } else if let Some(v) = w.strip_prefix("fetch=") {
                e.fetch = v.parse::<u32>().ok().filter(|&n| n <= crate::fetch::MAX_CAP).ok_or_else(|| alloc::format!("line {at}: fetch={v} is not 0 to {}", crate::fetch::MAX_CAP))?;
            } else if let Some(v) = w.strip_prefix("call=") {
                for c in v.split(',') {
                    let ok = !c.is_empty() && c.len() <= 64 && c.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
                    if !ok || e.call.iter().any(|x| x == c) {
                        return Err(alloc::format!("line {at}: call={v}: give the names of other functions of its tenant, each once, by commas"));
                    }
                    e.call.push(String::from(c));
                }
                if e.call.len() > MAX_CALL_NAMES {
                    return Err(alloc::format!("line {at}: call={v}: at most {MAX_CALL_NAMES} functions"));
                }
            } else if let Some(v) = w.strip_prefix("obj=") {
                e.obj = v.parse::<u32>().ok().filter(|&n| n <= crate::fetch::MAX_CAP).ok_or_else(|| alloc::format!("line {at}: obj={v} is not 0 to {}", crate::fetch::MAX_CAP))?;
            } else if let Some(v) = w.strip_prefix("db=") {
                e.db = Some(v.parse::<u32>().ok().filter(|&n| n < MAX_SHARDS).ok_or_else(|| alloc::format!("line {at}: db={v} is not a shard, 0 to {}", MAX_SHARDS - 1))?);
            } else if let Some(v) = w.strip_prefix("key=") {
                e.key = Some(key_of(v).ok_or_else(|| alloc::format!("line {at}: key= is not a public key (120 hex digits)"))?);
            } else if let Some(v) = w.strip_prefix("code=") {
                let ok = v.starts_with('/') && v.len() > 1 && crate::vfs::normalize(v) == v;
                if !ok || e.code.is_some() {
                    return Err(alloc::format!("line {at}: code={v}: give one absolute path, where its layer sees its code"));
                }
                e.code = Some(String::from(v));
            } else if let Some(v) = w.strip_prefix("env=") {
                e.env.push(String::from(v));
            } else if let Some(v) = w.strip_prefix("dir=") {
                e.dirs.push(crate::parse_dir(v).ok_or_else(|| alloc::format!("line {at}: dir={v}: give HOST::GUEST:ro, both absolute"))?);
            } else if w.contains('=') && e.args.is_empty() {
                return Err(alloc::format!("line {at}: {w}: a tenant's words are tenant=, reuse=, pool=, layer=, tenant_cpu=, task_cpu=, run_cpu_ms=, fetch=, call=, obj=, db=, tmp=, key=, code=, env= and dir=, then its arguments"));
            } else {
                e.args.push(String::from(w));
            }
        }
        e.tenant = tenant.ok_or_else(|| alloc::format!("line {at}: {name} has no tenant="))?;
        if e.args.is_empty() {
            return Err(alloc::format!("line {at}: {name} has no arguments (its layer's command line)"));
        }
        out.push(e);
    }
    // Each function called is a line of the file, of the caller's tenant.
    for e in &out {
        for c in &e.call {
            match out.iter().find(|x| x.name == *c) {
                Some(x) if x.tenant == e.tenant => {}
                Some(x) => return Err(alloc::format!("{}: call={c}: {c} is tenant {}'s, not tenant {}'s: a function calls only its own tenant's functions", e.name, x.tenant, e.tenant)),
                None => return Err(alloc::format!("{}: call={c}: no line names {c}", e.name)),
            }
        }
    }
    Ok(out)
}

/// The most functions one line may name in `call=`.
pub const MAX_CALL_NAMES: usize = 16;

/// Shards a `db=` may name: 0 to 4095 (the db task's `shards=` is at most
/// 4096).
pub const MAX_SHARDS: u32 = 4096;

// Each layer id's state, tenant, runs under way and generation: the
// verified `regids::Ids`, under its own lock (taken last: nothing else is
// locked while it is held).
pub use crate::regids::{BUILDING, DROPPING, FREE, QUEUED, READY};

static IDS: Locked<Ids> = Locked::new();

/// When a run of it last ended, or it was built.
pub static LAST_US: [AtomicU64; MAX_IDS] = [const { AtomicU64::new(0) }; MAX_IDS];

/// The entry id `s` holds.
pub fn entry_of(s: usize) -> Option<&'static Entry> {
    get()?.entries.get(index_of(s)?)
}

/// The index in `entries` of the entry id `s` holds.
pub fn index_of(s: usize) -> Option<usize> {
    let i = IDS.lock()?.entry(s)? as usize;
    (i < get()?.entries.len()).then_some(i)
}

/// The line of the file of tenant `name`, and its entry.
pub fn find(name: &[u8]) -> Option<(usize, &'static Entry)> {
    let entries = &get()?.entries;
    let i = entries.iter().position(|e| e.name.as_bytes() == name)?;
    Some((i, entries.get(i)?))
}

/// Is `name` a tenant of the registry?
pub fn known(name: &str) -> bool {
    get().is_some_and(|r| r.entries.iter().any(|e| e.name == name))
}

/// Give a free id to entry `name` (QUEUED), at a generation that id never
/// had. Called under the link table's lock (`links::connect`), with no
/// listener of `name` there. `None` if no tenant has that name, its last
/// build failed less than `RETRY_US` ago, it holds an id still (its layer
/// being dropped), or every id is taken (the next sweep then drops the
/// layer idle longest, `PRESSURE`).
pub fn claim(name: &str) -> Option<usize> {
    let r = get()?;
    let i = r.entries.iter().position(|e| e.name == name)?;
    let failed = r.failed_at.get(i).map_or(0, |a| a.load(Ordering::Relaxed));
    if failed != 0 && crate::arch::now_us().saturating_sub(failed) < RETRY_US {
        return None;
    }
    // Its code from object storage, not here yet: the loader is told it is
    // wanted (`core_codewant`), and the connection comes back.
    if r.entries.get(i).is_some_and(|e| e.code.is_some()) && !r.has_code.get(i).is_some_and(|h| h.load(Ordering::Relaxed)) {
        if let Some(w) = r.want_at.get(i) {
            let _ = w.compare_exchange(0, crate::arch::now_us().max(1), Ordering::Relaxed, Ordering::Relaxed);
        }
        return None;
    }
    let mut ids = IDS.lock()?;
    let Some(s) = ids.claim(u32::try_from(i).ok()?) else {
        if !ids.any_free() {
            PRESSURE.fetch_max(crate::arch::now_us(), Ordering::Relaxed);
        }
        return None;
    };
    drop(ids);
    LAST_US.get(s)?.store(crate::arch::now_us(), Ordering::Relaxed);
    // The code its layer is built from, whatever comes after.
    set_layer_code(s, code_of(i));
    if let Some(a) = STALE.get(s) {
        a.store(false, Ordering::Relaxed);
    }
    Some(s)
}

/// When a claim last found every id taken (0: not since the last sweep):
/// the next sweep drops the layer no run has used for longest, idle or
/// not, unless an id was freed after that claim (`EVICTED_US`: a retry
/// that failed just before the last drop is not a new need).
pub static PRESSURE: AtomicU64 = AtomicU64::new(0);
/// When the sweep last dropped a layer to make room.
pub static EVICTED_US: AtomicU64 = AtomicU64::new(0);

/// The build of id `s`'s layer failed.
pub fn failed(s: usize) {
    let (Some(r), Some(i)) = (get(), index_of(s)) else { return };
    if let Some(a) = r.failed_at.get(i) {
        a.store(crate::arch::now_us().max(1), Ordering::Relaxed);
    }
}

/// The first id waiting for a builder, now being built.
pub fn start_build() -> Option<usize> {
    IDS.lock()?.start_build()
}

/// Id `s`'s layer is built: runs may start.
pub fn built(s: usize) -> bool {
    IDS.lock().is_some_and(|mut ids| ids.built(s))
}

/// A run of id `s`'s layer starts: its generation. `None` unless the
/// layer is ready (built, not being dropped).
pub fn take(s: usize) -> Option<u64> {
    IDS.lock()?.take(s).map(|(_, g)| g)
}

/// A run of id `s`'s layer ended.
pub fn put_back(s: usize) {
    if let Some(mut ids) = IDS.lock() {
        ids.put_back(s);
    }
}

/// Id `s`'s layer is dropped from now on: no run starts. Only a ready
/// layer with no run under way (`fail`: or one whose build failed).
pub fn drop_start(s: usize, fail: bool) -> bool {
    IDS.lock().is_some_and(|mut ids| ids.drop_start(s, fail))
}

/// Id `s`, dropped (`drop_start`), is free again.
pub fn release(s: usize) {
    if let Some(mut ids) = IDS.lock() {
        ids.release(s);
    }
}

pub fn state(s: usize) -> u8 {
    IDS.lock().and_then(|ids| ids.get(s)).map_or(FREE, |d| d.state)
}

/// Runs of id `s`'s layer under way.
pub fn refs(s: usize) -> u32 {
    IDS.lock().and_then(|ids| ids.get(s)).map_or(0, |d| d.refs)
}

/// Id `s`'s generation: bumped each time it is given to a tenant (a
/// runner whose page map was made from an older one makes a new one,
/// `Core::respawn`).
pub fn gen(s: usize) -> u64 {
    IDS.lock().and_then(|ids| ids.get(s)).map_or(0, |d| d.gen)
}

/// Is any id free?
pub fn any_free() -> bool {
    IDS.lock().is_some_and(|ids| ids.any_free())
}

/// The runs under way of every layer of tenant `tn` (the registry's
/// tenant number, `tenant=`), together.
pub fn runs_of_tenant(tn: u8) -> u64 {
    let Some(r) = get() else { return 0 };
    let n = u32::try_from(r.entries.len()).unwrap_or(u32::MAX);
    let of: Vec<u32> = (0..n).filter(|&i| r.entries.get(i as usize).is_some_and(|e| e.tenant == tn)).collect();
    IDS.lock().map_or(0, |ids| ids.runs_of(&of))
}

/// When the idle sweep last ran.
static SWEPT: AtomicU64 = AtomicU64::new(0);
const SWEEP_US: u64 = 100_000;

/// Time for the idle sweep (on core 0, every 100 ms).
pub fn sweep_due(now: u64) -> bool {
    if get().is_none() {
        return false;
    }
    let last = SWEPT.load(Ordering::Relaxed);
    now.saturating_sub(last) >= SWEEP_US && SWEPT.compare_exchange(last, now, Ordering::AcqRel, Ordering::Relaxed).is_ok()
}
