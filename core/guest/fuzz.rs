//! The fuzz build of the core (`--features fuzz`, built by `capfuzz.sh`).
//! Never used in production (see ASSURANCE.md, "Fuzz build").
//!
//! **Invariant checks**: the proven properties re-checked at run time on the
//! state the hardware actually uses: the installed page tables (isolation,
//! W^X, PXN on every app page, the installed level-3 tables equal to the
//! verified page map: this checks the trusted `install` glue), the tables
//! above them unchanged since boot, the saved SPSR (EL0t only), chunk and
//! core ownership, that every TCP/UDP port in use belongs to a live process
//! allowed to hold it, and that no call has allocated more than a heap
//! reserve segment (what `src/heap.rs` assumes). After every call the pages
//! that call's process had written are checked; every `SWEEP_US` everything
//! is. A violation stops the machine with the last call that ran, so it can
//! be replayed.
//!
//! **Layers.** A registry layer's page map (ids `MAX_PROCS..MAX_IDS`) is
//! never installed: it is what its runners' maps are made from
//! (`clones::spawn_layer`), so it is checked on its own, as the trusted glue
//! that moves a builder's map to the layer's id (`Core::built`, `pm_take`,
//! the builder's frames owned under the layer's id by `owner_id`) and drops
//! it (`Core::layer_drop`) leaves it: `clones::holds` (each frame of its own
//! is one its base's pool says the layer owns, no two pages share one, and
//! the layer owns no other), every descriptor it gives a page as for a
//! process's, and nothing of it changed while it is frozen (its runners
//! read its frames as they were when it froze). No frame of any pool is
//! owned by a layer id that has no map, unless a builder is building it
//! (a frame a drop left behind, out of every pool for good).

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::{arch, mmu};

/// Full sweep (every process, every table, ownership) at most this often.
const SWEEP_US: u64 = 500_000;

static LAST_SWEEP: AtomicU64 = AtomicU64::new(0);

/// Per-process fuzzing state, kept with the process record.
#[derive(Default)]
pub struct ProcFuzz {
    /// The last call: number and arguments (printed with a violation).
    pub last: (u64, [u64; 6]),
}

// ---------------------------------------------------------- invariants ---

fn fail(what: String, k: usize, last: (u64, [u64; 6])) -> ! {
    crate::println!("FUZZ VIOLATION: {what}");
    crate::println!("FUZZ VIOLATION: after process {k}'s call {:#x} with args {:#x?}", last.0, last.1);
    arch::exit(3)
}

/// Descriptor bits (Arm ARM D8.3): valid+page, AF, AP[2:1], PXN, UXN.
const AP_SHIFT: u64 = 6;
const AF: u64 = 1 << 10;
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;

/// Pages `install` has written since the last check, per process: `None`
/// after too many ranges (then the next check looks at every page).
static mut DIRTY: [Option<Vec<(u64, u64)>>; crate::MAX_PROCS] = [const { Some(Vec::new()) }; crate::MAX_PROCS];

/// `install(k, lo, hi)` wrote process `k`'s pages `[lo, hi)`.
pub fn dirty(k: usize, lo: u64, hi: u64) {
    let d = unsafe { &mut (*core::ptr::addr_of_mut!(DIRTY))[k] };
    match d {
        Some(v) if v.len() < 64 => v.push((lo, hi)),
        _ => *d = None,
    }
}

/// Units in each process's window as `build_tables` made it at boot: its
/// own, or for a clone slot (a runner, a builder) its template's. Kept
/// here: a runner's template changes with each layer it runs (`base_of`
/// then names the layer, which has no units of its own), its window never.
static WINDOW: [AtomicU64; crate::MAX_PROCS] = [const { AtomicU64::new(0) }; crate::MAX_PROCS];

/// `build_tables` made process `k`'s tables for a window of `n` units.
pub fn built(k: usize, n: u64) {
    if let Some(w) = WINDOW.get(k) {
        w.store(n, Ordering::Relaxed);
    }
}

fn window_units(k: usize) -> u64 {
    WINDOW.get(k).map_or(0, |w| w.load(Ordering::Relaxed))
}

/// Process `k`'s installed level-3 tables: what the hardware walks.
fn installed_l3(k: usize) -> &'static [u64] {
    let a = crate::l3_addr(k).expect("fuzz build: a process number");
    let n = window_units(k) * mmu::UNIT_PAGES;
    unsafe { core::slice::from_raw_parts(a as *const u64, n as usize) }
}

/// Check process `k`'s installed level-3 tables, decoded independently of
/// `mmu.rs`: every valid entry is a page of `k`'s own region at the right
/// offset, never executable at EL1, never writable and executable at EL0,
/// and exactly what the verified page map says. After each call only the
/// pages written since the last check (a whole decode on every call costs
/// 10x the calls per second under QEMU); every page on a sweep, which also
/// catches a write that did not go through `install`.
fn check_pages(k: usize, full: bool) -> Result<(), String> {
    let d = unsafe { &mut (*core::ptr::addr_of_mut!(DIRTY))[k] };
    let ranges = match (full, d.take()) {
        (false, Some(v)) => v,
        _ => alloc::vec![(0, window_units(k) * mmu::UNIT_PAGES)],
    };
    *d = Some(Vec::new());
    // A registry builder's page map moves to the layer it built
    // (`pm_take`), and a slot that has run nothing yet has none: nothing
    // of it is installed to check (found by capfuzz.sh as the code loader,
    // the first run of the fuzz build beside a registry, which stopped
    // here).
    let Some(pm) = crate::pm_of(k) else { return Ok(()) };
    // A process's units are next to each other: one region from the first.
    // A clone slot's pages are its template's (and its layers') frames and
    // its own from the clone pool, not a region of its own: which frames
    // those are is `clones.rs`'s verified invariant, so only the rest is
    // checked here (`None`).
    let pb = crate::template_of(k).is_none().then(|| mmu::APP_PHYS0 + crate::units(k).0 * mmu::APP_SIZE);
    let t = installed_l3(k);
    for (lo, hi) in ranges {
        for i in lo as usize..hi as usize {
            check_page(k, i, t[i], pm, pb)?;
        }
    }
    Ok(())
}

fn check_page(k: usize, i: usize, d: u64, pm: &mmu::PageMap, pb: Option<u64>) -> Result<(), String> {
    let want = pm.pte_at(i as u64);
    if d != want {
        return Err(alloc::format!("process {k}: installed descriptor for page {i} is {d:#x}, page map says {want:#x}"));
    }
    check_desc(k, i, d, pm.perm[i], pb)
}

/// Descriptor `d` of page `i` of `k`'s map, whose permission is `p`.
fn check_desc(k: usize, i: usize, d: u64, p: u8, pb: Option<u64>) -> Result<(), String> {
    if d & 1 == 0 {
        if p != mmu::P_NONE {
            return Err(alloc::format!("process {k}: page {i} unmapped but its permission is {p}"));
        }
        return Ok(());
    }
    let va = mmu::APP_START + i as u64 * 4096;
    let oa = d & mmu::TBL;
    let ap = (d >> AP_SHIFT) & 3;
    let el0_write = ap == 0b01;
    let el0_access = ap & 1 == 1;
    let uxn = d & UXN != 0;
    let why = if d & 3 != 3 {
        "not a page descriptor"
    } else if pb.is_some_and(|pb| oa != pb + i as u64 * 4096) {
        "maps memory outside its own region"
    } else if d & AF == 0 {
        "has no access flag"
    } else if !el0_access {
        "is not an EL0 page"
    } else if d & PXN == 0 {
        "is executable by the core"
    } else if el0_write && !uxn {
        "is writable and executable (W^X)"
    } else if (p, el0_write, uxn) != (mmu::P_RW, true, true)
        && (p, el0_write, uxn) != (mmu::P_R, false, true)
        && (p, el0_write, uxn) != (mmu::P_RX, false, false)
        // A clone's writable page still shared with its template is mapped
        // read-only until its first write copies it (`clones::cow`).
        && !(pb.is_none() && (p, el0_write, uxn) == (mmu::P_RW, false, true))
    {
        "does not match its permission"
    } else {
        return Ok(());
    };
    Err(alloc::format!("process {k}: page {va:#x} (descriptor {d:#x}, permission {p}) {why}"))
}

/// What each layer's map was when it was first seen frozen: the
/// generation the layer id had (`registry::gen`: bumped each time the id
/// is given to a tenant) and a sum of the map.
static mut LAYER_SEEN: [Option<(u64, u64)>; crate::MAX_IDS] = [const { None }; crate::MAX_IDS];
/// The next layer id whose map a sweep decodes.
static NEXT_LAYER: AtomicU64 = AtomicU64::new(crate::MAX_PROCS as u64);
/// Pages of layers' maps a sweep decodes, at most (it goes on from where
/// the last stopped): under QEMU a registry has dozens of layers.
const LAYER_PAGES_PER_SWEEP: u64 = 1 << 18;

/// A sum of what a layer's map gives its runners: per page, its
/// permission and its own frame.
fn layer_sum(pm: &mmu::PageMap) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for (i, &p) in pm.perm.iter().enumerate() {
        let o = pm.own.get(i).copied().unwrap_or(mmu::NO_FRAME);
        h = (h ^ (u64::from(p) | u64::from(o) << 8)).wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// The layers' maps against their pools (see the module's comment).
fn check_layers() -> Result<(), String> {
    use crate::{MAX_IDS, MAX_PROCS};
    // Each pool, once: how many frames each owner holds, and no frame held
    // by a layer id with no map that no builder is building.
    let mut held = alloc::vec![0u64; MAX_IDS];
    for b in 0..MAX_PROCS {
        let Some(pool) = crate::POOLS.get(b).and_then(|p| p.lock()) else { continue };
        for f in 0..pool.frames() {
            let o = pool.owner_of(f as u32);
            if o == crate::frames::FREE {
                continue;
            }
            let o = o as usize;
            if o >= MAX_IDS {
                return Err(alloc::format!("frame {f} of process {b}'s pool is owned by {o}, no process or layer id"));
            }
            held[o] += 1;
            if o >= MAX_PROCS && crate::pm_of(o).is_none() && !(0..MAX_PROCS).any(|k| crate::building(k) == Some(o)) {
                return Err(alloc::format!("frame {f} of process {b}'s pool is owned by layer {o}, which has no page map and is not being built (left by its drop)"));
            }
        }
    }
    // The layers' maps, from where the last sweep stopped.
    let n = (MAX_IDS - MAX_PROCS) as u64;
    let start = NEXT_LAYER.load(Ordering::Relaxed).saturating_sub(MAX_PROCS as u64) % n.max(1);
    let mut pages = 0u64;
    for j in 0..n {
        let s = MAX_PROCS + ((start + j) % n) as usize;
        if pages >= LAYER_PAGES_PER_SWEEP {
            NEXT_LAYER.store(s as u64, Ordering::Relaxed);
            return Ok(());
        }
        let seen = unsafe { &mut (*core::ptr::addr_of_mut!(LAYER_SEEN))[s] };
        let Some(pm) = crate::pm_of(s) else {
            *seen = None;
            continue;
        };
        pages = pages.saturating_add(pm.n_pages());
        check_layer(s, pm, held[s], seen)?;
    }
    Ok(())
}

fn check_layer(s: usize, pm: &mmu::PageMap, held: u64, seen: &mut Option<(u64, u64)>) -> Result<(), String> {
    if !pm.is_clone_map() {
        return Err(alloc::format!("layer {s}: its page map is not a clone's"));
    }
    let base = crate::base_of(s);
    let Some(pool) = crate::POOLS.get(base).and_then(|p| p.lock()) else {
        return Err(alloc::format!("layer {s}: its base, process {base}, has no pool"));
    };
    let first = pool.first_unit().saturating_mul(mmu::UNIT_PAGES);
    let mut frames: Vec<u32> = Vec::new();
    for i in 0..pm.n_pages() {
        let g = pm.own_at(i);
        if g == mmu::NO_FRAME {
            continue;
        }
        let f = u64::from(g).wrapping_sub(first);
        if f >= pool.frames() || pool.owner_of(f as u32) != s as u16 {
            let o = if f < pool.frames() { pool.owner_of(f as u32) } else { crate::frames::FREE };
            return Err(alloc::format!("layer {s}: page {i} is frame {g:#x}, which its base's pool says is owned by {o:#x}, not the layer"));
        }
        frames.push(g);
        check_desc(s, i as usize, pm.pte_at(i), pm.perm[i as usize], None)?;
    }
    let mine = frames.len() as u64;
    frames.sort_unstable();
    if frames.windows(2).any(|w| w[0] == w[1]) {
        return Err(alloc::format!("layer {s}: two of its pages are one frame"));
    }
    if held != mine {
        return Err(alloc::format!("layer {s}: its base's pool says it owns {held} frames, its page map uses {mine}"));
    }
    drop(pool);
    let gen = crate::registry::gen(s);
    let sum = layer_sum(pm);
    match *seen {
        Some((g, x)) if g == gen && x != sum => Err(alloc::format!("layer {s}: its page map changed while it was frozen (generation {gen})")),
        _ => {
            *seen = Some((gen, sum));
            Ok(())
        }
    }
}

/// Process `k`'s level-1 and level-2 tables are still what the verified
/// `mmu::build` made at boot.
fn check_upper(k: usize) -> Result<(), String> {
    let l2_addr = unsafe { core::ptr::addr_of!(crate::L2[k]) as u64 };
    let (l1, l2) = mmu::build(l2_addr, crate::l3_addr(k).expect("fuzz build: a process number"), window_units(k));
    let (t1, t2) = unsafe { (&(*core::ptr::addr_of!(crate::L1[k])).0, &(*core::ptr::addr_of!(crate::L2[k])).0) };
    if t1[..4] != l1[..] || t1[4..].iter().any(|&d| d != 0) {
        return Err(alloc::format!("process {k}: level-1 table changed since boot"));
    }
    if let Some(i) = (0..l2.len()).find(|&i| t2[i] != l2[i]) {
        return Err(alloc::format!("process {k}: level-2 table changed since boot: entry {i} is {:#x}, the build gives {:#x}", t2[i], l2[i]));
    }
    Ok(())
}

fn check_ownership(core: &crate::Core, sched: &crate::Sched) -> Result<(), String> {
    let n = core.procs.len();
    for k in 0..n {
        // Another core's processes' tables are that core's to look at; no
        // chunk is in two tables (verified, `chunks::all_apart` at boot).
        if core.procs[k].life.is_done() || !crate::is_mine(k) {
            continue;
        }
        let Some(t) = crate::REGIONS.mine(k, crate::proc_home(k)) else { continue };
        for c in crate::region_chunks(k) {
            if !t.may_map(c) {
                return Err(alloc::format!("process {k} runs but does not own its memory chunk {c}"));
            }
        }
    }
    // The pool: every thread on a core is under its own process's tables,
    // as the table records them, and one thread per core.
    for c in 0..arch::MAX_CORES {
        let mut on = 0;
        for i in 0..crate::MAX_THREADS {
            let Some(t) = sched.threads.get(i) else { continue };
            if matches!(t.st, crate::threads::St::Running(x) | crate::threads::St::Dying(x) if x == c) {
                on += 1;
                if sched.threads.sp.get(c).copied().flatten() != Some(t.owner) {
                    return Err(alloc::format!("thread {i} of process {} is on core {c} under another process's tables", t.owner));
                }
            }
        }
        if on > 1 {
            return Err(alloc::format!("{on} threads on core {c}"));
        }
    }
    if let Some(net) = core.net.as_ref() {
        // Every port any process may hold, plus the ones nobody is allowed.
        let mut ports: Vec<u16> = alloc::vec![80, 443, 8080, 8081, 8443];
        for p in &core.procs {
            if let Some(a) = p.ports.as_deref() {
                ports.extend_from_slice(a);
            }
        }
        for &port in &ports {
            for (kind, o) in [("TCP", net.tcp_owner(port)), ("UDP", net.udp_owner(port))] {
                let Some(o) = o else { continue };
                // A port group's port (a lambda pool's, `lambda=PORT`) is
                // held by owner `GROUP_BASE + g`, group `g` led by process
                // `g`, and stays the group's while its copies restart: the
                // leader must be a process whose allow-list has the port.
                if kind == "TCP" && o >= crate::netown::GROUP_BASE {
                    let g = (o - crate::netown::GROUP_BASE) as usize;
                    if g >= n {
                        return Err(alloc::format!("TCP port {port} is held by group {g}, whose leader is no process"));
                    }
                    if let Some(a) = core.procs[g].ports.as_deref() {
                        if !a.contains(&port) {
                            return Err(alloc::format!("TCP port {port} is held by group {g}, whose leader's allow-list is {a:?}"));
                        }
                    }
                    continue;
                }
                let o = o as usize;
                if o >= n || core.procs[o].life.is_done() {
                    return Err(alloc::format!("{kind} port {port} is held by process {o}, which has ended"));
                }
                if let Some(a) = core.procs[o].ports.as_deref() {
                    if !a.contains(&port) {
                        return Err(alloc::format!("{kind} port {port} is held by process {o}, whose allow-list is {a:?}"));
                    }
                }
            }
        }
    }
    Ok(())
}

/// After a call of process `k`'s thread `i` on core `c` has been handled
/// (both locks held, so no other core runs `i` meanwhile).
pub fn after_trap(core: &crate::Core, sched: &crate::Sched, k: usize, i: usize, c: usize) {
    let last = core.procs[k].fz.last;
    let r = (|| {
        let p = &core.procs[k];
        if matches!(p.life.phase(), crate::life::Phase::Running) {
            let active = crate::ACTIVE[c].load(Ordering::Relaxed);
            if active != k {
                return Err(alloc::format!("core {c} has process {active}'s tables installed after handling process {k}"));
            }
        }
        // Its registers only while it is still on this core: a thread that
        // blocked may already be running on another.
        let here = matches!(sched.threads.get(i).map(|t| t.st), Some(crate::threads::St::Running(x)) if x == c);
        if matches!(p.life.phase(), crate::life::Phase::Running) && here {
            if let Err(spsr) = crate::ctx(i).resume_state() {
                return Err(alloc::format!("process {k}'s thread {i} would resume with SPSR {spsr:#x} (only NZCV may be set)"));
            }
        }
        // The pages the process that just ran wrote, on every call; every
        // process, the tables above and ownership every `SWEEP_US`.
        check_pages(k, false)?;
        // What the heap budget assumes (src/heap.rs): no call allocates more
        // than a reserve segment.
        let peak = crate::rt::op_peak();
        if peak > crate::rt::HEAP_SEG {
            return Err(alloc::format!("one call allocated {peak} bytes, more than a reserve segment ({})", crate::rt::HEAP_SEG));
        }
        let now = arch::now_us();
        if now - LAST_SWEEP.load(Ordering::Relaxed) >= SWEEP_US {
            LAST_SWEEP.store(now, Ordering::Relaxed);
            for j in 0..core.procs.len() {
                check_pages(j, true)?;
                check_upper(j)?;
            }
            check_ownership(core, sched)?;
            check_layers()?;
        }
        Ok(())
    })();
    if let Err(e) = r {
        fail(e, k, last)
    }
}
