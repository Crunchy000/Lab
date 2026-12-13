//! aarch64: the boundary between the core (EL1) and a process (EL0). What
//! the rest of the core knows of it: a thread's saved registers (`Ctx`),
//! entering the thread and the trap that ends its run (`enter`, `Trap`),
//! and the address space a core has installed (`switch_tables`, the TLB).
//! An architecture has one such module (`core.rs`: `mod user`).
//!
//! The assembly (`asm/el0.S`, `asm/mmu.S`) is proved on the linked binary
//! (`tests/asm_proof.py`, `tests/mmu_asm_proof.py`).

use crate::arch;
use crate::nospec;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// The app's registers while it is not running.
#[repr(C, align(16))]
pub struct Ctx {
    x: [u64; 31],
    sp: u64,
    elr: u64,
    spsr: u64,
    fpcr: u64,
    fpsr: u64,
    q: [u128; 32],
    /// TPIDR_EL0: the app's thread pointer (TLS).
    tpidr: u64,
}

// The assembly addresses these fields by offset; tests/asm_proof.py checks
// that code against exactly these numbers.
const _: () = {
    assert!(core::mem::size_of::<Ctx>() == 816);
    assert!(core::mem::offset_of!(Ctx, sp) == 248);
    assert!(core::mem::offset_of!(Ctx, elr) == 256);
    assert!(core::mem::offset_of!(Ctx, spsr) == 264);
    assert!(core::mem::offset_of!(Ctx, fpcr) == 272);
    assert!(core::mem::offset_of!(Ctx, fpsr) == 280);
    assert!(core::mem::offset_of!(Ctx, q) == 288);
    assert!(core::mem::offset_of!(Ctx, tpidr) == 800);
};

/// Bytes of `Ctx::saved`: 37 registers of 8 bytes, 32 of 16.
pub const SAVED_LEN: usize = 37 * 8 + 32 * 16;

/// The instruction `task_freeze` is made with: `svc #2`.
pub const FREEZE_INSN: u32 = 0xd400_0041;

impl Ctx {
    /// No thread's registers: every one zero.
    pub const ZERO: Ctx = Ctx { x: [0; 31], sp: 0, elr: 0, spsr: 0, fpcr: 0, fpsr: 0, q: [0; 32], tpidr: 0 };

    /// A new program's registers: it starts at `entry` on the stack `sp`,
    /// every other register zero.
    pub fn start(entry: u64, sp: u64) -> Ctx {
        Ctx { sp, elr: entry, ..Ctx::ZERO }
    }

    /// A copy of every register (a new thread starts as one of its parent).
    pub fn copy(&self) -> Ctx {
        Ctx { x: self.x, sp: self.sp, elr: self.elr, spsr: self.spsr, fpcr: self.fpcr, fpsr: self.fpsr, q: self.q, tpidr: self.tpidr }
    }

    /// Where the thread runs next.
    pub fn pc(&self) -> u64 {
        self.elr
    }

    /// The system call the thread made: its number (x8) and its six
    /// arguments (x0 to x5).
    pub fn call(&self) -> (u64, [u64; 6]) {
        let x = &self.x;
        (x[8], [x[0], x[1], x[2], x[3], x[4], x[5]])
    }

    /// What the thread's system call returns (x0).
    pub fn set_ret(&mut self, r: u64) {
        self.x[0] = r;
    }

    /// The registers as bytes, field by field: a saved layer's (the layer
    /// store in `core.rs`), read back by `from_saved`.
    pub fn saved(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(SAVED_LEN);
        for r in self.x.iter().chain([self.sp, self.elr, self.spsr, self.fpcr, self.fpsr, self.tpidr].iter()) {
            v.extend_from_slice(&r.to_le_bytes());
        }
        for q in &self.q {
            v.extend_from_slice(&q.to_le_bytes());
        }
        v
    }

    /// Registers from `saved` bytes, set to run again the `task_freeze`
    /// call that froze them (`svc #2` with x8 = 72, just before `pc`), so the core
    /// sees that call and freezes as it would have. Only what EL0 may set
    /// comes from the bytes: the mode, the exception masks and the rest
    /// of PSTATE are `like`'s (the frozen template's, an EL0 thread), only
    /// the condition flags are the saved ones. None if the bytes are not a
    /// `saved` of this size.
    pub fn from_saved(b: &[u8], like: &Ctx) -> Option<Ctx> {
        if b.len() != SAVED_LEN {
            return None;
        }
        let mut words = b.chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap_or([0; 8])));
        let mut c = Ctx::ZERO;
        for r in c.x.iter_mut() {
            *r = words.next()?;
        }
        let [sp, elr, spsr, fpcr, fpsr, tpidr] = [words.next()?, words.next()?, words.next()?, words.next()?, words.next()?, words.next()?];
        let rest = b.get(37 * 8..)?;
        for (q, ch) in c.q.iter_mut().zip(rest.chunks_exact(16)) {
            *q = u128::from_le_bytes(ch.try_into().unwrap_or([0; 16]));
        }
        const NZCV: u64 = 0xf000_0000;
        c.sp = sp;
        c.elr = elr.wrapping_sub(4);
        c.spsr = (like.spsr & !NZCV) | (spsr & NZCV);
        c.fpcr = fpcr;
        c.fpsr = fpsr;
        c.tpidr = tpidr;
        c.x[0] = 0;
        c.x[8] = 72;
        Some(c)
    }

    pub fn set_sp(&mut self, sp: u64) {
        self.sp = sp;
    }

    /// A new thread's first argument (x0).
    pub fn set_arg0(&mut self, v: u64) {
        self.x[0] = v;
    }

    /// The thread pointer (thread-local storage).
    pub fn set_tls(&mut self, tp: u64) {
        self.tpidr = tp;
    }

    /// Make the thread execute its system call again: ELR is just past the
    /// `svc` it executed, so it is at least 4.
    pub fn redo_call(&mut self) {
        let e = &mut self.elr;
        *e = e.wrapping_sub(4);
    }

    /// The thread read a system register the core answers for it
    /// (`counter_read`): `v` into its register `rt` (31 is the zero
    /// register: nothing), and it goes on after that instruction.
    pub fn answer_read(&mut self, rt: usize, v: u64) {
        if let Some(r) = self.x.get_mut(rt) {
            *r = v;
        }
        self.elr = self.elr.wrapping_add(4);
    }

    /// Whether the saved processor state is one a thread may resume with:
    /// only NZCV may be set (the fuzz build checks it; `run_user` takes
    /// nothing else from it, `tests/asm_proof.py`).
    pub fn resume_state(&self) -> Result<(), u64> {
        if self.spsr & !0xf000_0000 != 0 {
            Err(self.spsr)
        } else {
            Ok(())
        }
    }
}

/// `run_user` returns this instead of an ESR when an IRQ ended the run.
const IRQ: u64 = u64::MAX;

extern "C" {
    /// Enter the app with `ctx` and return when it traps: the ESR for a
    /// synchronous exception (syscall or fault), or `IRQ`.
    fn run_user(ctx: *mut Ctx) -> u64;
    static vectors: u8;
    static vectors_clrbhb: u8;
    static vectors_bhb8: u8;
    static vectors_bhb24: u8;
    static vectors_bhb32: u8;
    static vectors_bhb38: u8;
    static vectors_bhb132: u8;
    /// guest/asm/mmu.S, proved on the linked binary by tests/mmu_asm_proof.py
    /// (`mmu_enable` is called from asm/boot.S and asm/secondary.S only).
    fn ttbr_switch(ttbr: u64);
    fn tlb_inval_page(page: u64);
    fn tlb_inval_all();
}

core::arch::global_asm!(include_str!("../asm/el0.S"));

/// Why a thread's run ended.
pub enum Trap {
    /// An interrupt for this core (still pending: `intc::ack` takes it).
    Irq,
    /// A system call. The immediate of its `svc` picks the ABI: 0 is Linux
    /// (what musl emits), 1 is the core's own five calls, 2 the capability
    /// ABI (`cap.rs`); `capgate.rs` decides which a task may use.
    Call(u16),
    /// Anything else: a fault of the thread's own (`describe`).
    Fault(Fault),
}

/// A fault a thread took: its exception syndrome (ESR_EL1).
pub struct Fault(u64);

/// Run the thread whose registers are `ctx` until it traps.
///
/// Safety: this core has that thread's address space installed, and `ctx`
/// is not used by anything else meanwhile.
#[inline(always)]
pub unsafe fn enter(ctx: &mut Ctx) -> Trap {
    let esr = run_user(ctx);
    if esr == IRQ {
        Trap::Irq
    } else if esr >> 26 == 0x15 {
        Trap::Call(esr as u16)
    } else {
        Trap::Fault(Fault(esr))
    }
}

/// A counter register a process read, when its reads trap
/// (`counter_access(false)`).
#[derive(Clone, Copy)]
pub enum Counter {
    /// CNTVCT_EL0, CNTPCT_EL0, or their self-synchronized forms.
    Count,
    /// CNTFRQ_EL0 (which traps with them).
    Freq,
}

/// Whether this core lets EL0 read the generic timer's counters itself
/// (CNTKCTL_EL1.EL0VCTEN and EL0PCTEN), or traps the reads to the core
/// (`clock_us=`). Takes effect at the `eret` into the thread.
pub fn counter_access(on: bool) {
    let v: u64 = if on { 0b11 } else { 0 };
    unsafe { core::arch::asm!("msr cntkctl_el1, {}", in(reg) v, options(nomem, nostack)) };
}

/// `f` is a trapped read (MRS) of a counter: the register it reads into
/// (ESR's Rt) and which counter. From the syndrome alone (exception class
/// 0x18, ISS: Op0, Op2, Op1, CRn, Rt, CRm, direction).
pub fn counter_read(f: &Fault) -> Option<(usize, Counter)> {
    let esr = f.0;
    if esr >> 26 & 0x3f != 0x18 || esr & 1 == 0 {
        return None;
    }
    let (op0, op2, op1, crn, rt, crm) = (esr >> 20 & 3, esr >> 17 & 7, esr >> 14 & 7, esr >> 10 & 15, (esr >> 5 & 31) as usize, esr >> 1 & 15);
    match (op0, op1, crn, crm, op2) {
        (3, 3, 14, 0, 0) => Some((rt, Counter::Freq)),
        (3, 3, 14, 0, 1 | 2 | 5 | 6) => Some((rt, Counter::Count)),
        _ => None,
    }
}

/// What the core answers a trapped counter read with: the frequency as it
/// is, the virtual count rounded down to `res_us` microseconds.
pub fn counter_value(which: Counter, res_us: u64) -> u64 {
    let (cnt, frq): (u64, u64);
    unsafe {
        core::arch::asm!("isb", "mrs {}, cntvct_el0", "mrs {}, cntfrq_el0", out(reg) cnt, out(reg) frq, options(nomem, nostack));
    }
    match which {
        Counter::Freq => frq,
        Counter::Count => {
            let ticks = ((frq as u128).saturating_mul(res_us as u128) / 1_000_000).clamp(1, u64::MAX as u128) as u64;
            cnt - cnt % ticks
        }
    }
}

/// `f` is a write by the thread to a page it may write but whose
/// descriptor is read-only: a data abort from EL0 (class 0x24), a write
/// (WnR), a level-3 permission fault (DFSC 0x0f). The address it wrote,
/// for a clone's copy-on-write (`clones::cow`). Anything else is the
/// thread's own fault.
pub fn cow_write(f: &Fault) -> Option<u64> {
    let esr = f.0;
    if esr >> 26 & 0x3f != 0x24 || esr & (1 << 6) == 0 || esr & 0x3f != 0x0f {
        return None;
    }
    let far: u64;
    unsafe { core::arch::asm!("mrs {}, far_el1", out(reg) far, options(nomem, nostack)) };
    Some(far)
}

/// What fault `f` was, for the log; `pc` is where the thread was.
pub fn fault_addr(_: &Fault) -> Option<u64> {
    None
}

/// Nothing more to say of a fault here (the log has its class and address).
pub fn detail(_: &Fault, _: &Ctx) -> String {
    String::new()
}

pub fn describe(f: &Fault, pc: u64) -> String {
    let far: u64;
    unsafe { core::arch::asm!("mrs {}, far_el1", out(reg) far) };
    match f.0 >> 26 {
        0x24 => format!("data abort at {far:#x} (pc {pc:#x})"),
        0x20 => format!("instruction abort at {far:#x}"),
        0x00 => format!("undefined instruction at {pc:#x}"),
        0x22 | 0x26 => format!("alignment fault at {pc:#x}"),
        ec => format!("exception class {ec:#x} at {pc:#x}"),
    }
}

/// What `clone` asks of a new thread's stack pointer: a multiple of 16, as
/// the processor does of SP at EL0.
pub const CLONE_STACK_ALIGN: u64 = 16;

/// What level the core runs at, for the boot log. Nothing to set up here:
/// `_start` (asm/boot.S) has loaded the system registers the tables' proof
/// assumes, before the first store.
pub fn cpu_setup() -> Result<String, String> {
    Ok(String::from("EL1"))
}

/// This core takes its traps through the core's vector table, and EL0 may
/// read the counters (the vDSO clock). Once on each core, before it enters
/// any thread. Also the speculation hardening that is per core (what it
/// needs depends on the core's design, read from its ID registers): which
/// vector table clears the branch history on entry from EL0, and
/// speculative store bypass off in the core. Returns what it chose, for
/// the boot log.
pub fn init() -> String {
    let id = Ids::read();
    let plan = nospec::bhb(id.midr, id.pfr0, id.mmfr1, id.isar2);
    let table = unsafe {
        match (plan, nospec::loop_len(plan)) {
            (nospec::Bhb::Clear, _) => &vectors_clrbhb,
            (_, Some(8)) => &vectors_bhb8,
            (_, Some(24)) => &vectors_bhb24,
            (_, Some(32)) => &vectors_bhb32,
            (_, Some(38)) => &vectors_bhb38,
            (_, Some(_)) => &vectors_bhb132,
            (_, None) => &vectors,
        }
    } as *const u8 as u64;
    // Speculative store bypass (Spectre v4): with PSTATE.SSBS 0 a load may
    // not run ahead of an older store to the same address and use stale
    // data. EL0 always runs with it 0 (`run_user` gives SPSR only NZCV);
    // the core gets 0 on every exception from EL0 (SCTLR_EL1.DSSBS clear,
    // `mmu_enable`) and here for the code before the first one. On the
    // cores Arm lists in erratum 3194386 (A76, N1, V1, V2, ...) a write
    // to SSBS is not self-synchronizing: the ISB is the workaround.
    let ssbs = nospec::field(id.pfr1, 4) >= 1;
    unsafe {
        core::arch::asm!("msr vbar_el1, {}", "isb", in(reg) table);
        core::arch::asm!("msr cntkctl_el1, {}", in(reg) 0b11u64); // EL0 may read the counters
        if ssbs {
            // PSTATE.SSBS 0 by an exception return to the next instruction
            // (FEAT_SSBS: SPSR.SSBS is bit 12), not `msr ssbs, #0`: under
            // KVM on a Raspberry Pi 5 (Cortex-A76) that instruction hung
            // the boot. The SPSR is EL1h with the current DAIF masks; the
            // flags are given up (the asm clobbers them).
            core::arch::asm!(
                "mrs {t}, daif",
                "orr {t}, {t}, #0x4",
                "orr {t}, {t}, #0x1",
                "msr spsr_el1, {t}",
                "adr {t}, 2f",
                "msr elr_el1, {t}",
                "eret",
                "2:",
                t = out(reg) _,
            );
        }
    }
    let bhb = match plan {
        nospec::Bhb::None => String::from("branch history: nothing to clear (the core says it is safe)"),
        nospec::Bhb::Clear => String::from("branch history cleared by CLRBHB on every entry from EL0"),
        nospec::Bhb::Loop(k) => format!("branch history cleared by a loop of {} branches on every entry from EL0 (Arm's {k} for this core)", nospec::loop_len(plan).unwrap_or(132)),
        nospec::Bhb::Unknown => String::from("branch history cleared by a loop of 132 branches on every entry from EL0 (a core not on Arm's list: the longest loop)"),
    };
    format!(
        "{} (MIDR {:#x}); {bhb}; speculative store bypass {}; CSV2 {}, CSV3 {}; a branch-predictor context (ASID) per process",
        nospec::name(id.midr),
        id.midr,
        if ssbs { "off at EL1 and EL0 (SSBS)" } else { "control not on this core (no SSBS)" },
        nospec::field(id.pfr0, 56),
        nospec::field(id.pfr0, 60),
    )
}

/// The ID registers the speculation hardening goes by.
struct Ids {
    midr: u64,
    pfr0: u64,
    pfr1: u64,
    mmfr1: u64,
    isar2: u64,
}

impl Ids {
    fn read() -> Ids {
        let (midr, pfr0, pfr1, mmfr1, isar2): (u64, u64, u64, u64, u64);
        unsafe {
            core::arch::asm!(
                "mrs {}, midr_el1",
                "mrs {}, id_aa64pfr0_el1",
                "mrs {}, id_aa64pfr1_el1",
                "mrs {}, id_aa64mmfr1_el1",
                "mrs {}, s3_0_c0_c6_2", // ID_AA64ISAR2_EL1
                out(reg) midr, out(reg) pfr0, out(reg) pfr1, out(reg) mmfr1, out(reg) isar2,
                options(nomem, nostack),
            )
        };
        Ids { midr, pfr0, pfr1, mmfr1, isar2 }
    }
}

/// Make this core walk the tables whose root (level 1) is at `root`, those
/// of process `k`, and drop what its TLB holds.
///
/// The process's number goes in TTBR0_EL1's ASID field (`asid`). The TLB
/// does not need it (every switch flushes this core's TLB, and a page
/// invalidation covers every ASID); the branch predictors do. With
/// FEAT_CSV2 (A76, N1, V1, V2) branch targets trained in one
/// hardware-described context cannot steer another, and at EL0 the ASID is
/// part of the context. With one ASID for all, every process on a core was
/// one context, and one could train the predictor that the next one runs
/// with.
///
/// Safety: `root` is a table set `mmu::build` made, whose core half is the
/// one every table set has.
pub unsafe fn switch_tables(root: u64, k: usize) {
    ttbr_switch(root | asid(k) << 48)
}

/// Process `k`'s ASID: 1 to 255, one per process (`MAX_PROCS` is 16); 0
/// stays the boot map's. TCR_EL1.AS is 0: 8-bit ASIDs in TTBR0_EL1[55:48].
pub fn asid(k: usize) -> u64 {
    (k as u64 % 255) + 1
}

/// Table entries were just stored: make the stores visible to the walker
/// before it may use them.
pub fn tables_written() {
    unsafe { core::arch::asm!("dsb ishst") };
}

/// The entry of the page at `va` changed: no core may use the old one.
///
/// Safety: the new entry is already stored.
pub unsafe fn inval_page(va: u64) {
    tlb_inval_page(va >> 12)
}

/// Many entries changed: no core may use any old one.
///
/// Safety: the new entries are already stored.
pub unsafe fn inval_all() {
    tlb_inval_all()
}

/// A program was just written to memory: no core may run stale instructions
/// from it. Inner-shareable. (QEMU's own emulation has no caches and does
/// not need it.)
pub fn code_written() {
    unsafe { core::arch::asm!("dsb ish", "ic ialluis", "dsb ish", "isb") };
}

/// An exception taken from the core itself (EL1): a bug in the core, not
/// something an app or a device can cause (the panic audit shows the core
/// has no panic sites, and the binary proofs that EL0 traps return here).
#[no_mangle]
extern "C" fn core_fault(esr: u64, elr: u64, far: u64) -> ! {
    println!("FAIL  core fault: ESR {esr:#x} at {elr:#x}, address {far:#x}");
    // What a first boot on new hardware needs to read the fault without a
    // debugger: what kind, on which core, at which level, and where from.
    let (spsr, sp): (u64, u64);
    unsafe {
        core::arch::asm!("mrs {}, spsr_el1", "mov {}, sp", out(reg) spsr, out(reg) sp, options(nomem, nostack));
    }
    let ec = esr >> 26 & 0x3f;
    let what = match ec {
        0x00 => "unknown reason (an undefined instruction)",
        0x15 | 0x16 | 0x17 => "a system call or monitor call",
        0x18 => "a trapped system register access",
        0x20 | 0x21 => "an instruction abort",
        0x22 => "a misaligned PC",
        0x24 | 0x25 => "a data abort",
        0x26 => "a misaligned stack pointer",
        0x2f => "an SError (an external abort: often a read of an address with no device behind it)",
        0x3c => "a BRK instruction",
        _ => "another exception class",
    };
    let dfsc = esr & 0x3f;
    println!(
        "core: fault class {ec:#x}: {what}; fault status {dfsc:#x}{}; core {}, {}, SPSR {spsr:#x}, SP {sp:#x}",
        if ec == 0x24 || ec == 0x25 { if esr & (1 << 6) != 0 { " (a write)" } else { " (a read)" } } else { "" },
        arch::core_id(),
        "EL1"
    );
    arch::exit(1)
}
