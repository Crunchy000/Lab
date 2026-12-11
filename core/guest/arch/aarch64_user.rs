//! aarch64: the boundary between the core (EL1) and a process (EL0). What
//! the rest of the core knows of it: a thread's saved registers (`Ctx`),
//! entering the thread and the trap that ends its run (`enter`, `Trap`),
//! and the address space a core has installed (`switch_tables`, the TLB).
//! An architecture has one such module (`core.rs`: `mod user`).
//!
//! The assembly (`asm/el0.S`, `asm/mmu.S`) is proved on the linked binary
//! (`tests/asm_proof.py`, `tests/mmu_asm_proof.py`).

use crate::arch;
use alloc::format;
use alloc::string::String;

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

    pub fn set_sp(&mut self, sp: u64) {
        self.sp = sp;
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
    /// (what musl emits), 1 is the core's own five calls.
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
/// any thread.
pub fn init() {
    unsafe {
        core::arch::asm!("msr vbar_el1, {}", "isb", in(reg) &vectors as *const u8 as u64);
        core::arch::asm!("msr cntkctl_el1, {}", in(reg) 0b11u64); // EL0 may read the counters
    }
}

/// Make this core walk the tables whose root (level 1) is at `root`, and
/// drop what its TLB holds.
///
/// Safety: `root` is a table set `mmu::build` made, whose core half is the
/// one every table set has.
pub unsafe fn switch_tables(root: u64) {
    ttbr_switch(root)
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
