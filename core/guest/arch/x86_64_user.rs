//! A thread in ring 3, on x86-64: its saved registers, entering it and the
//! trap that ends its run, the processor's tables (GDT, TSS, IDT) and
//! control registers, the installed page tables and the TLB. `core.rs`'s
//! `mod user`; the aarch64 one is `aarch64_user.rs`.
//!
//! Trusted, like its aarch64 twin: the entry code (`asm/x86_user.S`) and
//! what is set up here are what stand between a program and the core.

use crate::arch;
use crate::mmu_x86 as tables;
use alloc::format;
use alloc::string::String;

/// A thread's saved registers. The layout is what `asm/x86_user.S` saves
/// and restores by offset (checked below). Its fields are this module's
/// alone: the core reads and changes a thread only through the methods.
#[repr(C, align(16))]
pub struct Ctx {
    /// rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp, r8..r15.
    r: [u64; 16],
    rip: u64,
    rflags: u64,
    /// The thread pointer (`arch_prctl(ARCH_SET_FS)`, `clone`'s TLS).
    fs_base: u64,
    /// What ended the thread's last run: the vector, its error code, and
    /// the address of a page fault (CR2).
    vector: u64,
    error: u64,
    cr2: u64,
    /// The x87 and SSE state, as FXSAVE writes it.
    fx: [u8; 512],
}

const _: () = {
    assert!(core::mem::size_of::<Ctx>() == 688);
    assert!(core::mem::offset_of!(Ctx, rip) == 128);
    assert!(core::mem::offset_of!(Ctx, rflags) == 136);
    assert!(core::mem::offset_of!(Ctx, fs_base) == 144);
    assert!(core::mem::offset_of!(Ctx, vector) == 152);
    assert!(core::mem::offset_of!(Ctx, error) == 160);
    assert!(core::mem::offset_of!(Ctx, cr2) == 168);
    assert!(core::mem::offset_of!(Ctx, fx) == 176);
};

const RAX: usize = 0;
const RDX: usize = 3;
const RSI: usize = 4;
const RDI: usize = 5;
const RSP: usize = 7;
const R8: usize = 8;
const R9: usize = 9;
const R10: usize = 10;

/// The x87 and SSE state a thread starts with: what `fninit` and a reset
/// leave (FCW 0x37f at byte 0, MXCSR 0x1f80 at byte 24: every exception
/// masked, round to nearest), all registers zero.
const FX_INIT: [u8; 512] = {
    let mut fx = [0u8; 512];
    fx[0] = 0x7f;
    fx[1] = 0x03;
    fx[24] = 0x80;
    fx[25] = 0x1f;
    fx
};

/// What `clone` asks of a new thread's stack pointer: nothing. (The C
/// library hands over one that is 8 below a multiple of 16, as after a
/// `call`.)
pub const CLONE_STACK_ALIGN: u64 = 1;

/// A system call in the core's own ABI has this bit of rax set (`svc #1`
/// on aarch64; `syscall` has no operand to tell the two apart).
const NATIVE: u64 = 1 << 63;
/// A call in the capability ABI has this bit of rax set instead (`svc #2`
/// on aarch64; `cap.rs`).
const CAP: u64 = 1 << 62;

/// No saved layers on x86-64 yet (the layer store in `core.rs`).
pub const SAVED_LEN: usize = 0;
pub const FREEZE_INSN: u32 = 0;

impl Ctx {
    /// Not on x86-64 yet: a layer is not saved.
    pub fn saved(&self) -> alloc::vec::Vec<u8> {
        alloc::vec::Vec::new()
    }

    pub fn from_saved(_b: &[u8], _like: &Ctx) -> Option<Ctx> {
        None
    }

    /// Never called on x86-64: no counter read traps (`counter_read`).
    pub fn answer_read(&mut self, _rt: usize, _v: u64) {}

    /// A thread that has never run.
    pub const ZERO: Ctx = Ctx { r: [0; 16], rip: 0, rflags: 0, fs_base: 0, vector: 0, error: 0, cr2: 0, fx: FX_INIT };

    /// A new thread: it starts at `entry` with stack pointer `sp`, every
    /// other register zero.
    pub fn start(entry: u64, sp: u64) -> Ctx {
        let mut c = Ctx::ZERO;
        c.rip = entry;
        c.r[RSP] = sp;
        c
    }

    /// The same registers, for a new thread (`clone`).
    pub fn copy(&self) -> Ctx {
        Ctx { r: self.r, rip: self.rip, rflags: self.rflags, fs_base: self.fs_base, vector: self.vector, error: self.error, cr2: self.cr2, fx: self.fx }
    }

    /// Where the thread stopped.
    pub fn pc(&self) -> u64 {
        self.rip
    }

    /// The system call the thread made: its number and its arguments
    /// (rdi, rsi, rdx, r10, r8, r9). One of the core's own calls is its
    /// number in rax without the bit that says so. A Linux call comes out
    /// as the core knows it, with aarch64's number and arguments
    /// (`abi_x86::translate`); rax itself is left as the program set it,
    /// so a call that is made again (`redo_call`) is the same call.
    pub fn call(&self) -> (u64, [u64; 6]) {
        let r = &self.r;
        let a = [r[RDI], r[RSI], r[RDX], r[R10], r[R8], r[R9]];
        if r[RAX] & NATIVE != 0 {
            (r[RAX] & !NATIVE, a)
        } else if r[RAX] & CAP != 0 {
            (r[RAX] & !CAP, a)
        } else {
            crate::abi_x86::translate(r[RAX], a)
        }
    }

    /// What the call returns (rax).
    pub fn set_ret(&mut self, v: u64) {
        self.r[RAX] = v;
    }

    pub fn set_sp(&mut self, sp: u64) {
        self.r[RSP] = sp;
    }

    /// A new thread's first argument (rdi).
    pub fn set_arg0(&mut self, v: u64) {
        self.r[RDI] = v;
    }

    /// The thread pointer (the FS base).
    pub fn set_tls(&mut self, tp: u64) {
        self.fs_base = tp;
    }

    pub fn tls(&self) -> u64 {
        self.fs_base
    }

    /// Make the thread's last system call again when it next runs:
    /// `syscall` is two bytes, and rax still holds the number (it is the
    /// call's result that would have replaced it).
    pub fn redo_call(&mut self) {
        let e = &mut self.rip;
        *e = e.wrapping_sub(2);
    }

    /// For the fuzz build's checks: is this a state `run_user` enters ring
    /// 3 with? Always, here: the entry code masks the flags and takes the
    /// segments from constants, whatever is saved. The flags are reported
    /// if they have a bit no program can set (IOPL, or interrupts off).
    pub fn resume_state(&self) -> Result<(), u64> {
        if self.rflags & 0x3000 != 0 {
            Err(self.rflags)
        } else {
            Ok(())
        }
    }
}

extern "C" {
    /// Run the thread in ring 3 until it traps: 256 for a system call,
    /// else the vector (`asm/x86_user.S`).
    fn run_user(ctx: *mut Ctx) -> u64;
    fn syscall_entry();
    static trap_stubs: u8;
}

core::arch::global_asm!(include_str!("../asm/x86_user.S"));

/// Why a thread's run ended.
pub enum Trap {
    /// An interrupt: the tick, a device, another core.
    Irq,
    /// A system call: 0 in the Linux ABI, 1 in the core's own, 2 in the
    /// capability ABI.
    Call(u16),
    /// Anything else: the thread's fault.
    Fault(Fault),
}

/// What a thread did that it may not: the exception's vector, its error
/// code, and the address (for a page fault).
pub struct Fault {
    vector: u64,
    error: u64,
    addr: u64,
}

/// Run the thread until it traps.
///
/// # Safety
/// This core has the thread's process's tables installed, and `ctx` is the
/// thread's own.
#[inline(always)]
pub unsafe fn enter(ctx: &mut Ctx) -> Trap {
    // An interrupt the core has not taken yet comes first: in ring 3 the
    // next one would take its place.
    if !arch::nothing_pending() {
        return Trap::Irq;
    }
    match run_user(ctx) {
        256 if ctx.r[RAX] & NATIVE != 0 => Trap::Call(1),
        256 if ctx.r[RAX] & CAP != 0 => Trap::Call(2),
        256 => Trap::Call(0),
        v if v >= 32 || v == 2 => Trap::Irq,
        v => Trap::Fault(Fault { vector: v, error: ctx.error, addr: ctx.cr2 }),
    }
}

/// A fault, for the log and the status page.
pub fn describe(f: &Fault, pc: u64) -> String {
    match f.vector {
        14 if f.error & 0x10 != 0 => format!("instruction fetch fault at {:#x}", f.addr),
        14 => format!("page fault at {:#x} (pc {pc:#x})", f.addr),
        13 => format!("general protection fault at {pc:#x}"),
        6 => format!("undefined instruction at {pc:#x}"),
        0 => format!("divide error at {pc:#x}"),
        17 => format!("alignment fault at {pc:#x}"),
        v => format!("exception {v} at {pc:#x}"),
    }
}

/// The address a page fault was at, if it was one.
pub fn fault_addr(f: &Fault) -> Option<u64> {
    (f.vector == 14).then_some(f.addr)
}

/// What else the log says of a fault: the error code (bit 0 the page was
/// present, 1 a write, 2 from ring 3, 4 an instruction fetch), the thread's
/// stack pointer and the registers a call or a bad pointer would be in.
pub fn detail(f: &Fault, c: &Ctx) -> String {
    let r = &c.r;
    format!(
        "error code {:#x}, rsp {:#x}, rax {:#x}, rcx {:#x}, rdx {:#x}, rsi {:#x}, rdi {:#x}, fs {:#x}",
        f.error, r[7], r[RAX], r[2], r[RDX], r[RSI], r[RDI], c.fs_base
    )
}

// ----------------------------------------------------- the processor's setup --

const MSR_EFER: u32 = 0xc000_0080;
const MSR_STAR: u32 = 0xc000_0081;
const MSR_LSTAR: u32 = 0xc000_0082;
const MSR_FMASK: u32 = 0xc000_0084;
const MSR_KERNEL_GS_BASE: u32 = 0xc000_0102;

/// Check that the processor has what the page tables' proof assumes and
/// load the control registers (`mmu_x86::CR0_SET`, `CR4_SET`, `CR4_CLR`,
/// `EFER_SET`, which `lemma_ctlregs` decodes), before the verified tables
/// are installed: they use never-execute and 1 GiB pages, and the proof
/// counts on SMEP. Says what level the core runs at, for the boot log;
/// `Err` names what is missing.
/// CR4 bits the core keeps off besides the ones the tables' proof needs
/// off: PCE (8), FSGSBASE (16), OSXSAVE (18).
const CR4_USER_OFF: u64 = 1 << 8 | 1 << 16 | 1 << 18;

pub fn cpu_setup() -> Result<String, String> {
    let ext = arch::cpuid(0x8000_0001, 0).3;
    let (leaf7, leaf7c) = if arch::cpuid(0, 0).0 >= 7 {
        let l = arch::cpuid(7, 0);
        (l.1, l.2)
    } else {
        (0, 0)
    };
    let leaf1 = arch::cpuid(1, 0);
    let missing: [(&str, bool); 5] = [
        ("never-execute pages (NX)", ext & (1 << 20) == 0),
        ("1 GiB pages", ext & (1 << 26) == 0),
        ("SMEP", leaf7 & (1 << 7) == 0),
        ("local APIC", leaf1.3 & (1 << 9) == 0),
        ("FXSAVE or no SSE2", leaf1.3 & (1 << 24) == 0 || leaf1.3 & (1 << 26) == 0),
    ];
    if let Some((what, _)) = missing.iter().find(|(_, m)| *m) {
        return Err(format!("this processor has no {what}, which the core needs"));
    }
    unsafe {
        arch::wrmsr(MSR_EFER, arch::rdmsr(MSR_EFER) | tables::EFER_SET | 1); // and SCE: `syscall`
        let (mut cr0, mut cr4): (u64, u64);
        core::arch::asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        // Besides what the tables assume: programs use the x87 and SSE
        // registers (MP, NE, no emulation, no lazy switching; OSFXSR and
        // OSXMMEXCPT). The core itself is built without them. And what a
        // program may not have: the performance counters (PCE), its own
        // writes of the FS and GS bases (FSGSBASE: the core keeps a
        // thread's FS base, and saves no GS base), and the wider vector
        // registers a thread's saved state has no room for (OSXSAVE), so
        // nothing of one process's is left in them for the next. Where the
        // processor has UMIP, a program cannot ask where the core's tables
        // are either (`sgdt`, `sidt`).
        cr0 = (cr0 | tables::CR0_SET | 0x22) & !0xc;
        cr4 = (cr4 | tables::CR4_SET | 0x600) & !(tables::CR4_CLR | CR4_USER_OFF);
        if leaf7c & (1 << 2) != 0 {
            cr4 |= 1 << 11;
        }
        core::arch::asm!("mov cr0, {}", in(reg) cr0, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack, preserves_flags));
        core::arch::asm!("fninit", options(nomem, nostack));
        // Read back: what the proof assumes is what the processor holds.
        core::arch::asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        let efer = arch::rdmsr(MSR_EFER);
        if cr0 & tables::CR0_SET != tables::CR0_SET || cr4 & tables::CR4_SET != tables::CR4_SET || cr4 & (tables::CR4_CLR | CR4_USER_OFF) != 0 || efer & tables::EFER_SET != tables::EFER_SET {
            return Err(format!("the control registers did not take the values the page tables assume (CR0 {cr0:#x}, CR4 {cr4:#x}, EFER {efer:#x})"));
        }
    }
    Ok(String::from("ring 0, long mode (write protection, SMEP and never-execute on)"))
}

/// A task state segment: only the stacks the processor switches to.
#[repr(C, packed)]
struct Tss {
    _r0: u32,
    rsp: [u64; 3],
    _r1: u64,
    ist: [u64; 7],
    _r2: u64,
    _r3: u16,
    iomap: u16,
}

/// What each core has of its own: its GDT (the TSS descriptor in it is the
/// core's), its TSS, the few words an interrupt from ring 3 pushes before
/// the entry code moves to the core's stack, and a stack for a
/// non-maskable interrupt or a double fault (which may come with any stack
/// pointer).
#[repr(C, align(64))]
struct CpuTables {
    gdt: [u64; 7],
    tss: Tss,
    entry_stack: [u64; 64],
    ist_stack: [u64; 512],
}

static mut CPU_TABLES: [CpuTables; arch::MAX_CORES] = [const {
    CpuTables {
        gdt: [0; 7],
        tss: Tss { _r0: 0, rsp: [0; 3], _r1: 0, ist: [0; 7], _r2: 0, _r3: 0, iomap: 104 },
        entry_stack: [0; 64],
        ist_stack: [0; 512],
    }
}; arch::MAX_CORES];

/// The interrupt descriptor table, the same for every core: entry `n` is
/// an interrupt gate (interrupts off on entry) to stub `n`, for ring 0
/// only, so a program's `int n` is a general protection fault.
static mut IDT: [[u64; 2]; 256] = [[0; 2]; 256];

/// Segment selectors. Their order is the one `syscall` and `sysret` need
/// (IA32_STAR): core code, core data; user data, user code.
const KERNEL_CS: u64 = 0x08;
const TSS_SEL: u16 = 0x28;

/// This core's tables and entry points: its GDT and TSS, the IDT, and
/// where `syscall` goes. Called once on each core, after `cpu_setup`.
pub fn init() -> String {
    let c = arch::core_id();
    unsafe {
        let t = &mut *core::ptr::addr_of_mut!(CPU_TABLES[c % arch::MAX_CORES]);
        t.tss.rsp[0] = t.entry_stack.as_ptr().add(t.entry_stack.len()) as u64;
        t.tss.ist[0] = t.ist_stack.as_ptr().add(t.ist_stack.len()) as u64;
        let tss = core::ptr::addr_of!(t.tss) as u64;
        t.gdt = [
            0,
            0x00af_9a00_0000_ffff, // 0x08: core code, 64-bit
            0x00cf_9200_0000_ffff, // 0x10: core data
            0x00cf_f200_0000_ffff, // 0x18: user data
            0x00af_fa00_0000_ffff, // 0x20: user code, 64-bit
            // 0x28: this core's TSS (available 64-bit TSS, 104 bytes).
            0x0000_8900_0000_0067 | (tss & 0xff_ffff) << 16 | (tss >> 24 & 0xff) << 56,
            tss >> 32,
        ];
        let idt = &mut *core::ptr::addr_of_mut!(IDT);
        let stubs = core::ptr::addr_of!(trap_stubs) as u64;
        for (n, e) in idt.iter_mut().enumerate() {
            let at = stubs.wrapping_add(16 * n as u64);
            // NMI (2), double fault (8) and machine check (18) on the
            // spare stack (IST 1).
            let ist = if matches!(n, 2 | 8 | 18) { 1u64 } else { 0 };
            *e = [(at & 0xffff) | KERNEL_CS << 16 | ist << 32 | 0x8e00 << 32 | (at >> 16 & 0xffff) << 48, at >> 32];
        }
        #[repr(C, packed)]
        struct Ptr(u16, u64);
        let gdtr = Ptr(7 * 8 - 1, t.gdt.as_ptr() as u64);
        let idtr = Ptr(256 * 16 - 1, idt.as_ptr() as u64);
        core::arch::asm!(
            "lgdt [{gdtr}]",
            "lidt [{idtr}]",
            // Reload the code segment from the new GDT with a far return.
            "push 0x08",
            "lea {t}, [rip + 2f]",
            "push {t}",
            "retfq",
            "2:",
            "mov {t:e}, 0x10",
            "mov ss, {t:e}",
            "mov ds, {t:e}",
            "mov es, {t:e}",
            "ltr {tss:x}",
            // No local descriptor table: a program has the two user
            // segments and no other.
            "xor {t:e}, {t:e}",
            "lldt {t:x}",
            gdtr = in(reg) &gdtr,
            idtr = in(reg) &idtr,
            t = out(reg) _,
            tss = in(reg) TSS_SEL,
        );
        // `syscall`: the core's code and stack segments, the user's (the
        // data segment one above the base, the code segment two), the
        // entry point, and the flags cleared on entry (TF, IF, DF, IOPL,
        // NT, AC).
        arch::wrmsr(MSR_STAR, 0x10 << 48 | KERNEL_CS << 32);
        arch::wrmsr(MSR_LSTAR, syscall_entry as *const () as usize as u64);
        arch::wrmsr(MSR_FMASK, 0x4_7700);
        // A program's GS base is 0: what `swapgs` gives it.
        arch::wrmsr(MSR_KERNEL_GS_BASE, 0);
    }
    // What the boot log says of speculation hardening (`core.rs`).
    String::from("x86-64: no mitigations between processes yet beyond those for system call indices (ROADMAP)")
}

// ----------------------------------------------------- page tables, the TLB --

// The three routines that touch CR3 and the TLB (`asm/x86_mmu.S`), proved
// on the linked binary by tests/mmu_asm_proof_x86.py.
extern "C" {
    fn cr3_switch(root: u64);
    fn tlb_inval_page(va: u64);
    fn tlb_inval_all();
}

core::arch::global_asm!(include_str!("../asm/x86_mmu.S"));

/// A counter a process read with its reads trapped (`clock_us=`): on
/// x86-64 the TSC is not trapped, so there is none.
#[derive(Clone, Copy)]
pub enum Counter {
    Count,
}

/// Nothing on x86-64: the TSC stays readable (`clock_us=` rounds the system
/// calls and the vDSO only).
pub fn counter_access(_on: bool) {}

/// No clones on x86: a write fault is the thread's own.
pub fn cow_write(_f: &Fault) -> Option<u64> {
    None
}

pub fn counter_read(_f: &Fault) -> Option<(usize, Counter)> {
    None
}

pub fn counter_value(_which: Counter, _res_us: u64) -> u64 {
    0
}

/// Walk these tables from now on (`root`: the PML4). Loading CR3 drops
/// every translation this core holds (no global pages, no PCIDs:
/// `mmu_x86::CR4_CLR`).
///
/// # Safety
/// `root` is a PML4 `mmu_x86::build` made, with its tables in place.
pub unsafe fn switch_tables(root: u64, _k: usize) {
    cr3_switch(root);
}

/// Nothing to do on x86-64: a table walk sees every earlier store.
pub fn tables_written() {}

/// Drop this core's translation of the page at `va`.
///
/// This core's only: x86-64 has no instruction that reaches the other
/// cores' TLBs, as aarch64's broadcast `tlbi` does. None is needed. A
/// process is pinned to one core (`threads.rs`), and after boot its
/// tables are written, and installed, on that core alone (`install`,
/// `activate` and their callers in core.rs all act on the calling core's
/// own processes). The one exception is the boot core, which may still
/// have the last process it built installed when the others start: it
/// touches none of that process's addresses, and its next `switch_tables`
/// drops them all.
///
/// # Safety
/// The page's new entry is already in the table.
pub unsafe fn inval_page(va: u64) {
    tlb_inval_page(va);
}

/// Drop every translation this core holds.
///
/// # Safety
/// As `inval_page`.
pub unsafe fn inval_all() {
    tlb_inval_all();
}

/// Nothing to do on x86-64: an instruction fetch sees every earlier store.
pub fn code_written() {}

/// An exception while the core itself ran (`trap_core`): the core's own
/// fault. The machine stops.
#[no_mangle]
extern "C" fn core_fault(vector: u64, error: u64, rip: u64, cr2: u64, rsp: u64) -> ! {
    println!("FAIL  core fault: exception {vector} (error code {error:#x}) at {rip:#x}, address {cr2:#x}, stack {rsp:#x}");
    arch::exit(1)
}
