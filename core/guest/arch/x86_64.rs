//! x86-64 glue for QEMU `-M q35`, as a guest under KVM or QEMU's emulation:
//! boot (PVH), what the loader said about the machine, console, exit, clock,
//! and each core's own record and timer.
//!
//! QEMU loads the ELF and jumps to the PVH entry (`_start32`) in 32-bit
//! protected mode with paging off (the PVH boot protocol; the firmware has
//! run before it and is not used again). The entry identity-maps the first
//! 4 GiB with 2 MiB pages (RAM, and the PCI memory window and configuration
//! space from 0xc000_0000), enters long mode and calls `x86_entry`, which
//! copies what the loader described (`firmware_blob`) and calls
//! `guest_main`. The driver tests (`main.rs`, `httpd.rs`) leave interrupts
//! off and poll; the isolation core (`core.rs`) takes them where it chooses
//! to (`irq_window`, `wait_for_interrupt`, and while a program runs).

core::arch::global_asm!(
    r#"
    .section .note.Xen, "a", @note
    .balign 4
    .long 4, 4, 18          /* namesz, descsz, XEN_ELFNOTE_PHYS32_ENTRY */
    .asciz "Xen"
    .balign 4
    .long _start32

    .section .text.boot, "ax"
    .code32
    .global _start32
_start32:
    cli
    cld
    /* PD[i] = i * 2 MiB | PS | RW | P, for 2048 entries (4 GiB). */
    mov     $pd, %edi
    xor     %ecx, %ecx
1:  mov     %ecx, %eax
    shl     $21, %eax
    or      $0x83, %eax
    mov     %eax, (%edi,%ecx,8)
    mov     %ecx, %eax
    shr     $11, %eax
    mov     %eax, 4(%edi,%ecx,8)
    inc     %ecx
    cmp     $2048, %ecx
    jne     1b
    /* PDPT[0..4] -> the four PD pages; PML4[0] -> PDPT. */
    mov     $pdpt, %edi
    xor     %ecx, %ecx
2:  mov     %ecx, %eax
    shl     $12, %eax
    add     $pd, %eax
    or      $0x3, %eax
    mov     %eax, (%edi,%ecx,8)
    movl    $0, 4(%edi,%ecx,8)
    inc     %ecx
    cmp     $4, %ecx
    jne     2b
    mov     $pdpt, %eax
    or      $0x3, %eax
    mov     %eax, pml4
    movl    $0, pml4+4
    /* PAE, CR3, EFER.LME, paging. */
    mov     %cr4, %eax
    or      $0x20, %eax
    mov     %eax, %cr4
    mov     $pml4, %eax
    mov     %eax, %cr3
    mov     $0xc0000080, %ecx
    rdmsr
    or      $0x100, %eax
    wrmsr
    mov     %cr0, %eax
    or      $0x80000001, %eax
    mov     %eax, %cr0
    lgdt    gdt_ptr
    ljmp    $0x08, $_start64

    .code64
_start64:
    mov     $0x10, %ax
    mov     %ax, %ds
    mov     %ax, %es
    mov     %ax, %ss
    xor     %eax, %eax
    mov     %ax, %fs
    mov     %ax, %gs
    mov     $__stack_top, %rsp
    mov     $__bss_start, %rdi
    mov     $__bss_end, %rcx
3:  cmp     %rcx, %rdi
    jae     4f
    movq    $0, (%rdi)
    add     $8, %rdi
    jmp     3b
4:  xor     %ebp, %ebp
    mov     %ebx, %edi          /* the PVH start info (still as the loader left it) */
    call    x86_entry
5:  hlt
    jmp     5b

    .section .rodata.boot, "a"
    .balign 8
gdt:
    .quad 0
    .quad 0x00af9a000000ffff    /* 0x08: 64-bit code */
    .quad 0x00cf92000000ffff    /* 0x10: data */
gdt_ptr:
    .word gdt_ptr - gdt - 1
    .long gdt

    .section .pagetables, "aw", @nobits
    .balign 4096
pml4: .skip 4096
pdpt: .skip 4096
pd:   .skip 4096 * 4
"#,
    options(att_syntax)
);

pub const MACHINE: &str = "QEMU -M q35";
/// The clock `rtc_init` reads, for the boot log.
pub const RTC: &str = "the PC's real-time clock (CMOS)";
/// Where a program runs, and how the other cores are started, for the log.
pub const USER: &str = "ring 3";
/// What `uname` calls this architecture.
pub const UNAME: &str = "x86_64";
pub const CPU_ON: &str = "the others are not started on x86-64 yet";

/// Who is running, for the panic message.
pub const WHO: &str = "guest";

/// As on aarch64 (one memory layout for both): the image is at 0x4010_0000
/// and the DMA buffers at 0x4100_0000 (`hw::platform::DMA`); the heap
/// follows them. The machine's first gigabyte of RAM is left alone.
pub const HEAP: (usize, usize) = (0x4200_0000, 0x4600_0000);

pub const MAX_CORES: usize = 64;
const _: () = assert!(MAX_CORES.is_power_of_two());

// ------------------------------------------------------- each core's record --

/// What each core keeps for itself, found through its GS base (the entry
/// code in `asm/x86_user.S` reads the first four fields by offset).
#[repr(C, align(64))]
pub struct PerCpu {
    /// The core's stack pointer while a program runs (`run_user` saves it,
    /// the entry code loads it).
    pub ksp: u64,
    /// The saved registers of the thread that runs.
    pub ctx: u64,
    /// The program's stack pointer, for the first instructions of a
    /// system call.
    pub scratch: u64,
    /// The interrupt vector the processor delivered and the core has not
    /// yet taken (`take_vector`); 0: none.
    pub pending: u64,
    /// This core's number.
    pub core: u64,
    /// The timer interrupts the core has not yet taken (`SOFT_TICK`,
    /// `SOFT_NAP`): the one timer the processor has serves both.
    pub soft: u64,
    /// When the tick and the nap fall due (TSC; `u64::MAX`: off).
    pub tick_at: u64,
    pub nap_at: u64,
}

const _: () = {
    assert!(core::mem::offset_of!(PerCpu, ksp) == 0);
    assert!(core::mem::offset_of!(PerCpu, ctx) == 8);
    assert!(core::mem::offset_of!(PerCpu, scratch) == 16);
    assert!(core::mem::offset_of!(PerCpu, pending) == 24);
    assert!(core::mem::offset_of!(PerCpu, core) == 32);
};

static mut PERCPU: [PerCpu; MAX_CORES] =
    [const { PerCpu { ksp: 0, ctx: 0, scratch: 0, pending: 0, core: 0, soft: 0, tick_at: u64::MAX, nap_at: u64::MAX } }; MAX_CORES];

pub unsafe fn wrmsr(msr: u32, v: u64) {
    core::arch::asm!("wrmsr", in("ecx") msr, in("eax") v as u32, in("edx") (v >> 32) as u32, options(nomem, nostack, preserves_flags));
}

pub unsafe fn rdmsr(msr: u32) -> u64 {
    let (lo, hi): (u32, u32);
    core::arch::asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags));
    (hi as u64) << 32 | lo as u64
}

/// CPUID leaf `leaf`, subleaf `sub`: (eax, ebx, ecx, edx).
pub fn cpuid(leaf: u32, sub: u32) -> (u32, u32, u32, u32) {
    let (a, b, c, d): (u32, u32, u32, u32);
    unsafe {
        // rbx is the compiler's: kept in another register around the instruction.
        core::arch::asm!("xchg {b:r}, rbx", "cpuid", "xchg {b:r}, rbx", b = out(reg) b, inout("eax") leaf => a, inout("ecx") sub => c, out("edx") d, options(nomem, nostack, preserves_flags));
    }
    (a, b, c, d)
}

const MSR_GS_BASE: u32 = 0xc000_0101;

/// Point this core's GS base at record `n`: from then on `core_id` and the
/// entry code find it. The GS selector is never loaded again (a load
/// would clear the base on some processors).
pub fn percpu_init(n: usize) {
    let n = n % MAX_CORES;
    unsafe {
        let p = core::ptr::addr_of_mut!(PERCPU[n]);
        (*p).core = n as u64;
        wrmsr(MSR_GS_BASE, p as u64);
    }
}

/// This core's record. Only this core touches it, and never from an
/// interrupt handler in Rust (the entry code writes `pending` between two
/// instructions of `irq_window` or `wait_for_interrupt`, or while a
/// program runs).
fn percpu() -> &'static mut PerCpu {
    unsafe { &mut *core::ptr::addr_of_mut!(PERCPU[core_id()]) }
}

/// This core's number (0 for the boot core): always below `MAX_CORES`.
pub fn core_id() -> usize {
    let n: u64;
    unsafe { core::arch::asm!("mov {}, gs:[32]", out(reg) n, options(nostack, readonly, preserves_flags)) };
    n as usize & (MAX_CORES - 1)
}

// --------------------------------------------------------------- interrupts --
//
// The core runs with interrupts off. An interrupt reaches it in one of
// three places only: while a program runs (the entry code saves the
// program's registers and returns to the core), in `irq_window`, and in
// `wait_for_interrupt`. Each time the entry code leaves the vector in this
// core's record and the core takes it from there when it is ready
// (`take_vector`), as it reads the interrupt controller's acknowledge
// register on Arm.

/// The local APIC's timer, the one timer a core has: its vector.
pub const TIMER_VECTOR: u64 = 0xef;
/// What the core calls its two timers and the interrupt that ends a nap.
/// The timers are not vectors (above 255): the one timer vector is turned
/// into whichever of them fell due (`timer_fired`).
pub const TICK_IRQ: usize = 256;
pub const NAP_IRQ: usize = 257;
pub const WAKE_SGI: usize = 0xf0;
const SOFT_TICK: u64 = 1;
const SOFT_NAP: u64 = 2;

/// Let the processor deliver one pending interrupt, if there is one: the
/// instruction after `sti` runs before any is taken, so the interrupt
/// comes between the `nop` and the `cli`. The entry code records its
/// vector and returns with interrupts off.
fn irq_window() {
    unsafe { core::arch::asm!("sti", "nop", "cli", options(nostack)) };
}

/// Whether an interrupt is waiting for the core to take it.
pub fn irq_pending() -> bool {
    let p = percpu();
    if p.soft != 0 || p.pending != 0 {
        return true;
    }
    irq_window();
    p.pending != 0
}

/// Sleep until an interrupt arrives, unless one is waiting already. It is
/// left for the core to take (`irq_pending`, `take_vector`). `sti` takes
/// effect after the `hlt` has begun, so an interrupt that arrives just
/// before it still ends the sleep.
pub fn wait_for_interrupt() {
    let p = percpu();
    if p.soft != 0 || p.pending != 0 {
        return;
    }
    unsafe { core::arch::asm!("sti", "hlt", "cli", options(nostack)) };
}

/// Whether a program may be entered: not while an interrupt waits to be
/// taken (the next one would overwrite its record).
pub fn nothing_pending() -> bool {
    let p = percpu();
    p.soft == 0 && p.pending == 0
}

/// Take the interrupt the core is to handle next: one of its two timers
/// (`TICK_IRQ`, `NAP_IRQ`), a device's or another core's vector, or `None`.
/// The timer's own vector is finished here (`eoi`); any other is the
/// caller's to finish.
pub fn take_vector(eoi: impl Fn()) -> Option<usize> {
    loop {
        let p = percpu();
        if p.soft & SOFT_TICK != 0 {
            p.soft &= !SOFT_TICK;
            return Some(TICK_IRQ);
        }
        if p.soft & SOFT_NAP != 0 {
            p.soft &= !SOFT_NAP;
            return Some(NAP_IRQ);
        }
        if p.pending == 0 {
            irq_window();
        }
        let v = core::mem::take(&mut percpu().pending);
        match v {
            0 => return None,
            TIMER_VECTOR => {
                eoi();
                timer_fired();
            }
            v => return Some(v as usize),
        }
    }
}

// ------------------------------------------------------------ the local APIC --

const MSR_APIC_BASE: u32 = 0x1b;
/// Local APIC registers, by their offset in the xAPIC's page (the x2APIC
/// MSR is 0x800 + offset / 16).
pub const APIC_TPR: u32 = 0x80;
pub const APIC_EOI: u32 = 0xb0;
pub const APIC_SVR: u32 = 0xf0;
pub const APIC_LVT_TIMER: u32 = 0x320;
pub const APIC_LVT_LINT0: u32 = 0x350;
pub const APIC_LVT_LINT1: u32 = 0x360;
pub const APIC_LVT_ERROR: u32 = 0x370;
const APIC_TIMER_COUNT: u32 = 0x380;
const APIC_TIMER_NOW: u32 = 0x390;
const APIC_TIMER_DIVIDE: u32 = 0x3e0;
/// The xAPIC's page, in the second device gigabyte (`mmu_x86::DEV2_BLOCK`).
const XAPIC: usize = 0xfee0_0000;

/// Whether the local APICs are used in x2APIC mode (registers are MSRs),
/// and whether their timer has the TSC-deadline mode: what the processor
/// says (CPUID), read once by `apic_probe`.
static X2APIC: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static TSC_DEADLINE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Without the TSC-deadline mode: the rate the timer counts down at (0
/// until `apic_timer_init` has measured it).
static APIC_TIMER_HZ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Once, on the boot core: (x2APIC, TSC-deadline timer).
pub fn apic_probe() -> (bool, bool) {
    use core::sync::atomic::Ordering::Relaxed;
    let ecx = cpuid(1, 0).2;
    X2APIC.store(ecx & (1 << 21) != 0, Relaxed);
    TSC_DEADLINE.store(ecx & (1 << 24) != 0, Relaxed);
    (X2APIC.load(Relaxed), TSC_DEADLINE.load(Relaxed))
}

pub fn apic_write(reg: u32, v: u32) {
    unsafe {
        if X2APIC.load(core::sync::atomic::Ordering::Relaxed) {
            wrmsr(0x800 + reg / 16, v as u64);
        } else {
            crate::hw::mmio::w32(XAPIC + reg as usize, v);
        }
    }
}

fn apic_read(reg: u32) -> u32 {
    unsafe {
        if X2APIC.load(core::sync::atomic::Ordering::Relaxed) {
            rdmsr(0x800 + reg / 16) as u32
        } else {
            crate::hw::mmio::r32(XAPIC + reg as usize)
        }
    }
}

/// Switch this core's local APIC on, in the mode `apic_probe` found.
pub fn apic_enable() {
    unsafe {
        let x2 = if X2APIC.load(core::sync::atomic::Ordering::Relaxed) { 1 << 10 } else { 0 };
        wrmsr(MSR_APIC_BASE, rdmsr(MSR_APIC_BASE) | 1 << 11 | x2);
    }
}

// ------------------------------------------------------------------- timers --
//
// One timer per core, the local APIC's, for the core's two: the tick that
// ends a thread's turn and the nap of an idle core. It is set to whichever
// falls due first. Where the processor has the TSC-deadline mode (under
// KVM) the timer fires when the TSC passes the value written to
// IA32_TSC_DEADLINE; where it has not (QEMU's emulation) the timer counts
// down once from a count worked out from its measured rate.

const MSR_TSC_DEADLINE: u32 = 0x6e0;

/// The TSC's rate, as `timer_init` measured it.
pub fn timer_hz() -> u64 {
    TSC_PER_MS.load(core::sync::atomic::Ordering::Relaxed).max(1).saturating_mul(1000)
}

/// This core's timer: its vector and mode. The first core to come here
/// without the TSC-deadline mode measures the timer's rate against the
/// TSC, for 10 ms.
pub fn apic_timer_init() {
    use core::sync::atomic::Ordering::Relaxed;
    if TSC_DEADLINE.load(Relaxed) {
        apic_write(APIC_LVT_TIMER, 0b10 << 17 | TIMER_VECTOR as u32);
        return;
    }
    apic_write(APIC_TIMER_DIVIDE, 0b1011); // count at the bus rate, undivided
    if APIC_TIMER_HZ.load(Relaxed) == 0 {
        apic_write(APIC_LVT_TIMER, 1 << 16 | TIMER_VECTOR as u32); // masked while it is measured
        apic_write(APIC_TIMER_COUNT, u32::MAX);
        let t0 = ticks();
        let ten_ms = timer_hz() / 100;
        while ticks().wrapping_sub(t0) < ten_ms {
            core::hint::spin_loop();
        }
        let counted = u32::MAX - apic_read(APIC_TIMER_NOW);
        apic_write(APIC_TIMER_COUNT, 0);
        APIC_TIMER_HZ.store((counted as u64).saturating_mul(100).max(1), Relaxed);
    }
    apic_write(APIC_LVT_TIMER, TIMER_VECTOR as u32); // one shot
}

/// How the timer is driven, for the boot log.
pub fn apic_timer_kind() -> &'static str {
    if TSC_DEADLINE.load(core::sync::atomic::Ordering::Relaxed) {
        "TSC-deadline mode"
    } else {
        "one-shot mode (this processor has no TSC-deadline mode)"
    }
}

/// Set the timer to the earlier of the two (or stop it).
fn timer_set(p: &PerCpu) {
    use core::sync::atomic::Ordering::Relaxed;
    let at = p.tick_at.min(p.nap_at);
    if TSC_DEADLINE.load(Relaxed) {
        unsafe { wrmsr(MSR_TSC_DEADLINE, if at == u64::MAX { 0 } else { at.max(1) }) };
    } else if at == u64::MAX {
        apic_write(APIC_TIMER_COUNT, 0);
    } else {
        // At least one count: a count of 0 would stop the timer.
        let left = at.saturating_sub(ticks()) as u128;
        let count = left * APIC_TIMER_HZ.load(Relaxed) as u128 / timer_hz().max(1) as u128;
        apic_write(APIC_TIMER_COUNT, count.clamp(1, u32::MAX as u128) as u32);
    }
}

/// The timer's interrupt came: whichever of the two fell due is now the
/// core's to take, and the timer is set for the other. (The one-shot
/// timer may fire a little before the TSC reaches the time asked for: it
/// is then set again for what is left.)
fn timer_fired() {
    let p = percpu();
    let now = ticks();
    if now >= p.tick_at {
        p.tick_at = u64::MAX;
        p.soft |= SOFT_TICK;
    }
    if now >= p.nap_at {
        p.nap_at = u64::MAX;
        p.soft |= SOFT_NAP;
    }
    timer_set(p);
}

/// The tick, `count` of the TSC from now.
pub fn vtimer_start(count: u64) {
    let p = percpu();
    p.tick_at = ticks().saturating_add(count).min(u64::MAX - 1);
    p.soft &= !SOFT_TICK;
    timer_set(p);
}
pub fn vtimer_stop() {
    let p = percpu();
    p.tick_at = u64::MAX;
    p.soft &= !SOFT_TICK;
    timer_set(p);
}
/// The nap, `count` of the TSC from now.
pub fn ptimer_start(count: u64) {
    let p = percpu();
    p.nap_at = ticks().saturating_add(count).min(u64::MAX - 1);
    p.soft &= !SOFT_NAP;
    timer_set(p);
}
pub fn ptimer_stop() {
    let p = percpu();
    p.nap_at = u64::MAX;
    p.soft &= !SOFT_NAP;
    timer_set(p);
}

// ---------------------------------------------------------------------- SMP --

/// The other cores are not started yet on x86-64: one core runs.
pub fn start_secondaries(_n: usize, _root: u64) -> usize {
    1
}

pub fn release_secondaries(_f: extern "C" fn(usize) -> !) {}

// ----------------------------------------------- what the loader described --

/// The PVH start info (`struct hvm_start_info`, xen/include/public/
/// arch-x86/hvm/start_info.h): its magic, and where its fields are.
const PVH_MAGIC: u32 = 0x336e_c578;

/// Bytes of physical memory as the boot map shows them (the first 4 GiB,
/// identity mapped). Untrusted: read byte by byte, nothing assumed.
unsafe fn phys(at: u64, len: usize) -> Option<&'static [u8]> {
    if at == 0 || at.checked_add(len as u64)? > 0x1_0000_0000 {
        return None;
    }
    Some(core::slice::from_raw_parts(at as *const u8, len))
}

fn le32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o.checked_add(4)?)?.try_into().ok()?))
}
fn le64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o.checked_add(8)?)?.try_into().ok()?))
}

/// The blob being written at the start of the core's memory.
struct Blob {
    at: usize,
}

impl Blob {
    const BASE: usize = 0x4000_0000;
    const CAP: usize = 0x10_0000;

    fn put(&mut self, b: &[u8]) -> bool {
        if b.len() > Self::CAP - self.at {
            return false;
        }
        unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), (Self::BASE + self.at) as *mut u8, b.len()) };
        self.at += b.len();
        true
    }

    /// Copy the ACPI table at physical `at`, whole: its length is its own
    /// bytes 4..8. One that is absurd (under a header, over 512 KiB) or
    /// does not fit is left out.
    unsafe fn table(&mut self, at: u64) -> Option<&'static [u8]> {
        let len = le32(phys(at, 36)?, 4)? as usize;
        if !(36..=512 * 1024).contains(&len) {
            return None;
        }
        let t = phys(at, len)?;
        self.put(t).then_some(t)
    }
}

/// Leave at the start of the core's memory what a machine booted through
/// UEFI has there (`hw::Acpi`, `hw::EfiMap`: the same blob the EFI loader
/// writes on aarch64): the ACPI tables the loader's RSDP leads to, and the
/// machine's memory map (the loader's E820 entries, written as UEFI
/// descriptors: RAM is free memory, type 7; ACPI tables and firmware data
/// keep their own types; everything else is reserved). So the core finds
/// its RAM and the machine's cores as it does on any machine with ACPI.
///
/// The tables and the map are in memory the core will not map (low memory,
/// the top of RAM); this runs first, under the boot map.
unsafe fn firmware_blob(start_info: u64) {
    let mut w = Blob { at: 16 };
    let info = phys(start_info, 56).filter(|i| le32(i, 0) == Some(PVH_MAGIC));
    // The tables: RSDP -> XSDT (64-bit entries) or RSDT (32-bit), and the
    // DSDT the FADT names.
    let rsdp = info.and_then(|i| le64(i, 32)).and_then(|a| phys(a, 36)).filter(|r| r.get(..8) == Some(b"RSD PTR ".as_slice()));
    if let Some(r) = rsdp {
        let xsdt = if r.get(15).is_some_and(|&rev| rev >= 2) { le64(r, 24).filter(|&a| a != 0) } else { None };
        let (root, width) = match xsdt {
            Some(a) => (a, 8usize),
            None => (le32(r, 16).unwrap_or(0) as u64, 4usize),
        };
        if let Some(len) = phys(root, 36).and_then(|h| le32(h, 4)).map(|l| l as usize).filter(|l| (36..=4096).contains(l)) {
            if let Some(list) = phys(root, len) {
                let mut o = 36;
                while o + width <= list.len() {
                    let at = if width == 8 { le64(list, o).unwrap_or(0) } else { le32(list, o).unwrap_or(0) as u64 };
                    o += width;
                    let Some(t) = w.table(at) else { continue };
                    if t.get(..4) == Some(b"FACP".as_slice()) {
                        let dsdt = le64(t, 140).filter(|&a| a != 0).or(le32(t, 40).map(|a| a as u64)).unwrap_or(0);
                        let _ = w.table(dsdt);
                    }
                }
            }
        }
    }
    let tables_end = w.at;
    // The memory map: version 1 of the start info has it (QEMU's does).
    let mut map_at = 0u32;
    let map = info.filter(|i| le32(i, 4).is_some_and(|v| v >= 1)).and_then(|i| Some((le64(i, 40)?, le32(i, 48)? as usize)));
    if let Some((at, n)) = map.filter(|&(_, n)| (1..=1024).contains(&n)) {
        if let Some(entries) = phys(at, n * 24) {
            w.at = (w.at + 7) & !7;
            map_at = w.at as u32;
            let mut ok = w.put(b"LABEMAP1") && w.put(&40u32.to_le_bytes()) && w.put(&(n as u32).to_le_bytes());
            for e in entries.chunks_exact(24) {
                let (start, size, ty) = (le64(e, 0).unwrap_or(0), le64(e, 8).unwrap_or(0), le32(e, 16).unwrap_or(0));
                // E820 type -> UEFI memory type. Only whole pages inside an
                // entry of RAM are the core's to use.
                let efi: u32 = match ty {
                    1 => 7,
                    3 => 9,
                    4 => 10,
                    _ => 0,
                };
                let (first, end) = if efi == 7 { ((start.saturating_add(4095)) & !4095, start.saturating_add(size) & !4095) } else { (start & !4095, start.saturating_add(size).saturating_add(4095) & !4095) };
                let pages = end.saturating_sub(first) / 4096;
                ok = ok && w.put(&efi.to_le_bytes()) && w.put(&0u32.to_le_bytes()) && w.put(&first.to_le_bytes()) && w.put(&0u64.to_le_bytes()) && w.put(&pages.to_le_bytes()) && w.put(&0u64.to_le_bytes());
            }
            if !ok {
                map_at = 0;
            }
        }
    }
    // The header last: magic, the length of the tables' part, where the map is.
    let mut head = Blob { at: 0 };
    head.put(b"LABACPI1");
    head.put(&(tables_end as u32).to_le_bytes());
    head.put(&map_at.to_le_bytes());
}

/// The first Rust on the boot core, from `_start64`: this core's record,
/// then what the loader described, then the guest.
#[no_mangle]
unsafe extern "C" fn x86_entry(start_info: u64) -> ! {
    extern "C" {
        fn guest_main() -> !;
    }
    percpu_init(0);
    firmware_blob(start_info);
    guest_main()
}

pub unsafe fn outb(port: u16, v: u8) {
    core::arch::asm!("out dx, al", in("dx") port, in("al") v, options(nomem, nostack, preserves_flags));
}

pub unsafe fn inb(port: u16) -> u8 {
    let v: u8;
    core::arch::asm!("in al, dx", out("al") v, in("dx") port, options(nomem, nostack, preserves_flags));
    v
}

/// The console: COM1, a 16550 at port 0x3f8.
const COM1: u16 = 0x3f8;

/// How long `putc` waits for room in the UART before it drops the byte, in
/// polls of its status register.
const UART_POLLS: u32 = 1_000_000;

/// Send one byte: wait for the transmit holding register to empty (line
/// status, bit 5), then write it.
pub fn putc(b: u8) {
    unsafe {
        let mut polls = 0;
        while inb(COM1 + 5) & 0x20 == 0 && polls < UART_POLLS {
            polls += 1;
        }
        outb(COM1, b);
    }
}

/// Wait until the UART has sent everything (line status, bit 6).
pub fn flush() {
    unsafe {
        let mut polls = 0;
        while inb(COM1 + 5) & 0x40 == 0 && polls < UART_POLLS {
            polls += 1;
        }
    }
}

/// Stop the machine with `code` as the status. A write of `v` to `-device
/// isa-debug-exit,iobase=0xf4,iosize=4` ends QEMU with status
/// `(v << 1) | 1`, under KVM as under emulation. The guest writes
/// `code + 16`, so that the status (33 for success) is one that no failure
/// of QEMU's own gives; `qemu-x86_64.sh` turns it back into `code`.
pub fn exit(code: u64) -> ! {
    flush();
    unsafe {
        core::arch::asm!("out dx, eax", in("dx") 0xf4u16, in("eax") (code.min(100) as u32).wrapping_add(16), options(nomem, nostack));
    }
    loop {
        unsafe { core::arch::asm!("hlt", options(nomem, nostack)) }
    }
}

static TSC_PER_MS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The time stamp counter. `lfence` first, so that it is read after every
/// earlier instruction has finished.
pub fn ticks() -> u64 {
    let (lo, hi): (u32, u32);
    unsafe { core::arch::asm!("lfence", "rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack)) };
    ((hi as u64) << 32) | lo as u64
}

/// Measure the TSC rate against PIT channel 0 (1.193182 MHz), by polling
/// its counter for 20 ms. Interrupts stay off, so its IRQ never fires.
pub fn timer_init() -> alloc::string::String {
    use core::sync::atomic::Ordering;
    const PIT_HZ: u64 = 1_193_182;
    const WANT: u64 = PIT_HZ / 50; // 20 ms
    unsafe fn count() -> u16 {
        outb(0x43, 0x00); // latch channel 0
        u16::from_le_bytes([inb(0x40), inb(0x40)])
    }
    let (pit, tsc) = unsafe {
        outb(0x43, 0x34); // channel 0, lobyte/hibyte, mode 2 (rate generator)
        outb(0x40, 0);
        outb(0x40, 0); // reload 65536
        let mut last = count();
        let (mut pit, mut spins) = (0u64, 0u64);
        let t0 = ticks();
        while pit < WANT && spins < 50_000_000 {
            let c = count();
            pit += last.wrapping_sub(c) as u64; // counts down, wraps at 65536
            last = c;
            spins += 1;
        }
        (pit, ticks().wrapping_sub(t0))
    };
    if pit >= WANT {
        let per_ms = (tsc as u128 * PIT_HZ as u128 / (pit as u128 * 1000)) as u64;
        TSC_PER_MS.store(per_ms.max(1), Ordering::Relaxed);
        alloc::format!("TSC at {} MHz, measured against the PIT", per_ms / 1000)
    } else {
        TSC_PER_MS.store(1_000_000, Ordering::Relaxed);
        "TSC, rate not measured (no PIT): taken as 1 GHz".into()
    }
}

/// Microseconds since boot, from the TSC.
pub fn now_us() -> u64 {
    let per_ms = TSC_PER_MS.load(core::sync::atomic::Ordering::Relaxed).max(1);
    (ticks() as u128 * 1000 / per_ms as u128) as u64
}

/// Nanoseconds for a count of the TSC (a measure, not a clock).
pub fn ticks_ns(cnt: u64) -> u64 {
    let per_ms = TSC_PER_MS.load(core::sync::atomic::Ordering::Relaxed).max(1);
    (cnt as u128 * 1_000_000 / per_ms as u128) as u64
}

/// The console is COM1 on this machine, whatever the firmware says.
pub fn console_init() -> Option<alloc::string::String> {
    None
}

/// Nothing to do on x86-64: an instruction fetch sees every earlier store
/// (the processor watches for writes to code it has read).
pub fn clean_dcache(_va: u64, _len: u64) {}

/// Microseconds from the Unix epoch to boot (0: no clock was read).
static BOOT_EPOCH_US: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// One register of the PC's real-time clock (the CMOS, ports 0x70 and 0x71).
unsafe fn cmos(reg: u8) -> u8 {
    outb(0x70, reg);
    inb(0x71)
}

/// Read the PC's real-time clock once, at boot (QEMU sets it from the
/// host's clock, in UTC): its date and time as seconds since the epoch,
/// less the time since boot. Returns the seconds read (0: no clock, or a
/// date before 2000). Read twice until two readings agree, outside an
/// update; BCD or binary and 12 or 24 hours as status register B says.
pub fn rtc_init() -> u64 {
    let read = || unsafe {
        let mut spins = 0;
        while cmos(0x0a) & 0x80 != 0 && spins < 1_000_000 {
            spins += 1;
        }
        [cmos(0), cmos(2), cmos(4), cmos(7), cmos(8), cmos(9), cmos(0x32), cmos(0x0b)]
    };
    let mut t = read();
    for _ in 0..8 {
        let again = read();
        if again == t {
            break;
        }
        t = again;
    }
    let b = t[7];
    let pm = t[2] & 0x80 != 0;
    t[2] &= 0x7f;
    let n = |v: u8| if b & 4 == 0 { (v >> 4) as u64 * 10 + (v & 15) as u64 } else { v as u64 };
    let (sec, min, mut hour, day, month, year, century) = (n(t[0]), n(t[1]), n(t[2]), n(t[3]), n(t[4]), n(t[5]), n(t[6]));
    if b & 2 == 0 {
        hour = hour % 12 + if pm { 12 } else { 0 };
    }
    let year = if (19..=29).contains(&century) { century * 100 + year } else { 2000 + year };
    if year < 2000 || !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return 0;
    }
    // Days from 1970-01-01 (the civil-from-days rule, backwards).
    let (y, m) = if month <= 2 { (year - 1, month + 9) } else { (year, month - 3) };
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + day - 1 - 719_468;
    let secs = days * 86_400 + hour * 3600 + min * 60 + sec;
    BOOT_EPOCH_US.store((secs * 1_000_000).saturating_sub(now_us()), core::sync::atomic::Ordering::Relaxed);
    secs
}

/// Microseconds since the Unix epoch (since boot if there is no clock).
pub fn wall_us() -> u64 {
    BOOT_EPOCH_US.load(core::sync::atomic::Ordering::Relaxed).saturating_add(now_us())
}

/// No vDSO on x86-64 yet: every clock read is a system call.
pub fn clock_params() -> Option<(u64, u64)> {
    None
}

/// For the vDSO's clock, which x86-64 does not have yet.
pub fn set_checkin(_us: u64) {}

/// An instruction for the core alone: turn interrupts off. Here, in ring
/// 0, it is allowed; in ring 3 it is a general protection fault (`/attack-privileged`, `server.rs`).
pub fn privileged() {
    unsafe { core::arch::asm!("cli", options(nomem, nostack)) };
}
