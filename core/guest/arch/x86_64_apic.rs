//! The interrupt controller on x86-64: each core's local APIC. `core.rs`'s
//! `mod intc`; on aarch64 it is the GIC (`gic.rs`), and the functions here
//! have the same names and meanings.
//!
//! So far: the local APIC is switched on (in x2APIC mode where the
//! processor has it, else through its registers at 0xfee0_0000) and the
//! core takes the tick and the nap from its timer (`arch::take_vector`).
//! A device's MSI-X vector is a message straight to one core's local APIC
//! (`watch`; there is no I/O APIC in the way, and no legacy line is used).
//! One core wakes another with `sgi`, a vector sent through the interrupt
//! command register.

use crate::arch;
use core::sync::atomic::{AtomicBool, Ordering};

/// The interrupt controller's name for an interrupt number, for the log.
pub const NAME: &str = "vector";

/// The vector the APIC gives an interrupt it has nothing to show for.
const SPURIOUS_VECTOR: u32 = 0xff;
/// What `ack` returns when nothing is pending: in the GIC's range of
/// spurious numbers, so the core's check is the same on both.
const NOTHING: u32 = 1023;

static X2APIC: AtomicBool = AtomicBool::new(false);

/// Once, on the boot core: which kind of local APIC this is. The two
/// interrupt controllers of an old PC (the 8259s) are masked for good: the
/// core takes nothing through them.
pub fn init() {
    X2APIC.store(arch::apic_probe().0, Ordering::Relaxed);
    unsafe {
        arch::outb(0x21, 0xff);
        arch::outb(0xa1, 0xff);
    }
}

pub fn describe() -> alloc::string::String {
    alloc::format!(
        "local APIC{}, its timer in {} for the tick and the nap",
        if X2APIC.load(Ordering::Relaxed) { " in x2APIC mode" } else { " (xAPIC)" },
        arch::apic_timer_kind()
    )
}

/// This core's local APIC: on, every priority let through, its two legacy
/// inputs and its error interrupt masked, its timer on
/// `arch::TIMER_VECTOR`. (`_irqs`: the GIC enables the timers' interrupts
/// one by one; here they are one vector.)
pub fn cpu_init(_c: usize, _irqs: &[usize]) {
    arch::apic_enable();
    arch::apic_write(arch::APIC_TPR, 0);
    arch::apic_write(arch::APIC_LVT_LINT0, 1 << 16);
    arch::apic_write(arch::APIC_LVT_LINT1, 1 << 16);
    arch::apic_write(arch::APIC_LVT_ERROR, 1 << 16);
    arch::apic_write(arch::APIC_SVR, 1 << 8 | SPURIOUS_VECTOR);
    arch::apic_timer_init();
}

fn end_of_interrupt() {
    arch::apic_write(arch::APIC_EOI, 0);
}

/// Take the next interrupt: one of the core's two timers, a vector, or
/// `NOTHING`. Never inlined, as `eoi`.
#[inline(never)]
pub fn ack() -> u32 {
    match arch::take_vector(end_of_interrupt) {
        Some(v) if v as u32 != SPURIOUS_VECTOR => {
            if let Some(t) = TAKEN.get(v) {
                t.store(true, Ordering::Relaxed);
            }
            v as u32
        }
        _ => NOTHING,
    }
}

pub fn intid(iar: u32) -> usize {
    iar as usize
}

/// Whether `intid` says that nothing was pending.
pub fn spurious(intid: usize) -> bool {
    (1020..=1023).contains(&intid)
}

/// The core is done with the interrupt `ack` returned. The timers were
/// finished when they were taken (`arch::take_vector`); a vector is
/// finished here. Never inlined: `tests/mmu_asm_proof_x86.py` counts its
/// MSR write here, in one place, not in each caller.
#[inline(never)]
pub fn eoi(iar: u32) {
    if iar < 256 {
        end_of_interrupt();
    }
}

/// Before the core looks for devices: their MSI-X vectors are to be sent
/// to the local APICs (`hw.rs`, the x86-64 `platform`).
pub fn msi_init() {
    crate::hw::msi_to_local_apics();
}

/// How many interrupt numbers there are: the vectors.
pub fn lines() -> usize {
    256
}

/// Nothing to set up for a device's vector: its MSI-X entry is masked
/// until a core watches it.
pub fn spi_init(_irq: usize, _edge: bool) {}

/// Let a device's vector `irq` reach core `c` alone (`Some`), or no core
/// (`None`): its MSI-X entry is aimed at that core's local APIC and
/// unmasked, or masked.
pub fn watch(irq: usize, c: Option<usize>) {
    crate::hw::msi_route(irq as u32, c.map(arch::apic_id_of));
}

/// Vectors this machine's cores have taken (`ack`) and the core has not
/// yet said it is done with (`clear`). A local APIC keeps no such record
/// past the acknowledgement, as a GIC does for a disabled interrupt.
static TAKEN: [AtomicBool; 256] = [const { AtomicBool::new(false) }; 256];

/// Was `irq` raised (and not yet cleared)?
pub fn pending(irq: usize) -> bool {
    TAKEN.get(irq).is_some_and(|t| t.load(Ordering::Relaxed))
}

pub fn clear(irq: usize) {
    if let Some(t) = TAKEN.get(irq) {
        t.store(false, Ordering::Relaxed);
    }
}

/// Send interrupt `sgi` (a vector) to the cores in `cores`. Never inlined,
/// as `eoi`: the MSR writes are counted here.
#[inline(never)]
pub fn sgi(cores: u64, sgi: usize) {
    arch::send_ipi(cores, sgi as u32);
}

/// How many cores the core may start: as many as the firmware's table has
/// enabled local APICs (at least this one).
pub fn max_cores() -> usize {
    let mut n = 0usize;
    if let Some(a) = crate::hw::Acpi::from_blob(crate::hw::boot_blob()) {
        a.lapics(|_| n = n.saturating_add(1));
    }
    n.clamp(1, arch::MAX_CORES)
}

pub fn has_its() -> bool {
    false
}
