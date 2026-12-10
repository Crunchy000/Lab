//! The interrupt controller on x86-64: each core's local APIC. `core.rs`'s
//! `mod intc`; on aarch64 it is the GIC (`gic.rs`), and the functions here
//! have the same names and meanings.
//!
//! So far: the local APIC is switched on (in x2APIC mode where the
//! processor has it, else through its registers at 0xfee0_0000) and the
//! core takes the tick and the nap from its timer (`arch::take_vector`).
//! Devices are not given vectors yet (the core polls its network card
//! between naps), and no other core is started, so nothing is sent to one.

use crate::arch;
use core::sync::atomic::{AtomicBool, Ordering};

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
/// `NOTHING`.
pub fn ack() -> u32 {
    match arch::take_vector(end_of_interrupt) {
        Some(v) if v as u32 != SPURIOUS_VECTOR => v as u32,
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
/// finished here.
pub fn eoi(iar: u32) {
    if iar < 256 {
        end_of_interrupt();
    }
}

/// How many interrupt numbers devices can be given: none yet.
pub fn lines() -> usize {
    0
}

pub fn spi_init(_irq: usize, _edge: bool) {}

pub fn watch(_irq: usize, _c: Option<usize>) {}

pub fn pending(_irq: usize) -> bool {
    false
}

pub fn clear(_irq: usize) {}

/// Send `sgi` to the cores in `cores`: there are no others yet.
pub fn sgi(_cores: u64, _sgi: usize) {}

/// How many cores the core may start: one, until the others are started.
pub fn max_cores() -> usize {
    1
}

pub fn has_its() -> bool {
    false
}
