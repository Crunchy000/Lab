//! The physical GICv3, as the hypervisor uses it: every interrupt arrives
//! at EL2 (HCR_EL2.IMO), is acknowledged and priority-dropped here, and is
//! deactivated later by the guest through a HW list register
//! (ICC_CTLR_EL1.EOImode = 1 splits the two).

use crate::mmio::{r32, w32, w8};
use crate::vgic::{GICD, GICR};

const SGI_BASE: u64 = 0x1_0000;

fn wait_rwp(at: u64, bit: u32) {
    for _ in 0..1_000_000 {
        if r32(at) & bit == 0 {
            return;
        }
        core::hint::spin_loop();
    }
}

pub fn init() {
    // Distributor: off, every SPI in group 1 at priority 0xa0, routed to
    // CPU 0 (affinity 0.0.0.0) and disabled; then ARE and group 1 on.
    w32(GICD, 0);
    wait_rwp(GICD, 1 << 31);
    for i in 1..3u64 {
        w32(GICD + 0x80 + i * 4, 0xffff_ffff);
        w32(GICD + 0x180 + i * 4, 0xffff_ffff);
    }
    for i in 32..96u64 {
        w8(GICD + 0x400 + i, 0xa0);
    }
    w32(GICD, 1 << 4 | 1 << 1);
    wait_rwp(GICD, 1 << 31);
    for i in 32..96u64 {
        unsafe { core::ptr::write_volatile((GICD + 0x6000 + i * 8) as *mut u64, 0) };
    }
    // Redistributor of CPU 0: awake, SGIs and PPIs in group 1 and disabled.
    w32(GICR + 0x14, r32(GICR + 0x14) & !2);
    for _ in 0..1_000_000 {
        if r32(GICR + 0x14) & 4 == 0 {
            break;
        }
    }
    let s = GICR + SGI_BASE;
    w32(s + 0x80, 0xffff_ffff);
    w32(s + 0x180, 0xffff_ffff);
    wait_rwp(GICR, 1 << 3);
    for i in 0..32u64 {
        w8(s + 0x400 + i, 0xa0);
    }
    unsafe {
        // ICC_SRE_EL2: system registers at EL2, and let EL1 use them (they
        // reach the virtual interface there).
        core::arch::asm!("msr S3_4_C12_C9_5, {}", "isb", in(reg) 0x9u64);
        core::arch::asm!("msr S3_0_C4_C6_0, {}", in(reg) 0xffu64); // ICC_PMR_EL1
        core::arch::asm!("msr S3_0_C12_C12_3, xzr"); // ICC_BPR1_EL1
        core::arch::asm!("msr S3_0_C12_C12_4, {}", in(reg) 2u64); // ICC_CTLR_EL1: EOImode 1
        core::arch::asm!("msr S3_0_C12_C12_7, {}", "isb", in(reg) 1u64); // ICC_IGRPEN1_EL1
    }
}

/// Enable or disable one physical interrupt (the guest's wish, mirrored).
pub fn set_enabled(intid: u32, on: bool) {
    let reg = if on { 0x100 } else { 0x180 };
    let bit = 1u32 << (intid % 32);
    if intid < 32 {
        w32(GICR + SGI_BASE + reg, bit);
    } else {
        w32(GICD + reg + (intid as u64 / 32) * 4, bit);
    }
}

/// Acknowledge: the INTID, 1020 or more for none.
pub fn ack() -> u32 {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, S3_0_C12_C12_0", out(reg) v) }; // ICC_IAR1_EL1
    v as u32
}

/// Priority drop only (EOImode 1): the guest's deactivation ends it.
pub fn eoi(intid: u32) {
    unsafe { core::arch::asm!("msr S3_0_C12_C12_1, {}", "isb", in(reg) intid as u64) }; // ICC_EOIR1_EL1
}

/// Deactivate (for an interrupt not handed to the guest).
pub fn deactivate(intid: u32) {
    unsafe { core::arch::asm!("msr S3_0_C12_C11_1, {}", "isb", in(reg) intid as u64) }; // ICC_DIR_EL1
}
