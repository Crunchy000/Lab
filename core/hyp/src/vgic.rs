//! The guest's interrupt controller, a virtual GICv3 (IHI 0069):
//!
//! * the CPU interface is the hardware's own virtual one: with
//!   HCR_EL2.IMO set, the guest's ICC_* system registers reach ICV_*, and
//!   the hypervisor puts interrupts in front of it through the list
//!   registers (ICH_LR<n>_EL2);
//! * the distributor and redistributor are not mapped at stage 2: each
//!   access the guest makes traps here and is emulated (`mmio`).
//!
//! The interrupts the guest owns (`PASS`) are hardware interrupts: the
//! hypervisor takes the physical one, drops its priority and hands it on
//! in a list register with the HW bit, so that the guest's own end of
//! interrupt deactivates the physical interrupt too. Until then it cannot
//! fire again, so a guest that never answers holds its own interrupts and
//! no one else's. Whether the guest has one enabled is mirrored onto the
//! physical controller.

pub const GICD: u64 = 0x0800_0000;
pub const GICD_LEN: u64 = 0x1_0000;
pub const GICR: u64 = 0x080a_0000;
/// One redistributor (one vCPU): RD_base and SGI_base frames.
pub const GICR_LEN: u64 = 0x2_0000;
const SGI_BASE: u64 = 0x1_0000;

/// The interrupts given to the guest: its virtual timer (PPI 11) and the
/// PL011 (SPI 1).
pub const VTIMER: u32 = 27;
pub const UART: u32 = 33;
const PASS: [u32; 2] = [VTIMER, UART];

/// INTIDs the virtual distributor has (SGIs, PPIs and 64 SPIs).
const LINES: usize = 96;

pub struct VGic {
    ctlr: u32,
    enabled: [u32; LINES / 32],
    group: [u32; LINES / 32],
    prio: [u8; LINES],
    cfg: [u32; LINES / 16],
    router: [u64; LINES],
}

impl VGic {
    pub const fn new() -> VGic {
        VGic { ctlr: 0, enabled: [0; 3], group: [0; 3], prio: [0; LINES], cfg: [0; 6], router: [0; LINES] }
    }

    /// An access by the guest to the distributor or redistributor: the
    /// value read, or None if the address is not one of them.
    pub fn mmio(&mut self, ipa: u64, write: Option<u64>, size: u32) -> Option<u64> {
        if (GICD..GICD + GICD_LEN).contains(&ipa) {
            Some(self.dist(ipa - GICD, write, size))
        } else if (GICR..GICR + GICR_LEN).contains(&ipa) {
            Some(self.redist(ipa - GICR, write, size))
        } else {
            None
        }
    }

    fn dist(&mut self, off: u64, write: Option<u64>, size: u32) -> u64 {
        let w = write.unwrap_or(0);
        let off = off as usize;
        match off {
            // CTLR: ARE and the group enables; DS reads as one (one
            // security state); RWP always clear.
            0x0000 => {
                if write.is_some() {
                    self.ctlr = w as u32 & 0x13;
                }
                (self.ctlr | 1 << 6) as u64
            }
            // TYPER: ITLinesNumber 2 (96 INTIDs), IDbits 10, no LPIs.
            0x0004 => 2 | 9 << 19,
            0x0008 => 0x43b, // IIDR: Arm
            0x0080..0x008c => self.bits32(Reg::Group, (off - 0x80) / 4, write, false),
            0x0100..0x010c => self.bits32(Reg::Enable, (off - 0x100) / 4, write, false),
            0x0180..0x018c => self.bits32(Reg::Enable, (off - 0x180) / 4, write, true),
            0x0400..0x0460 => self.bytes(off - 0x400, write, size),
            0x0c00..0x0c18 => {
                let i = (off - 0xc00) / 4;
                if write.is_some() {
                    self.cfg[i] = w as u32;
                }
                self.cfg[i] as u64
            }
            0x6100..0x6400 => {
                let i = (off - 0x6000) / 8;
                if i < LINES {
                    if write.is_some() {
                        self.router[i] = w & 0xff_00ff_ffff;
                    }
                    self.router[i]
                } else {
                    0
                }
            }
            0xffe8 => 0x3b, // PIDR2: ArchRev 3 (GICv3)
            _ => {
                let _ = size;
                0 // RAZ/WI
            }
        }
    }

    fn redist(&mut self, off: u64, write: Option<u64>, size: u32) -> u64 {
        let w = write.unwrap_or(0);
        let off = off as usize;
        match off {
            0x0000 => 0,     // CTLR: no LPIs, RWP clear
            0x0004 => 0x43b, // IIDR
            // TYPER: the last (only) redistributor, processor 0, affinity
            // 0.0.0.0 (VMPIDR_EL2 of vCPU 0 is its MPIDR, Aff 0).
            0x0008 => {
                let v: u64 = 1 << 4;
                if size == 4 { v & 0xffff_ffff } else { v }
            }
            0x000c => 0,
            0x0014 => 0, // WAKER: awake, children awake
            0xffe8 => 0x3b,
            o if o == SGI_BASE as usize + 0x080 => self.bits32(Reg::Group, 0, write, false),
            o if o == SGI_BASE as usize + 0x100 => self.bits32(Reg::Enable, 0, write, false),
            o if o == SGI_BASE as usize + 0x180 => self.bits32(Reg::Enable, 0, write, true),
            o if (SGI_BASE as usize + 0x400..SGI_BASE as usize + 0x420).contains(&o) => {
                self.bytes(o - SGI_BASE as usize - 0x400, write, size)
            }
            o if o == SGI_BASE as usize + 0xc00 || o == SGI_BASE as usize + 0xc04 => {
                let i = (o - SGI_BASE as usize - 0xc00) / 4;
                if write.is_some() {
                    self.cfg[i] = w as u32;
                }
                self.cfg[i] as u64
            }
            _ => 0,
        }
    }

    /// A set/clear-style bit register (or IGROUPR, a plain one).
    fn bits32(&mut self, r: Reg, i: usize, write: Option<u64>, clear: bool) -> u64 {
        if i >= LINES / 32 {
            return 0;
        }
        if let Some(w) = write {
            let w = w as u32;
            match r {
                Reg::Group => self.group[i] = w,
                Reg::Enable => {
                    let before = self.enabled[i];
                    self.enabled[i] = if clear { before & !w } else { before | w };
                    for &p in PASS.iter() {
                        if p as usize / 32 == i && w & 1 << (p % 32) != 0 {
                            crate::gic::set_enabled(p, !clear);
                        }
                    }
                }
            }
        }
        (match r {
            Reg::Group => self.group[i],
            Reg::Enable => self.enabled[i],
        }) as u64
    }

    /// IPRIORITYR, byte or word access.
    fn bytes(&mut self, at: usize, write: Option<u64>, size: u32) -> u64 {
        let n = (size as usize).min(8);
        let mut v = 0u64;
        for k in 0..n {
            if let Some(b) = self.prio.get_mut(at + k) {
                if let Some(w) = write {
                    *b = (w >> (8 * k)) as u8;
                }
                v |= (*b as u64) << (8 * k);
            }
        }
        v
    }
}

#[derive(Clone, Copy)]
enum Reg {
    Group,
    Enable,
}

// ------------------------------------------------- list registers -------

macro_rules! lr {
    ($n:literal) => {
        concat!("S3_4_C12_C12_", $n)
    };
}

fn read_lr(n: u32) -> u64 {
    let v: u64;
    unsafe {
        match n {
            0 => core::arch::asm!(concat!("mrs {}, ", lr!(0)), out(reg) v),
            1 => core::arch::asm!(concat!("mrs {}, ", lr!(1)), out(reg) v),
            2 => core::arch::asm!(concat!("mrs {}, ", lr!(2)), out(reg) v),
            _ => core::arch::asm!(concat!("mrs {}, ", lr!(3)), out(reg) v),
        }
    }
    v
}

fn write_lr(n: u32, v: u64) {
    unsafe {
        match n {
            0 => core::arch::asm!(concat!("msr ", lr!(0), ", {}"), in(reg) v),
            1 => core::arch::asm!(concat!("msr ", lr!(1), ", {}"), in(reg) v),
            2 => core::arch::asm!(concat!("msr ", lr!(2), ", {}"), in(reg) v),
            _ => core::arch::asm!(concat!("msr ", lr!(3), ", {}"), in(reg) v),
        }
    }
}

/// Hand a physical interrupt the guest owns to the guest: pending, HW
/// (deactivating the virtual one deactivates `intid`), group 1, at the
/// priority the guest gave it. False if every list register is in use.
pub fn inject_hw(v: &VGic, intid: u32) -> bool {
    let vtr: u64;
    unsafe { core::arch::asm!("mrs {}, S3_4_C12_C11_1", out(reg) vtr) }; // ICH_VTR_EL2
    let nlr = ((vtr & 0x1f) as u32 + 1).min(4);
    for n in 0..nlr {
        // A free list register: neither pending nor active. The physical
        // interrupt cannot fire again until the guest deactivates it, so
        // it is never in two.
        if read_lr(n) >> 62 == 0 {
            let prio = *v.prio.get(intid as usize).unwrap_or(&0xa0) as u64;
            let lr = 1u64 << 62 | 1 << 61 | 1 << 60 | prio << 48 | (intid as u64) << 32 | intid as u64;
            write_lr(n, lr);
            return true;
        }
    }
    false
}

/// The virtual CPU interface on (ICH_HCR_EL2.En).
pub fn cpu_init() {
    for n in 0..4 {
        write_lr(n, 0);
    }
    unsafe { core::arch::asm!("msr S3_4_C12_C11_0, {}", "isb", in(reg) 1u64) };
}
