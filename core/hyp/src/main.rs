//! A feasibility spike: the smallest EL2 hypervisor that runs an
//! unmodified Linux kernel as a guest on QEMU `-M virt,virtualization=on,
//! gic-version=3`, to a shell on the serial port.
//!
//! What the guest gets:
//!
//! * memory: 512 MiB at IPA 0x4000_0000, backed by host memory at
//!   0x4800_0000 through stage-2 translation (VTTBR_EL2). Nothing else is
//!   mapped except the PL011's one page, so any other access traps here;
//! * a virtual GICv3 (`vgic.rs`): hardware virtual CPU interface, emulated
//!   distributor and redistributor;
//! * its own virtual timer (CNTV, PPI 11), straight on the hardware;
//! * the PL011 UART, passed through (its page and its interrupt): the
//!   hypervisor prints only before the guest starts, or when it stops one;
//! * PSCI 1.0 over HVC (version, features, system off and reset);
//! * a device tree written here (`fdt.rs`) naming exactly that.
//!
//! The kernel Image and the initramfs are placed in the guest's memory by
//! QEMU's loader device (`run.sh`), with the initramfs size in a word at
//! `BOOTINFO`. One vCPU on one physical CPU: no scheduling, so the guest's
//! EL1 system registers stay live in the hardware and only its
//! general-purpose registers are saved on a trap.

#![no_std]
#![no_main]

mod fdt;
mod gic;
mod vgic;

use core::fmt::Write;

core::arch::global_asm!(include_str!("boot.S"));

// ------------------------------------------------------------ layout ----

/// The guest's memory: host physical `GUEST_PA`, guest physical `GUEST_IPA`.
const GUEST_PA: u64 = 0x4800_0000;
const GUEST_IPA: u64 = 0x4000_0000;
const GUEST_SIZE: u64 = 512 << 20;
/// Where run.sh loads the kernel Image (2 MiB aligned, text_offset 0) and
/// the initramfs, as guest addresses.
const KERNEL_IPA: u64 = 0x4020_0000;
const INITRD_IPA: u64 = 0x4800_0000;
/// The device tree the hypervisor writes for the guest.
const DTB_IPA: u64 = 0x47f0_0000;
const DTB_MAX: usize = 64 << 10;
/// A word run.sh writes with QEMU's loader: the initramfs's size in bytes.
const BOOTINFO: u64 = 0x47ff_0000;

const UART: u64 = 0x0900_0000;

fn pa(ipa: u64) -> u64 {
    ipa - GUEST_IPA + GUEST_PA
}

// -------------------------------------------------------------- mmio ----

mod mmio {
    pub fn r32(a: u64) -> u32 {
        unsafe { core::ptr::read_volatile(a as *const u32) }
    }
    pub fn w32(a: u64, v: u32) {
        unsafe { core::ptr::write_volatile(a as *mut u32, v) }
    }
    pub fn w8(a: u64, v: u8) {
        unsafe { core::ptr::write_volatile(a as *mut u8, v) }
    }
}

// -------------------------------------------------------------- uart ----

struct Uart;

impl Write for Uart {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for b in s.bytes() {
            if b == b'\n' {
                put(b'\r');
            }
            put(b);
        }
        Ok(())
    }
}

fn put(b: u8) {
    while mmio::r32(UART + 0x18) & (1 << 5) != 0 {} // FR.TXFF
    mmio::w32(UART, b as u32);
}

macro_rules! say {
    ($($t:tt)*) => {{ let _ = write!(Uart, $($t)*); }};
}

// ----------------------------------------------------------- stage 2 ----

#[repr(C, align(4096))]
struct Table([u64; 512]);

static mut S2_L1: Table = Table([0; 512]);
static mut S2_L2_LOW: Table = Table([0; 512]);
static mut S2_L3_UART: Table = Table([0; 512]);
static mut S2_L2_RAM: Table = Table([0; 512]);

/// Stage-2 descriptors (Arm ARM D8.3): normal write-back memory, read and
/// write, inner shareable, accessed (MemAttr 0b1111, S2AP 0b11, SH 0b11,
/// AF), as a 2 MiB block; and a Device-nGnRE page, never executable.
const S2_RAM_BLOCK: u64 = 0x1 | 0xf << 2 | 3 << 6 | 3 << 8 | 1 << 10;
const S2_DEV_PAGE: u64 = 0x3 | 0x1 << 2 | 3 << 6 | 1 << 10 | 1 << 54;
const S2_TABLE: u64 = 0x3;

/// The guest's whole view of the machine. Everything not written here
/// faults to EL2: the GIC distributor and redistributor (emulated), and
/// every other device and every other byte of host memory (fatal).
fn build_stage2() -> u64 {
    unsafe {
        let l1 = &mut *core::ptr::addr_of_mut!(S2_L1);
        let low = &mut *core::ptr::addr_of_mut!(S2_L2_LOW);
        let uart = &mut *core::ptr::addr_of_mut!(S2_L3_UART);
        let ram = &mut *core::ptr::addr_of_mut!(S2_L2_RAM);
        // 0..1 GiB: only the PL011's page.
        uart.0[((UART >> 12) & 511) as usize] = UART | S2_DEV_PAGE;
        low.0[(UART >> 21) as usize] = uart as *const Table as u64 | S2_TABLE;
        l1.0[0] = low as *const Table as u64 | S2_TABLE;
        // 1..2 GiB: the guest's RAM, 2 MiB blocks.
        for i in 0..(GUEST_SIZE >> 21) {
            ram.0[((GUEST_IPA >> 21) & 511) as usize + i as usize] = (GUEST_PA + (i << 21)) | S2_RAM_BLOCK;
        }
        l1.0[(GUEST_IPA >> 30) as usize] = ram as *const Table as u64 | S2_TABLE;
        core::arch::asm!("dsb ish");
        l1 as *const Table as u64
    }
}

// --------------------------------------------------------- the guest ----

fn build_dtb(initrd_len: u64) -> usize {
    static mut F: fdt::Fdt = fdt::Fdt::new();
    let f = unsafe { &mut *core::ptr::addr_of_mut!(F) };
    let hi = |x: u64| (x >> 32) as u32;
    let lo = |x: u64| x as u32;
    f.begin("");
    f.prop_strs("compatible", &["linux,dummy-virt"]);
    f.prop_cells("#address-cells", &[2]);
    f.prop_cells("#size-cells", &[2]);
    f.prop_cells("interrupt-parent", &[1]);

    f.begin("chosen");
    f.prop_strs("bootargs", &["console=ttyAMA0 earlycon=pl011,0x9000000 rdinit=/init"]);
    f.prop_strs("stdout-path", &["/pl011@9000000"]);
    let end = INITRD_IPA + initrd_len;
    f.prop_cells("linux,initrd-start", &[hi(INITRD_IPA), lo(INITRD_IPA)]);
    f.prop_cells("linux,initrd-end", &[hi(end), lo(end)]);
    f.end();

    f.begin("memory@40000000");
    f.prop_strs("device_type", &["memory"]);
    f.prop_cells("reg", &[hi(GUEST_IPA), lo(GUEST_IPA), hi(GUEST_SIZE), lo(GUEST_SIZE)]);
    f.end();

    f.begin("cpus");
    f.prop_cells("#address-cells", &[1]);
    f.prop_cells("#size-cells", &[0]);
    f.begin("cpu@0");
    f.prop_strs("device_type", &["cpu"]);
    f.prop_strs("compatible", &["arm,armv8"]);
    f.prop_cells("reg", &[0]);
    f.prop_strs("enable-method", &["psci"]);
    f.end();
    f.end();

    f.begin("psci");
    f.prop_strs("compatible", &["arm,psci-1.0", "arm,psci-0.2"]);
    f.prop_strs("method", &["hvc"]);
    f.end();

    f.begin("intc@8000000");
    f.prop_strs("compatible", &["arm,gic-v3"]);
    f.prop_cells("#interrupt-cells", &[3]);
    f.prop_empty("interrupt-controller");
    f.prop_cells("#redistributor-regions", &[1]);
    let (d, r) = (vgic::GICD, vgic::GICR);
    f.prop_cells("reg", &[0, d as u32, 0, vgic::GICD_LEN as u32, 0, r as u32, 0, vgic::GICR_LEN as u32]);
    f.prop_cells("phandle", &[1]);
    f.end();

    // PPIs 13, 14, 11, 10 (secure, non-secure, virtual, hypervisor timer),
    // level high. Linux at EL1 uses the virtual one.
    f.begin("timer");
    f.prop_strs("compatible", &["arm,armv8-timer"]);
    f.prop_cells("interrupts", &[1, 13, 4, 1, 14, 4, 1, 11, 4, 1, 10, 4]);
    f.prop_empty("always-on");
    f.end();

    f.begin("apb-pclk");
    f.prop_strs("compatible", &["fixed-clock"]);
    f.prop_cells("#clock-cells", &[0]);
    f.prop_cells("clock-frequency", &[24_000_000]);
    f.prop_strs("clock-output-names", &["clk24mhz"]);
    f.prop_cells("phandle", &[2]);
    f.end();

    f.begin("pl011@9000000");
    f.prop_strs("compatible", &["arm,pl011", "arm,primecell"]);
    f.prop_cells("reg", &[0, UART as u32, 0, 0x1000]);
    f.prop_cells("interrupts", &[0, vgic::UART - 32, 4]);
    f.prop_cells("clocks", &[2, 2]);
    f.prop_strs("clock-names", &["uartclk", "apb_pclk"]);
    f.end();

    f.end();
    let out = unsafe { core::slice::from_raw_parts_mut(pa(DTB_IPA) as *mut u8, DTB_MAX) };
    f.finish(out)
}

extern "C" {
    fn enter_guest(entry: u64, dtb: u64) -> !;
}

macro_rules! msr {
    ($r:literal, $v:expr) => {{
        let v: u64 = $v;
        unsafe { core::arch::asm!(concat!("msr ", $r, ", {}"), in(reg) v) }
    }};
}
macro_rules! mrs {
    ($r:literal) => {{
        let v: u64;
        unsafe { core::arch::asm!(concat!("mrs {}, ", $r), out(reg) v) };
        v
    }};
}

#[no_mangle]
extern "C" fn hyp_main() -> ! {
    say!("hyp: EL{}, stage-2 guest memory {:#x}..{:#x} at IPA {:#x}\n", mrs!("CurrentEL") >> 2, GUEST_PA, GUEST_PA + GUEST_SIZE, GUEST_IPA);
    let magic = unsafe { core::ptr::read_volatile((pa(KERNEL_IPA) + 56) as *const u32) };
    if magic != 0x644d_5241 {
        fatal(format_args!("no arm64 Image at IPA {KERNEL_IPA:#x} (magic {magic:#x})"));
    }
    let initrd_len = unsafe { core::ptr::read_volatile(BOOTINFO as *const u64) };
    if initrd_len == 0 || initrd_len > GUEST_SIZE - (INITRD_IPA - GUEST_IPA) {
        fatal(format_args!("bad initramfs size {initrd_len:#x}"));
    }
    gic::init();
    vgic::cpu_init();
    let s2 = build_stage2();
    let dtb_len = build_dtb(initrd_len);
    say!("hyp: kernel at IPA {KERNEL_IPA:#x}, initramfs {initrd_len} bytes, device tree {dtb_len} bytes\n");

    // The guest's EL1, as the Linux boot protocol wants it: MMU and caches
    // off (SCTLR_EL1 RES1 bits only).
    msr!("sctlr_el1", 0x30d0_0800u64);
    msr!("vpidr_el2", mrs!("midr_el1"));
    msr!("vmpidr_el2", mrs!("mpidr_el1") & !0xff_00ff_ffff | 0x8000_0000); // vCPU 0: affinity 0
    // Timers: EL1 may read the physical counter and use the physical timer;
    // the virtual counter is the physical one (no offset).
    msr!("cnthctl_el2", 3u64);
    msr!("cntvoff_el2", 0u64);
    // No traps of FP/SIMD (CPTR_EL2.TFP 0; the RES1 bits), of CP15, or of
    // debug and PMU registers (MDCR_EL2: keep HPMN only).
    msr!("cptr_el2", 0x33ffu64);
    msr!("hstr_el2", 0u64);
    msr!("mdcr_el2", mrs!("mdcr_el2") & 0x1f);
    // Stage 2: VTCR_EL2 T0SZ 32 (4 GiB of IPA), start at level 1, WB inner
    // and outer, inner shareable, 4 KiB granule, 32-bit PA; VMID 1.
    msr!("vtcr_el2", 0x8000_3560u64);
    msr!("vttbr_el2", s2 | 1 << 48);
    // HCR_EL2: RW (EL1 is AArch64), TSC (trap SMC), AMO, IMO, FMO (physical
    // interrupts to EL2, virtual ones to the guest), VM (stage 2 on).
    msr!("hcr_el2", 1u64 << 31 | 1 << 19 | 1 << 5 | 1 << 4 | 1 << 3 | 1);
    unsafe { core::arch::asm!("isb", "tlbi vmalls12e1", "dsb ish", "isb") };
    say!("hyp: entering the guest\n");
    unsafe { enter_guest(KERNEL_IPA, DTB_IPA) }
}

// ------------------------------------------------------------- traps ----

struct Shared(core::cell::UnsafeCell<vgic::VGic>);
unsafe impl Sync for Shared {}
/// Touched only by the one physical CPU, in a trap, with interrupts masked.
static VGIC: Shared = Shared(core::cell::UnsafeCell::new(vgic::VGic::new()));

fn vgic() -> &'static mut vgic::VGic {
    unsafe { &mut *VGIC.0.get() }
}

/// x0..x30 of the guest, as the vectors saved them.
type Frame = [u64; 32];

#[no_mangle]
extern "C" fn hyp_trap(f: &mut Frame, kind: u64) {
    match kind {
        0 => sync(f),
        1 => irq(),
        _ => fatal(format_args!(
            "exception kind {kind} (ESR_EL2 {:#x}, ELR_EL2 {:#x}, FAR_EL2 {:#x})",
            mrs!("esr_el2"),
            mrs!("elr_el2"),
            mrs!("far_el2")
        )),
    }
}

fn skip() {
    msr!("elr_el2", mrs!("elr_el2") + 4);
}

fn sync(f: &mut Frame) {
    let esr = mrs!("esr_el2");
    match esr >> 26 {
        0x16 => psci(f),        // HVC (ELR already past it)
        0x17 => {
            f[0] = NOT_SUPPORTED; // SMC: no secure firmware for guests
            skip();
        }
        0x24 => dabt(f, esr),
        0x01 => skip(), // WFI/WFE (only if trapped)
        ec => stop_guest(format_args!("a trap the hypervisor does not handle: EC {ec:#x}, ESR_EL2 {esr:#x}, ELR_EL2 {:#x}", mrs!("elr_el2"))),
    }
}

/// A guest access to an address with no stage-2 mapping: emulate it if it
/// is the GIC's, else stop the guest.
fn dabt(f: &mut Frame, esr: u64) {
    let iss = esr & 0x1ff_ffff;
    let ipa = (mrs!("hpfar_el2") & 0xff_ffff_fff0) << 8 | (mrs!("far_el2") & 0xfff);
    if iss & 1 << 24 == 0 {
        stop_guest(format_args!("an access at IPA {ipa:#x} the hypervisor cannot decode (ESR_EL2 {esr:#x})"));
    }
    let size = 1u32 << ((iss >> 22) & 3);
    let srt = ((iss >> 16) & 0x1f) as usize;
    let write = iss & 1 << 6 != 0;
    let mask = if size == 8 { !0 } else { (1u64 << (8 * size)) - 1 };
    let val = if srt == 31 { 0 } else { f[srt] & mask };
    match vgic().mmio(ipa, if write { Some(val) } else { None }, size) {
        Some(r) => {
            if !write && srt != 31 {
                f[srt] = r & mask;
            }
        }
        None => stop_guest(format_args!(
            "it {} {size} bytes at IPA {ipa:#x}, which it was not given (ELR_EL2 {:#x})",
            if write { "wrote" } else { "read" },
            mrs!("elr_el2")
        )),
    }
    skip();
}

const NOT_SUPPORTED: u64 = -1i64 as u64;

/// PSCI 1.0 (DEN0022) for the guest, over HVC.
fn psci(f: &mut Frame) {
    const VERSION: u32 = 0x8400_0000;
    const MIGRATE_INFO_TYPE: u32 = 0x8400_0006;
    const SYSTEM_OFF: u32 = 0x8400_0008;
    const SYSTEM_RESET: u32 = 0x8400_0009;
    const FEATURES: u32 = 0x8400_000a;
    f[0] = match f[0] as u32 {
        VERSION => 0x1_0000,
        FEATURES => match f[1] as u32 {
            VERSION | MIGRATE_INFO_TYPE | SYSTEM_OFF | SYSTEM_RESET | FEATURES => 0,
            _ => NOT_SUPPORTED,
        },
        MIGRATE_INFO_TYPE => 2, // no trusted OS
        SYSTEM_OFF | SYSTEM_RESET => {
            say!("\nhyp: the guest asked to power off\n");
            host_psci(SYSTEM_OFF)
        }
        _ => NOT_SUPPORTED,
    };
}

/// A call to the host's PSCI (QEMU's, by SMC under virtualization=on).
fn host_psci(fid: u32) -> u64 {
    let mut x0 = fid as u64;
    unsafe { core::arch::asm!("smc #0", inout("x0") x0, options(nostack)) };
    x0
}

fn irq() {
    let id = gic::ack();
    if id >= 1020 {
        return;
    }
    gic::eoi(id);
    let theirs = id == vgic::VTIMER || id == vgic::UART;
    if !(theirs && vgic::inject_hw(vgic(), id)) {
        gic::deactivate(id);
    }
}

// -------------------------------------------------------------- stop ----

/// The guest did something it may not: stop it. (With one guest, that is
/// the end of the run; with several, only that guest's.)
fn stop_guest(msg: core::fmt::Arguments) -> ! {
    say!("\nhyp: guest stopped: {msg}\n");
    host_psci(0x8400_0008);
    loop {
        unsafe { core::arch::asm!("wfe") };
    }
}

/// A bug in the hypervisor: stop the machine with status 1.
fn fatal(msg: core::fmt::Arguments) -> ! {
    say!("\nhyp: FATAL: {msg}\n");
    // Semihosting SYS_EXIT_EXTENDED with status 1 (QEMU's emulation).
    let block: [u64; 2] = [0x20026, 1];
    unsafe { core::arch::asm!("hlt #0xf000", in("w0") 0x20u32, in("x1") &block as *const _ as u64) };
    host_psci(0x8400_0008);
    loop {
        unsafe { core::arch::asm!("wfe") };
    }
}

#[panic_handler]
fn panic(p: &core::panic::PanicInfo) -> ! {
    fatal(format_args!("{p}"))
}
