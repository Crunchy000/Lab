//! # hw: the whole `unsafe` surface of the kernel
//!
//! Everything above this crate is `#![forbid(unsafe_code)]`. This crate has
//! exactly five `unsafe` blocks:
//!
//! * two volatile MMIO accesses (`read_volatile` / `write_volatile`) in
//!   [`Mmio::read`] and [`Mmio::write`];
//! * three `mrs` reads of read-only system registers (`MIDR_EL1`,
//!   `CNTPCT_EL0`, `CNTFRQ_EL0`).
//!
//! ## Why the safe API is sound
//!
//! * The board is never taken from the caller: [`Board::detect`] reads it
//!   from `MIDR_EL1`, so safe code cannot point the MMIO window at RAM by
//!   claiming to be on another board.
//! * A [`Reg`] is a closed enum. Each register maps to one fixed offset
//!   inside its board's peripheral window, and [`Mmio::addr`] is proven by
//!   Kani (see `proofs` below) to return a 4-aligned address inside that
//!   window for every board and every register, or `None`.
//! * The registers exposed are the PL011 UART, GPIO function select and the
//!   PM watchdog/reset. None of them can make a device write to RAM (there
//!   is no DMA, mailbox or interrupt controller access), so no value safe
//!   code writes can break Rust's memory model. The worst a write can do
//!   is reset the board, which is like `process::exit`.
//! * The kernel is single core and runs with interrupts masked, so there
//!   are no data races on the registers.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn, missing_docs)]

/// The boards the loader supports.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Board {
    /// Raspberry Pi 3 / Zero 2 (BCM2837, Cortex-A53). QEMU `raspi3b`.
    Pi3,
    /// Raspberry Pi 4 (BCM2711, Cortex-A72).
    Pi4,
    /// Raspberry Pi 5 (BCM2712, Cortex-A76).
    Pi5,
}

impl Board {
    /// Board from a MIDR_EL1 value, by CPU part number. Same rule as the
    /// loader (boot/boot.S, step 2).
    pub const fn from_midr(midr: u64) -> Option<Board> {
        match (midr >> 4) & 0xfff {
            0xd03 => Some(Board::Pi3),
            0xd08 => Some(Board::Pi4),
            0xd0b => Some(Board::Pi5),
            _ => None,
        }
    }

    /// The board this code is running on.
    pub fn detect() -> Option<Board> {
        Board::from_midr(midr())
    }

    /// The number the loader passes in x2.
    pub const fn number(self) -> usize {
        match self {
            Board::Pi3 => 3,
            Board::Pi4 => 4,
            Board::Pi5 => 5,
        }
    }

    /// Start of the peripheral window (the loader passes this in x1).
    pub const fn periph_base(self) -> usize {
        match self {
            Board::Pi3 => 0x3F00_0000,
            Board::Pi4 => 0xFE00_0000,
            Board::Pi5 => 0x10_7C00_0000,
        }
    }

    /// Size of the peripheral window. The loader maps all of it as device
    /// memory.
    pub const fn periph_size(self) -> usize {
        match self {
            Board::Pi3 => 0x0100_0000,
            Board::Pi4 => 0x0180_0000,
            Board::Pi5 => 0x0400_0000,
        }
    }

    /// Does the PL011 need its baud rate set? On Pi 3/4 the UART clock is
    /// 48 MHz; on Pi 5 the firmware sets up the debug UART and we keep it.
    pub const fn program_uart_baud(self) -> bool {
        !matches!(self, Board::Pi5)
    }
}

/// The registers safe code may touch.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[allow(missing_docs)]
pub enum Reg {
    UartDr,
    UartFr,
    UartIbrd,
    UartFbrd,
    UartLcrh,
    UartCr,
    UartImsc,
    UartIcr,
    /// GPIO function select for pins 10..19 (UART on 14/15). Pi 3/4 only:
    /// the Pi 5 header GPIOs are behind RP1 on PCIe.
    GpioFsel1,
    PmRstc,
    PmWdog,
}

impl Reg {
    /// Offset from the board's peripheral base, if the board has it.
    pub const fn offset(self, board: Board) -> Option<usize> {
        let (uart, gpio, pm) = match board {
            // UART0, GPIO, PM
            Board::Pi3 | Board::Pi4 => (0x20_1000, Some(0x20_0000), 0x10_0000),
            // UART10 (debug header) at 0x10_7D00_1000, PM at 0x10_7D20_0000
            Board::Pi5 => (0x100_1000, None, 0x120_0000),
        };
        match self {
            Reg::UartDr => Some(uart),
            Reg::UartFr => Some(uart + 0x18),
            Reg::UartIbrd => Some(uart + 0x24),
            Reg::UartFbrd => Some(uart + 0x28),
            Reg::UartLcrh => Some(uart + 0x2c),
            Reg::UartCr => Some(uart + 0x30),
            Reg::UartImsc => Some(uart + 0x38),
            Reg::UartIcr => Some(uart + 0x44),
            Reg::GpioFsel1 => match gpio {
                Some(g) => Some(g + 0x04),
                None => None,
            },
            Reg::PmRstc => Some(pm + 0x1c),
            Reg::PmWdog => Some(pm + 0x24),
        }
    }
}

/// Access to the registers in [`Reg`] on the board we are running on.
pub struct Mmio {
    board: Board,
}

impl Mmio {
    /// MMIO for the detected board, or `None` on an unknown CPU.
    pub fn new() -> Option<Mmio> {
        Board::detect().map(|board| Mmio { board })
    }

    /// The board.
    pub fn board(&self) -> Board {
        self.board
    }

    /// The physical address of `reg`, checked to be 4-aligned and inside
    /// the peripheral window. `None` if the board lacks the register.
    pub fn addr(&self, reg: Reg) -> Option<usize> {
        let off = reg.offset(self.board)?;
        if off % 4 != 0 || off > self.board.periph_size() - 4 {
            return None;
        }
        Some(self.board.periph_base() + off)
    }

    /// Read a register. `None` if the board lacks it.
    pub fn read(&self, reg: Reg) -> Option<u32> {
        let a = self.addr(reg)?;
        Some(raw::read32(a))
    }

    /// Write a register. Returns `false` if the board lacks it.
    pub fn write(&self, reg: Reg, value: u32) -> bool {
        match self.addr(reg) {
            Some(a) => {
                raw::write32(a, value);
                true
            }
            None => false,
        }
    }
}

/// Physical counter (CNTPCT_EL0).
pub fn counter() -> u64 {
    raw::cntpct()
}

/// Counter frequency in Hz (CNTFRQ_EL0, set by the firmware).
pub fn counter_freq() -> u64 {
    raw::cntfrq()
}

fn midr() -> u64 {
    raw::midr()
}

#[cfg(all(target_arch = "aarch64", target_os = "none", not(kani)))]
mod raw {
    use core::arch::asm;

    pub fn read32(a: usize) -> u32 {
        // SAFETY: `a` comes from `Mmio::addr`, so it is a 4-aligned
        // address of a device register inside the peripheral window of the
        // board we run on, which the loader maps as Device-nGnRnE. Reading
        // it has no effect on memory Rust owns.
        unsafe { core::ptr::read_volatile(a as *const u32) }
    }

    pub fn write32(a: usize, v: u32) {
        // SAFETY: as for `read32`; the registers in `Reg` cannot cause DMA,
        // so the write cannot change memory Rust owns.
        unsafe { core::ptr::write_volatile(a as *mut u32, v) }
    }

    pub fn midr() -> u64 {
        let v: u64;
        // SAFETY: MIDR_EL1 is a read-only ID register readable at EL1.
        unsafe { asm!("mrs {}, midr_el1", out(reg) v, options(nomem, nostack, preserves_flags)) };
        v
    }

    pub fn cntpct() -> u64 {
        let v: u64;
        // SAFETY: read-only; the loader set CNTHCTL_EL2.EL1PCTEN so EL1
        // may read it.
        unsafe { asm!("isb", "mrs {}, cntpct_el0", out(reg) v, options(nomem, nostack, preserves_flags)) };
        v
    }

    pub fn cntfrq() -> u64 {
        let v: u64;
        // SAFETY: read-only, always readable at EL1.
        unsafe { asm!("mrs {}, cntfrq_el0", out(reg) v, options(nomem, nostack, preserves_flags)) };
        v
    }
}

/// Host / Kani build: no hardware. The model records nothing and returns
/// arbitrary values, so proofs cover any device behaviour.
#[cfg(not(all(target_arch = "aarch64", target_os = "none", not(kani))))]
mod raw {
    pub fn read32(_a: usize) -> u32 {
        #[cfg(kani)]
        return kani::any();
        #[cfg(not(kani))]
        0
    }
    pub fn write32(_a: usize, _v: u32) {}
    pub fn midr() -> u64 {
        #[cfg(kani)]
        return kani::any();
        #[cfg(not(kani))]
        0x410f_d034 // a Cortex-A53, for host tests
    }
    pub fn cntpct() -> u64 {
        #[cfg(kani)]
        return kani::any();
        #[cfg(not(kani))]
        0
    }
    pub fn cntfrq() -> u64 {
        #[cfg(kani)]
        return kani::any();
        #[cfg(not(kani))]
        19_200_000
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Every register on every board resolves to a 4-aligned address
    /// inside that board's peripheral window, or to nothing.
    #[kani::proof]
    fn addr_in_window() {
        let board: Board = kani::any();
        let reg: Reg = kani::any();
        let m = Mmio { board };
        if let Some(a) = m.addr(reg) {
            assert!(a % 4 == 0);
            assert!(a >= board.periph_base());
            assert!(a + 4 <= board.periph_base() + board.periph_size());
        }
    }

    /// The only register some board lacks is GPIO on the Pi 5.
    #[kani::proof]
    fn addr_defined() {
        let board: Board = kani::any();
        let reg: Reg = kani::any();
        let m = Mmio { board };
        assert!(m.addr(reg).is_some() == !(board == Board::Pi5 && reg == Reg::GpioFsel1));
    }

    /// The window never contains RAM the kernel uses: everything the
    /// loader and kernel own lies in [0, 0x0200_0000).
    #[kani::proof]
    fn window_above_kernel() {
        let board: Board = kani::any();
        assert!(board.periph_base() >= 0x0200_0000);
    }

    /// Board detection agrees with the loader's table and with the values
    /// the loader passes in x1/x2.
    #[kani::proof]
    fn detect_matches_loader() {
        let midr: u64 = kani::any();
        let part = (midr >> 4) & 0xfff;
        match Board::from_midr(midr) {
            Some(b) => {
                let (p, n, base) = match b {
                    Board::Pi3 => (0xd03, 3, 0x3F00_0000),
                    Board::Pi4 => (0xd08, 4, 0xFE00_0000),
                    Board::Pi5 => (0xd0b, 5, 0x10_7C00_0000),
                };
                assert!(part == p && b.number() == n && b.periph_base() == base);
            }
            None => assert!(part != 0xd03 && part != 0xd08 && part != 0xd0b),
        }
    }
}
