//! The core's console log onto a Raspberry Pi 5's SD card (feature `pi5`),
//! so a run needs no serial cable: `pi5/install.sh` sets aside a file on
//! the boot partition and names its sectors and a run number on the core's
//! command line (`sdlog=BASE,COUNT,RUN`, from `core/cmdline.txt` through
//! the device tree's `/chosen/bootargs`). At exit (`arch::exit`), this
//! brings up the SD card's controller, reads the file's first sector back,
//! and writes the log only if that sector is this run's header: every
//! sector number comes from the verified gate `sdlog::Region`. After the
//! reset, `pi5/report.sh` on the Pi's Linux posts the log to GitHub.
//!
//! Unverified and trusted, like `hw.rs`: the SDHCI register sequence (SD
//! Host Controller Simplified Specification 4.20; Physical Layer
//! Simplified Specification 9.10 for the card's commands), polled, with
//! programmed I/O through the buffer data port (no DMA), one 512-byte
//! block a command, a 1-bit bus at 25 MHz at most, every wait bounded. All
//! register accesses are 32 bits wide (`hw::mmio`), as the BCM2712's bus
//! wants. Nothing here allocates or panics: it runs on the way out.
//!
//! The controller is the BCM2712's `sdio1` (Linux's `brcm,bcm2712-sdhci`):
//! host registers at physical 0x10_00ff_f000, its Broadcom configuration
//! registers at 0x10_00ff_f400, both in the second device gigabyte
//! (`mmu::DEV2_BLOCK`, reached at 0xc000_0000 + (pa - 0x10_0000_0000)).
//! The firmware leaves the card powered, at the signalling voltage it chose;
//! this keeps that voltage, resets the card to idle (CMD0) and identifies it
//! again at 400 kHz, then selects it at 25 MHz.

use crate::arch;
use crate::sdlog::{self, Region, SECTOR};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const HOST: usize = 0xc0ff_f000;
const CFG: usize = 0xc0ff_f400;

// Host registers, read and written 32 bits at a time.
const BLOCK: usize = 0x04; // block size [11:0], block count [31:16]
const ARG: usize = 0x08;
const CMD: usize = 0x0c; // transfer mode [15:0], command [31:16]: writing it sends the command
const RESP0: usize = 0x10;
const DATA: usize = 0x20;
const PRESENT: usize = 0x24;
const CTRL: usize = 0x28; // host control 1 [7:0], power control [15:8]
const CLOCK: usize = 0x2c; // clock control [15:0], timeout [23:16], software reset [31:24]
const STATUS: usize = 0x30; // normal [15:0], error [31:16]; write 1 to clear
const STATUS_EN: usize = 0x34;
const SIGNAL_EN: usize = 0x38;
const CTRL2: usize = 0x3c; // host control 2 [31:16]
const CAPS: usize = 0x40;
const VERSION: usize = 0xfc; // host version [23:16]

// Broadcom configuration registers (Linux's sdhci-brcmstb.c).
const CFG_CTRL: usize = 0x00;
const CFG_SD_PIN_SEL: usize = 0x44;

const P_CMD_INHIBIT: u32 = 1 << 0;
const P_DAT_INHIBIT: u32 = 1 << 1;
const S_CMD_DONE: u32 = 1 << 0;
const S_XFER_DONE: u32 = 1 << 1;
const S_WRITE_READY: u32 = 1 << 4;
const S_READ_READY: u32 = 1 << 5;
const S_ERROR: u32 = 1 << 15;

// Command register flags (bits of the upper half of CMD).
const R_NONE: u32 = 0;
const R_136: u32 = 1 | 1 << 3; // R2: 136 bits, CRC checked
const R_48: u32 = 2 | 1 << 3 | 1 << 4; // R1, R6, R7: CRC and index checked
const R_48_BUSY: u32 = 3 | 1 << 3 | 1 << 4; // R1b
const R_48_RAW: u32 = 2; // R3: neither
const DATA_PRESENT: u32 = 1 << 5;
// Transfer mode: read (card to host), one block, no DMA.
const T_READ: u32 = 1 << 4;

/// The controller's registers: plain 32-bit loads and stores (`hw::mmio`)
/// on the Pi; in the unit tests (`../unit`), a model controller and card.
#[cfg(not(test))]
fn r32(a: usize) -> u32 {
    unsafe { crate::hw::mmio::r32(a) }
}
#[cfg(not(test))]
fn w32(a: usize, v: u32) {
    unsafe { crate::hw::mmio::w32(a, v) }
}
#[cfg(test)]
use crate::device::sdhci::{r32, w32};

fn r(at: usize) -> u32 {
    r32(HOST.wrapping_add(at))
}
fn w(at: usize, v: u32) {
    w32(HOST.wrapping_add(at), v)
}

/// Wait at most `us` microseconds for `done`.
fn wait(us: u64, mut done: impl FnMut() -> bool) -> bool {
    let t0 = arch::now_us();
    loop {
        if done() {
            return true;
        }
        if arch::now_us().saturating_sub(t0) > us {
            return done();
        }
        core::hint::spin_loop();
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Err {
    /// The controller did not do what was asked (which step).
    Host(&'static str),
    /// A command failed: its index and the error status.
    Cmd(u32, u32),
    /// The card did not leave its power-up busy state.
    Busy,
}

/// Reset the command and data lines (software reset bits 1 and 2).
fn reset_lines() -> bool {
    let v = r(CLOCK);
    w(CLOCK, v & 0x00ff_ffff | 6 << 24);
    wait(100_000, || r(CLOCK) >> 24 & 6 == 0)
}

/// Send command `idx` with `arg` and response kind `resp` (and, for a data
/// command, `xfer`). Returns the first response word.
fn cmd(idx: u32, arg: u32, resp: u32, xfer: u32) -> Result<u32, Err> {
    let inhibit = if resp == R_48_BUSY || resp & DATA_PRESENT != 0 { P_CMD_INHIBIT | P_DAT_INHIBIT } else { P_CMD_INHIBIT };
    if !wait(100_000, || r(PRESENT) & inhibit == 0) {
        reset_lines();
        return Err(Err::Host("command line busy"));
    }
    w(STATUS, 0xffff_ffff);
    w(ARG, arg);
    w(CMD, (idx & 0x3f) << 24 | (resp & 0xff) << 16 | (xfer & 0xffff));
    if !wait(100_000, || r(STATUS) & (S_CMD_DONE | S_ERROR) != 0) {
        reset_lines();
        return Err(Err::Host("no command complete"));
    }
    let st = r(STATUS);
    if st & S_ERROR != 0 {
        reset_lines();
        return Err(Err::Cmd(idx, st >> 16));
    }
    w(STATUS, S_CMD_DONE);
    if resp & 3 == 3 && !wait(500_000, || r(STATUS) & (S_XFER_DONE | S_ERROR) != 0) {
        return Err(Err::Host("busy did not end"));
    }
    Ok(r(RESP0))
}

/// The SD clock at most `hz`: stop it, set the divider, wait until the
/// internal clock is stable, start it.
fn clock(hz: u32) -> Result<(), Err> {
    let base_mhz = match r(CAPS) >> 8 & 0xff {
        0 => 200, // Linux's clk_emmc2: 200 MHz
        m => m,
    };
    let base = base_mhz.saturating_mul(1_000_000);
    let v3 = r(VERSION) >> 16 & 0xff >= 2;
    let div = if v3 {
        // 10-bit divider N: base / (2N), N = 0 is base itself.
        let n = base.div_ceil(hz.max(1).saturating_mul(2)).min(0x3ff);
        (n & 0xff) << 8 | (n >> 8 & 3) << 6
    } else {
        // 8-bit power of two.
        let mut n = 1u32;
        while n < 0x80 && base / n.saturating_mul(2) > hz {
            n = n.saturating_mul(2);
        }
        n << 8
    };
    let keep = r(CLOCK) & 0x00ff_0000; // the timeout
    w(CLOCK, keep);
    w(CLOCK, keep | div | 1);
    if !wait(100_000, || r(CLOCK) & 2 != 0) {
        return Err(Err::Host("internal clock not stable"));
    }
    w(CLOCK, keep | div | 1 | 4);
    let t0 = arch::now_us();
    wait(2_000, || arch::now_us().saturating_sub(t0) >= 1_000);
    Ok(())
}

/// The card, selected and ready for block commands: whether it takes block
/// numbers (SDHC/SDXC) rather than byte addresses (SDSC).
pub struct Card {
    blocks: bool,
}

/// Bring the controller and the card up.
fn init() -> Result<Card, Err> {
    // The card is there: force the controller's card-present (Linux's
    // sdhci-brcmstb: SDCD_N_TEST_EN set, SDCD_N_TEST_LEV clear), and take
    // card-detect from the card pin (SD_PIN_SEL_CARD).
    let c = r32(CFG.wrapping_add(CFG_CTRL));
    w32(CFG.wrapping_add(CFG_CTRL), c & !(1 << 30) | 1 << 31);
    let p = r32(CFG.wrapping_add(CFG_SD_PIN_SEL));
    w32(CFG.wrapping_add(CFG_SD_PIN_SEL), p & !3 | 2);
    if !reset_lines() {
        return Err(Err::Host("line reset did not finish"));
    }
    // Power on at 3.3 V if the firmware left it off; keep its signalling
    // voltage (host control 2, bit 3) and drop any UHS timing for SDR12.
    let ctrl = r(CTRL);
    let power = if ctrl >> 8 & 1 == 0 { 0b1111 } else { ctrl >> 8 & 0xff };
    w(CTRL, ctrl & 0xffff_0000 | power << 8); // 1-bit bus, normal speed
    let c2 = r(CTRL2);
    w(CTRL2, c2 & !(7 << 16));
    w(STATUS_EN, 0xffff_ffff);
    w(SIGNAL_EN, 0);
    let t = r(CLOCK);
    w(CLOCK, t & 0xff00_ffff | 0xe << 16); // data timeout: the longest
    clock(400_000)?;

    cmd(0, 0, R_NONE, 0)?;
    let v2 = cmd(8, 0x1aa, R_48, 0).map(|r7| r7 & 0xfff == 0x1aa).unwrap_or(false);
    if !v2 {
        reset_lines();
    }
    let hcs = if v2 { 1 << 30 } else { 0 };
    let mut ocr = 0u32;
    let ready = wait(1_000_000, || {
        if cmd(55, 0, R_48, 0).is_err() {
            return false;
        }
        match cmd(41, hcs | 0x00ff_8000, R_48_RAW, 0) {
            Ok(o) => {
                ocr = o;
                o & 1 << 31 != 0
            }
            Err(_) => false,
        }
    });
    if !ready {
        return Err(Err::Busy);
    }
    cmd(2, 0, R_136, 0)?;
    let rca = cmd(3, 0, R_48, 0)? & 0xffff_0000;
    clock(25_000_000)?;
    cmd(7, rca, R_48_BUSY, 0)?;
    cmd(16, SECTOR as u32, R_48, 0)?;
    Ok(Card { blocks: ocr & 1 << 30 != 0 })
}

impl Card {
    /// The command argument for sector `lba`: the sector number, or for an
    /// SDSC card its byte address; none if it does not fit in 32 bits (it
    /// would wrap to another sector).
    fn addr(&self, lba: u64) -> Result<u32, Err> {
        let a = if self.blocks { Some(lba) } else { lba.checked_mul(SECTOR as u64) };
        a.and_then(|a| u32::try_from(a).ok()).ok_or(Err::Host("sector past the card's addressing"))
    }

    /// Read sector `lba` into `buf`.
    fn read(&self, lba: u64, buf: &mut [u8; SECTOR]) -> Result<(), Err> {
        w(BLOCK, 1 << 16 | SECTOR as u32);
        cmd(17, self.addr(lba)?, R_48 | DATA_PRESENT, T_READ)?;
        if !wait(500_000, || r(STATUS) & (S_READ_READY | S_ERROR) != 0) || r(STATUS) & S_ERROR != 0 {
            reset_lines();
            return Err(Err::Host("no data to read"));
        }
        w(STATUS, S_READ_READY);
        for i in 0..SECTOR / 4 {
            let v = r(DATA).to_le_bytes();
            if let Some(d) = buf.get_mut(i.wrapping_mul(4)..i.wrapping_mul(4).wrapping_add(4)) {
                d.copy_from_slice(&v);
            }
        }
        self.done()
    }

    /// Write `buf` to sector `lba`, which only `Region::lba` gives.
    fn write(&self, lba: u64, buf: &[u8; SECTOR]) -> Result<(), Err> {
        w(BLOCK, 1 << 16 | SECTOR as u32);
        cmd(24, self.addr(lba)?, R_48 | DATA_PRESENT, 0)?;
        if !wait(500_000, || r(STATUS) & (S_WRITE_READY | S_ERROR) != 0) || r(STATUS) & S_ERROR != 0 {
            reset_lines();
            return Err(Err::Host("not ready for data"));
        }
        w(STATUS, S_WRITE_READY);
        for i in 0..SECTOR / 4 {
            let mut v = [0u8; 4];
            if let Some(s) = buf.get(i.wrapping_mul(4)..i.wrapping_mul(4).wrapping_add(4)) {
                v.copy_from_slice(s);
            }
            w(DATA, u32::from_le_bytes(v));
        }
        self.done()
    }

    /// Wait for the transfer to complete (for a write, the card's busy too).
    fn done(&self) -> Result<(), Err> {
        if !wait(1_000_000, || r(STATUS) & (S_XFER_DONE | S_ERROR) != 0) {
            reset_lines();
            return Err(Err::Host("transfer did not complete"));
        }
        let st = r(STATUS);
        w(STATUS, 0xffff_ffff);
        if st & S_ERROR != 0 {
            reset_lines();
            return Err(Err::Cmd(0, st >> 16));
        }
        Ok(())
    }
}

static WANTED: AtomicBool = AtomicBool::new(false);
static BASE: AtomicU64 = AtomicU64::new(0);
static COUNT: AtomicU64 = AtomicU64::new(0);
static RUN: AtomicU64 = AtomicU64::new(0);

/// Remember where the log goes (from `parse`), and have `arch::exit` write
/// it there.
pub fn configure(base: u64, count: u64, run: u64) {
    BASE.store(base, Ordering::Relaxed);
    COUNT.store(count, Ordering::Relaxed);
    RUN.store(run, Ordering::Relaxed);
    WANTED.store(true, Ordering::Release);
    arch::set_exit_hook(flush);
}

/// The exit hook: the console log (`arch::conlog`) to the card, then this
/// run's header with `code`. Says on the console what it did.
fn flush(code: u64) {
    if !WANTED.swap(false, Ordering::Acquire) {
        return;
    }
    let (base, count, run) = (BASE.load(Ordering::Relaxed), COUNT.load(Ordering::Relaxed), RUN.load(Ordering::Relaxed));
    match write_log(base, count, run, code) {
        Ok(n) => say(b"sdlog: the log is on the SD card (", n, b" sectors)\n"),
        Err(Err::Host(what)) => {
            say(b"sdlog: not written: ", 0, what.as_bytes());
            say(b"\n", 0, b"");
        }
        Err(Err::Cmd(i, st)) => {
            say(b"sdlog: not written: command ", i as u64, b" failed, error status ");
            say(b"", st as u64, b"\n");
        }
        Err(Err::Busy) => say(b"sdlog: not written: the card stayed busy\n", 0, b""),
    }
}

/// Print `a`, `n` in decimal if non-zero, `b` (no allocation).
fn say(a: &[u8], n: u64, b: &[u8]) {
    a.iter().for_each(|&c| arch::putc(c));
    if n != 0 {
        let mut d = [0u8; 20];
        let (mut v, mut k) = (n, 0usize);
        while v != 0 && k < d.len() {
            if let Some(x) = d.get_mut(k) {
                *x = b'0' + (v % 10) as u8;
            }
            v /= 10;
            k = k.wrapping_add(1);
        }
        d.iter().take(k).rev().for_each(|&c| arch::putc(c));
    }
    b.iter().for_each(|&c| arch::putc(c));
}

pub fn write_log(base: u64, count: u64, run: u64, code: u64) -> Result<u64, Err> {
    let Some(mut region) = Region::new(base, count) else { return Err(Err::Host("sdlog= names no room")) };
    let card = init()?;
    let mut sector = [0u8; SECTOR];
    card.read(base, &mut sector)?;
    if !region.arm(&sector, run) {
        return Err(Err::Host("the file's first sector is not this run's header: nothing written"));
    }
    // The log, oldest byte first, as many whole sectors as the file holds
    // after its header (the newest bytes win).
    let (len, dropped) = arch::conlog::len();
    let room = count.saturating_sub(1).saturating_mul(SECTOR as u64);
    let skip = len.saturating_sub(room);
    let keep = len.saturating_sub(skip);
    let n = keep.div_ceil(SECTOR as u64);
    for k in 0..n {
        arch::wdog_kick();
        sector = [0; SECTOR];
        arch::conlog::read(skip.saturating_add(k.saturating_mul(SECTOR as u64)), &mut sector, keep.saturating_sub(k.saturating_mul(SECTOR as u64)));
        let Some(lba) = region.lba(k.wrapping_add(1)) else { return Err(Err::Host("past the file")) };
        card.write(lba, &sector)?;
    }
    let h = sdlog::header(run, code as u32, keep, dropped.saturating_add(skip));
    let Some(lba) = region.lba(0) else { return Err(Err::Host("no header sector")) };
    card.write(lba, &h)?;
    card.read(lba, &mut sector)?;
    if sector != h {
        return Err(Err::Host("the header read back differs"));
    }
    Ok(n.saturating_add(1))
}
