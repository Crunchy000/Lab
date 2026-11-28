//! A small unikernel in safe Rust: a PL011 serial console with a line
//! editor and a few commands. All hardware access goes through the `hw`
//! crate; this crate cannot contain `unsafe`.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod cmd;
pub mod crc32;
pub mod line;
pub mod uart;

use core::fmt::Write;
use hw::{Board, Mmio, Reg};
use uart::Uart;

/// What the loader passes in x0..x2.
#[derive(Clone, Copy, Debug)]
pub struct BootArgs {
    pub dtb: usize,
    pub periph: usize,
    pub board: usize,
}

/// Kernel entry, called from `kernel8`.
pub fn main(args: BootArgs) -> ! {
    let Some(mmio) = Mmio::new() else { halt() };
    let mut uart = Uart::new(&mmio);
    uart.init();
    let board = mmio.board();
    let _ = writeln!(uart, "\r\npi-boot unikernel (safe Rust) on {}", board_name(board));
    // The loader detects the board on its own; check we agree.
    if args.board != board.number() || args.periph != board.periph_base() {
        let _ = writeln!(uart, "boot args disagree with detected board: {:?}", args);
        halt();
    }
    let _ = writeln!(uart, "dtb={:#x} periph={:#x}", args.dtb, args.periph);
    selftest(&mut uart);
    shell(&mmio, &mut uart, args)
}

fn board_name(b: Board) -> &'static str {
    match b {
        Board::Pi3 => "Raspberry Pi 3",
        Board::Pi4 => "Raspberry Pi 4",
        Board::Pi5 => "Raspberry Pi 5",
    }
}

fn selftest(uart: &mut Uart) {
    let ok = crc32::bitwise(b"123456789") == 0xCBF4_3926
        && crc32::table(b"123456789") == 0xCBF4_3926;
    let _ = writeln!(uart, "selftest: crc32 {}", if ok { "ok" } else { "FAILED" });
}

fn shell(mmio: &Mmio, uart: &mut Uart, args: BootArgs) -> ! {
    let mut buf = line::Line::<128>::new();
    let _ = write!(uart, "> ");
    loop {
        let b = uart.getc();
        match buf.feed(b) {
            line::Event::None => {}
            line::Event::Echo(c) => uart.putc(c),
            line::Event::Erase => {
                let _ = write!(uart, "\x08 \x08");
            }
            line::Event::Full => uart.putc(0x07),
            line::Event::Done => {
                let _ = write!(uart, "\r\n");
                run(mmio, uart, args, cmd::parse(buf.as_bytes()));
                buf.clear();
                let _ = write!(uart, "> ");
            }
        }
    }
}

fn run(mmio: &Mmio, uart: &mut Uart, args: BootArgs, c: cmd::Command) {
    use cmd::Command::*;
    match c {
        Empty => {}
        Help => {
            let _ = writeln!(uart, "commands: help info uptime echo <text> crc <text> reboot");
        }
        Info => {
            let _ = writeln!(
                uart,
                "board={} periph={:#x} dtb={:#x} cntfrq={}Hz",
                board_name(mmio.board()),
                args.periph,
                args.dtb,
                hw::counter_freq()
            );
        }
        Uptime => {
            let f = hw::counter_freq().max(1);
            let t = hw::counter();
            let ms = (t % f) * 1000 / f;
            let _ = writeln!(uart, "up {}.{:03}s", t / f, ms);
        }
        Echo(text) => {
            uart.write_bytes(text);
            let _ = write!(uart, "\r\n");
        }
        Crc(text) => {
            let _ = writeln!(uart, "{:08x}", crc32::table(text));
        }
        Reboot => {
            let _ = writeln!(uart, "rebooting");
            uart.flush();
            reboot(mmio);
        }
        Unknown(w) => {
            let _ = write!(uart, "unknown command: ");
            uart.write_bytes(w);
            let _ = write!(uart, "\r\n");
        }
    }
}

/// Reset the board through the PM watchdog.
fn reboot(mmio: &Mmio) -> ! {
    const PASSWD: u32 = 0x5a00_0000;
    mmio.write(Reg::PmWdog, PASSWD | 10);
    let rstc = mmio.read(Reg::PmRstc).unwrap_or(0);
    mmio.write(Reg::PmRstc, PASSWD | (rstc & !0x30) | 0x20);
    halt()
}

/// Spin forever.
pub fn halt() -> ! {
    #[allow(clippy::empty_loop)]
    loop {
        core::hint::spin_loop();
    }
}

/// Panic handler body: report on the UART if we can, then stop.
pub fn panic(info: &core::panic::PanicInfo) -> ! {
    if let Some(mmio) = Mmio::new() {
        let mut uart = Uart::new(&mmio);
        let _ = writeln!(uart, "\r\nPANIC: {}", info);
    }
    halt()
}
