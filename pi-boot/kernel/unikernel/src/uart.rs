//! PL011 UART driver over `hw::Mmio`.

use hw::{Mmio, Reg};

const FR_TXFF: u32 = 1 << 5;
const FR_RXFE: u32 = 1 << 4;
const FR_BUSY: u32 = 1 << 3;

pub struct Uart<'a> {
    mmio: &'a Mmio,
}

impl<'a> Uart<'a> {
    pub fn new(mmio: &'a Mmio) -> Self {
        Uart { mmio }
    }

    /// 115200 8N1 with FIFOs. On Pi 3/4 (48 MHz UART clock) the baud rate
    /// is programmed; on Pi 5 the firmware's setting is kept.
    pub fn init(&mut self) {
        let m = self.mmio;
        if m.board().program_uart_baud() {
            m.write(Reg::UartCr, 0);
            // GPIO 14/15 to ALT0 (TXD0/RXD0).
            if let Some(f) = m.read(Reg::GpioFsel1) {
                let f = (f & !(0o77 << 12)) | (0o44 << 12);
                m.write(Reg::GpioFsel1, f);
            }
            m.write(Reg::UartIcr, 0x7ff);
            m.write(Reg::UartIbrd, 26); // 48e6 / (16 * 115200) = 26.04
            m.write(Reg::UartFbrd, 3);
            m.write(Reg::UartLcrh, 0x70); // 8 bits, FIFO on
        }
        m.write(Reg::UartImsc, 0);
        m.write(Reg::UartCr, 0x301); // UART, TX and RX enabled
    }

    fn fr(&self) -> u32 {
        self.mmio.read(Reg::UartFr).unwrap_or(0)
    }

    pub fn putc(&mut self, b: u8) {
        while self.fr() & FR_TXFF != 0 {
            core::hint::spin_loop();
        }
        self.mmio.write(Reg::UartDr, b as u32);
    }

    pub fn getc(&mut self) -> u8 {
        while self.fr() & FR_RXFE != 0 {
            core::hint::spin_loop();
        }
        (self.mmio.read(Reg::UartDr).unwrap_or(0) & 0xff) as u8
    }

    pub fn flush(&mut self) {
        while self.fr() & FR_BUSY != 0 {
            core::hint::spin_loop();
        }
    }

    pub fn write_bytes(&mut self, s: &[u8]) {
        for &b in s {
            if b == b'\n' {
                self.putc(b'\r');
            }
            self.putc(b);
        }
    }
}

impl core::fmt::Write for Uart<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.write_bytes(s.as_bytes());
        Ok(())
    }
}
