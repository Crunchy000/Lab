//! A model of the Raspberry Pi 5's SD card controller (an SDHCI 3.0 host,
//! the BCM2712's `sdio1`, with Broadcom's configuration block) and of the
//! SD card in its slot, for `guest/sd.rs`. Written from the SD Host
//! Controller Simplified Specification 4.20 (registers, section 2) and the
//! Physical Layer Simplified Specification 9.10 (the card's states and
//! commands, section 4), not from the driver.
//!
//! The card keeps every sector written, and the model keeps a log of every
//! command. It checks the driver against the rules (a breach goes into
//! `faults`): only 32-bit accesses, at the controller's registers; no
//! command while the command line (or, for one with data or busy, the data
//! line) is inhibited; the clock running, stable, at most 400 kHz until the
//! card has an address and at most 25 MHz after; each command only in the
//! card states that take it; a block size of 512 and a count of 1 for each
//! data command; the data port read or written only while the buffer is
//! ready, 128 words a block.
//!
//! A test can make the card a byte-addressed SDSC one, keep it busy, or
//! make the controller never finish a command.

use std::cell::RefCell;
use std::collections::BTreeMap;

pub const HOST: usize = 0xc0ff_f000;
pub const CFG: usize = 0xc0ff_f400;
const BASE_MHZ: u64 = 200;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Idle,
    Ready,
    Ident,
    Stby,
    Tran,
    Data,
}

#[derive(Default)]
pub struct Card {
    pub sectors: BTreeMap<u64, [u8; 512]>,
    /// Byte addressing (SDSC, OCR.CCS clear) rather than block numbers.
    pub sdsc: bool,
    /// How many ACMD41s answer busy before the card is ready (u32::MAX: always).
    pub busy_for: u32,
    /// The controller never says a command completed.
    pub hang: bool,
    /// Every command the card took: (index, argument).
    pub cmds: Vec<(u32, u32)>,
    /// Every sector written, in order.
    pub writes: Vec<u64>,
    pub faults: Vec<String>,
}

struct M {
    card: Card,
    state: State,
    v2: bool,
    app: bool,
    rca: u32,
    blocklen: u32,
    regs: [u32; 64],
    cfg: [u32; 32],
    /// The transfer in progress: (sector, write, words done, buffer).
    xfer: Option<(u64, bool, usize, [u8; 512])>,
}

thread_local! {
    static MODEL: RefCell<Option<M>> = const { RefCell::new(None) };
}

/// A fresh controller (the firmware has left it powered, clocked and with
/// the card selected, as the Pi's boot loader does) and the card `card`.
pub fn plug(card: Card) {
    let mut regs = [0u32; 64];
    regs[0x40 / 4] = (BASE_MHZ as u32) << 8 | 1 << 24; // CAPS: base clock, 3.3 V
    regs[0xfc / 4] = 2 << 16; // host version 3.00
    regs[0x28 / 4] = 0b1111 << 8; // powered at 3.3 V
    regs[0x2c / 4] = 1 | 2 | 4 | 1 << 8; // clocked at 100 MHz
    MODEL.with(|m| *m.borrow_mut() = Some(M { card, state: State::Tran, v2: false, app: false, rca: 0x1234, blocklen: 512, regs, cfg: [0; 32], xfer: None }));
}

/// The card, taken out of the slot.
pub fn unplug() -> Card {
    MODEL.with(|m| m.borrow_mut().take().expect("no card plugged").card)
}

fn with<R>(f: impl FnOnce(&mut M) -> R) -> R {
    MODEL.with(|m| f(m.borrow_mut().as_mut().expect("guest/sd.rs touched the SD controller with no model plugged")))
}

pub fn r32(a: usize) -> u32 {
    with(|m| m.load(a))
}

pub fn w32(a: usize, v: u32) {
    with(|m| m.store(a, v))
}

const S_CMD_DONE: u32 = 1;
const S_XFER_DONE: u32 = 2;
const S_WRITE_READY: u32 = 1 << 4;
const S_READ_READY: u32 = 1 << 5;
const S_ERROR: u32 = 1 << 15;
const E_TIMEOUT: u32 = 1 << 16;

impl M {
    fn fault(&mut self, s: String) {
        self.card.faults.push(s);
    }

    fn load(&mut self, a: usize) -> u32 {
        if a & 3 != 0 {
            self.fault(format!("unaligned read at {a:#x}"));
        }
        if (CFG..CFG + 0x80).contains(&a) {
            return self.cfg[(a - CFG) / 4];
        }
        if !(HOST..HOST + 0x100).contains(&a) {
            self.fault(format!("read outside the controller at {a:#x}"));
            return 0;
        }
        match a - HOST {
            0x20 => self.data_read(),
            0x24 => {
                // PRESENT: inhibits while a transfer runs; card inserted, stable,
                // write-enabled if the presence is forced.
                let forced = self.cfg[0] & 1 << 31 != 0 && self.cfg[0] & 1 << 30 == 0;
                let busy = if self.xfer.is_some() { 2 } else { 0 };
                busy | if forced { 1 << 16 | 1 << 17 | 1 << 19 } else { 0 }
            }
            off => self.regs[off / 4],
        }
    }

    fn store(&mut self, a: usize, v: u32) {
        if a & 3 != 0 {
            self.fault(format!("unaligned write at {a:#x}"));
        }
        if (CFG..CFG + 0x80).contains(&a) {
            self.cfg[(a - CFG) / 4] = v;
            return;
        }
        if !(HOST..HOST + 0x100).contains(&a) {
            self.fault(format!("write outside the controller at {a:#x}"));
            return;
        }
        match a - HOST {
            0x0c => {
                self.regs[3] = v;
                self.command(v >> 24 & 0x3f, v >> 16 & 0xff, v & 0xffff);
            }
            0x20 => self.data_write(v),
            0x2c => {
                let mut c = v & !(7 << 24); // resets finish at once
                if v >> 24 & 1 != 0 {
                    self.fault("reset all: that drops the card's power and voltage, which the firmware set".into());
                }
                if v >> 24 & 6 != 0 {
                    self.xfer = None;
                    self.regs[0x30 / 4] = 0;
                }
                if c & 1 != 0 {
                    c |= 2; // stable at once
                } else {
                    c &= !2;
                }
                self.regs[0x2c / 4] = c;
            }
            0x30 => self.regs[0x30 / 4] &= !v, // write 1 to clear
            0x24 | 0x40 | 0xfc => self.fault(format!("write to the read-only register at {:#x}", a - HOST)),
            off => self.regs[off / 4] = v,
        }
    }

    /// The SD clock in Hz, if it runs.
    fn sd_hz(&self) -> Option<u64> {
        let c = self.regs[0x2c / 4];
        if c & 7 != 7 {
            return None;
        }
        let n = (c >> 8 & 0xff | (c >> 6 & 3) << 8) as u64;
        Some(if n == 0 { BASE_MHZ * 1_000_000 } else { BASE_MHZ * 1_000_000 / (2 * n) })
    }

    fn done(&mut self, resp: u32) {
        if !self.card.hang {
            self.regs[0x10 / 4] = resp;
            self.regs[0x30 / 4] |= S_CMD_DONE;
        }
    }

    fn timeout(&mut self) {
        if !self.card.hang {
            self.regs[0x30 / 4] |= S_ERROR | E_TIMEOUT;
        }
    }

    fn command(&mut self, idx: u32, flags: u32, mode: u32) {
        let status = self.regs[0x30 / 4];
        if status & (S_CMD_DONE | S_ERROR) != 0 {
            self.fault(format!("CMD{idx} sent with the last one's status not cleared ({status:#x})"));
        }
        if self.xfer.is_some() {
            self.fault(format!("CMD{idx} sent during a transfer"));
        }
        match self.sd_hz() {
            None => self.fault(format!("CMD{idx} sent with the SD clock stopped or unstable")),
            Some(hz) if hz > 25_000_000 => self.fault(format!("CMD{idx} at {hz} Hz: past 25 MHz, the default speed")),
            Some(hz) if hz > 400_000 && matches!(self.state, State::Idle | State::Ready | State::Ident) => {
                self.fault(format!("CMD{idx} at {hz} Hz during identification: past 400 kHz"))
            }
            _ => {}
        }
        let arg = self.regs[2];
        self.card.cmds.push((idx, arg));
        let app = std::mem::take(&mut self.app);
        let data = flags & 1 << 5 != 0;
        let want = |m: &mut M, rtype: u32| {
            if flags & 3 != rtype {
                m.fault(format!("CMD{idx} with response type {} (should be {rtype})", flags & 3));
            }
        };
        use State::*;
        match (app, idx) {
            (_, 0) => {
                want(self, 0);
                self.state = Idle;
                self.v2 = false;
                self.done(0);
            }
            (false, 8) if self.state == Idle => {
                want(self, 2);
                self.v2 = true;
                self.done(arg & 0xfff);
            }
            (_, 55) if matches!(self.state, Idle | Tran | Stby) => {
                want(self, 2);
                self.app = true;
                self.done(1 << 5);
            }
            (true, 41) if matches!(self.state, Idle | Ready) => {
                want(self, 2);
                if flags & (1 << 3 | 1 << 4) != 0 {
                    self.fault("ACMD41's R3 has no CRC or index to check".into());
                }
                let busy = self.card.busy_for > 0;
                self.card.busy_for = self.card.busy_for.saturating_sub(if self.card.busy_for == u32::MAX { 0 } else { 1 });
                let ccs = !self.card.sdsc && self.v2 && arg & 1 << 30 != 0;
                if !busy {
                    self.state = Ready;
                }
                self.done(if busy { 0x00ff_8000 } else { 1 << 31 | (ccs as u32) << 30 | 0x00ff_8000 });
            }
            (false, 2) if self.state == Ready => {
                want(self, 1);
                self.state = Ident;
                self.done(0x1b53_4d30);
            }
            (false, 3) if matches!(self.state, Ident | Stby) => {
                want(self, 2);
                self.state = Stby;
                self.done(self.rca << 16);
            }
            (false, 7) if self.state == Stby && arg >> 16 == self.rca => {
                want(self, 3);
                self.state = Tran;
                self.done(0x700);
                self.regs[0x30 / 4] |= S_XFER_DONE; // busy over
            }
            (false, 16) if self.state == Tran => {
                want(self, 2);
                self.blocklen = arg;
                self.done(0x900);
            }
            (false, 17 | 24) if self.state == Tran => {
                want(self, 2);
                let write = idx == 24;
                if !data || (mode & 1 << 4 != 0) == write {
                    self.fault(format!("CMD{idx} without data present, or with the wrong direction ({mode:#x})"));
                }
                if mode & (1 | 1 << 5) != 0 {
                    self.fault(format!("CMD{idx} with DMA or multiple blocks ({mode:#x})"));
                }
                let b = self.regs[1];
                if b & 0xfff != 512 || b >> 16 != 1 || self.blocklen != 512 {
                    self.fault(format!("CMD{idx} with block size {} and count {} (block length {})", b & 0xfff, b >> 16, self.blocklen));
                }
                let sector = if self.card.sdsc {
                    if arg % 512 != 0 {
                        self.fault(format!("CMD{idx} at byte {arg}, not a sector's start"));
                    }
                    arg as u64 / 512
                } else {
                    arg as u64
                };
                let buf = if write { [0; 512] } else { self.card.sectors.get(&sector).copied().unwrap_or([0; 512]) };
                self.done(0x900);
                if !self.card.hang {
                    self.xfer = Some((sector, write, 0, buf));
                    self.regs[0x30 / 4] |= if write { S_WRITE_READY } else { S_READ_READY };
                }
            }
            _ => {
                // A command the card does not take in this state: no answer.
                self.timeout();
            }
        }
    }

    fn data_read(&mut self) -> u32 {
        match self.xfer.as_mut() {
            Some((_, false, k, buf)) if *k < 128 => {
                let v = u32::from_le_bytes(buf[*k * 4..*k * 4 + 4].try_into().unwrap());
                *k += 1;
                if *k == 128 {
                    self.xfer = None;
                    self.regs[0x30 / 4] |= S_XFER_DONE;
                }
                v
            }
            _ => {
                self.fault("data port read with no read in progress".into());
                0
            }
        }
    }

    fn data_write(&mut self, v: u32) {
        match self.xfer.as_mut() {
            Some((sector, true, k, buf)) if *k < 128 => {
                buf[*k * 4..*k * 4 + 4].copy_from_slice(&v.to_le_bytes());
                *k += 1;
                if *k == 128 {
                    let (s, b) = (*sector, *buf);
                    self.xfer = None;
                    self.card.sectors.insert(s, b);
                    self.card.writes.push(s);
                    self.regs[0x30 / 4] |= S_XFER_DONE;
                }
            }
            _ => self.fault("data port written with no write in progress".into()),
        }
    }
}
