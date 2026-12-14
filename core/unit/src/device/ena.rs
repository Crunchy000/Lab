//! An Elastic Network Adapter on the PCI bus: the network card of an AWS
//! Nitro instance, written from the interface the Linux driver publishes
//! (`ena_regs_defs.h`, `ena_admin_defs.h`, `ena_eth_io_defs.h` and
//! `Documentation/networking/device_drivers/ethernet/amazon/ena.rst`:
//! "ENA" below), not from the driver here. QEMU has no ENA, so this is the
//! only device the driver runs against before a real instance.
//!
//! It checks the driver against what that interface asks of a host. A
//! breach is a fault (`clean` fails the test). The driver
//!
//! * touches only the card's configuration space and BAR0 (a 32-bit BAR
//!   of 16 KiB, put in the window while decoding is off), 32 bits at a
//!   time, aligned; reads no doorbell;
//! * on a card whose PCI revision has bit 0 clear, reads no register
//!   directly: it asks through MMIO_REG_READ, having first said where the
//!   answer goes (ENA `ena_com_reg_bar_read32`);
//! * resets the card (DEV_CTL) only while it is ready, and sets the admin
//!   queue, its completion queue and the event queue only after a reset,
//!   each in the DMA window, with 64-byte entries and a power-of-two depth;
//! * rings a submission queue's doorbell with the count of entries
//!   submitted, only with a write barrier after the entries it covers, and
//!   never with more than `depth - 1` entries outstanding;
//! * puts in each entry the phase of the queue's pass, and in each
//!   transmit or receive descriptor exactly one buffer that is a whole
//!   packet, asking for a completion, in the DMA window, with a request id
//!   inside the queue; asks for no offload and no metadata;
//! * never writes an entry the card has not consumed, nor a completion
//!   queue or the event queue, which are the card's; reads a completion's
//!   other bytes only with a read barrier after its phase bit;
//! * sends only the admin commands it needs: Get Feature (device
//!   attributes), Set Feature (MTU, if the card has it, no larger than its
//!   largest), Create CQ (power-of-two depth, contiguous, entries of 2 or 4
//!   words, no MSI-X vector) and Create SQ (host placement, a completion
//!   per descriptor, contiguous, on an unused completion queue of the right
//!   entry size);
//! * and, while the card holds a buffer, does not write it (nor read a
//!   receive buffer).
//!
//! A test can also make the card misbehave: never finish a reset, report a
//! fatal error, refuse the MTU or any admin command, name a doorbell
//! outside its registers, answer a register read with the wrong offset,
//! name a request id it was not given, post a completion twice, report a
//! frame longer than its buffer, spread a frame over two buffers, and hold
//! frames being sent until `serve_ena`.

use super::*;

/// A card's misbehaviour, for the next completion it posts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnaLie {
    None,
    /// The next I/O completion names this request id instead.
    Id(u16),
    /// The next I/O completion is posted twice.
    Twice,
    /// The next receive completion reports this length.
    Len(u16),
    /// The next frame received is spread over two buffers.
    Split,
    /// The next I/O completion is never posted (its request stays the
    /// card's, while later ones complete).
    Lost,
}

pub const ENA_BAR0: u64 = 0x4000;
const DB_BASE: u64 = 0x1000;

#[derive(Clone, Debug)]
struct Cq {
    base: u64,
    depth: u16,
    words: u8,
    tail: u16,
    used: bool,
    /// When the driver last read each entry's phase bit.
    tag_read_at: Vec<u64>,
}

#[derive(Clone, Debug)]
struct Sq {
    base: u64,
    depth: u16,
    cq: u16,
    tx: bool,
    /// Free-running counts: descriptors consumed, and submitted.
    head: u16,
    tail: u16,
}

pub struct Ena {
    /// PCI revision bit 0 clear: registers are read through memory.
    pub readless: bool,
    pub mac: [u8; 6],
    pub max_mtu: u32,
    /// Get Feature's supported features (bit 14: the MTU can be set).
    pub features: u32,
    /// The MTU the card is at (as an instance's card starts: 9001).
    pub mtu: u32,
    /// CAPS.RESET_TIMEOUT (100 ms units; 0 is invalid).
    pub reset_timeout: u32,
    pub stuck_reset: bool,
    pub fatal: bool,
    /// Admin commands with this opcode fail with status 1 (Set Feature,
    /// 9: only the MTU's).
    pub fail_admin: Option<u8>,
    /// Create CQ fails with ENA_ADMIN_UNKNOWN_ERROR (6) until the host
    /// information page is set, as AWS Graviton's firmware does.
    pub needs_host_info: bool,
    /// The host information page the driver gave (Set Feature 28).
    pub host_info: Option<u64>,
    /// Create SQ names a doorbell in the middle of the control registers.
    pub bad_doorbell: bool,
    /// Readless reads are answered with another register's offset.
    pub wrong_offset: bool,
    /// Frames being sent wait until `serve_ena`.
    pub hold: bool,
    pub lie: EnaLie,
    /// The next admin completion names this command id (`Id`) or is
    /// posted twice (`Twice`).
    pub admin_lie: EnaLie,
    /// Admin commands are taken only once the driver has polled the admin
    /// completion queue this many more times after ringing its doorbell.
    pub slow_admin: u32,
    /// A readless register read is answered only once the driver has
    /// polled the answer this many more times; never, if `mute`.
    pub slow_read: u32,
    pub mute: bool,
    admin_wait: u32,
    read_wait: u32,
    read_answer: Option<[u8; 8]>,
    /// Each frame sent, in order.
    pub sent: Vec<Vec<u8>>,
    command: u16,
    bar: u32,
    sts: u32,
    /// Status reads until a reset that has been let go of is over.
    reset_left: u32,
    resp: u64,
    reset_done: bool,
    aq_base: u64,
    aq_caps: u32,
    acq_base: u64,
    acq_caps: u32,
    aq_head: u16,
    aq_tail: u16,
    acq_tail: u16,
    acq_tag_read_at: Vec<u64>,
    aenq_base: u64,
    aenq_caps: u32,
    aenq_tail: u16,
    aenq_head: u16,
    cqs: BTreeMap<u16, Cq>,
    sqs: BTreeMap<u16, Sq>,
}

/// An ENA with MAC 02:00:00:00:00:01, a largest MTU of 9216, and its MTU
/// settable.
pub fn ena() -> Ena {
    Ena {
        readless: true,
        mac: [2, 0, 0, 0, 0, 1],
        max_mtu: 9216,
        features: 1 << 1 | 1 << 14,
        mtu: 9001,
        reset_timeout: 5,
        stuck_reset: false,
        fatal: false,
        fail_admin: None,
        needs_host_info: true,
        host_info: None,
        bad_doorbell: false,
        wrong_offset: false,
        hold: false,
        lie: EnaLie::None,
        admin_lie: EnaLie::None,
        slow_admin: 0,
        slow_read: 0,
        mute: false,
        admin_wait: 0,
        read_wait: 0,
        read_answer: None,
        sent: Vec::new(),
        command: 0,
        bar: 0,
        sts: 1,
        reset_left: 0,
        resp: 0,
        reset_done: false,
        aq_base: 0,
        aq_caps: 0,
        acq_base: 0,
        acq_caps: 0,
        aq_head: 0,
        aq_tail: 0,
        acq_tail: 0,
        acq_tag_read_at: Vec::new(),
        aenq_base: 0,
        aenq_caps: 0,
        aenq_tail: 0,
        aenq_head: 0,
        cqs: BTreeMap::new(),
        sqs: BTreeMap::new(),
    }
}

/// Put an ENA on the PCI bus as device `d`.
pub fn plug_ena(d: usize, e: Ena) {
    with_m(|m| {
        m.pci_on = true;
        m.ena = Some((d, e));
    });
}

/// Look at or change the ENA.
pub fn with_ena<R>(f: impl FnOnce(&mut Ena) -> R) -> R {
    with_m(|m| f(&mut m.ena.as_mut().expect("no ENA").1))
}

/// The card sends every frame it holds.
pub fn serve_ena() {
    with_m(|m| {
        let ids: Vec<u16> = m.ena.as_ref().map(|(_, e)| e.sqs.iter().filter(|(_, s)| s.tx).map(|(&i, _)| i).collect()).unwrap_or_default();
        for q in ids {
            m.ena_send(q);
        }
    });
}

/// A frame arrives: the card puts it in the next receive buffer the driver
/// gave it. False if it had none (the frame is dropped).
pub fn ena_receive(frame: &[u8]) -> bool {
    with_m(|m| m.ena_receive(frame))
}

/// The card posts an event (a keep-alive: group 4). False if its event
/// queue has no room.
pub fn ena_event() -> bool {
    with_m(|m| m.ena_event())
}

/// Receive buffers the card holds.
pub fn ena_rx_buffers() -> usize {
    with_m(|m| m.ena.as_ref().map_or(0, |(_, e)| e.sqs.values().filter(|s| !s.tx).map(|s| s.tail.wrapping_sub(s.head) as usize).sum()))
}

impl Machine {
    /// Is `a` in the ENA's BAR0? Its offset, if so.
    pub(super) fn ena_bar(&self, a: u64) -> Option<u64> {
        let (_, e) = self.ena.as_ref()?;
        let b = (e.bar & !0xf) as u64;
        (b != 0 && (b..b + ENA_BAR0).contains(&a)).then(|| a - b)
    }

    pub(super) fn ena_cfg(&mut self, off: u64, w: u32, v: Option<u64>) -> u64 {
        let (d, e) = self.ena.as_mut().unwrap();
        let d = *d;
        let Some(v) = v else {
            let mut c = [0u8; 256];
            c[0..2].copy_from_slice(&0x1d0fu16.to_le_bytes()); // Amazon
            c[2..4].copy_from_slice(&0xec20u16.to_le_bytes()); // ENA, virtual function
            c[4..6].copy_from_slice(&e.command.to_le_bytes());
            c[8] = if e.readless { 0 } else { 1 };
            c[9..12].copy_from_slice(&[0x00, 0x00, 0x02]); // Ethernet controller
            c[0x10..0x14].copy_from_slice(&(e.bar & !(ENA_BAR0 as u32 - 1)).to_le_bytes());
            c[0x3d] = 1;
            return le(&c[off as usize..off as usize + w as usize]);
        };
        match (off, w) {
            (0x04, 2) => e.command = v as u16 & 0x0406,
            (0x10, 4) => {
                if e.command & 2 != 0 {
                    self.fault(format!("ENA (PCI device {d}): moved BAR0 while it decodes memory"));
                    return 0;
                }
                e.bar = v as u32;
                let b = (e.bar & !0xf) as u64;
                if e.bar != 0xffff_ffff && b != 0 && (b < PCI_MEM.start || b + ENA_BAR0 > PCI_MEM.end) {
                    self.fault(format!("ENA: put BAR0 at {b:#x}, outside the memory window"));
                }
            }
            (0x14..=0x24, 4) => {} // BARs 1..5: none, read as 0 when sized
            _ => self.fault(format!("ENA: a {w}-byte write of configuration register {off:#x}, which no driver here writes")),
        }
        0
    }

    /// A register's value, however it is read.
    fn ena_value(&mut self, off: u64) -> Option<u32> {
        let e = &mut self.ena.as_mut().unwrap().1;
        // A reset takes a few looks at the status to finish.
        if off == 0x58 && e.reset_left > 0 {
            e.reset_left -= 1;
            if e.reset_left == 0 {
                e.sts = 1 | 1 << 4 | if e.fatal { 1 << 5 } else { 0 };
                e.reset_done = true;
            }
        }
        let caps = 1 | (e.reset_timeout & 0x1f) << 1 | 48 << 8 | 2 << 16;
        Some(match off {
            0x00 => 0x0000_0002,
            0x04 => 0x0001_0000,
            0x08 => caps,
            0x0c => 0,
            0x58 => e.sts,
            _ => return None,
        })
    }

    /// A read (`v` None) or write of BAR0 offset `off`.
    pub(super) fn ena_reg(&mut self, off: u64, w: u32, v: Option<u64>) -> u64 {
        let on = self.ena.as_ref().unwrap().1.command & 2 != 0;
        if !on {
            self.fault(format!("ENA: touched BAR0 offset {off:#x} while it decodes no memory"));
            return 0;
        }
        if w != 4 || off % 4 != 0 {
            self.fault(format!("ENA: a {w}-byte access to register {off:#x}; registers are 32 bits"));
            return 0;
        }
        let Some(v) = v else {
            if self.ena.as_ref().unwrap().1.readless {
                self.fault(format!("ENA: read register {off:#x} directly; this card answers register reads through memory (ENA MMIO_REG_READ)"));
                return 0;
            }
            return match self.ena_value(off) {
                Some(x) => x as u64,
                None => {
                    self.fault(format!("ENA: read register {off:#x}, which no driver here reads"));
                    0
                }
            };
        };
        let v = v as u32;
        if off >= DB_BASE {
            let q = ((off - DB_BASE) / 8) as u16;
            if (off - DB_BASE) % 8 != 0 || !self.ena.as_ref().unwrap().1.sqs.contains_key(&q) {
                self.fault(format!("ENA: wrote {off:#x}, the doorbell of no submission queue"));
                return 0;
            }
            self.ena_sq_db(q, v as u16);
            return 0;
        }
        let mut faults = Vec::new();
        let e = &mut self.ena.as_mut().unwrap().1;
        let set_while = |e: &Ena, f: &mut Vec<String>, what: &str| {
            if !e.reset_done {
                f.push(format!("set {what} without resetting the card first"));
            }
        };
        match off {
            0x10 | 0x14 | 0x18 | 0x20 | 0x24 | 0x28 | 0x34 | 0x38 | 0x3c => {
                set_while(e, &mut faults, "the admin or event queue");
                let x = v as u64;
                match off {
                    0x10 => e.aq_base = e.aq_base & !0xffff_ffff | x,
                    0x14 => e.aq_base = e.aq_base & 0xffff_ffff | x << 32,
                    0x18 => e.aq_caps = v,
                    0x20 => e.acq_base = e.acq_base & !0xffff_ffff | x,
                    0x24 => e.acq_base = e.acq_base & 0xffff_ffff | x << 32,
                    0x28 => e.acq_caps = v,
                    0x34 => e.aenq_caps = v,
                    0x38 => e.aenq_base = e.aenq_base & !0xffff_ffff | x,
                    _ => e.aenq_base = e.aenq_base & 0xffff_ffff | x << 32,
                }
                if off == 0x18 || off == 0x28 || off == 0x34 {
                    let depth = v & 0xffff;
                    if v >> 16 != 64 || !depth.is_power_of_two() {
                        faults.push(format!("queue capabilities {v:#x} at {off:#x}: entries must be 64 bytes, the depth a power of two"));
                    }
                }
                if off == 0x34 {
                    e.aenq_tail = 0;
                    e.aenq_head = 0;
                }
                if off == 0x18 {
                    e.aq_head = 0;
                    e.aq_tail = 0;
                    e.acq_tail = 0;
                    e.acq_tag_read_at = vec![0; (v & 0xffff) as usize];
                }
            }
            0x2c => {
                drop(faults);
                self.ena_admin_db(v as u16);
                return 0;
            }
            0x40 => {
                let depth = (e.aenq_caps & 0xffff) as u16;
                let moved = (v as u16).wrapping_sub(e.aenq_head);
                let posted = e.aenq_tail.wrapping_add(depth).wrapping_sub(e.aenq_head);
                if e.aenq_head == 0 && e.aenq_tail == 0 && v as u16 == depth {
                    e.aenq_head = depth; // every entry handed to the card
                } else if moved > posted || moved > depth {
                    faults.push(format!("moved the event queue's head to {v}, past what the card posted"));
                } else {
                    e.aenq_head = v as u16;
                }
            }
            0x54 => {
                if v & 1 != 0 {
                    if e.sts & 1 == 0 {
                        faults.push("reset the card while it is not ready".to_string());
                    }
                    if v & !(1 | 0xf000_0000) != 0 {
                        faults.push(format!("DEV_CTL {v:#x}: only the reset bit and a reason"));
                    }
                    e.cqs.clear();
                    e.sqs.clear();
                    e.resp = 0; // forgotten: the driver says it again
                    e.aq_caps = 0;
                    e.acq_caps = 0;
                    e.aenq_caps = 0;
                    if !e.stuck_reset {
                        e.sts = 1 << 3;
                    }
                } else if e.sts & (1 << 3) != 0 && e.reset_left == 0 {
                    e.reset_left = 3;
                }
            }
            0x5c => {
                let (reg, seq) = ((v >> 16) as u64, v as u16);
                let resp = e.resp;
                let wrong = e.wrong_offset;
                if !e.readless {
                    faults.push("asked for a readless register read from a card that reads registers directly".to_string());
                }
                drop(faults);
                if resp == 0 || !in_dma(resp, 8) {
                    self.fault("ENA: asked for a register read before saying where the answer goes".to_string());
                    return 0;
                }
                let Some(val) = self.ena_value(reg) else {
                    self.fault(format!("ENA: asked for register {reg:#x}, which no driver here reads"));
                    return 0;
                };
                let mut b = [0u8; 8];
                b[0..2].copy_from_slice(&seq.to_le_bytes());
                b[2..4].copy_from_slice(&(if wrong { reg as u16 ^ 4 } else { reg as u16 }).to_le_bytes());
                b[4..8].copy_from_slice(&val.to_le_bytes());
                let e = &mut self.ena.as_mut().unwrap().1;
                if e.mute {
                    return 0;
                }
                if e.slow_read > 0 {
                    e.read_wait = e.slow_read;
                    e.read_answer = Some(b);
                    return 0;
                }
                self.ram.write(resp, &b);
                return 0;
            }
            0x60 => e.resp = e.resp & !0xffff_ffff | v as u64,
            0x64 => e.resp = e.resp & 0xffff_ffff | (v as u64) << 32,
            _ => faults.push(format!("wrote register {off:#x}, which no driver here writes")),
        }
        for f in faults {
            self.fault(format!("ENA: {f}"));
        }
        0
    }

    fn ena_admin_db(&mut self, t: u16) {
        if self.wmb_at < self.wrote_at {
            self.fault("ENA: rang the admin queue's doorbell with no write barrier after writing its entries".to_string());
        }
        let e = &mut self.ena.as_mut().unwrap().1;
        let depth = (e.aq_caps & 0xffff) as u16;
        let good = |a: u64, n: u64| a != 0 && a % 64 == 0 && in_dma(a, n);
        if depth == 0 || e.acq_caps & 0xffff != depth as u32 || !good(e.aq_base, 64 * depth as u64) || !good(e.acq_base, 64 * depth as u64) || e.aenq_caps == 0 || !good(e.aenq_base, 64 * (e.aenq_caps & 0xffff) as u64) {
            self.fault("ENA: rang the admin doorbell without the admin, completion and event queues set, aligned, in the DMA window".to_string());
            return;
        }
        let more = t.wrapping_sub(e.aq_tail);
        let out = e.aq_tail.wrapping_sub(e.aq_head);
        if out as u32 + more as u32 > depth as u32 - 1 {
            self.fault(format!("ENA: admin queue given {} entries; it holds at most {}", out as u32 + more as u32, depth - 1));
            return;
        }
        e.aq_tail = t;
        if e.slow_admin > 0 {
            e.admin_wait = e.slow_admin;
            return;
        }
        self.ena_admin_take();
    }

    /// Take and do every admin command up to the tail.
    fn ena_admin_take(&mut self) {
        let e = &mut self.ena.as_mut().unwrap().1;
        let (t, depth) = (e.aq_tail, (e.aq_caps & 0xffff) as u16);
        while self.ena.as_ref().unwrap().1.aq_head != t {
            let e = &mut self.ena.as_mut().unwrap().1;
            let h = e.aq_head;
            e.aq_head = h.wrapping_add(1);
            let at = e.aq_base + 64 * (h % depth) as u64;
            let phase = (h / depth) % 2 == 0;
            let b = self.ram.read(at, 64);
            if (b[3] & 1 != 0) != phase {
                self.fault(format!("ENA: admin entry {h} carries phase {}, not its pass's", b[3] & 1));
            }
            let id = u16::from_le_bytes([b[0], b[1]]) & 0xfff;
            let (status, resp) = self.ena_admin(&b);
            self.ena_acq_post(id, status, &resp);
        }
    }

    fn ena_acq_post(&mut self, id: u16, status: u8, resp: &[u8]) {
        let e = &mut self.ena.as_mut().unwrap().1;
        let (id, times) = match std::mem::replace(&mut e.admin_lie, EnaLie::None) {
            EnaLie::Id(x) => (x, 1),
            EnaLie::Twice => (id, 2),
            other => {
                e.admin_lie = other;
                (id, 1)
            }
        };
        for _ in 0..times {
            self.ena_acq_post_one(id, status, resp);
        }
    }

    fn ena_acq_post_one(&mut self, id: u16, status: u8, resp: &[u8]) {
        let e = &mut self.ena.as_mut().unwrap().1;
        let depth = (e.acq_caps & 0xffff) as u16;
        let t = e.acq_tail;
        e.acq_tail = t.wrapping_add(1);
        let mut b = [0u8; 64];
        b[0..2].copy_from_slice(&id.to_le_bytes());
        b[2] = status;
        b[3] = ((t / depth) % 2 == 0) as u8;
        b[8..8 + resp.len()].copy_from_slice(resp);
        let at = e.acq_base + 64 * (t % depth) as u64;
        self.ram.write(at, &b);
    }

    /// Do one admin command: its status and response (from byte 8).
    fn ena_admin(&mut self, b: &[u8]) -> (u8, Vec<u8>) {
        let op = b[2];
        let mut faults = Vec::new();
        let e = &mut self.ena.as_mut().unwrap().1;
        if e.fail_admin == Some(op) && (op != 9 || b[17] == 14) {
            return (1, Vec::new());
        }
        let w32 = |k: usize| u32::from_le_bytes(b[k..k + 4].try_into().unwrap());
        let w16 = |k: usize| u16::from_le_bytes([b[k], b[k + 1]]);
        let addr = |k: usize| w32(k) as u64 | (w16(k + 4) as u64) << 32;
        let r = match op {
            8 => {
                if b[4..16].iter().any(|&x| x != 0) || b[16] & 3 != 0 {
                    faults.push("Get Feature with a control buffer, or not of the current value".to_string());
                }
                if b[17] == 1 {
                    let mut r = vec![0u8; 36];
                    r[8..12].copy_from_slice(&e.features.to_le_bytes());
                    r[16..20].copy_from_slice(&48u32.to_le_bytes());
                    r[24..30].copy_from_slice(&e.mac);
                    r[32..36].copy_from_slice(&e.max_mtu.to_le_bytes());
                    (0, r)
                } else {
                    faults.push(format!("Get Feature {}, which no driver here asks for", b[17]));
                    (3, Vec::new())
                }
            }
            9 if b[17] == 28 => {
                // Host attributes: the host information page (os_info_ba),
                // no debug area; the page as Linux and iPXE fill it.
                let (at, debug, debug_len) = (addr(20), addr(28), w32(36));
                if at % 4096 != 0 || !in_dma(at, 4096) || debug != 0 || debug_len != 0 {
                    faults.push(format!("Set Feature host attributes with its page at {at:#x}, debug area {debug:#x} ({debug_len}): not a page in the DMA window, or a debug area"));
                    (5, Vec::new())
                } else {
                    let page = self.ram_read(at, 4096);
                    let u32_at = |k: usize| u32::from_le_bytes(page[k..k + 4].try_into().unwrap());
                    let u16_at = |k: usize| u16::from_le_bytes([page[k], page[k + 1]]);
                    if u32_at(0) == 0 || u32_at(172) != 2 || u16_at(184) != 0x0200 || u16_at(188) == 0 {
                        faults.push(format!(
                            "host information page with os type {}, driver version {}, spec {:#x}, {} CPUs",
                            u32_at(0), u32_at(172), u16_at(184), u16_at(188)
                        ));
                    }
                    let e = &mut self.ena.as_mut().unwrap().1;
                    e.host_info = Some(at);
                    (0, Vec::new())
                }
            }
            9 => {
                let mtu = w32(20);
                if b[17] != 14 {
                    faults.push(format!("Set Feature {}, which no driver here sets", b[17]));
                    (3, Vec::new())
                } else if e.features & 1 << 14 == 0 {
                    faults.push("set the MTU on a card whose features do not include it".to_string());
                    (3, Vec::new())
                } else if mtu > e.max_mtu || mtu < 68 {
                    faults.push(format!("set an MTU of {mtu}, outside 68..={}", e.max_mtu));
                    (5, Vec::new())
                } else {
                    e.mtu = mtu;
                    (0, Vec::new())
                }
            }
            3 if e.needs_host_info && e.host_info.is_none() => {
                faults.push("Create CQ before the host information page: this firmware refuses it".to_string());
                (6, Vec::new())
            }
            3 => {
                let (words, depth, at) = (b[5] & 0x1f, w16(6), addr(12));
                if b[4] != 1 << 5 || w32(8) != u32::MAX {
                    faults.push("Create CQ with an MSI-X vector: this driver polls".to_string());
                }
                if !(words == 2 || words == 4) || !depth.is_power_of_two() || at % 4096 != 0 || !in_dma(at, 4 * words as u64 * depth as u64) {
                    faults.push(format!("Create CQ of {depth} entries of {words} words at {at:#x}: not a power of two, a bad entry size, or not page-aligned in the DMA window"));
                }
                let id = (0..).find(|i| !e.cqs.contains_key(i)).unwrap();
                e.cqs.insert(id, Cq { base: at, depth, words, tail: 0, used: false, tag_read_at: vec![0; depth as usize] });
                let mut r = vec![0u8; 20];
                r[0..2].copy_from_slice(&id.to_le_bytes());
                r[2..4].copy_from_slice(&depth.to_le_bytes());
                (0, r)
            }
            1 => {
                let (dir, cq, depth, at) = (b[4] >> 5, w16(8), w16(10), addr(12));
                if b[6] != 1 || b[7] & 1 != 1 {
                    faults.push(format!("Create SQ with caps {:#x}/{:#x}: not in host memory, a completion per descriptor, contiguous", b[6], b[7]));
                }
                if !(dir == 1 || dir == 2) || !depth.is_power_of_two() || at % 4096 != 0 || !in_dma(at, 16 * depth as u64) {
                    faults.push(format!("Create SQ (direction {dir}) of {depth} at {at:#x}: not a direction, a power of two, or page-aligned in the DMA window"));
                }
                match e.cqs.get_mut(&cq) {
                    Some(c) if !c.used && c.words == if dir == 1 { 2 } else { 4 } && c.depth == depth => c.used = true,
                    _ => faults.push(format!("Create SQ on completion queue {cq}: missing, taken, of another depth or of the other direction's entry size")),
                }
                let id = cq;
                e.sqs.insert(id, Sq { base: at, depth, cq, tx: dir == 1, head: 0, tail: 0 });
                let db = if e.bad_doorbell { 0x58 } else { (DB_BASE + 8 * id as u64) as u32 };
                let mut r = vec![0u8; 16];
                r[0..2].copy_from_slice(&id.to_le_bytes());
                r[4..8].copy_from_slice(&db.to_le_bytes());
                (0, r)
            }
            op => {
                faults.push(format!("sent admin command {op}, which no driver here sends"));
                (2, Vec::new())
            }
        };
        for f in faults {
            self.fault(format!("ENA: {f}"));
        }
        r
    }

    fn ena_sq_db(&mut self, q: u16, t: u16) {
        if self.wmb_at < self.wrote_at {
            self.fault(format!("ENA: rang submission queue {q}'s doorbell with no write barrier after writing its descriptors"));
        }
        let e = &mut self.ena.as_mut().unwrap().1;
        let sq = e.sqs.get_mut(&q).unwrap();
        let more = t.wrapping_sub(sq.tail);
        let out = sq.tail.wrapping_sub(sq.head);
        if out as u32 + more as u32 > sq.depth as u32 - 1 {
            let (d, n) = (sq.depth, out as u32 + more as u32);
            self.fault(format!("ENA: submission queue {q} given {n} descriptors; it holds at most {}", d - 1));
            return;
        }
        let (from, tx) = (sq.tail, sq.tx);
        sq.tail = t;
        // Check each new descriptor as the card would on fetching it.
        let mut p = from;
        while p != t {
            self.ena_desc(q, p);
            p = p.wrapping_add(1);
        }
        if tx && !self.ena.as_ref().unwrap().1.hold {
            self.ena_send(q);
        }
    }

    /// Descriptor number `n` (free-running) of queue `q`: (req_id, address,
    /// length), after checking it.
    fn ena_desc(&mut self, q: u16, n: u16) -> (u16, u64, u32) {
        let sq = self.ena.as_ref().unwrap().1.sqs[&q].clone();
        let b = self.ram.read(sq.base + 16 * (n % sq.depth) as u64, 16);
        let w32 = |k: usize| u32::from_le_bytes(b[k..k + 4].try_into().unwrap());
        let phase = (n / sq.depth) % 2 == 0;
        let mut f = Vec::new();
        let (id, addr, len, got);
        if sq.tx {
            let (ctrl, meta) = (w32(0), w32(4));
            len = ctrl & 0xffff;
            id = ((ctrl >> 16 & 0x3f) << 10 | meta >> 22) as u16;
            addr = w32(8) as u64 | ((w32(12) & 0xffff) as u64) << 32;
            got = ctrl >> 24 & 1 != 0;
            if ctrl >> 26 & 7 != 7 || ctrl & (1 << 23 | 1 << 25 | 0xe000_0000) != 0 || meta & 0x003f_ffff != 0 || w32(12) >> 16 != 0 {
                f.push(format!("transmit descriptor {n} of queue {q}: {ctrl:#x}/{meta:#x}/{:#x}, not one whole packet asking for a completion with no metadata, offload or pushed header", w32(12)));
            }
        } else {
            len = u16::from_le_bytes([b[0], b[1]]) as u32;
            let ctrl = b[3];
            id = u16::from_le_bytes([b[4], b[5]]);
            addr = w32(8) as u64 | (u16::from_le_bytes([b[12], b[13]]) as u64) << 32;
            got = ctrl & 1 != 0;
            if ctrl & !1 != 0x3c || b[2] != 0 || b[6..8] != [0, 0] || b[14..16] != [0, 0] {
                f.push(format!("receive descriptor {n} of queue {q}: control {ctrl:#x}, not first, last and asking for a completion, with its must-be-one bit"));
            }
        }
        if got != phase {
            f.push(format!("descriptor {n} of queue {q} carries phase {}, not its pass's", got as u8));
        }
        if id >= sq.depth || len == 0 || !in_dma(addr, len as u64) {
            f.push(format!("descriptor {n} of queue {q}: request id {id}, {len} bytes at {addr:#x}: an id outside the queue, or a buffer empty or not in the DMA window"));
        }
        if sq.tx && len > 1514 {
            f.push(format!("transmit descriptor {n} of queue {q}: a {len}-byte frame, longer than 1514 bytes"));
        }
        for x in f {
            self.fault(format!("ENA: {x}"));
        }
        (id, addr, len)
    }

    /// Post a completion of request `id` on completion queue `cq` (for a
    /// receive, of a frame of `len` bytes, first and last).
    fn ena_post(&mut self, cq: u16, id: u16, len: u16, first: bool, last: bool) {
        let e = &mut self.ena.as_mut().unwrap().1;
        let lie = std::mem::replace(&mut e.lie, EnaLie::None);
        let (id, len, times) = match lie {
            EnaLie::Id(x) => (x, len, 1),
            EnaLie::Twice => (id, len, 2),
            EnaLie::Len(l) if e.cqs[&cq].words == 4 => (id, l, 1),
            EnaLie::Lost => (id, len, 0),
            other => {
                e.lie = other;
                (id, len, 1)
            }
        };
        for _ in 0..times {
            let e = &mut self.ena.as_mut().unwrap().1;
            let c = e.cqs.get_mut(&cq).unwrap();
            let t = c.tail;
            c.tail = t.wrapping_add(1);
            let phase = ((t / c.depth) % 2 == 0) as u32;
            let n = 4 * c.words as u64;
            let at = c.base + n * (t % c.depth) as u64;
            let b = if c.words == 2 {
                let mut b = vec![0u8; 8];
                b[0..2].copy_from_slice(&id.to_le_bytes());
                b[3] = phase as u8;
                b
            } else {
                let mut b = vec![0u8; 16];
                let st = phase << 24 | (first as u32) << 26 | (last as u32) << 27 | 1 << 30;
                b[0..4].copy_from_slice(&st.to_le_bytes());
                b[4..6].copy_from_slice(&len.to_le_bytes());
                b[6..8].copy_from_slice(&id.to_le_bytes());
                b
            };
            self.ram.write(at, &b);
        }
    }

    /// Send every frame queue `q` holds.
    fn ena_send(&mut self, q: u16) {
        loop {
            let e = &mut self.ena.as_mut().unwrap().1;
            let Some(sq) = e.sqs.get_mut(&q) else { return };
            if sq.head == sq.tail {
                return;
            }
            let n = sq.head;
            sq.head = n.wrapping_add(1);
            let cq = sq.cq;
            let (id, addr, len) = self.ena_desc(q, n);
            let frame = self.ram.read(addr, len as usize);
            self.ena.as_mut().unwrap().1.sent.push(frame);
            self.ena_post(cq, id, 0, true, true);
        }
    }

    fn ena_receive(&mut self, frame: &[u8]) -> bool {
        let Some((_, e)) = self.ena.as_mut() else { return false };
        let Some((&q, _)) = e.sqs.iter().find(|(_, s)| !s.tx) else { return false };
        let split = e.lie == EnaLie::Split;
        if split {
            e.lie = EnaLie::None;
        }
        let pieces: Vec<&[u8]> = if split { vec![&frame[..frame.len() / 2], &frame[frame.len() / 2..]] } else { vec![frame] };
        let n = pieces.len();
        for (i, piece) in pieces.into_iter().enumerate() {
            let e = &mut self.ena.as_mut().unwrap().1;
            let sq = e.sqs.get_mut(&q).unwrap();
            if sq.head == sq.tail {
                return false;
            }
            let k = sq.head;
            sq.head = k.wrapping_add(1);
            let cq = sq.cq;
            let (id, addr, len) = self.ena_desc(q, k);
            if piece.len() > len as usize {
                return false;
            }
            self.ram.write(addr, piece);
            self.ena_post(cq, id, piece.len() as u16, i == 0, i == n - 1);
        }
        true
    }

    fn ena_event(&mut self) -> bool {
        let Some((_, e)) = self.ena.as_mut() else { return false };
        let depth = (e.aenq_caps & 0xffff) as u16;
        if depth == 0 || e.aenq_tail == e.aenq_head {
            return false;
        }
        let t = e.aenq_tail;
        e.aenq_tail = t.wrapping_add(1);
        let mut b = [0u8; 64];
        b[0..2].copy_from_slice(&4u16.to_le_bytes());
        b[4] = ((t / depth) % 2 == 0) as u8;
        let at = e.aenq_base + 64 * (t % depth) as u64;
        self.ram.write(at, &b);
        true
    }

    /// The rules of the card's memory for a RAM access by the driver: the
    /// completion and event queues are the card's, as are descriptors
    /// submitted and not consumed and their buffers; a completion's other
    /// bytes are read only after its phase bit and a read barrier.
    pub(super) fn ena_ram(&mut self, a: u64, len: u64, write: bool, at: u64) -> Vec<String> {
        let mut f = Vec::new();
        let rmb_at = self.rmb_at;
        let Some((_, e)) = self.ena.as_mut() else { return f };
        let mut admin_polled = false;
        if !write && e.read_answer.is_some() && overlap(a, len, e.resp, 8) {
            e.read_wait = e.read_wait.saturating_sub(1);
            if e.read_wait == 0 {
                let (resp, b) = (e.resp, e.read_answer.take().unwrap());
                self.ram.write(resp, &b);
            }
        }
        let Some((_, e)) = self.ena.as_mut() else { return f };
        let mut rings: Vec<(u64, u64, &mut Vec<u64>, &str)> = Vec::new();
        let adepth = (e.acq_caps & 0xffff) as u64;
        let e_acq_base = e.acq_base;
        if adepth != 0 {
            rings.push((e.acq_base, 64, &mut e.acq_tag_read_at, "the admin completion queue"));
        }
        for c in e.cqs.values_mut() {
            let n = 4 * c.words as u64;
            rings.push((c.base, n, &mut c.tag_read_at, "an I/O completion queue"));
        }
        for (base, n, tags, what) in rings {
            let size = n * tags.len() as u64;
            if !overlap(a, len, base, size) {
                continue;
            }
            if write {
                f.push(format!("ENA: wrote {what}, which is the card's"));
                continue;
            }
            let i = ((a.max(base) - base) / n) as usize;
            if len == 1 && (a - base) % n == 3 {
                if let Some(t) = tags.get_mut(i) {
                    *t = at;
                }
                admin_polled |= base == e_acq_base;
            } else if tags.get(i).is_some_and(|&t| rmb_at < t) {
                f.push(format!("ENA: read entry {i} of {what} with no read barrier after its phase bit"));
            }
        }
        let aenq_depth = (e.aenq_caps & 0xffff) as u64;
        if write && aenq_depth != 0 && overlap(a, len, e.aenq_base, 64 * aenq_depth) {
            f.push("ENA: wrote the event queue, which is the card's".to_string());
        }
        // Admin entries submitted are consumed at once; I/O descriptors
        // and their buffers stay the card's until it consumes them.
        let held: Vec<(u16, Sq)> = e.sqs.iter().map(|(&q, s)| (q, s.clone())).collect();
        for (q, sq) in held {
            let mut p = sq.head;
            while p != sq.tail {
                let d = sq.base + 16 * (p % sq.depth) as u64;
                if write && overlap(a, len, d, 16) {
                    f.push(format!("ENA: wrote descriptor {p} of queue {q} before the card consumed it"));
                }
                let raw = self.ram.read(d, 16);
                let w32 = |k: usize| u32::from_le_bytes(raw[k..k + 4].try_into().unwrap());
                let (addr, blen) = if sq.tx {
                    (w32(8) as u64 | ((w32(12) & 0xffff) as u64) << 32, (w32(0) & 0xffff) as u64)
                } else {
                    (w32(8) as u64 | (u16::from_le_bytes([raw[12], raw[13]]) as u64) << 32, u16::from_le_bytes([raw[0], raw[1]]) as u64)
                };
                if overlap(a, len, addr, blen) && (write || !sq.tx) {
                    f.push(format!("ENA: {} the buffer of descriptor {p} of queue {q} while the card holds it", if write { "wrote" } else { "read" }));
                }
                p = p.wrapping_add(1);
            }
        }
        let e = &mut self.ena.as_mut().unwrap().1;
        if admin_polled && e.admin_wait > 0 {
            e.admin_wait -= 1;
            if e.admin_wait == 0 {
                self.ena_admin_take();
            }
        }
        f
    }
}
