//! An NVMe controller on the PCI bus, written from the NVM Express Base
//! Specification 2.0 ("NVMe") and the NVM Command Set Specification 1.0
//! ("NVM"), not from the driver: the disk of an AWS Nitro instance, as
//! QEMU's `-device nvme` plays it. It has one namespace (NSID 1) of
//! `nsze` blocks of `1 << lbads` bytes.
//!
//! It checks the driver against what the specifications say a host must
//! do. A breach is a fault (`clean` fails the test). The driver
//!
//! * touches only the controller's configuration space and BAR0 (a 64-bit
//!   BAR of 16 KiB, put in the window while decoding is off), 32 bits at a
//!   time, aligned (NVMe §3.1.4);
//! * writes the admin queue's attributes and addresses only while the
//!   controller is disabled, and enables it only with both queues set,
//!   page-aligned, in the DMA window, 4 KiB pages, the NVM command set and
//!   64- and 16-byte entries (NVMe §3.5.1);
//! * writes a submission queue's tail doorbell only with a write barrier
//!   after the entries it covers, only to a slot inside the queue, and
//!   never past the entries the controller has not fetched (one free slot
//!   always: NVMe §4.1.2);
//! * never writes an entry the controller has not fetched, nor the
//!   completion queues, which are the controller's; reads a completion's
//!   other bytes only with a read barrier after its phase tag; moves a
//!   completion queue's head only over entries the controller posted;
//! * sends only the commands their sections allow: Identify (NVMe
//!   §5.17) into a page-aligned page; Create I/O Completion and Submission
//!   Queue (§5.4, §5.5) for unused queue ids, physically contiguous,
//!   page-aligned, no larger than CAP.MQES allows, a submission queue on an
//!   existing completion queue; Read and Write (NVM §3.2.4, §3.2.6) of
//!   namespace 1, inside it, no larger than its MDTS allows, with PRP1,
//!   PRP2 and a PRP list as NVMe §4.1.1 has them and every byte of the
//!   transfer, and the list, in the DMA window;
//! * and, while the controller holds a command (`hold`), neither writes its
//!   buffer or its PRP list nor reads a buffer the controller writes.
//!
//! A test can also make the controller misbehave: fail a command with any
//! status, name a command identifier it was not given, post a completion
//! twice, never get ready, report a fatal status, offer a namespace with
//! metadata or other block sizes, hold commands until `serve_nvme`, take
//! its time over admin commands (`slow_admin`) or fail one (`admin_fail`).

use super::*;

/// A controller's misbehaviour, for the next completion it posts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvmeLie {
    None,
    /// The next completion names this command identifier instead.
    Cid(u16),
    /// The next completion is posted twice.
    Twice,
    /// The next I/O command fails with this status (type << 8 | code).
    Status(u16),
}

pub const NVME_BAR0: u64 = 0x4000;
/// The page size, and the stride of each queue's two doorbells.
const PAGE: u64 = 4096;

#[derive(Clone, Copy, Debug)]
struct Sq {
    base: u64,
    size: u16,
    head: u16,
    tail: u16,
    cq: u16,
}

#[derive(Clone, Copy, Debug)]
struct Cq {
    base: u64,
    size: u16,
    tail: u16,
    head: u16,
    phase: bool,
    /// When the driver last read each entry's status (phase tag).
    tag_read_at: [u64; 64],
}

pub struct Nvme {
    /// CAP.MQES (entries per queue, 0-based) and CAP.TO.
    pub mqes: u16,
    /// The namespace: size in blocks, block size (2^lbads), metadata bytes
    /// per block.
    pub nsze: u64,
    pub lbads: u8,
    pub ms: u16,
    /// Identify Controller's MDTS: the largest transfer is 4 KiB << mdts
    /// (0: no limit). QEMU's is 7.
    pub mdts: u8,
    /// Never sets CSTS.RDY / sets CSTS.CFS once enabled.
    pub never_ready: bool,
    pub fatal: bool,
    /// Commands wait until `serve_nvme`.
    pub hold: bool,
    /// I/O commands (not admin ones) wait until `serve_nvme`, or until the
    /// driver has waited for them (`disk_waiting`, the unit build's).
    pub hold_io: bool,
    /// The commands one `serve_nvme` fetches complete last first.
    pub backwards: bool,
    /// Firmware left the controller enabled, with admin queues of its own
    /// (as UEFI may): a driver must disable it before setting its own.
    pub running: bool,
    pub lie: NvmeLie,
    /// An admin command is done only once the driver has polled the admin
    /// completion queue this many more times after ringing its doorbell (a
    /// real controller takes its time; 0: at once).
    pub slow_admin: u32,
    /// The admin command with this opcode fails with this status.
    pub admin_fail: Option<(u8, u16)>,
    /// CSTS still reads as before for this many reads after CC.EN changes
    /// (a controller takes its time to get ready or to stop).
    pub slow_ready: u32,
    /// Bits flipped in CAP as the driver reads it: another command set
    /// (bit 37), larger pages (MPSMIN, bits 48 to 51), another timeout.
    pub cap_xor: u64,
    /// The CSTS it will show once `ready_wait` reads have passed.
    next_csts: u32,
    ready_wait: u32,
    /// Polls of the admin completion queue left before the admin queue is
    /// fetched.
    admin_wait: u32,
    /// Each read and write it did: (opcode, first block, blocks, FUA).
    pub done: Vec<(u8, u64, u32, bool)>,
    disk: BTreeMap<u64, Vec<u8>>,
    command: u16,
    bars: [u32; 2],
    cc: u32,
    csts: u32,
    aqa: u32,
    asq: u64,
    acq: u64,
    sqs: BTreeMap<u16, Sq>,
    cqs: BTreeMap<u16, Cq>,
}

impl Nvme {
    fn bar0(&self) -> u64 {
        (self.bars[1] as u64) << 32 | (self.bars[0] & !0xf) as u64
    }

    fn block(&self) -> u64 {
        1 << self.lbads
    }

    /// Put `bytes` (one block) at block `lba`, as if it had been written.
    pub fn set_block(&mut self, lba: u64, bytes: &[u8]) {
        self.disk.insert(lba, bytes.to_vec());
    }

    /// The bytes of block `lba` (zeros if never written).
    pub fn block_bytes(&self, lba: u64) -> Vec<u8> {
        self.disk.get(&lba).cloned().unwrap_or_else(|| vec![0; self.block() as usize])
    }
}

/// An NVMe controller with a namespace of `nsze` blocks of 512 bytes.
pub fn nvme(nsze: u64) -> Nvme {
    Nvme {
        mqes: 2047,
        nsze,
        lbads: 9,
        ms: 0,
        mdts: 7,
        never_ready: false,
        fatal: false,
        hold: false,
        hold_io: false,
        backwards: false,
        running: false,
        lie: NvmeLie::None,
        slow_admin: 0,
        admin_fail: None,
        admin_wait: 0,
        slow_ready: 0,
        cap_xor: 0,
        next_csts: 0,
        ready_wait: 0,
        done: Vec::new(),
        disk: BTreeMap::new(),
        command: 0,
        bars: [0; 2],
        cc: 0,
        csts: 0,
        aqa: 0,
        asq: 0,
        acq: 0,
        sqs: BTreeMap::new(),
        cqs: BTreeMap::new(),
    }
}

/// Put an NVMe controller on the PCI bus as device `d`.
pub fn plug_nvme(d: usize, mut n: Nvme) {
    if n.running {
        // Firmware's own admin queues, somewhere outside the driver's DMA
        // window, and the controller enabled and ready.
        n.aqa = 0x001f_001f;
        n.asq = 0x4000_0000;
        n.acq = 0x4000_1000;
        n.cc = 4 << 20 | 6 << 16 | 1;
        // A fatal status firmware left it in, or ready.
        n.csts = if n.fatal { 3 } else { 1 };
        n.command = 0;
    }
    with_m(|m| {
        m.pci_on = true;
        m.nvme = Some((d, n));
    });
}

/// Look at or change the NVMe controller.
pub fn with_nvme<R>(f: impl FnOnce(&mut Nvme) -> R) -> R {
    with_m(|m| f(&mut m.nvme.as_mut().expect("no NVMe controller").1))
}

/// The controller fetches and does every command it holds.
pub fn serve_nvme() {
    with_m(|m| {
        let ids: Vec<u16> = m.nvme.as_ref().map(|(_, n)| n.sqs.keys().copied().collect()).unwrap_or_default();
        for q in ids {
            m.nvme_fetch(q);
        }
    });
}

impl Machine {
    /// Is `a` in the NVMe controller's BAR0? Its offset, if so.
    pub(super) fn nvme_bar(&self, a: u64) -> Option<u64> {
        let (_, n) = self.nvme.as_ref()?;
        let b = n.bar0();
        (b != 0 && (b..b + NVME_BAR0).contains(&a)).then(|| a - b)
    }

    pub(super) fn nvme_cfg(&mut self, off: u64, w: u32, v: Option<u64>) -> u64 {
        let (d, n) = self.nvme.as_mut().unwrap();
        let d = *d;
        let Some(v) = v else {
            let mut c = [0u8; 256];
            c[0..2].copy_from_slice(&0x1b36u16.to_le_bytes()); // QEMU's vendor id
            c[2..4].copy_from_slice(&0x0010u16.to_le_bytes());
            c[4..6].copy_from_slice(&n.command.to_le_bytes());
            c[8] = 2; // revision
            c[9..12].copy_from_slice(&[0x02, 0x08, 0x01]); // NVM Express, NVM, mass storage
            c[0x10..0x14].copy_from_slice(&(n.bars[0] & !(NVME_BAR0 as u32 - 1) | 0x4).to_le_bytes());
            c[0x14..0x18].copy_from_slice(&n.bars[1].to_le_bytes());
            c[0x3d] = 1;
            return le(&c[off as usize..off as usize + w as usize]);
        };
        match (off, w) {
            (0x04, 2) => n.command = v as u16 & 0x0406,
            (0x10 | 0x14, 4) => {
                if n.command & 2 != 0 {
                    self.fault(format!("NVMe (PCI device {d}): moved BAR0 while it decodes memory"));
                    return 0;
                }
                n.bars[(off as usize - 0x10) / 4] = v as u32;
                let b = n.bar0();
                if off == 0x14 && n.bars[0] != 0xffff_ffff && n.bars[1] != 0xffff_ffff && b != 0 && (b < PCI_MEM.start || b + NVME_BAR0 > PCI_MEM.end) {
                    self.fault(format!("NVMe: put BAR0 at {b:#x}, outside the memory window"));
                }
            }
            (0x18..=0x24, 4) => {} // BARs 2..5: none, read as 0 when sized
            _ => self.fault(format!("NVMe: a {w}-byte write of configuration register {off:#x}, which no driver here writes")),
        }
        0
    }

    /// A read (`v` None) or write of BAR0 offset `off`.
    pub(super) fn nvme_reg(&mut self, off: u64, w: u32, v: Option<u64>) -> u64 {
        let on = self.nvme.as_ref().unwrap().1.command & 2 != 0;
        if !on {
            self.fault(format!("NVMe: touched BAR0 offset {off:#x} while it decodes no memory"));
            return 0;
        }
        if w != 4 || off % 4 != 0 {
            self.fault(format!("NVMe: a {w}-byte access to register {off:#x}; registers are read and written 32 bits at a time"));
            return 0;
        }
        if off >= 0x1000 {
            let (q, cq) = (((off - 0x1000) / 8) as u16, (off - 0x1000) % 8 == 4);
            match v {
                None => {
                    self.fault(format!("NVMe: read doorbell {off:#x}; doorbells are written only"));
                    0
                }
                Some(v) if cq => {
                    self.nvme_cq_head(q, v as u16);
                    0
                }
                Some(v) => {
                    self.nvme_sq_tail(q, v as u16);
                    0
                }
            }
        } else {
            self.nvme_ctl(off, v)
        }
    }

    fn nvme_ctl(&mut self, off: u64, v: Option<u64>) -> u64 {
        let n = &mut self.nvme.as_mut().unwrap().1;
        let cap: u64 = (n.mqes as u64 | 1 << 16 | 1 << 24 | 1 << 37) ^ n.cap_xor;
        let mut faults = Vec::new();
        let r = match (off, v) {
            (0x00, None) => cap & 0xffff_ffff,
            (0x04, None) => cap >> 32,
            (0x08, None) => 0x0002_0000,
            (0x0c, Some(_)) | (0x10, Some(_)) => 0,
            (0x14, None) => n.cc as u64,
            (0x14, Some(v)) => {
                let v = v as u32;
                let was = n.cc & 1 != 0;
                if v & 1 != 0 && !was {
                    let sizes = n.aqa & 0xfff != 0 && n.aqa >> 16 & 0xfff != 0;
                    let good = |a: u64| a != 0 && a % PAGE == 0 && in_dma(a, PAGE);
                    if !sizes || !good(n.asq) || !good(n.acq) {
                        faults.push("enabled the controller without both admin queues set, page-aligned, in the DMA window (NVMe §3.5.1)".to_string());
                    }
                    if v >> 4 & 7 != 0 || v >> 7 & 0xf != 0 {
                        faults.push(format!("enabled the controller with CC {v:#x}: not the NVM command set with 4 KiB pages"));
                    }
                    let a = n.aqa;
                    n.sqs.insert(0, Sq { base: n.asq, size: (a & 0xfff) as u16 + 1, head: 0, tail: 0, cq: 0 });
                    n.cqs.insert(0, Cq { base: n.acq, size: (a >> 16 & 0xfff) as u16 + 1, tail: 0, head: 0, phase: true, tag_read_at: [0; 64] });
                    n.next_csts = if n.fatal { 2 } else if n.never_ready { 0 } else { 1 };
                } else if v & 1 == 0 && was {
                    n.sqs.clear();
                    n.cqs.clear();
                    // A controller that failed stays failed (CSTS.CFS).
                    n.next_csts = if n.fatal { 2 } else { 0 };
                }
                if v & 1 != 0 && !was || v & 1 == 0 && was {
                    n.ready_wait = n.slow_ready;
                    if n.ready_wait == 0 {
                        n.csts = n.next_csts;
                    }
                }
                n.cc = v;
                0
            }
            (0x1c, None) => {
                let now = n.csts as u64;
                if n.ready_wait > 0 {
                    n.ready_wait -= 1;
                    if n.ready_wait == 0 {
                        n.csts = n.next_csts;
                    }
                }
                now
            }
            (0x24 | 0x28 | 0x2c | 0x30 | 0x34, Some(v)) => {
                if n.cc & 1 != 0 || n.csts & 1 != 0 {
                    faults.push(format!("wrote admin queue register {off:#x} while the controller is enabled (NVMe §3.5.1)"));
                }
                let v = v as u64;
                match off {
                    0x24 => n.aqa = v as u32,
                    0x28 => n.asq = n.asq & !0xffff_ffff | v,
                    0x2c => n.asq = n.asq & 0xffff_ffff | v << 32,
                    0x30 => n.acq = n.acq & !0xffff_ffff | v,
                    _ => n.acq = n.acq & 0xffff_ffff | v << 32,
                }
                0
            }
            (_, None) => {
                faults.push(format!("read controller register {off:#x}, which no driver here reads"));
                0
            }
            (_, Some(_)) => {
                faults.push(format!("wrote controller register {off:#x}, which no driver here writes"));
                0
            }
        };
        for f in faults {
            self.fault(format!("NVMe: {f}"));
        }
        r
    }

    fn nvme_sq_tail(&mut self, q: u16, t: u16) {
        if self.wmb_at < self.wrote_at {
            self.fault(format!("NVMe: rang submission queue {q}'s doorbell with no write barrier after writing its entries (NVMe §4.1)"));
        }
        let n = &mut self.nvme.as_mut().unwrap().1;
        let Some(sq) = n.sqs.get_mut(&q) else {
            self.fault(format!("NVMe: rang the doorbell of submission queue {q}, which does not exist"));
            return;
        };
        let (size, head, old) = (sq.size, sq.head, sq.tail);
        if t >= size {
            self.fault(format!("NVMe: submission queue {q}'s tail set to {t}, outside its {size} entries"));
            return;
        }
        let queued = (old + size - head) % size;
        let more = (t + size - old) % size;
        sq.tail = t;
        let hold = n.hold || (q != 0 && n.hold_io);
        let slow = q == 0 && n.slow_admin > 0;
        if slow {
            n.admin_wait = n.slow_admin;
        }
        if queued + more > size - 1 {
            self.fault(format!("NVMe: submission queue {q} given {} entries; it holds at most {} (NVMe §4.1.2)", queued + more, size - 1));
        }
        if !slow && !hold {
            self.nvme_fetch(q);
        }
    }

    fn nvme_cq_head(&mut self, q: u16, h: u16) {
        let n = &mut self.nvme.as_mut().unwrap().1;
        let Some(cq) = n.cqs.get_mut(&q) else {
            self.fault(format!("NVMe: rang the doorbell of completion queue {q}, which does not exist"));
            return;
        };
        let posted = (cq.tail + cq.size - cq.head) % cq.size;
        let moved = (h + cq.size - cq.head) % cq.size;
        if h >= cq.size || moved > posted {
            self.fault(format!("NVMe: completion queue {q}'s head moved to {h}, past the entries posted"));
            return;
        }
        cq.head = h;
    }

    /// Fetch and do every entry of submission queue `q` up to its tail.
    fn nvme_fetch(&mut self, q: u16) {
        let mut posts = Vec::new();
        loop {
            let n = &mut self.nvme.as_mut().unwrap().1;
            let Some(sq) = n.sqs.get_mut(&q) else { break };
            if sq.head == sq.tail {
                break;
            }
            let at = sq.base + 64 * sq.head as u64;
            sq.head = (sq.head + 1) % sq.size;
            let (sqhd, cqid) = (sq.head, sq.cq);
            let e = self.ram.read(at, 64);
            let dw = |i: usize| le(&e[4 * i..4 * i + 4]) as u32;
            let (op, cid) = (dw(0) as u8, (dw(0) >> 16) as u16);
            let status = if q == 0 { self.nvme_admin(&e) } else { self.nvme_io(&e) };
            posts.push((cqid, sqhd, cid, status, op));
        }
        if self.nvme.as_ref().is_some_and(|(_, n)| n.backwards) {
            posts.reverse();
        }
        for (cqid, sqhd, cid, status, op) in posts {
            self.nvme_post(cqid, q, sqhd, cid, status, op);
        }
    }

    fn nvme_post(&mut self, cqid: u16, sqid: u16, sqhd: u16, cid: u16, status: u16, _op: u8) {
        let n = &mut self.nvme.as_mut().unwrap().1;
        let lie = std::mem::replace(&mut n.lie, NvmeLie::None);
        let (cid, times) = match lie {
            NvmeLie::Cid(c) => (c, 1),
            NvmeLie::Twice => (cid, 2),
            other => {
                n.lie = other;
                (cid, 1)
            }
        };
        for _ in 0..times {
            let n = &mut self.nvme.as_mut().unwrap().1;
            let Some(cq) = n.cqs.get_mut(&cqid) else { return };
            if (cq.tail + 1) % cq.size == cq.head {
                self.fault(format!("NVMe: completion queue {cqid} is full: more commands in flight than it has entries"));
                return;
            }
            let at = cq.base + 16 * cq.tail as u64;
            let mut b = [0u8; 16];
            b[8..10].copy_from_slice(&sqhd.to_le_bytes());
            b[10..12].copy_from_slice(&sqid.to_le_bytes());
            b[12..14].copy_from_slice(&cid.to_le_bytes());
            let st = (status << 1) | cq.phase as u16;
            b[14..16].copy_from_slice(&st.to_le_bytes());
            cq.tail = (cq.tail + 1) % cq.size;
            if cq.tail == 0 {
                cq.phase = !cq.phase;
            }
            self.ram.write(at, &b);
        }
    }

    fn nvme_admin(&mut self, e: &[u8]) -> u16 {
        let dw = |i: usize| le(&e[4 * i..4 * i + 4]) as u32;
        let prp1 = le(&e[24..32]);
        let mut faults = Vec::new();
        let n = &mut self.nvme.as_mut().unwrap().1;
        if let Some((op, st)) = n.admin_fail {
            if dw(0) as u8 == op {
                return st;
            }
        }
        let status = match dw(0) as u8 {
            0x06 => {
                if prp1 % PAGE != 0 || !in_dma(prp1, PAGE) {
                    faults.push(format!("Identify into {prp1:#x}: not a page in the DMA window"));
                    0x0002
                } else {
                    let mut b = vec![0u8; PAGE as usize];
                    match (dw(10) & 0xff, dw(1)) {
                        (0, 1) => {
                            b[0..8].copy_from_slice(&n.nsze.to_le_bytes());
                            b[8..16].copy_from_slice(&n.nsze.to_le_bytes());
                            b[25] = 0;
                            b[26] = 0;
                            b[128..130].copy_from_slice(&n.ms.to_le_bytes());
                            b[130] = n.lbads;
                            self.ram.write(prp1, &b);
                            0
                        }
                        (0, _) => 0x000b, // invalid namespace
                        (1, _) => {
                            b[0..2].copy_from_slice(&0x1b36u16.to_le_bytes());
                            b[77] = n.mdts;
                            b[516..520].copy_from_slice(&1u32.to_le_bytes());
                            self.ram.write(prp1, &b);
                            0
                        }
                        _ => 0x0002,
                    }
                }
            }
            op @ (0x05 | 0x01) => {
                let (qid, size) = (dw(10) as u16, (dw(10) >> 16) as u16 + 1);
                let good = qid != 0 && size >= 2 && size <= n.mqes + 1 && prp1 % PAGE == 0 && in_dma(prp1, if op == 0x05 { 16 } else { 64 } * size as u64);
                if dw(11) & 1 == 0 || !good {
                    faults.push(format!("Create I/O queue (opcode {op:#x}) {qid} of {size} entries at {prp1:#x}: not a used-up id, too large, not contiguous, or not page-aligned in the DMA window"));
                }
                if n.cc >> 16 & 0xf != 6 || n.cc >> 20 & 0xf != 4 {
                    faults.push("created an I/O queue with CC.IOSQES/IOCQES not 64/16 bytes".to_string());
                }
                if op == 0x05 {
                    if n.cqs.contains_key(&qid) {
                        faults.push(format!("created completion queue {qid} twice"));
                    }
                    n.cqs.insert(qid, Cq { base: prp1, size, tail: 0, head: 0, phase: true, tag_read_at: [0; 64] });
                    if dw(11) & 2 != 0 {
                        faults.push("asked for an interrupt; this driver polls".to_string());
                    }
                } else {
                    let cq = (dw(11) >> 16) as u16;
                    if !n.cqs.contains_key(&cq) || n.sqs.contains_key(&qid) {
                        faults.push(format!("created submission queue {qid} on completion queue {cq}, which does not exist, or twice"));
                    }
                    n.sqs.insert(qid, Sq { base: prp1, size, head: 0, tail: 0, cq });
                }
                0
            }
            op => {
                faults.push(format!("sent admin command {op:#x}, which no driver here sends"));
                0x0001
            }
        };
        for f in faults {
            self.fault(format!("NVMe: {f}"));
        }
        status
    }

    fn nvme_io(&mut self, e: &[u8]) -> u16 {
        let dw = |i: usize| le(&e[4 * i..4 * i + 4]) as u32;
        let (prp1, prp2) = (le(&e[24..32]), le(&e[32..40]));
        let n = &mut self.nvme.as_mut().unwrap().1;
        let op = dw(0) as u8;
        let slba = dw(10) as u64 | (dw(11) as u64) << 32;
        let nlb = (dw(12) & 0xffff) + 1;
        let fua = dw(12) >> 30 & 1 != 0;
        let mut faults = Vec::new();
        if op != 0x01 && op != 0x02 {
            self.fault(format!("NVMe: sent I/O command {op:#x}, which no driver here sends"));
            return 0x0001;
        }
        if dw(1) != 1 {
            faults.push(format!("a read or write of namespace {}", dw(1)));
        }
        if dw(12) & !(0xffff | 1 << 30) != 0 {
            faults.push(format!("dword 12 {:#x}: only the block count and FUA are set by this driver", dw(12)));
        }
        if slba.checked_add(nlb as u64).is_none_or(|e| e > n.nsze) {
            faults.push(format!("blocks {slba}..+{nlb} outside the namespace's {}", n.nsze));
        }
        let len = nlb as u64 * n.block();
        if let Some(most) = PAGE.checked_shl(n.mdts as u32).filter(|&m| n.mdts != 0 && m >> n.mdts == PAGE) {
            if len > most {
                faults.push(format!("a transfer of {len} bytes, over the {most} bytes MDTS allows"));
            }
        }
        let (pieces, list) = prps(&self.ram, prp1, prp2, len, &mut faults);
        if prp1 % 4 != 0 || pieces.iter().any(|&(a, l)| !in_dma(a, l)) || list.is_some_and(|(a, l)| !in_dma(a, l)) {
            faults.push(format!("a transfer at PRP1 {prp1:#x}, PRP2 {prp2:#x} not all in the DMA window"));
        }
        let lie = match n.lie {
            NvmeLie::Status(s) => {
                n.lie = NvmeLie::None;
                Some(s)
            }
            _ => None,
        };
        if !faults.is_empty() {
            for f in faults {
                self.fault(format!("NVMe: {f}"));
            }
            return 0x0080; // LBA out of range, or a bad field
        }
        if let Some(s) = lie {
            return s;
        }
        n.done.push((op, slba, nlb, fua));
        let bs = n.block() as usize;
        // The transfer's bytes, in order.
        if op == 0x02 {
            let mut data = Vec::new();
            for b in 0..nlb as u64 {
                data.extend(n.block_bytes(slba + b));
            }
            let mut o = 0;
            for (a, l) in pieces {
                self.ram.write(a, &data[o..o + l as usize]);
                o += l as usize;
            }
        } else {
            let mut data = Vec::new();
            for (a, l) in pieces {
                data.extend(self.ram.read(a, l as usize));
            }
            let n = &mut self.nvme.as_mut().unwrap().1;
            for b in 0..nlb as usize {
                n.disk.insert(slba + b as u64, data[b * bs..(b + 1) * bs].to_vec());
            }
        }
        0
    }

    /// The rules of the queues' memory for a RAM access by the driver: the
    /// completion queues are the controller's, an entry not yet fetched and
    /// the buffers of commands not yet done are too (while it holds them),
    /// and a completion's other bytes are read only after its phase tag and
    /// a read barrier.
    pub(super) fn nvme_ram(&mut self, a: u64, len: u64, write: bool, at: u64) -> Vec<String> {
        let mut f = Vec::new();
        let rmb_at = self.rmb_at;
        let mut fetch_admin = false;
        let Some((_, n)) = self.nvme.as_mut() else { return f };
        let bs = n.block();
        for (&q, cq) in n.cqs.iter_mut() {
            if write && overlap(a, len, cq.base, 16 * cq.size as u64) {
                f.push(format!("NVMe: wrote completion queue {q}, which is the controller's"));
            }
            if !write && overlap(a, len, cq.base, 16 * cq.size as u64) {
                let i = ((a.max(cq.base) - cq.base) / 16) as usize;
                if len == 2 && (a - cq.base) % 16 == 14 {
                    if let Some(t) = cq.tag_read_at.get_mut(i) {
                        *t = at;
                    }
                    if q == 0 && n.admin_wait > 0 {
                        n.admin_wait -= 1;
                        fetch_admin = n.admin_wait == 0;
                    }
                } else if cq.tag_read_at.get(i).is_some_and(|&t| rmb_at < t) {
                    f.push(format!("NVMe: read completion {i} of queue {q} with no read barrier after its phase tag"));
                }
            }
        }
        for (&q, sq) in n.sqs.iter() {
            let mut p = sq.head;
            while p != sq.tail {
                let e = sq.base + 64 * p as u64;
                if write && overlap(a, len, e, 64) {
                    f.push(format!("NVMe: wrote submission queue {q} entry {p} before the controller fetched it"));
                }
                if q != 0 {
                    let raw = self.ram.read(e, 64);
                    let dw = |i: usize| le(&raw[4 * i..4 * i + 4]) as u32;
                    let (op, prp1, prp2) = (dw(0) as u8, le(&raw[24..32]), le(&raw[32..40]));
                    let blen = ((dw(12) & 0xffff) as u64 + 1) * bs;
                    let mut ignore = Vec::new();
                    let (pieces, list) = prps(&self.ram, prp1, prp2, blen, &mut ignore);
                    let held = pieces.iter().any(|&(b, l)| overlap(a, len, b, l));
                    if held && (write || op == 0x02) {
                        f.push(format!("NVMe: {} the buffer of a command in submission queue {q} while the controller holds it", if write { "wrote" } else { "read" }));
                    }
                    if write && list.is_some_and(|(b, l)| overlap(a, len, b, l)) {
                        f.push(format!("NVMe: wrote the PRP list of a command in submission queue {q} while the controller holds it"));
                    }
                }
                p = (p + 1) % sq.size;
            }
        }
        if fetch_admin {
            self.nvme_fetch(0);
        }
        f
    }
}

/// NVMe §4.1.1: the pieces of memory a transfer of `len` bytes at PRP1,
/// PRP2 is (PRP1 to the end of its page; then PRP2 the next page if the
/// rest fits in one, else a PRP list of page addresses, at most one page of
/// it as this model takes it), and the list's own bytes. What breaks the
/// rules is added to `faults`.
fn prps(ram: &crate::machine::Bytes, prp1: u64, prp2: u64, len: u64, faults: &mut Vec<String>) -> (Vec<(u64, u64)>, Option<(u64, u64)>) {
    let first = (PAGE - prp1 % PAGE).min(len);
    let mut pieces = vec![(prp1, first)];
    let rest = len - first;
    if rest == 0 {
        if prp2 != 0 {
            faults.push(format!("PRP2 {prp2:#x} set for a transfer of one page"));
        }
        return (pieces, None);
    }
    if rest <= PAGE {
        if prp2 % PAGE != 0 {
            faults.push(format!("a transfer of {len} bytes at PRP1 {prp1:#x}: PRP2 {prp2:#x} is not a page"));
        }
        pieces.push((prp2, rest));
        return (pieces, None);
    }
    let n = rest.div_ceil(PAGE);
    if prp2 % 8 != 0 || prp2 % PAGE + 8 * n > PAGE {
        faults.push(format!("a transfer of {len} bytes: its PRP list at {prp2:#x} of {n} entries is not 8-byte aligned or crosses a page"));
        return (pieces, Some((prp2, 8 * n)));
    }
    let raw = ram.read(prp2, 8 * n as usize);
    let mut left = rest;
    for e in raw.chunks(8) {
        let a = le(e);
        if a % PAGE != 0 {
            faults.push(format!("PRP list entry {a:#x} is not a page"));
        }
        let l = left.min(PAGE);
        pieces.push((a, l));
        left -= l;
    }
    (pieces, Some((prp2, 8 * n)))
}
