//! The machine under the drivers (`hw.rs`, `virtq.rs`, `blk.rs`, `net.rs`,
//! `rng.rs`): guest RAM, the PCI host of QEMU's `-M virt` (bus 0's
//! configuration space, the memory window, the GICv2m frame; below) and
//! its 32 virtio-mmio slots, with
//! a block device, a network device and an entropy device written from
//! the virtio 1.2 specification (the section numbers below are its), not
//! from the drivers, and for the queue's own tests a device of no defined
//! type that takes any chain. `hw.rs`'s `Bus` comes here when it is
//! compiled for these tests. Each test thread has its own machine (`fresh`).
//!
//! The devices do what the specification says a device does, and they
//! check the driver against what it says a driver must do. A breach is a
//! fault; `clean` fails a test that caused one. The driver
//!
//! * touches nothing but its DMA window, the PCI host (the rules of the PCI
//!   bus section below) and the registers of the virtio-mmio slots, 32 bits
//!   at a time for the control registers (§4.2.2.2);
//! * looks at a virtio-mmio slot's MagicValue and Version before anything
//!   else, and at nothing else of a slot whose device id is 0 (§4.2.3.1.1);
//! * initialises step by step (§3.1.1): reset, ACKNOWLEDGE, DRIVER, its
//!   features (only offered ones, §2.2.1), FEATURES_OK, then its queues,
//!   then DRIVER_OK; it never clears a status bit (§2.1.1) and notifies no
//!   queue before DRIVER_OK;
//! * sets a queue up while it is not live, with a power-of-two size no
//!   larger than the device's largest, its three areas aligned as §2.7 says,
//!   zeroed and in its DMA window;
//! * hands the device only well-formed chains (§2.7.4.2, §2.7.5): inside
//!   the table, no loop, no longer than the queue, device-readable parts
//!   first, every buffer in the DMA window, and no buffer the device may
//!   write overlapping another buffer or a queue's own rings;
//! * leaves alone what the device holds: no write to a descriptor, an
//!   unread available-ring entry or a buffer of a chain the device holds, and
//!   none to the used ring of a live queue, which is the device's (§2.7);
//! * puts a write barrier between the last write of a chain and the store of
//!   `avail.idx` (§2.7.13.3.1), and a read barrier between reading
//!   `used.idx` and reading an element it covers (`hw.rs`, `used_elem`);
//! * and sends each device the requests its section allows (§5.2.6,
//!   §5.1.6.2, §5.1.6.3, §5.4.6.1).
//!
//! It is also the machine under the guest's glue that builds here
//! (`guest/vol.rs`, `entropy.rs`, `phy.rs`, `vfs.rs`): the same devices, and
//! the window where QEMU's loader puts the base archive (`load_base`).
//!
//! A test can also make a device misbehave: offer other features or refuse
//! them, offer small queues, take its time to reset, answer with any status
//! or any length, hold requests and finish them in any order, or write the
//! used ring itself (`poke`).

use crate::machine::Bytes;
use crate::support::Rng;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::ops::Range;

mod ena;
mod nvme;
pub use ena::*;
pub use nvme::*;

// ------------------------------------------------------------ the machine --

/// Devices on bus 0 of QEMU's `-M virt` PCI host: device numbers 0 to 31.
/// Device `d`'s virtio side is `slots[d]`.
pub const SLOTS: usize = 32;
/// QEMU's `-M virt` (hw/arm/virt.c): 32 virtio-mmio transports of 0x200
/// bytes from 0x0a00_0000. The device in virtio-mmio slot `i` is
/// `slots[MMIO + i]`.
pub const MMIO_BASE: u64 = 0x0a00_0000;
pub const MMIO_SLOTS: usize = 32;
pub const SLOT_SIZE: u64 = 0x200;
pub const MMIO: usize = SLOTS;
/// The RAM the drivers may hand to devices (`DmaAlloc::guest_ram`).
pub const DMA: Range<u64> = 0x4100_0000..0x4200_0000;

/// Device types (§5), and one no specification defines, for the tests of
/// the queue alone.
pub const NET: u32 = 1;
pub const BLK: u32 = 2;
pub const RNG: u32 = 4;
pub const ECHO: u32 = 63;

/// Device status bits (§2.1).
pub const ACKNOWLEDGE: u32 = 1;
pub const DRIVER: u32 = 2;
pub const DRIVER_OK: u32 = 4;
pub const FEATURES_OK: u32 = 8;
pub const DEVICE_NEEDS_RESET: u32 = 64;
pub const FAILED: u32 = 128;

/// Feature bits (§6, and each device's "Feature bits" section).
pub const INDIRECT_DESC: u64 = 1 << 28;
pub const EVENT_IDX: u64 = 1 << 29;
pub const VERSION_1: u64 = 1 << 32;
pub const RING_PACKED: u64 = 1 << 34;
pub const RING_RESET: u64 = 1 << 40;
pub const NET_CSUM: u64 = 1 << 0;
pub const NET_GUEST_CSUM: u64 = 1 << 1;
pub const NET_MAC: u64 = 1 << 5;
pub const NET_GUEST_TSO4: u64 = 1 << 7;
pub const NET_HOST_TSO4: u64 = 1 << 11;
pub const NET_MRG_RXBUF: u64 = 1 << 15;
pub const NET_STATUS: u64 = 1 << 16;
pub const NET_CTRL_VQ: u64 = 1 << 17;
pub const BLK_SEG_MAX: u64 = 1 << 2;
pub const BLK_RO: u64 = 1 << 5;
pub const BLK_BLK_SIZE: u64 = 1 << 6;
pub const BLK_FLUSH: u64 = 1 << 9;
pub const BLK_TOPOLOGY: u64 = 1 << 10;
pub const BLK_CONFIG_WCE: u64 = 1 << 11;
pub const BLK_DISCARD: u64 = 1 << 13;
pub const BLK_WRITE_ZEROES: u64 = 1 << 14;

/// Descriptor flags (§2.7.5).
pub const F_NEXT: u16 = 1;
pub const F_WRITE: u16 = 2;
pub const F_INDIRECT: u16 = 4;

/// Block request types and statuses (§5.2.6).
pub const T_IN: u32 = 0;
pub const T_OUT: u32 = 1;
pub const T_FLUSH: u32 = 4;
pub const S_OK: u8 = 0;
pub const S_IOERR: u8 = 1;
pub const S_UNSUPP: u8 = 2;

/// The longest Ethernet frame without segmentation offload, and the
/// virtio-net header before it (§5.1.6, §5.1.6.3).
pub const FRAME: usize = 1514;
pub const NET_HEADER: usize = 12;

/// One access the driver made, for tests that look at what a call touched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read { addr: u64, len: usize },
    Write { addr: u64, len: usize },
    Wmb,
    Rmb,
    /// A full barrier: orders loads and stores, including a store before a
    /// load (which neither `Wmb` nor `Rmb` does).
    Mb,
    Step,
}

/// When a device looks at its available ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum When {
    /// At the first `step` after the driver notified the queue (QEMU's
    /// devices, under its qtest clock).
    Notified,
    /// The moment `avail.idx` moves, and at every `step`: a device polling
    /// its ring, the harshest timing for a driver.
    Published,
    /// Only when the test calls `serve`.
    Asked,
}

/// When and in what order a device finishes what it has taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finish {
    /// At once, in the order taken.
    InOrder,
    /// At once, last taken first.
    Reversed,
    /// Some at once and some at a later `step`, in a shuffled order.
    Mixed(u64),
    /// Not until the test calls `finish`.
    Held,
}

/// A chain as the device read it when it was published.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chain {
    pub head: u16,
    pub descs: Vec<u16>,
    pub readable: Vec<(u64, u32)>,
    pub writable: Vec<(u64, u32)>,
}

impl Chain {
    pub fn room(&self) -> u64 {
        self.writable.iter().map(|w| w.1 as u64).sum()
    }
}

#[derive(Default)]
struct Queue {
    num: u32,
    ready: bool,
    desc: u64,
    avail: u64,
    used: u64,
    /// Which of QueueNum and the six address halves were written.
    set: u8,
    kicked: bool,
    /// The device's next position in the available ring.
    next_avail: u16,
    /// `avail.idx` as the driver last stored it.
    published: u16,
    /// Chains published and not yet given back in the used ring, by head.
    held: BTreeMap<u16, Chain>,
    /// Taken by the device and not yet finished: (head, used length).
    taken: Vec<(u16, u32)>,
    /// When the driver last read `used.idx`.
    read_idx_at: u64,
}

impl Queue {
    fn areas(&self) -> [(u64, u64, &'static str); 3] {
        let n = self.num as u64;
        [(self.desc, 16 * n, "descriptor table"), (self.avail, 6 + 2 * n, "available ring"), (self.used, 6 + 8 * n, "used ring")]
    }
}

pub struct Blk {
    /// The disk, a byte at every offset.
    pub disk: Bytes,
    /// What the configuration space says the capacity is, in sectors.
    pub capacity: u64,
    /// Do nothing and answer every request with this status byte.
    pub status: Option<u8>,
    /// Every request, in the order the device took them.
    pub requests: Vec<BlkReq>,
    /// Every write the device did to the disk, in order: (sector, bytes).
    pub written: Vec<(u64, Vec<u8>)>,
    /// Cache flushes done (§5.2.6, VIRTIO_BLK_T_FLUSH).
    pub flushes: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlkReq {
    pub head: u16,
    pub ty: u32,
    pub sector: u64,
    pub len: u64,
}

pub struct Net {
    /// Frames waiting for a receive buffer.
    pub inbox: VecDeque<Vec<u8>>,
    /// Frames sent, in order.
    pub sent: Vec<Vec<u8>>,
}

pub struct Entropy {
    /// Give at most this many bytes a request (the whole buffer if `None`).
    pub most: Option<u32>,
    /// Every byte given, in order.
    pub given: Vec<u8>,
    state: u64,
}

pub struct Echo {
    /// What each chain gave the device to read: (head, bytes), in the order
    /// the device took them.
    pub read: Vec<(u16, Vec<u8>)>,
    /// The device writes this byte over the whole device-writable part.
    pub fill: u8,
}

pub enum Kind {
    Blk(Blk),
    Net(Net),
    Rng(Entropy),
    Echo(Echo),
}

pub struct Dev {
    pub id: u32,
    pub magic: u32,
    pub version: u32,
    pub offered: u64,
    /// Clear FEATURES_OK whatever the driver accepts (§2.2.2).
    pub refuse_features: bool,
    /// QueueNumMax of each queue; 0 means the queue is not available.
    pub queue_max: Vec<u32>,
    /// After a reset, Status reads as before this many more times.
    pub reset_takes: u32,
    pub when: When,
    pub finish: Finish,
    /// Report this used length for every request instead of the true one.
    pub used_len: Option<u32>,
    pub config: Vec<u8>,
    pub kind: Kind,
    /// Every queue number the driver wrote to QueueNotify, in order.
    pub notified: Vec<u32>,
    status: u32,
    before_reset: u32,
    reset_left: u32,
    reset_seen: bool,
    dev_sel: Option<u32>,
    drv_sel: Option<u32>,
    accepted: u64,
    accepted_written: bool,
    queue_sel: u32,
    queues: Vec<Queue>,
    /// How far the driver got checking MagicValue, Version and DeviceID.
    checked: u8,
    mix: Option<Rng>,
}

/// QEMU offers these, or near enough.
pub const BLK_OFFERS: u64 =
    VERSION_1 | INDIRECT_DESC | EVENT_IDX | BLK_SEG_MAX | BLK_BLK_SIZE | BLK_FLUSH | BLK_TOPOLOGY | BLK_CONFIG_WCE | BLK_DISCARD | BLK_WRITE_ZEROES;
pub const NET_OFFERS: u64 = VERSION_1
    | INDIRECT_DESC
    | EVENT_IDX
    | NET_CSUM
    | NET_GUEST_CSUM
    | NET_MAC
    | NET_GUEST_TSO4
    | NET_HOST_TSO4
    | NET_MRG_RXBUF
    | NET_STATUS
    | NET_CTRL_VQ;
pub const RNG_OFFERS: u64 = VERSION_1 | INDIRECT_DESC | EVENT_IDX;

fn dev(id: u32, offered: u64, queues: usize, config: Vec<u8>, kind: Kind) -> Dev {
    Dev {
        id,
        magic: 0x7472_6976,
        version: 2,
        offered,
        refuse_features: false,
        queue_max: vec![256; queues],
        reset_takes: 0,
        when: When::Notified,
        finish: Finish::InOrder,
        used_len: None,
        config,
        kind,
        notified: Vec::new(),
        status: 0,
        before_reset: 0,
        reset_left: 0,
        reset_seen: false,
        dev_sel: None,
        drv_sel: None,
        accepted: 0,
        accepted_written: false,
        queue_sel: 0,
        queues: (0..queues).map(|_| Queue::default()).collect(),
        checked: 0,
        mix: None,
    }
}

/// A virtio-blk device of `capacity` sectors (§5.2): its disk reads as
/// zeros until written.
pub fn blk(capacity: u64) -> Dev {
    let mut config = capacity.to_le_bytes().to_vec();
    config.extend([0; 4]); // size_max
    config.extend(254u32.to_le_bytes()); // seg_max
    config.extend([0; 4]); // geometry
    config.extend(512u32.to_le_bytes()); // blk_size
    dev(BLK, BLK_OFFERS, 1, config, Kind::Blk(Blk { disk: Bytes::default(), capacity, status: None, requests: Vec::new(), written: Vec::new(), flushes: 0 }))
}

/// A virtio-net device with address `mac` and its link up (§5.1).
pub fn net(mac: [u8; 6]) -> Dev {
    let mut config = mac.to_vec();
    config.extend(1u16.to_le_bytes()); // status: VIRTIO_NET_S_LINK_UP
    config.extend(1u16.to_le_bytes()); // max_virtqueue_pairs
    config.extend(1500u16.to_le_bytes()); // mtu
    dev(NET, NET_OFFERS, 3, config, Kind::Net(Net { inbox: VecDeque::new(), sent: Vec::new() }))
}

/// A virtio-rng device (§5.4): it fills each buffer whole.
pub fn rng() -> Dev {
    dev(RNG, RNG_OFFERS, 1, Vec::new(), Kind::Rng(Entropy { most: None, given: Vec::new(), state: 0x9e37_79b9_7f4a_7c15 }))
}

/// A device of a type nobody defines, with one queue: it takes any chain,
/// reads what it may read, and fills what it may write.
pub fn echo() -> Dev {
    dev(ECHO, VERSION_1 | INDIRECT_DESC | EVENT_IDX, 1, Vec::new(), Kind::Echo(Echo { read: Vec::new(), fill: 0xe5 }))
}

impl Dev {
    pub fn echo(&mut self) -> &mut Echo {
        match &mut self.kind {
            Kind::Echo(e) => e,
            _ => panic!("not the echo device"),
        }
    }

    pub fn blk(&mut self) -> &mut Blk {
        match &mut self.kind {
            Kind::Blk(b) => b,
            _ => panic!("not a block device"),
        }
    }

    pub fn net(&mut self) -> &mut Net {
        match &mut self.kind {
            Kind::Net(n) => n,
            _ => panic!("not a network device"),
        }
    }

    pub fn rng(&mut self) -> &mut Entropy {
        match &mut self.kind {
            Kind::Rng(r) => r,
            _ => panic!("not an entropy device"),
        }
    }

    /// The device status as the device holds it.
    pub fn status(&self) -> u32 {
        self.status
    }

    /// The features the driver accepted, as last written.
    pub fn accepted(&self) -> u64 {
        self.accepted
    }

    /// Is queue `q` live?
    pub fn live(&self, q: usize) -> bool {
        self.queues.get(q).is_some_and(|q| q.ready)
    }

    /// Queue `q`'s size and its descriptor table, available ring and used
    /// ring, as the driver set them.
    pub fn queue(&self, q: usize) -> (u32, u64, u64, u64) {
        let q = &self.queues[q];
        (q.num, q.desc, q.avail, q.used)
    }

    /// The chains of queue `q` the device holds now, by head.
    pub fn holds(&self, q: usize) -> Vec<Chain> {
        self.queues[q].held.values().cloned().collect()
    }

    /// Requests of queue `q` taken and not yet finished: (head, length).
    pub fn taken(&self, q: usize) -> Vec<(u16, u32)> {
        self.queues[q].taken.clone()
    }

    /// Was queue `q` notified since the device last looked at it?
    pub fn kicked(&self, q: usize) -> bool {
        self.queues[q].kicked
    }

    fn needed(&self) -> usize {
        if self.id == NET {
            2
        } else {
            1
        }
    }

    /// Features this model plays; accepting another is a fault until it is
    /// taught them.
    fn played(&self) -> u64 {
        if self.id == NET {
            VERSION_1 | NET_MAC
        } else if self.id == BLK {
            VERSION_1 | BLK_FLUSH
        } else {
            VERSION_1
        }
    }

    /// (offset, length, width of each access) of each configuration field
    /// the drivers may read (§5.1.4, §5.2.4; 64-bit fields are read 32 bits
    /// at a time, §4.2.2.2).
    fn fields(&self) -> &'static [(u64, u64, u32)] {
        match self.id {
            BLK => &[(0, 8, 4), (8, 4, 4), (12, 4, 4), (16, 2, 2), (18, 1, 1), (19, 1, 1), (20, 4, 4)],
            NET => &[(0, 6, 1), (6, 2, 2), (8, 2, 2), (10, 2, 2)],
            _ => &[],
        }
    }

    fn reset(&mut self) {
        self.before_reset = self.status;
        self.reset_left = if self.status == 0 { 0 } else { self.reset_takes };
        self.status = 0;
        self.reset_seen = true;
        self.dev_sel = None;
        self.drv_sel = None;
        self.accepted = 0;
        self.accepted_written = false;
        self.queue_sel = 0;
        for q in &mut self.queues {
            *q = Queue::default();
        }
    }
}

struct Machine {
    ram: Bytes,
    slots: Vec<Option<Dev>>,
    faults: Vec<String>,
    watching: bool,
    log: Vec<Access>,
    seq: u64,
    /// When the driver last wrote RAM (other than an `avail.idx` store),
    /// and last ordered its stores and its loads.
    wrote_at: u64,
    wmb_at: u64,
    rmb_at: u64,
    /// The window where QEMU's loader puts the base archive (`load_base`).
    base: &'static [u8],
    /// The PCI side of each device on bus 0 (its `Dev` is `slots[d]`),
    /// and whether the machine has a PCI host at all (`fdt`).
    pci: Vec<Option<PciFn>>,
    pci_on: bool,
    /// The GICv3 machine (`gic-version=3`): an ITS where the GICv2m frame was.
    its: bool,
    /// Booted through UEFI: firmware left ACPI tables (`acpi_blob`), not a
    /// device tree, at the start of RAM.
    acpi: bool,
    /// ACPI tables in place of QEMU's own (`acpi_tables`).
    tables: Option<Vec<u8>>,
    /// An NVMe controller on bus 0, and its device number.
    nvme: Option<(usize, Nvme)>,
    /// An ENA on bus 0, and its device number.
    ena: Option<(usize, Ena)>,
}

impl Machine {
    fn new() -> Machine {
        Machine {
            ram: Bytes::default(),
            slots: (0..SLOTS + MMIO_SLOTS).map(|_| None).collect(),
            pci: (0..SLOTS).map(|_| None).collect(),
            pci_on: false,
            its: false,
            acpi: false,
            tables: None,
            nvme: None,
            ena: None,
            faults: Vec::new(),
            watching: false,
            log: Vec::new(),
            seq: 0,
            wrote_at: 0,
            wmb_at: 0,
            rmb_at: 0,
            base: &[],
        }
    }
}

thread_local! {
    static M: RefCell<Machine> = RefCell::new(Machine::new());
}

fn with_m<R>(f: impl FnOnce(&mut Machine) -> R) -> R {
    M.with(|m| f(&mut m.borrow_mut()))
}

fn le(b: &[u8]) -> u64 {
    b.iter().rev().fold(0, |v, &x| v << 8 | x as u64)
}

fn in_dma(a: u64, n: u64) -> bool {
    a >= DMA.start && a as u128 + n as u128 <= DMA.end as u128
}

fn overlap(a: u64, n: u64, b: u64, m: u64) -> bool {
    n > 0 && m > 0 && (a as u128) < b as u128 + m as u128 && (b as u128) < a as u128 + n as u128
}

/// The device and register a virtio-mmio address is in: (`MMIO + slot`,
/// offset).
fn slot_of(a: u64) -> Option<(usize, u64)> {
    let end = MMIO_BASE + MMIO_SLOTS as u64 * SLOT_SIZE;
    (MMIO_BASE..end).contains(&a).then(|| (MMIO + ((a - MMIO_BASE) / SLOT_SIZE) as usize, (a - MMIO_BASE) % SLOT_SIZE))
}

// ------------------------------------------------- what the tests call --

/// A machine of its own for this thread: no devices, RAM all zeros, no
/// faults, nothing remembered.
pub fn fresh() {
    with_m(|m| *m = Machine::new());
}

/// Put `dev` on the PCI bus as device number `slot` (00:slot.0).
pub fn plug(slot: usize, mut dev: Dev) {
    dev.checked = 3; // virtio-pci has no MagicValue: nothing to check first
    let queues = dev.queues.len();
    with_m(|m| {
        m.pci_on = true;
        m.slots[slot] = Some(dev);
        m.pci[slot] = Some(PciFn::new(queues));
    });
}

/// Put `dev` in virtio-mmio slot `slot` (0 to 31); it is `MMIO + slot`
/// from then on, for `with`, `deliver` and the rest.
pub fn plug_mmio(slot: usize, dev: Dev) {
    with_m(|m| m.slots[MMIO + slot] = Some(dev));
}

/// Look at or change the device in `slot`.
pub fn with<R>(slot: usize, f: impl FnOnce(&mut Dev) -> R) -> R {
    with_m(|m| f(m.slots[slot].as_mut().expect("no device in that slot")))
}

/// The faults so far, and forget them.
pub fn faults() -> Vec<String> {
    with_m(|m| std::mem::take(&mut m.faults))
}

/// Fail unless the driver has done nothing the specification forbids.
#[track_caller]
pub fn clean() {
    let f = faults();
    assert!(f.is_empty(), "the driver broke the virtio specification:\n  {}", f.join("\n  "));
}

/// Remember every access from now on (`log` hands them over).
pub fn watch() {
    with_m(|m| {
        m.watching = true;
        m.log.clear();
    });
}

/// The accesses remembered since `watch` or the last `log`.
pub fn log() -> Vec<Access> {
    with_m(|m| std::mem::take(&mut m.log))
}

/// The device writes RAM (or the test does, playing a device): no driver
/// rule applies. A store to a live queue's `used.idx` gives back each chain
/// the elements it covers name.
pub fn poke(addr: u64, bytes: &[u8]) {
    with_m(|m| m.device_write(addr, bytes));
}

/// RAM as it is, for the test.
pub fn peek(addr: u64, n: usize) -> Vec<u8> {
    with_m(|m| m.ram.read(addr, n))
}

/// All of RAM as it is now.
pub fn ram() -> Bytes {
    with_m(|m| m.ram.clone())
}

/// The device in `slot` looks at queue `q` now.
pub fn serve(slot: usize, q: usize) {
    with_m(|m| m.serve(slot, q));
}

/// The device in `slot` finishes the `i`th request it took on queue `q` and
/// has not finished.
pub fn finish(slot: usize, q: usize, i: usize) {
    with_m(|m| {
        let (head, len) = m.slots[slot].as_mut().unwrap().queues[q].taken.remove(i);
        m.complete(slot, q, head, len);
    });
}

thread_local! {
    /// This test thread's loader window and how much of it the last image
    /// filled: `BASE_MAX` bytes, made zeroed the first time an image is
    /// loaded and kept for the thread's later machines, which a random test
    /// makes by the hundred (a new window for each took 1.3 GB a run).
    static WINDOW: Cell<Option<(*mut u8, usize)>> = const { Cell::new(None) };
}

/// QEMU's loader puts `image` in the window where the core finds its base
/// archive (`guest/vfs.rs`, `BASE_ADDR`), and the rest of the window reads
/// as zeros, as RAM does. The window is the same memory at each load, as
/// on the machine: the core reads it through `base` each time, and holds
/// no slice of it across a load.
pub fn load_base(image: &[u8]) {
    let max = crate::vfs::BASE_MAX;
    assert!(image.len() <= max, "the base window holds {max} bytes");
    let (at, filled) = WINDOW.with(|w| w.get()).unwrap_or_else(|| (Box::leak(vec![0u8; max].into_boxed_slice()).as_mut_ptr(), 0));
    // SAFETY: `at` is `max` bytes this thread leaked for the window, and
    // both lengths are at most `max`.
    let window: &'static [u8] = unsafe {
        core::ptr::write_bytes(at, 0, filled);
        core::ptr::copy_nonoverlapping(image.as_ptr(), at, image.len());
        core::slice::from_raw_parts(at, max)
    };
    WINDOW.with(|w| w.set(Some((at, image.len()))));
    with_m(|m| m.base = window);
}

/// The base archive window, as the core reads it (empty: nothing staged,
/// which the core reads as an empty archive, as it does zeroed RAM).
pub fn base() -> &'static [u8] {
    with_m(|m| m.base)
}

/// A frame arrives for the network device in `slot`; it goes into the next
/// receive buffer the driver has made available, if there is one.
pub fn deliver(slot: usize, frame: &[u8]) {
    with_m(|m| {
        let d = m.slots[slot].as_mut().unwrap();
        d.net().inbox.push_back(frame.to_vec());
        if d.live(0) && d.when != When::Asked {
            m.serve(slot, 0);
        }
    });
}

// ------------------------------------------------- what `hw.rs` calls --

pub fn r32(a: u64) -> u32 {
    with_m(|m| m.load(a, 4) as u32)
}

pub fn r16(a: u64) -> u16 {
    with_m(|m| m.load(a, 2) as u16)
}

pub fn r8(a: u64) -> u8 {
    with_m(|m| m.load(a, 1) as u8)
}

pub fn w32(a: u64, v: u32) {
    with_m(|m| m.store(a, 4, v as u64));
}

pub fn w16(a: u64, v: u16) {
    with_m(|m| m.store(a, 2, v as u64));
}

pub fn w8(a: u64, v: u8) {
    with_m(|m| m.store(a, 1, v as u64));
}

pub fn write(a: u64, data: &[u8]) {
    with_m(|m| {
        if slot_of(a).is_some() || m.pci_on && pci_space(a) {
            m.fault(format!("a bulk write of {} bytes to device registers at {a:#x}", data.len()));
        } else {
            m.ram_write(a, data);
        }
    });
}

pub fn read(a: u64, n: usize) -> Vec<u8> {
    with_m(|m| {
        if slot_of(a).is_some() || m.pci_on && pci_space(a) {
            m.fault(format!("a bulk read of {n} bytes from device registers at {a:#x}"));
            vec![0; n]
        } else {
            m.ram_read(a, n)
        }
    })
}

pub fn step() {
    with_m(|m| m.step());
}

pub fn wmb() {
    with_m(|m| {
        let at = m.tick();
        m.wmb_at = at;
        m.remember(Access::Wmb);
    });
}

pub fn rmb() {
    with_m(|m| {
        let at = m.tick();
        m.rmb_at = at;
        m.remember(Access::Rmb);
    });
}

/// A full barrier is a write barrier and a read barrier at once.
pub fn mb() {
    with_m(|m| {
        let at = m.tick();
        m.wmb_at = at;
        m.rmb_at = at;
        m.remember(Access::Mb);
    });
}

// ------------------------------------------------------------ inside --

impl Machine {
    fn tick(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    fn fault(&mut self, f: String) {
        if self.faults.len() < 50 {
            self.faults.push(f);
        }
    }

    fn remember(&mut self, a: Access) {
        if self.watching {
            self.log.push(a);
        }
    }

    fn load(&mut self, a: u64, w: u32) -> u64 {
        if let Some((s, off)) = slot_of(a) {
            self.reg_read(s, off, w)
        } else if self.pci_on && pci_space(a) {
            self.pci_access(a, w, None)
        } else {
            le(&self.ram_read(a, w as usize))
        }
    }

    fn store(&mut self, a: u64, w: u32, v: u64) {
        if let Some((s, off)) = slot_of(a) {
            self.reg_write(s, off, w, v);
        } else if self.pci_on && pci_space(a) {
            self.pci_access(a, w, Some(v));
        } else {
            self.ram_write(a, &v.to_le_bytes()[..w as usize]);
        }
    }

    // --------------------------------------------------------- registers --
    // Each device's registers are played here as virtio-mmio's (§4.2.2),
    // which name each register of the transport-neutral device once: a
    // virtio-mmio slot's reach these directly, and the PCI bus section below
    // turns each virtio-pci field into the register it stands for.

    fn reg_read(&mut self, s: usize, off: u64, w: u32) -> u64 {
        self.tick();
        self.remember(Access::Read { addr: MMIO_BASE + (s - MMIO) as u64 * SLOT_SIZE + off, len: w as usize });
        self.reg_read_at(s, off, w)
    }

    fn reg_write(&mut self, s: usize, off: u64, w: u32, v: u64) {
        self.tick();
        self.remember(Access::Write { addr: MMIO_BASE + (s - MMIO) as u64 * SLOT_SIZE + off, len: w as usize });
        self.reg_write_at(s, off, w, v)
    }

    /// A read of virtio-mmio register `off` (§4.2.2) of the device in
    /// `slots[s]`, or of the virtio-pci field `virtio_pci` turned into it.
    fn reg_read_at(&mut self, s: usize, off: u64, w: u32) -> u64 {
        let mut faults = Vec::new();
        let v = match self.slots[s].as_mut() {
            // An unpopulated transport: "virt", version 2, device id 0.
            None => match (off, w) {
                (0, 4) => 0x7472_6976,
                (4, 4) => 2,
                (8, 4) => 0,
                _ => {
                    faults.push(format!("read {off:#x} of a transport with device id 0 (§4.2.3.1.1: nothing past DeviceID)"));
                    0
                }
            },
            Some(d) if off >= 0x100 => {
                let at = off - 0x100;
                if !d.fields().iter().any(|&(o, n, fw)| at >= o && at + w as u64 <= o + n && w == fw && at % w as u64 == 0) {
                    faults.push(format!("a {w}-byte read of configuration byte {at}, not a field of that width (§4.2.2.2)"));
                }
                le(&(0..w as u64).map(|i| d.config.get((at + i) as usize).copied().unwrap_or(0)).collect::<Vec<_>>())
            }
            Some(_) if w != 4 || off % 4 != 0 => {
                faults.push(format!("a {w}-byte read of control register {off:#x} (§4.2.2.2: 32 bits, aligned)"));
                0
            }
            Some(d) => {
                faults.extend(order_fault(d, off));
                if d.reset_left > 0 && off != 0x070 {
                    faults.push(format!("read {off:#x} before the reset finished (Status had not yet read 0)"));
                }
                let q = d.queue_sel as usize;
                match off {
                    0x000 => {
                        d.checked = d.checked.max(1);
                        d.magic as u64
                    }
                    0x004 => {
                        d.checked = d.checked.max(2);
                        d.version as u64
                    }
                    0x008 => {
                        d.checked = 3;
                        d.id as u64
                    }
                    0x00c => 0x554d_4551,
                    0x010 => match d.dev_sel {
                        None => {
                            faults.push("read DeviceFeatures before writing DeviceFeaturesSel (§4.2.2.2)".to_string());
                            0
                        }
                        Some(sel) if sel < 2 => (d.offered >> (32 * sel)) & 0xffff_ffff,
                        Some(_) => 0,
                    },
                    0x034 => d.queue_max.get(q).copied().unwrap_or(0) as u64,
                    0x044 => d.queues.get(q).is_some_and(|q| q.ready) as u64,
                    0x060 => 0,
                    0x070 => {
                        if d.reset_left > 0 {
                            d.reset_left -= 1;
                            d.before_reset as u64
                        } else {
                            d.status as u64
                        }
                    }
                    0x0fc => 0,
                    0x014 | 0x020 | 0x024 | 0x030 | 0x038 | 0x050 | 0x064 | 0x080 | 0x084 | 0x090 | 0x094 | 0x0a0 | 0x0a4 | 0x0ac => {
                        faults.push(format!("read write-only register {off:#x} (§4.2.2.2)"));
                        0
                    }
                    _ => {
                        faults.push(format!("read {off:#x}, which is no register these drivers may use (§4.2.2.2, §4.2.3.1.1)"));
                        0
                    }
                }
            }
        };
        for f in faults {
            self.fault(format!("slot {s}: {f}"));
        }
        v
    }

    fn reg_write_at(&mut self, s: usize, off: u64, w: u32, v: u64) {
        let Some(d) = self.slots[s].as_mut() else {
            self.fault(format!("slot {s}: wrote {off:#x} of a transport with device id 0 (§4.2.3.1.1)"));
            return;
        };
        if off >= 0x100 {
            self.fault(format!("slot {s}: wrote configuration byte {}; none of these drivers writes configuration space", off - 0x100));
            return;
        }
        if w != 4 || off % 4 != 0 {
            self.fault(format!("slot {s}: a {w}-byte write of control register {off:#x} (§4.2.2.2: 32 bits, aligned)"));
            return;
        }
        let mut faults: Vec<String> = order_fault(d, off).into_iter().collect();
        if d.reset_left > 0 {
            faults.push(format!("wrote {off:#x} before the reset finished (Status had not yet read 0)"));
        }
        let v32 = v as u32;
        let qi = d.queue_sel as usize;
        match off {
            0x014 => d.dev_sel = Some(v32),
            0x024 => d.drv_sel = Some(v32),
            0x020 => match d.drv_sel {
                None => faults.push("wrote DriverFeatures before DriverFeaturesSel (§4.2.2.2)".to_string()),
                Some(sel) => {
                    if d.status & DRIVER == 0 {
                        faults.push("wrote its features before setting DRIVER (§3.1.1)".to_string());
                    }
                    if d.status & FEATURES_OK != 0 {
                        faults.push("wrote features after FEATURES_OK (§3.1.1)".to_string());
                    }
                    if sel < 2 {
                        let shift = 32 * sel;
                        d.accepted = d.accepted & !(0xffff_ffffu64 << shift) | (v32 as u64) << shift;
                    } else if v32 != 0 {
                        faults.push(format!("accepted features in word {sel}, which no device offers"));
                    }
                    d.accepted_written = true;
                }
            },
            0x030 => d.queue_sel = v32,
            0x038 | 0x080 | 0x084 | 0x090 | 0x094 | 0x0a0 | 0x0a4 => {
                if d.status & FEATURES_OK == 0 || d.status & DRIVER_OK != 0 {
                    faults.push(format!("set queue {qi} up outside the window between FEATURES_OK and DRIVER_OK (§3.1.1)"));
                }
                match d.queues.get_mut(qi) {
                    None => faults.push(format!("set up queue {qi}, which the device does not have")),
                    Some(q) if q.ready => faults.push(format!("changed queue {qi} while it is live (§4.2.2.2)")),
                    Some(q) => {
                        let lo = |a: u64| a & !0xffff_ffff | v32 as u64;
                        let hi = |a: u64| a & 0xffff_ffff | (v32 as u64) << 32;
                        match off {
                            0x038 => {
                                let max = d.queue_max.get(qi).copied().unwrap_or(0);
                                if v32 == 0 || v32 > max || !v32.is_power_of_two() {
                                    faults.push(format!("queue {qi} of size {v32}; QueueNumMax is {max} (§4.2.2.2) and a size is a power of 2 (§2.7)"));
                                }
                                q.num = v32;
                            }
                            0x080 => q.desc = lo(q.desc),
                            0x084 => q.desc = hi(q.desc),
                            0x090 => q.avail = lo(q.avail),
                            0x094 => q.avail = hi(q.avail),
                            0x0a0 => q.used = lo(q.used),
                            _ => q.used = hi(q.used),
                        }
                        q.set |= 1 << [0x038, 0x080, 0x084, 0x090, 0x094, 0x0a0, 0x0a4].iter().position(|&o| o == off).unwrap();
                    }
                }
            }
            0x044 => {
                if v32 == 1 {
                    faults.extend(self.go_live(s, qi));
                } else if let Some(q) = self.slots[s].as_mut().unwrap().queues.get_mut(qi) {
                    q.ready = false;
                }
            }
            0x050 => {
                d.notified.push(v32);
                if d.status & DRIVER_OK == 0 {
                    faults.push(format!("notified queue {v32} before DRIVER_OK (§3.1.1)"));
                }
                match d.queues.get_mut(v32 as usize) {
                    Some(q) if q.ready => q.kicked = true,
                    _ => faults.push(format!("notified queue {v32}, which is not live")),
                }
            }
            0x064 => {}
            0x070 => self.write_status(s, v32),
            0x000 | 0x004 | 0x008 | 0x00c | 0x010 | 0x034 | 0x060 | 0x0fc => faults.push(format!("wrote read-only register {off:#x} (§4.2.2.2)")),
            _ => faults.push(format!("wrote {off:#x}, which is no register these drivers may use (§4.2.2.2)")),
        }
        for f in faults {
            self.fault(format!("slot {s}: {f}"));
        }
    }

    fn write_status(&mut self, s: usize, v: u32) {
        let d = self.slots[s].as_mut().unwrap();
        if v == 0 {
            d.reset();
            return;
        }
        let old = d.status;
        let new = v & !old;
        let mut faults = Vec::new();
        if v & old != old {
            faults.push(format!("cleared status bits {:#x} without a reset (§2.1.1)", old & !v));
        }
        if new & !(ACKNOWLEDGE | DRIVER | DRIVER_OK | FEATURES_OK | FAILED) != 0 {
            faults.push(format!("set status bits {:#x}, which are not the driver's to set (§2.1)", new & !(ACKNOWLEDGE | DRIVER | DRIVER_OK | FEATURES_OK | FAILED)));
        }
        if old & FAILED != 0 && new & !FAILED != 0 {
            faults.push("went on after setting FAILED, without a reset (§2.1.1)".to_string());
        }
        if new & ACKNOWLEDGE != 0 && (!d.reset_seen || old != 0) {
            faults.push("set ACKNOWLEDGE other than first after a reset (§3.1.1)".to_string());
        }
        if new & DRIVER != 0 && v & ACKNOWLEDGE == 0 {
            faults.push("set DRIVER before ACKNOWLEDGE (§3.1.1)".to_string());
        }
        let mut stored = v;
        if new & FEATURES_OK != 0 {
            if v & DRIVER == 0 {
                faults.push("set FEATURES_OK before DRIVER (§3.1.1)".to_string());
            }
            if !d.accepted_written {
                faults.push("set FEATURES_OK before writing the features it accepts (§3.1.1)".to_string());
            }
            if d.accepted & !d.offered != 0 {
                faults.push(format!("accepted features {:#x} the device did not offer (§2.2.1)", d.accepted & !d.offered));
            }
            if d.accepted & !d.played() != 0 {
                faults.push(format!("accepted features {:#x} this model does not play: teach device.rs", d.accepted & !d.played()));
            }
            if d.refuse_features || d.accepted & VERSION_1 == 0 || d.accepted & !d.offered != 0 {
                stored &= !FEATURES_OK;
            }
        }
        if new & DRIVER_OK != 0 {
            if old & FEATURES_OK == 0 {
                faults.push("set DRIVER_OK without FEATURES_OK accepted (§3.1.1)".to_string());
            }
            for q in 0..d.needed() {
                if !d.live(q) {
                    faults.push(format!("set DRIVER_OK before queue {q} was set up (§3.1.1)"));
                }
            }
        }
        d.status = stored;
        for f in faults {
            self.fault(format!("slot {s}: {f}"));
        }
    }

    fn go_live(&mut self, s: usize, qi: usize) -> Vec<String> {
        let mut f = Vec::new();
        let others: Vec<(u64, u64)> = self.live_areas().into_iter().map(|(a, n, ..)| (a, n)).collect();
        let d = self.slots[s].as_mut().unwrap();
        let Some(q) = d.queues.get(qi) else {
            return vec![format!("made queue {qi} live, which the device does not have")];
        };
        if q.set != 0x7f {
            f.push(format!("made queue {qi} live before setting its size and all three areas (§4.2.3.2)"));
        }
        let areas = q.areas();
        for (i, &(a, n, what)) in areas.iter().enumerate() {
            let align = [16, 2, 4][i];
            if a % align != 0 {
                f.push(format!("queue {qi}: {what} at {a:#x}, not aligned to {align} (§2.7)"));
            }
            if !in_dma(a, n) {
                f.push(format!("queue {qi}: {what} at {a:#x} outside the DMA window"));
            }
            for &(b, m, other) in &areas[i + 1..] {
                if overlap(a, n, b, m) {
                    f.push(format!("queue {qi}: {what} overlaps its {other}"));
                }
            }
            if others.iter().any(|&(b, m)| overlap(a, n, b, m)) {
                f.push(format!("queue {qi}: {what} overlaps another live queue"));
            }
        }
        let (avail, used) = (q.avail, q.used);
        let idx = [le(&self.ram.read(avail + 2, 2)), le(&self.ram.read(used + 2, 2))];
        if idx != [0, 0] {
            f.push(format!("queue {qi} went live with avail.idx {} and used.idx {}: its memory was not zeroed (§4.2.3.2)", idx[0], idx[1]));
        }
        let q = &mut self.slots[s].as_mut().unwrap().queues[qi];
        q.ready = true;
        q.published = 0;
        q.next_avail = 0;
        q.held.clear();
        q.taken.clear();
        f
    }

    fn live_areas(&self) -> Vec<(u64, u64, &'static str)> {
        let mut v = Vec::new();
        for d in self.slots.iter().flatten() {
            for q in d.queues.iter().filter(|q| q.ready) {
                v.extend(q.areas());
            }
        }
        v
    }

    // --------------------------------------------------------------- RAM --

    fn ram_read(&mut self, a: u64, n: usize) -> Vec<u8> {
        if n == 0 {
            return Vec::new();
        }
        let at = self.tick();
        self.remember(Access::Read { addr: a, len: n });
        if !in_dma(a, n as u64) {
            self.fault(format!("read {n} bytes at {a:#x}, outside the DMA window"));
            return vec![0; n];
        }
        let mut faults = Vec::new();
        let rmb_at = self.rmb_at;
        for d in self.slots.iter_mut().flatten() {
            for (qi, q) in d.queues.iter_mut().enumerate().filter(|(_, q)| q.ready) {
                if a == q.used + 2 && n == 2 {
                    q.read_idx_at = at;
                } else if overlap(a, n as u64, q.used + 4, 8 * q.num as u64) && rmb_at < q.read_idx_at {
                    faults.push(format!("queue {qi}: read a used element with no read barrier since reading used.idx"));
                }
                for c in q.held.values() {
                    if c.writable.iter().any(|&(b, m)| overlap(a, n as u64, b, m as u64)) {
                        faults.push(format!("queue {qi}: read a buffer of chain {} while the device holds it", c.head));
                    }
                }
            }
        }
        faults.extend(self.nvme_ram(a, n as u64, false, at));
        faults.extend(self.ena_ram(a, n as u64, false, at));
        for f in faults {
            self.fault(f);
        }
        self.ram.read(a, n)
    }

    fn ram_write(&mut self, a: u64, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let at = self.tick();
        self.remember(Access::Write { addr: a, len: data.len() });
        let n = data.len() as u64;
        if !in_dma(a, n) {
            self.fault(format!("wrote {n} bytes at {a:#x}, outside the DMA window"));
            return;
        }
        let mut faults = Vec::new();
        let mut idx_store = None;
        for (s, d) in self.slots.iter().enumerate() {
            let Some(d) = d else { continue };
            for (qi, q) in d.queues.iter().enumerate().filter(|(_, q)| q.ready) {
                let num = q.num as u64;
                if overlap(a, n, q.used, 6 + 8 * num) {
                    faults.push(format!("slot {s} queue {qi}: wrote the used ring, which is the device's (§2.7)"));
                }
                if a == q.avail + 2 && n == 2 {
                    idx_store = Some((s, qi));
                } else if overlap(a, n, q.avail + 2, 2) {
                    faults.push(format!("slot {s} queue {qi}: wrote avail.idx other than as one 16-bit store"));
                }
                let mut p = q.next_avail;
                while p != q.published {
                    if overlap(a, n, q.avail + 4 + 2 * (p as u64 % num), 2) {
                        faults.push(format!("slot {s} queue {qi}: overwrote available ring entry {p} before the device read it"));
                    }
                    p = p.wrapping_add(1);
                }
                for c in q.held.values() {
                    if c.descs.iter().any(|&i| overlap(a, n, q.desc + 16 * i as u64, 16)) {
                        faults.push(format!("slot {s} queue {qi}: wrote a descriptor of chain {} while the device holds it", c.head));
                    }
                    if c.readable.iter().chain(&c.writable).any(|&(b, m)| overlap(a, n, b, m as u64)) {
                        faults.push(format!("slot {s} queue {qi}: wrote a buffer of chain {} while the device holds it", c.head));
                    }
                }
            }
        }
        faults.extend(self.nvme_ram(a, n, true, at));
        faults.extend(self.ena_ram(a, n, true, at));
        for f in faults {
            self.fault(f);
        }
        match idx_store {
            Some((s, qi)) => self.publish(s, qi, le(data) as u16),
            None => {
                self.ram.write(a, data);
                self.wrote_at = at;
            }
        }
    }

    /// The driver stores `avail.idx`: the chains it covers are the device's
    /// from now on (§2.7.13.3).
    fn publish(&mut self, s: usize, qi: usize, new: u16) {
        if self.wmb_at < self.wrote_at {
            self.fault(format!("slot {s} queue {qi}: stored avail.idx with no write barrier after writing the chain (§2.7.13.3.1)"));
        }
        let q = &self.slots[s].as_ref().unwrap().queues[qi];
        let (avail, num, old) = (q.avail, q.num, q.published);
        self.ram.write(avail + 2, &new.to_le_bytes());
        let count = new.wrapping_sub(old);
        if count as u32 > num {
            self.fault(format!("slot {s} queue {qi}: avail.idx moved by {count}, more than the {num} entries of the ring"));
        } else {
            for k in 0..count {
                let p = old.wrapping_add(k);
                let head = le(&self.ram.read(avail + 4 + 2 * (p as u64 % num as u64), 2)) as u16;
                match self.walk(s, qi, head) {
                    Err(f) => self.fault(format!("slot {s} queue {qi}: {f}")),
                    Ok(c) => {
                        for f in self.clash(s, qi, &c) {
                            self.fault(format!("slot {s} queue {qi}: {f}"));
                        }
                        self.slots[s].as_mut().unwrap().queues[qi].held.insert(head, c);
                    }
                }
            }
        }
        let d = self.slots[s].as_mut().unwrap();
        d.queues[qi].published = new;
        if d.when == When::Published {
            self.serve(s, qi);
        }
    }

    /// The chain at `head`, as the device would walk it (§2.7.5).
    fn walk(&self, s: usize, qi: usize, head: u16) -> Result<Chain, String> {
        let q = &self.slots[s].as_ref().unwrap().queues[qi];
        if head as u32 >= q.num {
            return Err(format!("published head {head}, outside a table of {}", q.num));
        }
        let mut c = Chain { head, descs: Vec::new(), readable: Vec::new(), writable: Vec::new() };
        let mut i = head;
        let mut total = 0u64;
        loop {
            if c.descs.contains(&i) {
                return Err(format!("chain {head} loops (§2.7.5.2)"));
            }
            c.descs.push(i);
            let b = self.ram.read(q.desc + 16 * i as u64, 16);
            let (addr, len, flags, next) = (le(&b[0..8]), le(&b[8..12]) as u32, le(&b[12..14]) as u16, le(&b[14..16]) as u16);
            if flags & F_INDIRECT != 0 {
                return Err(format!("chain {head}: an indirect descriptor, a feature not negotiated (§2.7.5.3.1)"));
            }
            if flags & !(F_NEXT | F_WRITE) != 0 {
                return Err(format!("chain {head}: descriptor flags {flags:#x}"));
            }
            if !in_dma(addr, len as u64) {
                return Err(format!("chain {head}: a buffer of {len} bytes at {addr:#x}, outside the DMA window"));
            }
            total += len as u64;
            if flags & F_WRITE != 0 {
                c.writable.push((addr, len));
            } else if !c.writable.is_empty() {
                return Err(format!("chain {head}: a device-readable buffer after a device-writable one (§2.7.4.2)"));
            } else {
                c.readable.push((addr, len));
            }
            if flags & F_NEXT == 0 {
                break;
            }
            if next as u32 >= q.num {
                return Err(format!("chain {head}: next {next}, outside a table of {}", q.num));
            }
            i = next;
        }
        if total > 1 << 32 {
            return Err(format!("chain {head} of {total} bytes, more than 2^32 (§2.7.5.2)"));
        }
        Ok(c)
    }

    /// What a newly published chain must not share with what the device
    /// already holds or with the rings.
    fn clash(&self, s: usize, qi: usize, c: &Chain) -> Vec<String> {
        let mut f = Vec::new();
        let q = &self.slots[s].as_ref().unwrap().queues[qi];
        for other in q.held.values() {
            if let Some(d) = c.descs.iter().find(|d| other.descs.contains(d)) {
                f.push(format!("chain {} reuses descriptor {d} of chain {}, which the device holds", c.head, other.head));
            }
        }
        let bufs = |c: &Chain| -> Vec<(u64, u64, bool)> {
            c.readable.iter().map(|&(a, n)| (a, n as u64, false)).chain(c.writable.iter().map(|&(a, n)| (a, n as u64, true))).collect()
        };
        let mine = bufs(c);
        for (i, &(a, n, w)) in mine.iter().enumerate() {
            for &(b, m, v) in &mine[i + 1..] {
                if (w || v) && overlap(a, n, b, m) {
                    f.push(format!("chain {}: a buffer the device may write overlaps another buffer of the chain", c.head));
                }
            }
            if w {
                for (b, m, what) in self.live_areas() {
                    if overlap(a, n, b, m) {
                        f.push(format!("chain {}: a buffer the device may write overlaps a {what}", c.head));
                    }
                }
            }
        }
        for d in self.slots.iter().flatten() {
            for q in d.queues.iter().filter(|q| q.ready) {
                for other in q.held.values() {
                    for &(b, m, v) in &bufs(other) {
                        if mine.iter().any(|&(a, n, w)| (w || v) && overlap(a, n, b, m)) {
                            f.push(format!("chain {}: a buffer overlaps one of chain {}, which the device holds, and one of them is the device's to write", c.head, other.head));
                        }
                    }
                }
            }
        }
        f
    }

    /// A device-side write: no driver rule applies, and a store over a live
    /// queue's `used.idx` gives back each chain the new elements name.
    fn device_write(&mut self, a: u64, bytes: &[u8]) {
        let mut olds = Vec::new();
        for (s, d) in self.slots.iter().enumerate() {
            let Some(d) = d else { continue };
            for (qi, q) in d.queues.iter().enumerate().filter(|(_, q)| q.ready) {
                if overlap(a, bytes.len() as u64, q.used + 2, 2) {
                    olds.push((s, qi, le(&self.ram.read(q.used + 2, 2)) as u16));
                }
            }
        }
        self.ram.write(a, bytes);
        for (s, qi, old) in olds {
            let q = &self.slots[s].as_ref().unwrap().queues[qi];
            let (used, num) = (q.used, q.num as u64);
            let new = le(&self.ram.read(used + 2, 2)) as u16;
            let count = (new.wrapping_sub(old) as u64).min(num);
            for k in 0..count {
                let p = old.wrapping_add(k as u16) as u64;
                let id = le(&self.ram.read(used + 4 + 8 * (p % num), 4));
                if id < 0x1_0000 {
                    self.slots[s].as_mut().unwrap().queues[qi].held.remove(&(id as u16));
                }
            }
        }
    }

    // ------------------------------------------------------- the device --
    // (Each device's registers are played as virtio-mmio's (§4.2.2), which
    // name each register of the transport-neutral device once; the PCI bus
    // section below turns each virtio-pci field into the register it stands
    // for.)

    fn step(&mut self) {
        self.tick();
        self.remember(Access::Step);
        for s in 0..self.slots.len() {
            let Some(d) = self.slots[s].as_mut() else { continue };
            for qi in 0..d.queues.len() {
                let d = self.slots[s].as_mut().unwrap();
                let q = &mut d.queues[qi];
                if !q.ready {
                    continue;
                }
                let go = match d.when {
                    When::Notified => std::mem::take(&mut q.kicked),
                    When::Published => true,
                    When::Asked => false,
                };
                if go {
                    self.serve(s, qi);
                } else {
                    self.finish_some(s, qi);
                }
            }
        }
    }

    /// Take every chain newly made available on queue `qi` that the device
    /// can use now, do what it asks, then finish what the policy says.
    fn serve(&mut self, s: usize, qi: usize) {
        loop {
            let d = self.slots[s].as_ref().unwrap();
            let q = &d.queues[qi];
            if !q.ready {
                return;
            }
            let idx = le(&self.ram.read(q.avail + 2, 2)) as u16;
            let next = q.next_avail;
            if next == idx {
                break;
            }
            if idx.wrapping_sub(next) as u32 > q.num {
                self.fault(format!("slot {s} queue {qi}: avail.idx {idx} is more than the queue ahead of the device ({next})"));
                return;
            }
            if let Kind::Net(n) = &d.kind {
                if qi == 0 && n.inbox.is_empty() {
                    break;
                }
            }
            let head = le(&self.ram.read(q.avail + 4 + 2 * (next as u64 % q.num as u64), 2)) as u16;
            let chain = match q.held.get(&head) {
                Some(c) => Ok(c.clone()),
                None => self.walk(s, qi, head),
            };
            self.slots[s].as_mut().unwrap().queues[qi].next_avail = next.wrapping_add(1);
            match chain {
                Err(f) => self.fault(format!("slot {s} queue {qi}: {f}")),
                Ok(c) => {
                    let len = self.perform(s, qi, &c);
                    self.slots[s].as_mut().unwrap().queues[qi].taken.push((head, len));
                }
            }
        }
        self.finish_some(s, qi);
    }

    fn finish_some(&mut self, s: usize, qi: usize) {
        let d = self.slots[s].as_mut().unwrap();
        let mut taken = std::mem::take(&mut d.queues[qi].taken);
        let mut later = Vec::new();
        match d.finish {
            Finish::InOrder => {}
            Finish::Reversed => taken.reverse(),
            Finish::Held => {
                d.queues[qi].taken = taken;
                return;
            }
            Finish::Mixed(seed) => {
                let mix = d.mix.get_or_insert_with(|| Rng::new(seed));
                let mut now = Vec::new();
                for t in taken {
                    if mix.chance(1, 2) {
                        now.push(t);
                    } else {
                        later.push(t);
                    }
                }
                for i in (1..now.len()).rev() {
                    let j = mix.below(i as u64 + 1) as usize;
                    now.swap(i, j);
                }
                taken = now;
            }
        }
        d.queues[qi].taken = later;
        for (head, len) in taken {
            self.complete(s, qi, head, len);
        }
    }

    /// Put (head, len) in the used ring and publish it (§2.7.8).
    fn complete(&mut self, s: usize, qi: usize, head: u16, len: u32) {
        let d = self.slots[s].as_ref().unwrap();
        let len = d.used_len.unwrap_or(len);
        let q = &d.queues[qi];
        let (used, num) = (q.used, q.num as u64);
        let idx = le(&self.ram.read(used + 2, 2)) as u16;
        let mut e = (head as u32).to_le_bytes().to_vec();
        e.extend(len.to_le_bytes());
        self.ram.write(used + 4 + 8 * (idx as u64 % num), &e);
        self.ram.write(used + 2, &idx.wrapping_add(1).to_le_bytes());
        self.slots[s].as_mut().unwrap().queues[qi].held.remove(&head);
    }

    /// Do what the chain asks of the device in slot `s`; the length it wrote.
    fn perform(&mut self, s: usize, qi: usize, c: &Chain) -> u32 {
        let mut data = Vec::new();
        for &(a, n) in &c.readable {
            data.extend(self.ram.read(a, n as usize));
        }
        let room = c.room();
        let mut f = Vec::new();
        // §5.2.6.2: a device that offers RO fails every write, and writes nothing.
        let read_only = self.slots[s].as_ref().unwrap().offered & BLK_RO != 0;
        let flush_ok = self.slots[s].as_ref().unwrap().accepted & BLK_FLUSH != 0;
        let out: Vec<u8> = match &mut self.slots[s].as_mut().unwrap().kind {
            Kind::Blk(b) => {
                if data.len() < 16 || room == 0 {
                    f.push(format!("chain {}: a block request needs a 16-byte header and a status byte (§5.2.6)", c.head));
                    Vec::new()
                } else {
                    let (ty, sector) = (le(&data[0..4]) as u32, le(&data[8..16]));
                    let len = if ty == T_IN { room - 1 } else { data.len() as u64 - 16 };
                    b.requests.push(BlkReq { head: c.head, ty, sector, len });
                    let fits = len % 512 == 0 && sector as u128 + (len / 512) as u128 <= b.capacity as u128;
                    let at = sector.wrapping_mul(512);
                    if ty == T_IN && data.len() != 16 || ty == T_OUT && room != 1 {
                        f.push(format!("chain {}: a request of type {ty} with its data on the wrong side (§5.2.6)", c.head));
                    }
                    if ty == T_FLUSH && (data.len() != 16 || room != 1 || sector != 0 || !flush_ok) {
                        f.push(format!("chain {}: a flush is a 16-byte header for sector 0 and a status byte, with FLUSH accepted (§5.2.6)", c.head));
                    }
                    if (ty == T_IN || ty == T_OUT) && !fits {
                        f.push(format!("chain {}: {len} bytes at sector {sector} of a disk of {} sectors (§5.2.6.1)", c.head, b.capacity));
                    }
                    let (mut out, status) = match (b.status, ty) {
                        (Some(st), _) => (Vec::new(), st),
                        (None, T_IN) if fits => (b.disk.read(at, len as usize), S_OK),
                        (None, T_OUT) if read_only => (Vec::new(), S_IOERR),
                        (None, T_OUT) if fits => {
                            b.disk.write(at, &data[16..]);
                            b.written.push((sector, data[16..].to_vec()));
                            (Vec::new(), S_OK)
                        }
                        (None, T_IN | T_OUT) => (Vec::new(), S_IOERR),
                        (None, T_FLUSH) => {
                            b.flushes += 1;
                            (Vec::new(), S_OK)
                        }
                        (None, _) => {
                            f.push(format!("chain {}: a request of type {ty}, which these drivers never send", c.head));
                            (Vec::new(), S_UNSUPP)
                        }
                    };
                    // The status byte is the last the device may write (§5.2.6).
                    out.resize(room as usize - 1, 0);
                    out.push(status);
                    out
                }
            }
            Kind::Net(nd) if qi == 1 => {
                if room != 0 || data.len() < NET_HEADER {
                    f.push(format!("chain {}: a transmit chain is the header and the frame, all device-readable (§5.1.6.2)", c.head));
                } else if data[..NET_HEADER].iter().any(|&x| x != 0) {
                    f.push(format!("chain {}: header {:02x?}; with no offloads it is all zeros (§5.1.6.2.1)", c.head, &data[..NET_HEADER]));
                } else if data.len() - NET_HEADER > FRAME {
                    f.push(format!("chain {}: a frame of {} bytes, longer than any without segmentation offload", c.head, data.len() - NET_HEADER));
                } else {
                    nd.sent.push(data[NET_HEADER..].to_vec());
                }
                Vec::new()
            }
            Kind::Net(nd) => {
                let frame = nd.inbox.pop_front().unwrap_or_default();
                if !c.readable.is_empty() || room < (NET_HEADER + FRAME) as u64 {
                    f.push(format!("chain {}: a receive buffer is {} device-writable bytes (§5.1.6.3)", c.head, NET_HEADER + FRAME));
                }
                let mut v = vec![0; NET_HEADER];
                v[10] = 1; // num_buffers (§5.1.6.4.1)
                v.extend(&frame);
                v.truncate(room as usize);
                v
            }
            Kind::Echo(e) => {
                e.read.push((c.head, data.clone()));
                vec![e.fill; room as usize]
            }
            Kind::Rng(r) => {
                if !c.readable.is_empty() {
                    f.push(format!("chain {}: a device-readable buffer in the entropy queue (§5.4.6.1)", c.head));
                }
                let n = r.most.map_or(room, |m| room.min(m as u64)) as usize;
                let v: Vec<u8> = (0..n)
                    .map(|_| {
                        r.state ^= r.state << 13;
                        r.state ^= r.state >> 7;
                        r.state ^= r.state << 17;
                        r.state as u8
                    })
                    .collect();
                r.given.extend(&v);
                v
            }
        };
        for f in f {
            self.fault(format!("slot {s} queue {qi}: {f}"));
        }
        // Into the device-writable buffers, in order.
        let mut done = 0;
        for &(a, n) in &c.writable {
            let k = (n as usize).min(out.len() - done);
            self.ram.write(a, &out[done..done + k]);
            done += k;
        }
        done as u32
    }
}

/// §4.2.3.1.1: MagicValue, then Version, then DeviceID, before anything
/// else; and nothing of a device whose magic or version is wrong.
fn order_fault(d: &Dev, off: u64) -> Option<String> {
    let want = match off {
        0x000 => return None,
        0x004 => 1,
        0x008 => 2,
        _ => 3,
    };
    if d.checked < want {
        return Some(format!("touched {off:#x} before checking MagicValue, Version and DeviceID in turn (§4.2.3.1.1)"));
    }
    if want >= 2 && d.magic != 0x7472_6976 {
        return Some(format!("touched {off:#x} of a device whose MagicValue is wrong (§4.2.2.2)"));
    }
    if want >= 3 && d.version != 2 {
        return Some(format!("touched {off:#x} of a device of version {} (§4.2.2.2)", d.version));
    }
    None
}

// ------------------------------------------------------------- PCI bus --
//
// QEMU's `-M virt,highmem-ecam=off` PCI host, as far as the drivers use it:
// bus 0's configuration space (ECAM), the 32-bit memory window, and the
// GICv2m frame MSIs are written to. A device on the bus is a `Dev` above
// (its virtio side, `slots[d]`) with QEMU's virtio-pci layout around
// it (`PciFn`): BAR1 the MSI-X table, BAR4 (64-bit) the common
// configuration at 0, the ISR at 0x1000, the device configuration at
// 0x2000 and the notifications at 0x3000, four bytes a queue. Each
// virtio-pci field is played by the virtio-mmio register it stands for, so
// every rule above holds on this transport too. Added here, from PCI 3.0
// and virtio 1.2 §4.1: the driver
//
// * touches only bus 0's configuration space, a BAR of a device while that
//   device decodes memory, and the GICv2m frame's MSI_TYPER, each with an
//   aligned access of a width the field has (§4.1.3.1);
// * moves a BAR only while its device decodes no memory (§6.2.5.1), and
//   puts it inside the memory window;
// * writes only the fields a driver may (§4.1.4.3.2: never 0 to
//   queue_enable), and to a queue's notification address only its index
//   (§4.1.5.2);
// * points each MSI-X vector it uses at the GICv2m frame, with one of the
//   frame's interrupt numbers as its data (`pci_interrupt` says what the
//   device would raise).

/// Bus 0's configuration space, the memory window and the GICv2m frame of
/// `-M virt,highmem-ecam=off`, as its device tree (`dtb/virt.dtb`) says.
pub const ECAM: u64 = 0x3f00_0000;
pub const PCI_MEM: Range<u64> = 0x1000_0000..0x3eff_0000;
/// The top of AWS Graviton's window, 0x8000_0000..0xffff_ffff, which the
/// core reaches as its second device gigabyte (`hw::PCI_HIGH`): a machine
/// given tables that name it (`acpi_tables`) decodes BARs there.
pub const PCI_MEM_HIGH: Range<u64> = 0xc000_0000..0x1_0000_0000;
pub const V2M: u64 = 0x0802_0000;
/// The frame's SPIs: GIC interrupt numbers 80 to 143.
pub const V2M_BASE: u32 = 80;
pub const V2M_COUNT: u32 = 64;
/// `-M virt,gic-version=3`'s ITS (`dtb/virt-gicv3.dtb`), which has no
/// GICv2m frame; its PCI host is the same.
pub const ITS: u64 = 0x0808_0000;
pub const VIRT_GICV3_DTB: &[u8] = include_bytes!("dtb/virt-gicv3.dtb");
pub const NO_VECTOR: u16 = 0xffff;

/// The device tree QEMU gives `-M virt,highmem-ecam=off` (`dumpdtb`, packed),
/// and the default machine's, whose ECAM is above 256 GiB.
pub const VIRT_DTB: &[u8] = include_bytes!("dtb/virt.dtb");
pub const VIRT_HIGHMEM_DTB: &[u8] = include_bytes!("dtb/virt-highmem-ecam.dtb");

const BAR1_SIZE: u64 = 0x1000;
const BAR4_SIZE: u64 = 0x4000;

/// Ways a test can make a device's PCI side lie.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PciLie {
    None,
    /// The common configuration's capability points 16 MiB past BAR4.
    CommonOutside,
    /// The capability list loops before the notification capability.
    CapLoop,
    /// Every queue's notify_off is past the notification structure.
    NotifyOffOutside,
    /// The MSI-X table is said to be 16 MiB into BAR1.
    TableOutside,
}

pub struct PciFn {
    /// Device id 0x1000 + (type - 1) with the type in the subsystem id,
    /// and a legacy I/O BAR0 (QEMU's default), rather than 0x1040 + type.
    pub transitional: bool,
    /// Has an MSI-X capability, with this many vectors.
    pub msix: bool,
    pub vectors: u16,
    /// queue_msix_vector reads back NO_VECTOR whatever is written.
    pub refuse_vectors: bool,
    pub lie: PciLie,
    /// Configuration-space bytes that read as given here, whatever the
    /// rest says: any capability list, BAR type, header, pin or id a
    /// device could show (offset, value), applied last.
    pub cfg_lie: Vec<(u8, u8)>,
    command: u16,
    bars: [u32; 6],
    msix_ctl: u16,
    table: Vec<[u32; 4]>,
    q_vector: Vec<u16>,
    config_vector: u16,
}

impl PciFn {
    fn new(queues: usize) -> PciFn {
        PciFn {
            transitional: false,
            msix: true,
            vectors: 4,
            refuse_vectors: false,
            lie: PciLie::None,
            cfg_lie: Vec::new(),
            command: 0,
            bars: [0; 6],
            msix_ctl: 0,
            table: vec![[0, 0, 0, 1]; 64],
            q_vector: vec![NO_VECTOR; queues],
            config_vector: NO_VECTOR,
        }
    }

    fn bar1(&self) -> u64 {
        (self.bars[1] & !0xfff) as u64
    }

    fn bar4(&self) -> u64 {
        (self.bars[5] as u64) << 32 | (self.bars[4] & !0xf) as u64
    }

    /// The BAR registers as read: the address bits the driver wrote, and the
    /// type bits (BAR0 I/O when transitional, BAR1 32-bit memory, BAR4/5 one
    /// 64-bit prefetchable memory BAR).
    fn bar_reg(&self, i: usize) -> u32 {
        match i {
            0 if self.transitional => self.bars[0] & !0x1f | 1,
            1 => self.bars[1] & !(BAR1_SIZE as u32 - 1),
            4 => self.bars[4] & !(BAR4_SIZE as u32 - 1) | 0xc,
            5 => self.bars[5],
            _ => 0,
        }
    }
}

fn pci_space(a: u64) -> bool {
    (ECAM..ECAM + 0x10_0000).contains(&a) || PCI_MEM.contains(&a) || PCI_MEM_HIGH.contains(&a) || (V2M..V2M + 0x1000).contains(&a)
}

/// A machine with a PCI host and no device on it yet.
pub fn pci_host() {
    with_m(|m| m.pci_on = true);
}

/// Look at or change device `d`'s PCI side.
pub fn with_pci<R>(d: usize, f: impl FnOnce(&mut PciFn) -> R) -> R {
    with_m(|m| f(m.pci[d].as_mut().expect("no PCI device there")))
}

/// Make the machine the GICv3 one: its device tree names an ITS and no
/// GICv2m frame, and MSI-X messages go to the ITS.
pub fn gicv3() {
    with_m(|m| m.its = true);
}

/// The device tree the machine was booted with: QEMU's for
/// `highmem-ecam=off` (or with `gic-version=3`) if it has a PCI host, none
/// otherwise.
pub fn fdt() -> Option<Vec<u8>> {
    with_m(|m| {
        m.pci_on.then(|| match (m.acpi, m.its) {
            _ if m.tables.is_some() => acpi_blob(m.tables.as_deref().unwrap_or(&[])),
            (true, true) => acpi_blob(VIRT_GICV3_ACPI),
            (true, false) => acpi_blob(VIRT_GICV2_ACPI),
            (false, true) => VIRT_GICV3_DTB.to_vec(),
            (false, false) => VIRT_DTB.to_vec(),
        })
    })
}

/// QEMU's ACPI tables for the same two machines (`-M virt,highmem-ecam=off`
/// with `gic-version=2` or `3`), as its firmware (UEFI) gets them, one
/// after another (`unit/acpi-tables.py`).
pub const VIRT_GICV2_ACPI: &[u8] = include_bytes!("acpi/virt-gicv2.acpi");
pub const VIRT_GICV3_ACPI: &[u8] = include_bytes!("acpi/virt-gicv3.acpi");

/// Tables in the blob the UEFI entry leaves at the start of RAM
/// (`hw::ACPI_MAGIC`).
pub fn acpi_blob(tables: &[u8]) -> Vec<u8> {
    let mut b = crate::hw::ACPI_MAGIC.to_vec();
    b.extend_from_slice(&(16 + tables.len() as u32).to_le_bytes());
    b.extend_from_slice(&[0; 4]);
    b.extend_from_slice(tables);
    b
}

/// Make the machine one booted through UEFI, described by ACPI tables.
pub fn acpi() {
    with_m(|m| m.acpi = true);
}

/// Booted through UEFI with these ACPI tables in place of QEMU's (a host
/// bridge whose window is Graviton's, say).
pub fn acpi_tables(t: Vec<u8>) {
    with_m(|m| {
        m.acpi = true;
        m.tables = Some(t)
    });
}

/// Where device `d`'s BAR1 (MSI-X table) and BAR4 (virtio structures) are,
/// as the driver put them, and whether it decodes memory.
pub fn pci_bars(d: usize) -> (u64, u64, bool) {
    with_pci(d, |f| (f.bar1(), f.bar4(), f.command & 2 != 0))
}

/// Device `d` as firmware left it: decoding memory, with its 64-bit BAR4
/// at `bar4` (UEFI's 64-bit window, say) and BAR1 at `bar1`.
pub fn pci_firmware_placed(d: usize, bar1: u32, bar4: u64) {
    with_pci(d, |f| {
        f.bars[1] = bar1;
        f.bars[4] = bar4 as u32;
        f.bars[5] = (bar4 >> 32) as u32;
        f.command = 2 | 4;
    });
}

/// The interrupt device `d` raises for queue `q`: its MSI-X vector's
/// message, as (GIC interrupt number, edge-triggered), if it is enabled,
/// unmasked and written to the GICv2m frame (on the GICv3 machine: event
/// id v written to the ITS's GITS_TRANSLATER, raising `hw::its_lpi(d,
/// v)`); else its INTx line (INTA),
/// level, unless the driver turned INTx off. `None`: no interrupt.
pub fn pci_interrupt(d: usize, q: usize) -> Option<(u32, bool)> {
    with_m(|m| {
        let f = m.pci[d].as_ref()?;
        if f.msix && f.msix_ctl & 0x8000 != 0 {
            if f.msix_ctl & 0x4000 != 0 {
                return None;
            }
            let v = *f.q_vector.get(q)?;
            let e = f.table.get(v as usize)?;
            if m.its {
                let ok = e[0] as u64 == ITS + 0x1_0040 && e[1] == 0 && e[3] & 1 == 0 && e[2] < crate::hw::PCI_VECTORS as u32;
                return ok.then_some((crate::hw::its_lpi(d as u8, e[2] as u16), true));
            }
            let ok = e[0] as u64 == V2M + 0x40 && e[1] == 0 && e[3] & 1 == 0 && (V2M_BASE..V2M_BASE + V2M_COUNT).contains(&e[2]);
            return ok.then_some((e[2], true));
        }
        (f.command & (1 << 10) == 0).then_some((35 + (d as u32 % 4), false))
    })
}

impl Machine {
    /// An access to the PCI host's configuration space, memory window or
    /// GICv2m frame: a read (`v` None) or a write of `v`.
    fn pci_access(&mut self, a: u64, w: u32, v: Option<u64>) -> u64 {
        self.tick();
        self.remember(match v {
            None => Access::Read { addr: a, len: w as usize },
            Some(_) => Access::Write { addr: a, len: w as usize },
        });
        if a % w as u64 != 0 {
            self.fault(format!("a {w}-byte access to PCI space at {a:#x}, not aligned"));
            return 0;
        }
        if (ECAM..ECAM + 0x10_0000).contains(&a) {
            let (d, func, off) = (((a - ECAM) >> 15) as usize, (a - ECAM) >> 12 & 7, (a - ECAM) & 0xfff);
            if func == 0 && self.nvme.as_ref().is_some_and(|n| n.0 == d) {
                return self.nvme_cfg(off, w, v);
            }
            if func == 0 && self.ena.as_ref().is_some_and(|e| e.0 == d) {
                return self.ena_cfg(off, w, v);
            }
            if func != 0 || self.pci[d].is_none() {
                if v.is_some() {
                    self.fault(format!("wrote configuration space of an empty function at {a:#x}"));
                }
                return if w == 4 { 0xffff_ffff } else { (1 << (8 * w)) - 1 };
            }
            return self.cfg_access(d, off, w, v);
        }
        if (V2M..V2M + 0x1000).contains(&a) {
            if self.its {
                self.fault(format!("touched {a:#x}: the GICv3 machine has no GICv2m frame"));
                return 0;
            }
            if a == V2M + 8 && w == 4 && v.is_none() {
                return ((V2M_BASE << 16) | V2M_COUNT) as u64;
            }
            self.fault(format!("touched GICv2m register {:#x}; a driver only reads MSI_TYPER (the devices write MSI_SETSPI)", a - V2M));
            return 0;
        }
        // The memory window: which device's BAR is it?
        if let Some(off) = self.nvme_bar(a) {
            return self.nvme_reg(off, w, v);
        }
        if let Some(off) = self.ena_bar(a) {
            return self.ena_reg(off, w, v);
        }
        for d in 0..SLOTS {
            let Some(f) = self.pci[d].as_ref() else { continue };
            let (b1, b4, on) = (f.bar1(), f.bar4(), f.command & 2 != 0);
            let hit = if b1 != 0 && (b1..b1 + BAR1_SIZE).contains(&a) {
                Some((1, a - b1))
            } else if b4 != 0 && (b4..b4 + BAR4_SIZE).contains(&a) {
                Some((4, a - b4))
            } else {
                None
            };
            let Some((bar, off)) = hit else { continue };
            if !on {
                self.fault(format!("PCI device {d}: touched BAR{bar} at {a:#x} while it decodes no memory"));
                return 0;
            }
            return if bar == 1 { self.msix_table(d, off, w, v) } else { self.virtio_pci(d, off, w, v) };
        }
        self.fault(format!("touched {a:#x} in the PCI memory window, where no device's BAR is"));
        0
    }

    fn cfg_access(&mut self, d: usize, off: u64, w: u32, v: Option<u64>) -> u64 {
        let high = self.tables.is_some();
        let f = self.pci[d].as_mut().unwrap();
        let dev = self.slots[d].as_ref().unwrap();
        let Some(v) = v else {
            let mut c = [0u8; 256];
            let did: u16 = if f.transitional { 0x1000 + dev.id as u16 - 1 } else { 0x1040 + dev.id as u16 };
            c[0..2].copy_from_slice(&0x1af4u16.to_le_bytes());
            c[2..4].copy_from_slice(&did.to_le_bytes());
            c[4..6].copy_from_slice(&f.command.to_le_bytes());
            c[6..8].copy_from_slice(&0x10u16.to_le_bytes()); // capability list
            c[8] = 1; // revision
            c[0x0e] = 0; // header type 0
            for i in 0..6 {
                c[0x10 + 4 * i..0x14 + 4 * i].copy_from_slice(&f.bar_reg(i).to_le_bytes());
            }
            c[0x2c..0x2e].copy_from_slice(&0x1af4u16.to_le_bytes());
            c[0x2e..0x30].copy_from_slice(&(dev.id as u16).to_le_bytes());
            c[0x3d] = 1; // INTA
            let lie = f.lie;
            c[0x34] = if f.msix { 0x40 } else { 0x50 };
            if f.msix {
                let table_off: u32 = if lie == PciLie::TableOutside { 0x0100_0000 } else { 0 };
                c[0x40] = 0x11;
                c[0x41] = 0x50;
                c[0x42..0x44].copy_from_slice(&(f.msix_ctl & 0xc000 | (f.vectors - 1)).to_le_bytes());
                c[0x44..0x48].copy_from_slice(&(table_off | 1).to_le_bytes());
                c[0x48..0x4c].copy_from_slice(&(0x800u32 | 1).to_le_bytes());
            }
            let common_off: u32 = if lie == PciLie::CommonOutside { 0x0100_0000 } else { 0 };
            let caps: [(usize, u8, u8, u32); 4] = [(0x50, 1, 0x60, common_off), (0x60, 3, 0x70, 0x1000), (0x70, 4, if lie == PciLie::CapLoop { 0x50 } else { 0x80 }, 0x2000), (0x80, 2, 0, 0x3000)];
            for (at, ty, next, o) in caps {
                c[at] = 9;
                c[at + 1] = next;
                c[at + 2] = if ty == 2 { 20 } else { 16 };
                c[at + 3] = ty;
                c[at + 4] = 4; // BAR4
                c[at + 8..at + 12].copy_from_slice(&o.to_le_bytes());
                c[at + 12..at + 16].copy_from_slice(&0x1000u32.to_le_bytes());
            }
            c[0x90..0x94].copy_from_slice(&4u32.to_le_bytes()); // notify_off_multiplier
            for &(o, b) in &f.cfg_lie {
                c[o as usize] = b;
            }
            return le(&c[off as usize..off as usize + w as usize]);
        };
        match (off, w) {
            (0x04, 2) => f.command = v as u16 & 0x0406,
            (0x10..=0x24, 4) => {
                let i = (off as usize - 0x10) / 4;
                if f.command & 2 != 0 {
                    self.fault(format!("PCI device {d}: moved BAR{i} while it decodes memory (PCI 3.0 §6.2.5.1)"));
                    return 0;
                }
                f.bars[i] = v as u32;
                let (b1, b4) = (f.bar1(), f.bar4());
                // The machine's window: QEMU's, or the top of Graviton's
                // when its tables name that (`acpi_tables`).
                let win = if high { PCI_MEM_HIGH } else { PCI_MEM };
                let bad = [(b1, BAR1_SIZE, 1, i == 1), (b4, BAR4_SIZE, 4, i == 4 || i == 5)]
                    .into_iter()
                    .filter(|&(b, n, _, this)| this && b != 0 && v as u32 != 0xffff_ffff && (b < win.start || b + n > win.end))
                    .map(|(b, _, bar, _)| format!("PCI device {d}: put BAR{bar} at {b:#x}, outside the memory window"))
                    .collect::<Vec<_>>();
                for b in bad {
                    // A 64-bit BAR's low half is written before its high half:
                    // only a complete address outside the window counts.
                    if i != 4 || f_hi_written(self, d) {
                        self.fault(b);
                    }
                }
            }
            (0x42, 2) if f.msix => f.msix_ctl = v as u16 & 0xc000,
            _ => self.fault(format!("PCI device {d}: a {w}-byte write of configuration register {off:#x}, which no driver here writes")),
        }
        0
    }

    fn msix_table(&mut self, d: usize, off: u64, w: u32, v: Option<u64>) -> u64 {
        let f = self.pci[d].as_mut().unwrap();
        if off >= 0x800 {
            if v.is_some() {
                self.fault(format!("PCI device {d}: wrote the MSI-X pending bits"));
            }
            return 0;
        }
        if w != 4 || off >= 16 * f.vectors as u64 {
            self.fault(format!("PCI device {d}: a {w}-byte access to MSI-X table offset {off:#x} (32 bits, inside the table)"));
            return 0;
        }
        let (e, i) = ((off / 16) as usize, (off % 16 / 4) as usize);
        match v {
            Some(v) => {
                f.table[e][i] = v as u32;
                0
            }
            None => f.table[e][i] as u64,
        }
    }

    /// BAR4: the virtio structures, each field played by the virtio-mmio
    /// register it stands for.
    fn virtio_pci(&mut self, d: usize, off: u64, w: u32, v: Option<u64>) -> u64 {
        let s = d;
        let fault = |m: &mut Machine, what: String| m.fault(format!("PCI device {d}: {what}"));
        match off {
            0..0x1000 => {
                // §4.1.4.3: (offset, width, mmio register it stands for).
                const FIELDS: [(u64, u32, u64); 22] = [
                    (0x00, 4, 0x014),
                    (0x04, 4, 0x010),
                    (0x08, 4, 0x024),
                    (0x0c, 4, 0x020),
                    (0x10, 2, 0),
                    (0x12, 2, 0),
                    (0x14, 1, 0x070),
                    (0x15, 1, 0),
                    (0x16, 2, 0x030),
                    (0x18, 2, 0x038),
                    (0x1a, 2, 0),
                    (0x1c, 2, 0x044),
                    (0x1e, 2, 0),
                    (0x20, 4, 0x080),
                    (0x24, 4, 0x084),
                    (0x28, 4, 0x090),
                    (0x2c, 4, 0x094),
                    (0x30, 4, 0x0a0),
                    (0x34, 4, 0x0a4),
                    (0x38, 2, 0),
                    (0x3a, 2, 0),
                    (0x3c, 4, 0),
                ];
                let Some(&(_, fw, reg)) = FIELDS.iter().find(|f| f.0 == off) else {
                    fault(self, format!("touched common configuration byte {off:#x}, which starts no field"));
                    return 0;
                };
                if fw != w {
                    fault(self, format!("a {w}-byte access to the {fw}-byte common configuration field at {off:#x} (§4.1.3.1)"));
                    return 0;
                }
                let dev = self.slots[s].as_mut().unwrap();
                let qi = dev.queue_sel as usize;
                match (off, v) {
                    (0x00, None) => dev.dev_sel.unwrap_or(0) as u64,
                    (0x08, None) => dev.drv_sel.unwrap_or(0) as u64,
                    (0x10, None) => self.pci[d].as_ref().unwrap().config_vector as u64,
                    (0x10, Some(v)) => {
                        self.pci[d].as_mut().unwrap().config_vector = v as u16;
                        0
                    }
                    (0x12, None) => dev.queues.len() as u64,
                    (0x15, None) => 0,
                    (0x16, None) => dev.queue_sel as u64,
                    (0x18, None) => match dev.queues.get(qi) {
                        Some(q) if q.set & 1 != 0 => q.num as u64,
                        _ => dev.queue_max.get(qi).copied().unwrap_or(0) as u64,
                    },
                    (0x1a, None) => self.pci[d].as_ref().unwrap().q_vector.get(qi).copied().unwrap_or(NO_VECTOR) as u64,
                    (0x1a, Some(v)) => {
                        let f = self.pci[d].as_mut().unwrap();
                        let took = if f.refuse_vectors || !f.msix || (v as u16 >= f.vectors && v as u16 != NO_VECTOR) { NO_VECTOR } else { v as u16 };
                        match f.q_vector.get_mut(qi) {
                            Some(x) => *x = took,
                            None => fault(self, format!("set the MSI-X vector of queue {qi}, which the device does not have")),
                        }
                        0
                    }
                    (0x1c, Some(0)) => {
                        fault(self, "wrote 0 to queue_enable (§4.1.4.3.2)".to_string());
                        0
                    }
                    (0x1e, None) => {
                        let lie = self.pci[d].as_ref().unwrap().lie;
                        if lie == PciLie::NotifyOffOutside {
                            0x4000
                        } else {
                            qi as u64
                        }
                    }
                    (_, None) if reg != 0 && reg != 0x038 => self.reg_read_at(s, reg, 4),
                    (_, Some(v)) if reg != 0 => {
                        self.reg_write_at(s, reg, 4, v);
                        0
                    }
                    (_, None) => {
                        fault(self, format!("read common configuration field {off:#x}, which no driver here reads"));
                        0
                    }
                    (_, Some(_)) => {
                        fault(self, format!("wrote read-only common configuration field {off:#x} (§4.1.4.3.2)"));
                        0
                    }
                }
            }
            0x1000..0x2000 => {
                if off != 0x1000 || w != 1 || v.is_some() {
                    fault(self, format!("a {w}-byte {} of ISR byte {:#x}: the ISR status is one byte, read only (§4.1.4.5)", if v.is_some() { "write" } else { "read" }, off - 0x1000));
                }
                0
            }
            0x2000..0x3000 => {
                if v.is_some() {
                    fault(self, "wrote the device configuration; none of these drivers does".to_string());
                    return 0;
                }
                self.reg_read_at(s, 0x100 + off - 0x2000, w)
            }
            _ => {
                let q = (off - 0x3000) / 4;
                match v {
                    Some(v) if w == 2 && off % 4 == 0 && v == q => {
                        self.reg_write_at(s, 0x050, 4, v);
                    }
                    _ => fault(self, format!("a {w}-byte access at notification offset {:#x}: a driver writes a queue's 16-bit index to its own address (§4.1.5.2)", off - 0x3000)),
                }
                0
            }
        }
    }
}

/// Has the driver written BAR4's high half since the low one (or does it
/// hold one)? Only then is a 64-bit BAR's address complete.
fn f_hi_written(m: &Machine, d: usize) -> bool {
    m.pci[d].as_ref().is_some_and(|f| f.bars[5] != 0xffff_ffff)
}

/// Device `d`'s common configuration and ISR status, where the driver put
/// BAR4.
pub fn common(d: usize) -> u64 {
    pci_bars(d).1
}

pub fn isr(d: usize) -> u64 {
    pci_bars(d).1 + 0x1000
}

/// Is `a` a device register (a virtio-mmio slot, PCI configuration space,
/// a BAR, the GICv2m frame) rather than RAM?
pub fn is_register(a: u64) -> bool {
    slot_of(a).is_some() || pci_space(a)
}
