//! The machine under the drivers (`hw.rs`, `virtq.rs`, `blk.rs`, `net.rs`,
//! `rng.rs`): guest RAM and the 32 virtio-mmio slots of QEMU's `-M virt`,
//! with a block device, a network device and an entropy device written from
//! the virtio 1.2 specification (the section numbers below are its), not
//! from the drivers, and for the queue's own tests a device of no defined
//! type that takes any chain. `hw.rs`'s `Bus` comes here when it is
//! compiled for these tests. Each test thread has its own machine (`fresh`).
//!
//! The devices do what the specification says a device does, and they
//! check the driver against what it says a driver must do. A breach is a
//! fault; `clean` fails a test that caused one. The driver
//!
//! * touches nothing but its DMA window and the registers of the slots, 32
//!   bits at a time for the control registers (§4.2.2.2);
//! * looks at a slot's MagicValue and Version before anything else, and at
//!   nothing else of a slot whose device id is 0 (§4.2.3.1.1);
//! * initialises step by step (§3.1.1): reset, ACKNOWLEDGE, DRIVER, its
//!   features (only offered ones, §2.2.1), FEATURES_OK, then its queues,
//!   then DRIVER_OK; it never clears a status bit (§2.1.1) and notifies no
//!   queue before DRIVER_OK;
//! * sets a queue up while it is not live (§4.2.2.2), with a power-of-two
//!   size no larger than QueueNumMax, its three areas aligned as §2.7 says,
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

// ------------------------------------------------------------ the machine --

/// QEMU's `-M virt` (hw/arm/virt.c): 32 virtio-mmio transports of 0x200
/// bytes from 0x0a00_0000.
pub const MMIO_BASE: u64 = 0x0a00_0000;
pub const SLOTS: usize = 32;
pub const SLOT_SIZE: u64 = 0x200;
/// The RAM the drivers may hand to devices (`DmaAlloc::guest_ram`).
pub const DMA: Range<u64> = 0x4100_0000..0x4200_0000;

/// Device types (§5), and one no specification defines, for the tests of
/// the queue alone.
pub const NET: u32 = 1;
pub const BLK: u32 = 2;
pub const RNG: u32 = 4;
pub const ECHO: u32 = 0xffff;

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
    dev(BLK, BLK_OFFERS, 1, config, Kind::Blk(Blk { disk: Bytes::default(), capacity, status: None, requests: Vec::new(), written: Vec::new() }))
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
}

impl Machine {
    fn new() -> Machine {
        Machine {
            ram: Bytes::default(),
            slots: (0..SLOTS).map(|_| None).collect(),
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

fn slot_of(a: u64) -> Option<(usize, u64)> {
    let end = MMIO_BASE + SLOTS as u64 * SLOT_SIZE;
    (MMIO_BASE..end).contains(&a).then(|| (((a - MMIO_BASE) / SLOT_SIZE) as usize, (a - MMIO_BASE) % SLOT_SIZE))
}

// ------------------------------------------------- what the tests call --

/// A machine of its own for this thread: no devices, RAM all zeros, no
/// faults, nothing remembered.
pub fn fresh() {
    with_m(|m| *m = Machine::new());
}

/// Put `dev` in virtio-mmio slot `slot`.
pub fn plug(slot: usize, dev: Dev) {
    with_m(|m| m.slots[slot] = Some(dev));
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
        if slot_of(a).is_some() {
            m.fault(format!("a bulk write of {} bytes to device registers at {a:#x}", data.len()));
        } else {
            m.ram_write(a, data);
        }
    });
}

pub fn read(a: u64, n: usize) -> Vec<u8> {
    with_m(|m| {
        if slot_of(a).is_some() {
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
        match slot_of(a) {
            Some((s, off)) => self.reg_read(s, off, w),
            None => le(&self.ram_read(a, w as usize)),
        }
    }

    fn store(&mut self, a: u64, w: u32, v: u64) {
        match slot_of(a) {
            Some((s, off)) => self.reg_write(s, off, w, v),
            None => self.ram_write(a, &v.to_le_bytes()[..w as usize]),
        }
    }

    // --------------------------------------------------------- registers --

    fn reg_read(&mut self, s: usize, off: u64, w: u32) -> u64 {
        self.tick();
        self.remember(Access::Read { addr: MMIO_BASE + s as u64 * SLOT_SIZE + off, len: w as usize });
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

    fn reg_write(&mut self, s: usize, off: u64, w: u32, v: u64) {
        self.tick();
        self.remember(Access::Write { addr: MMIO_BASE + s as u64 * SLOT_SIZE + off, len: w as usize });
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

    fn step(&mut self) {
        self.tick();
        self.remember(Access::Step);
        for s in 0..SLOTS {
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
