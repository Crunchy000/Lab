//! Persistent volumes: each process that asks (`vol=<KiB>`) gets its own
//! region of the virtio-blk disk, where `/data` of its filesystem is saved
//! on `fsync`/`sync` and from which it is loaded at each start.
//!
//! Verified (`src/volume.rs`): the regions are disjoint and on the disk,
//! each half stays inside its region, and a header is believed only if it is
//! whole and its payload fits the half. Here, unverified: the I/O through the
//! verified virtio-blk driver (one 4 KiB request at a time, polled), and the
//! choice of half: a save goes to the half not holding the newest good copy,
//! payload first, header (one 4 KiB request, `volume::HDR_SECTORS`) last, so a crash at any point leaves the previous
//! copy whole. A copy is good when its header decodes and the payload's
//! SHA-256 matches the header.
//!
//! The disk is a virtio-blk device or, where there is none (an AWS Nitro
//! instance), the first namespace of the first NVMe controller whose disk
//! holds no GPT header (verified `src/nvme.rs`): an instance's boot disk is
//! partitioned, and is never written; its data volume is the next one.
//!
//! Raw regions (`region=<MiB>`): a process may also have a region of the
//! disk that it reads and writes itself, at any byte offset, through one
//! file, `/dev/region` (`sock.rs`). No filesystem: the app (SQLite through
//! its VFS, the object store) lays out its own bytes. Each request is cut
//! into 4 KiB blocks, sent as requests of up to 128 KiB (8 KiB on NVMe)
//! with up to four in flight; a partial first or last block is read first
//! and written back whole. Every request's sectors go through the verified
//! `volume::at`, so they lie in the process's own region. A write returns
//! once the device has completed it; only 512-byte sectors are atomic.
//!
//! Durability: a write counts as done when the device completes it, and is
//! stable once a flush that completes after it has (`fsync`). On
//! virtio-blk the driver negotiates FLUSH when the device offers it (QEMU
//! does, for every cache mode) and sends one at each sync, between a
//! volume's payload and its header, and after the header; a device that
//! does not offer it must be write-through. On NVMe every write is sent
//! with Force Unit Access, so a sync has nothing to add.

use alloc::vec;
use alloc::vec::Vec;

use crate::arch;
use crate::blk::{BlkDev, Completion, Kind, Req, Status, SECTOR};
use crate::hw::{Bus, DmaAlloc, DmaBuf, NvmeRegs, Transport};
use crate::nvme::{self, NvmeDev};
use crate::volume::{self, Layout};

const CHUNK: u32 = 8 * SECTOR; // 4 KiB per request
const TIMEOUT_US: u64 = 5_000_000;

/// The device the volumes are on.
enum Disk {
    Virtio(BlkDev),
    Nvme(NvmeDev),
}

struct Vol {
    bus: Bus,
    dev: Disk,
    req: Option<Req>,
    /// The header and status buffers of `req` while an NVMe command holds
    /// its data buffer (NVMe needs neither).
    spare: Option<(crate::hw::DmaBuf, crate::hw::DmaBuf)>,
    layout: Layout,
    /// Per process: the newest good copy's half and sequence number.
    newest: Vec<Option<(u8, u64)>>,
    /// Which process has which volume (index into `layout`).
    slot_of: Vec<Option<usize>>,
    /// Per process: its volume holds a copy that could not be read at its
    /// last start (the device failed, or its share of the heap could not
    /// hold it). It runs without `/data` until its next start, so that
    /// nothing is saved over that copy.
    down: Vec<bool>,
    /// Which process has which raw region (index into `layout`).
    region_of: Vec<Option<usize>>,
    /// The raw regions' request buffers (none if no process has a region).
    slots: Vec<Slot>,
    /// A raw-region request did not complete in time: its buffers are the
    /// device's, and no more raw I/O is done until the next boot.
    rbroken: bool,
}

/// One raw-region request's buffers. Free: `req` holds them, its data
/// buffer whole. In flight: `req` is empty, `rest` holds the part of the
/// data buffer the request did not use, and `job` says what it was for;
/// on NVMe `held` keeps the header and status buffers (it needs neither).
struct Slot {
    req: Option<Req>,
    rest: Option<DmaBuf>,
    held: Option<(DmaBuf, DmaBuf)>,
    /// On NVMe, the page for a request's PRP list (with the device while
    /// the request is in flight).
    list: Option<DmaBuf>,
    /// The data buffer's address: how a completion finds its slot.
    addr: u64,
    /// First block (relative to the region) and blocks, of the request in flight.
    job: Option<(u64, u64)>,
}

static mut VOL: Option<Vol> = None;

fn vol() -> Option<&'static mut Vol> {
    // SAFETY: called only by the core under its lock (system calls and boot).
    unsafe { (*core::ptr::addr_of_mut!(VOL)).as_mut() }
}

/// Bring up the disk and lay out the volumes: `kib[k]` for process `k`
/// (`None`: no volume), room for two copies of that much `/data`. A
/// message for the boot log, or why not.
/// `mib[k]` is process `k`'s raw region, in MiB, laid out after the volumes.
pub fn init(alloc: &mut DmaAlloc, kib: &[Option<u64>], mib: &[Option<u64>]) -> Result<alloc::string::String, &'static str> {
    if kib.iter().all(|k| k.is_none()) && mib.iter().all(|m| m.is_none()) {
        return Err("no process asked for a volume or a region");
    }
    // SAFETY: this bus touches only the block device's registers.
    let mut bus = unsafe { Bus::guest() };
    let mut req = Req {
        hdr: alloc.alloc(16, 16).ok_or("no DMA memory")?,
        data: alloc.alloc(CHUNK, 4096).ok_or("no DMA memory")?,
        status: alloc.alloc(1, 1).ok_or("no DMA memory")?,
    };
    let (dev, what) = match Transport::find_blk(&mut bus) {
        Some(t) => (Disk::Virtio(BlkDev::init(&mut bus, t, alloc).map_err(|_| "virtio-blk init failed")?), alloc::string::String::from("virtio-blk disk")),
        None => {
            // An AWS instance boots from an NVMe disk too (its root EBS
            // volume, partitioned: GPT). A disk with a GPT header is never
            // written; the volumes go on the first NVMe disk without one
            // (a data volume attached for them).
            let mut nth = 0usize;
            loop {
                let Some(r) = NvmeRegs::find_nth(&mut bus, nth) else {
                    return Err(if nth == 0 {
                        "no virtio-blk device and no NVMe controller"
                    } else {
                        "every NVMe disk holds a partition table (GPT): none is free for the volumes (attach a data volume)"
                    });
                };
                // (Behind a root port, the device is 00 on the bus behind it.)
                let at = alloc::format!("{:02x}:{:02x}.0", r.dev.bus, if r.dev.bus == 0 { r.dev.slot } else { 0 });
                let d = NvmeDev::init(&mut bus, r, alloc).map_err(|e| match e {
                    nvme::InitErr::NotReady => "NVMe: the controller did not reset or come up",
                    nvme::InitErr::AdminFailed => "NVMe: an admin command failed",
                    nvme::InitErr::BadNamespace => "NVMe: namespace 1 is missing, or not 512 B to 4 KiB blocks without metadata",
                    nvme::InitErr::OutOfDmaMemory => "NVMe: no DMA memory",
                })?;
                // The volumes' 4 KiB requests start on any sector.
                if d.block_size() != SECTOR as u64 {
                    return Err("NVMe: namespace 1's blocks are not 512 bytes");
                }
                let (d, r, gpt) = has_gpt(Disk::Nvme(d), req)?;
                req = r;
                if !gpt {
                    let skipped = if nth == 0 { alloc::string::String::new() } else { alloc::format!(", after {nth} with a partition table") };
                    break (d, alloc::format!("NVMe disk at {at}{skipped}"));
                }
                crate::println!("core: volumes: the NVMe disk at {at} has a partition table (GPT): not written");
                nth = nth.wrapping_add(1);
            }
        }
    };
    let mut sizes = Vec::new();
    let mut slot_of = Vec::new();
    for k in kib.iter() {
        match k {
            Some(kib) => {
                slot_of.push(Some(sizes.len()));
                // Two halves, each a header sector plus the payload, rounded
                // up to whole 4 KiB requests.
                let half = kib.saturating_mul(1024).div_ceil(CHUNK as u64).saturating_add(1).saturating_mul(CHUNK as u64 / 512);
                sizes.push(half.saturating_mul(2));
            }
            None => slot_of.push(None),
        }
    }
    let nvols = sizes.len();
    let mut region_of = Vec::new();
    for m in mib.iter() {
        match m {
            Some(m) if *m > 0 => {
                region_of.push(Some(sizes.len()));
                sizes.push(m.saturating_mul(2048));
            }
            _ => region_of.push(None),
        }
    }
    let nregions = sizes.len().saturating_sub(nvols);
    let max = match &dev {
        Disk::Virtio(_) => VIRTIO_MAX,
        Disk::Nvme(d) => d.max_io(),
    };
    let mut slots = Vec::new();
    if nregions > 0 {
        for _ in 0..DEPTH {
            let data = alloc.alloc(max, 4096).ok_or("no DMA memory for the raw regions")?;
            let addr = data.get_addr();
            let r = Req { hdr: alloc.alloc(16, 16).ok_or("no DMA memory")?, data, status: alloc.alloc(1, 1).ok_or("no DMA memory")? };
            let list = match &dev {
                Disk::Nvme(_) => Some(alloc.alloc(4096, 4096).ok_or("no DMA memory for the raw regions")?),
                Disk::Virtio(_) => None,
            };
            slots.push(Slot { req: Some(r), rest: None, held: None, list, addr, job: None });
        }
    }
    let cap = match &dev {
        Disk::Virtio(d) => d.capacity(),
        Disk::Nvme(d) => d.capacity(),
    };
    let layout = Layout::new(&sizes, cap.min(volume::MAX_SECTORS)).ok_or("the volumes do not fit on the disk")?;
    let n = kib.len();
    let flush = match &dev {
        Disk::Virtio(d) if d.can_flush() => ", cache flushed at each sync",
        Disk::Virtio(_) => ", no cache flush offered (the disk must be write-through)",
        Disk::Nvme(_) => ", writes with Force Unit Access",
    };
    unsafe {
        *core::ptr::addr_of_mut!(VOL) =
            Some(Vol { bus, dev, req: Some(req), spare: None, layout, newest: vec![None; n], slot_of, down: vec![false; n], region_of, slots, rbroken: false })
    };
    Ok(alloc::format!("{what}, {} sectors, {nvols} volume(s), {nregions} raw region(s){flush}", cap))
}

/// Whether `dev`'s sector 1 begins a GPT header ("EFI PART"): a
/// partitioned disk, such as the one the machine booted from. The disk and
/// the request buffers back. `Err` if it cannot be read.
fn has_gpt(dev: Disk, req: Req) -> Result<(Disk, Req, bool), &'static str> {
    let mut v = Vol {
        // SAFETY: as in `init`: only the block device's registers.
        bus: unsafe { Bus::guest() },
        dev,
        req: Some(req),
        spare: None,
        layout: Layout::new(&[], 0).ok_or("no layout")?,
        newest: Vec::new(),
        slot_of: Vec::new(),
        down: Vec::new(),
        region_of: Vec::new(),
        slots: Vec::new(),
        rbroken: false,
    };
    let first = v.io(Kind::Read, 0, &[]).ok_or("the disk for the volumes could not be read")?;
    let req = v.req.take().ok_or("the disk for the volumes could not be read")?;
    Ok((v.dev, req, first.get(512..520) == Some(&b"EFI PART"[..])))
}

/// Process `k` has a volume for `/data`.
pub fn has(k: usize) -> bool {
    vol().is_some_and(|v| v.slot_of.get(k).copied().flatten().is_some() && !v.down.get(k).copied().unwrap_or(false))
}

/// Process `k` has a volume whose saved copy could not be read or used at
/// its last start (see `load`, `refuse`): it has no `/data` this run and
/// nothing is saved.
pub fn down(k: usize) -> bool {
    vol().is_some_and(|v| v.down.get(k).copied().unwrap_or(false))
}

/// Process `k`'s saved copy was read but cannot be used whole: it does not
/// fit in the process's disk limit, or is not a snapshot this core can read.
/// As when it cannot be read at all (`load`), the process has no `/data`
/// this run and nothing is saved: a `/data` with part of the copy, or an
/// empty one, would be written over the whole copy at the next syncs.
pub fn refuse(k: usize) {
    if let Some(d) = vol().and_then(|v| v.down.get_mut(k)) {
        *d = true;
    }
}

/// Bytes process `k`'s volume holds at most.
pub fn room(k: usize) -> u64 {
    let Some(v) = vol() else { return 0 };
    let Some((_, n)) = v.halves(k).and_then(|h| h.first().copied()) else { return 0 };
    if n > volume::MAX_SECTORS {
        return 0;
    }
    volume::room(n)
}

impl Vol {
    fn halves(&self, k: usize) -> Option<[(u64, u64); 2]> {
        let i = self.slot_of.get(k).copied().flatten()?;
        let (s, n) = self.layout.region(i)?;
        Some([volume::half(s, n, 0)?, volume::half(s, n, 1)?])
    }

    /// One request of `CHUNK` bytes at `sector`; for a write, `data` is the
    /// bytes to write (padded with zeros). The bytes read, or `None`.
    fn io(&mut self, kind: Kind, sector: u64, data: &[u8]) -> Option<Vec<u8>> {
        let mut req = self.req.take()?;
        if let Kind::Write = kind {
            let mut buf = vec![0u8; CHUNK as usize];
            for (d, s) in buf.iter_mut().zip(data) {
                *d = *s;
            }
            req.data.fill(&mut self.bus, &buf);
        }
        match &mut self.dev {
            Disk::Virtio(dev) => {
                if let Err(r) = dev.submit(&mut self.bus, kind, sector, req) {
                    self.req = Some(r);
                    return None;
                }
            }
            Disk::Nvme(dev) => {
                let k = match kind {
                    Kind::Read => nvme::Kind::Read,
                    Kind::Write => nvme::Kind::Write,
                    // Every NVMe write is already stable (FUA): nothing to send.
                    Kind::Flush => {
                        self.req = Some(req);
                        return Some(Vec::new());
                    }
                };
                let Req { hdr, data, status } = req;
                if let Err((data, _)) = dev.submit(&mut self.bus, k, sector, data, None) {
                    self.req = Some(Req { hdr, data, status });
                    return None;
                }
                // The header and status buffers stay here while the device
                // holds the data buffer.
                self.spare = Some((hdr, status));
            }
        }
        let start = arch::now_us();
        let mut looked = 0u64;
        loop {
            let done = match &mut self.dev {
                Disk::Virtio(dev) => match dev.poll(&mut self.bus) {
                    Completion::Empty => None,
                    Completion::Done { ticket, status, .. } => Some((ticket.req, matches!(status, Status::Ok))),
                    Completion::DeviceBug(_) | Completion::Broken => return None,
                },
                Disk::Nvme(dev) => match dev.poll(&mut self.bus) {
                    nvme::Completion::Empty => None,
                    nvme::Completion::Done { ticket, status, .. } => {
                        let (hdr, st) = self.spare.take()?;
                        Some((Req { hdr, data: ticket.data, status: st }, status == 0))
                    }
                    nvme::Completion::DeviceBug(_) | nvme::Completion::Broken => return None,
                },
            };
            match done {
                None => {
                    if arch::now_us().saturating_sub(start) > TIMEOUT_US {
                        return None; // the buffers stay with the device; the volume is gone
                    }
                    crate::disk_waiting(&mut looked);
                    core::hint::spin_loop();
                }
                Some((mut req, ok)) => {
                    let out = match kind {
                        Kind::Read => req.data.read_all(&mut self.bus),
                        Kind::Write | Kind::Flush => Vec::new(),
                    };
                    self.req = Some(req);
                    return ok.then_some(out);
                }
            }
        }
    }

    /// Write the device's cache out, if it has one that takes flushes.
    fn flush(&mut self) -> Option<()> {
        match &self.dev {
            Disk::Virtio(d) if d.can_flush() => self.io(Kind::Flush, 0, &[]).map(|_| ()),
            _ => Some(()),
        }
    }

    /// `n` bytes from `sector` on, read 4 KiB at a time. `None` if the device
    /// fails or the heap cannot hold them: a saved payload can be most of a
    /// process's share of the core's heap, so the buffer is asked for whole,
    /// in a way that can fail, rather than grown.
    fn read(&mut self, sector: u64, n: u64) -> Option<Vec<u8>> {
        let mut out: Vec<u8> = Vec::new();
        // Whole requests are appended and the tail cut off below.
        let whole = usize::try_from(n).ok()?.checked_next_multiple_of(CHUNK as usize)?;
        out.try_reserve_exact(whole).ok()?;
        let mut s = sector;
        while (out.len() as u64) < n {
            let b = self.io(Kind::Read, s, &[])?;
            out.extend_from_slice(&b);
            s = s.checked_add(CHUNK as u64 / 512)?;
        }
        out.truncate(n as usize);
        Some(out)
    }

    /// The header of the copy in half `(s, n)`, if it holds a believable one
    /// (verified `volume::decode`): sequence number, payload length, digest.
    /// `Err` if the device could not be read.
    fn header(&mut self, s: u64, n: u64) -> Result<Option<(u64, u64, [u8; 32])>, ()> {
        let hdr = self.io(Kind::Read, s, &[]).ok_or(())?;
        Ok(volume::decode(&hdr, n.clamp(volume::HDR_SECTORS, volume::MAX_SECTORS)))
    }

    /// The payload of the copy whose header is at `s`: `Ok(Some)` if its
    /// SHA-256 matches the header, `Ok(None)` if it does not (a torn or
    /// corrupted copy), `Err` if it could not be read at all.
    fn payload(&mut self, s: u64, plen: u64, digest: &[u8; 32]) -> Result<Option<Vec<u8>>, ()> {
        let at = s.checked_add(volume::HDR_SECTORS).ok_or(())?;
        let payload = self.read(at, plen).ok_or(())?;
        let mut h = crate::sha256::Sha256::new();
        let _ = h.update(&payload);
        Ok((h.finish() == *digest).then_some(payload))
    }
}

/// Process `k`'s saved `/data`, if it has a volume and a good copy is on it
/// (`Some(empty)` for a new volume).
///
/// The headers are read first and the half that claims the newer copy is
/// tried first, so only one payload is held at a time. A copy whose digest
/// does not match is skipped (the other half then holds the last good one).
/// A copy that cannot be read at all, because the device failed or the
/// process's share of the heap cannot hold it, is not skipped: starting
/// with an older or empty `/data` would let the next sync write over it.
/// The process then has no `/data` this run (`None`, and `has` is false).
pub fn load(k: usize) -> Option<Vec<u8>> {
    let v = vol()?;
    if let Some(d) = v.down.get_mut(k) {
        *d = false;
    }
    let halves = v.halves(k)?;
    let mut found: [Option<(u64, u64, [u8; 32])>; 2] = [None, None];
    let mut failed = false;
    for (h, &(s, n)) in halves.iter().enumerate() {
        match v.header(s, n) {
            Ok(x) => {
                if let Some(f) = found.get_mut(h) {
                    *f = x;
                }
            }
            Err(()) => failed = true,
        }
    }
    let seq_of = |x: &Option<(u64, u64, [u8; 32])>| x.as_ref().map(|c| c.0);
    let order: [usize; 2] = if seq_of(&found[1]) > seq_of(&found[0]) { [1, 0] } else { [0, 1] };
    let mut good: Option<(u8, u64, Vec<u8>)> = None;
    for h in order {
        if failed {
            break;
        }
        let (Some(&(seq, plen, digest)), Some(&(s, _))) = (found.get(h).and_then(|f| f.as_ref()), halves.get(h)) else { continue };
        match v.payload(s, plen, &digest) {
            Ok(Some(p)) => {
                good = Some((h as u8, seq, p));
                break;
            }
            Ok(None) => {}
            Err(()) => failed = true,
        }
    }
    let slot = v.newest.get_mut(k)?;
    if failed {
        *slot = None;
        if let Some(d) = v.down.get_mut(k) {
            *d = true;
        }
        crate::println!("core: process {k}: its volume could not be read (the device failed, or its share of the core's heap cannot hold the saved /data); it runs without /data, and nothing will be saved over the volume, until its next start");
        return None;
    }
    match good {
        Some((h, seq, p)) => {
            *slot = Some((h, seq));
            Some(p)
        }
        None => {
            *slot = None;
            Some(Vec::new())
        }
    }
}

/// Save `payload` as process `k`'s `/data`: into the half not holding the
/// newest good copy, payload first, header last. True once the device has
/// completed every write.
pub fn save(k: usize, payload: &[u8]) -> Result<(), i64> {
    let v = vol().ok_or(-22i64)?; // EINVAL: no volume
    // A volume whose copy could not be read at this start keeps it: with no
    // newest copy known, a save would go to the first half with sequence
    // number 1, over what may be the newest copy, and the next start would
    // load the one before it. (`sock.rs` asks `down` first too, to answer
    // EIO before building a snapshot.)
    if v.down.get(k).copied().unwrap_or(false) {
        return Err(-5); // EIO
    }
    let halves = v.halves(k).ok_or(-22i64)?;
    let (h, seq) = match v.newest.get(k).copied().flatten() {
        Some((h, seq)) => (1 - h.min(1), seq.saturating_add(1)),
        None => (0, 1),
    };
    let (s, n) = halves[h as usize];
    if payload.len() as u64 > volume::room(n.min(volume::MAX_SECTORS)) {
        return Err(-28); // ENOSPC
    }
    let mut sector = s.checked_add(volume::HDR_SECTORS).ok_or(-5i64)?;
    for c in payload.chunks(CHUNK as usize) {
        v.io(Kind::Write, sector, c).ok_or(-5i64)?; // EIO
        sector = sector.checked_add(CHUNK as u64 / 512).ok_or(-5i64)?;
    }
    // The payload is stable before the header that vouches for it is
    // written, and the header before the sync returns.
    v.flush().ok_or(-5i64)?;
    let mut d = crate::sha256::Sha256::new();
    let _ = d.update(payload);
    let hdr = volume::encode(seq, payload.len() as u64, &d.finish());
    v.io(Kind::Write, s, &hdr).ok_or(-5i64)?;
    v.flush().ok_or(-5i64)?;
    if let Some(x) = v.newest.get_mut(k) {
        *x = Some((h, seq));
    }
    Ok(())
}

// ----------------------------------------------------------- raw regions --

/// The unit a raw region is read and written in.
const BLOCK: u64 = 4096;
const BLOCK_SECTORS: u64 = BLOCK / 512;
/// Raw-region requests in flight at once (a virtio-blk request takes three
/// of the queue's 16 descriptors).
const DEPTH: usize = 4;
/// The most one virtio-blk raw-region request moves.
const VIRTIO_MAX: u32 = 128 * 1024;

/// Where the bytes of a raw-region access come from or go to: for a write,
/// fill the slice with the access's bytes from the offset given (false: the
/// app's memory could not be read); for a read, take them.
pub enum Io<'a> {
    Read(&'a mut dyn FnMut(u64, &[u8]) -> bool),
    Write(&'a mut dyn FnMut(u64, &mut [u8]) -> bool),
}

const EIO: i64 = -5;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const ENOSPC: i64 = -28;

/// Bytes in process `k`'s raw region (`None`: it has none).
pub fn region_size(k: usize) -> Option<u64> {
    let v = vol()?;
    let (_, n) = v.region(k)?;
    Some(volume::bytes(n.min(volume::MAX_SECTORS)))
}

/// Read or write `len` bytes at byte `off` of process `k`'s raw region.
/// The bytes moved (a read stops at the region's end; a write that would
/// pass it is cut short there, and one that starts at it is ENOSPC), or
/// a negative errno.
pub fn region_io(k: usize, off: u64, len: u64, io: Io) -> i64 {
    let Some(v) = vol() else { return EINVAL };
    match v.rio(k, off, len, io) {
        Ok(n) => n as i64,
        Err(e) => e,
    }
}

/// Make every completed write to process `k`'s raw region stable.
pub fn region_sync(k: usize) -> i64 {
    let Some(v) = vol() else { return EINVAL };
    if v.region(k).is_none() {
        return EINVAL;
    }
    if v.rbroken {
        return EIO;
    }
    match v.flush() {
        Some(()) => 0,
        None => EIO,
    }
}

impl Vol {
    fn region(&self, k: usize) -> Option<(u64, u64)> {
        let i = self.region_of.get(k).copied().flatten()?;
        let (s, n) = self.layout.region(i)?;
        (n <= volume::MAX_SECTORS).then_some((s, n))
    }

    /// Blocks one request may move on this device.
    fn max_blocks(&self) -> u64 {
        match &self.dev {
            Disk::Virtio(_) => VIRTIO_MAX as u64 / BLOCK,
            Disk::Nvme(d) => d.max_io() as u64 / BLOCK,
        }
    }

    /// Send a request of `blocks` blocks at disk sector `sector` from free
    /// slot `i` (`bytes`: what to write). False, with the slot free again,
    /// if the device would not take it now.
    fn rsubmit(&mut self, i: usize, kind: Kind, sector: u64, blocks: u64, bytes: Option<&[u8]>, rel: u64) -> bool {
        let Some(slot) = self.slots.get_mut(i) else { return false };
        let Some(Req { hdr, data, status }) = slot.req.take() else { return false };
        let len = (blocks * BLOCK) as u32;
        if len == 0 || len > data.get_len() {
            slot.req = Some(Req { hdr, data, status });
            return false;
        }
        let (mut part, rest) = data.split(len);
        if let Some(b) = bytes {
            if b.len() as u64 != len as u64 {
                // Cannot happen: the caller builds whole blocks.
                slot.req = Some(rejoin(hdr, part, rest, status));
                return false;
            }
            part.write_at(&mut self.bus, 0, b);
        }
        let ok = match &mut self.dev {
            Disk::Virtio(dev) => match dev.submit(&mut self.bus, kind, sector, Req { hdr, data: part, status }) {
                Ok(_) => true,
                Err(Req { hdr, data, status }) => {
                    slot.req = Some(rejoin(hdr, data, rest, status));
                    return false;
                }
            },
            Disk::Nvme(dev) => {
                let k = match kind {
                    Kind::Read => nvme::Kind::Read,
                    _ => nvme::Kind::Write,
                };
                match dev.submit(&mut self.bus, k, sector, part, slot.list.take()) {
                    Ok(_) => {
                        slot.held = Some((hdr, status));
                        true
                    }
                    Err((data, list)) => {
                        slot.list = list;
                        slot.req = Some(rejoin(hdr, data, rest, status));
                        return false;
                    }
                }
            }
        };
        if ok {
            slot.rest = Some(rest);
            slot.job = Some((rel, blocks));
        }
        ok
    }

    /// Wait for one raw-region request to complete: its slot, whether it
    /// worked, and for a read the bytes. `None` if the device broke or did
    /// not answer in time (then no more raw I/O is done).
    fn rwait(&mut self) -> Option<(usize, bool, Option<Vec<u8>>)> {
        let start = arch::now_us();
        let mut looked = 0u64;
        loop {
            let done: Option<(DmaBuf, DmaBuf, DmaBuf, bool, bool)> = match &mut self.dev {
                Disk::Virtio(dev) => match dev.poll(&mut self.bus) {
                    Completion::Empty => None,
                    Completion::Done { ticket, status, .. } => {
                        let Req { hdr, data, status: st } = ticket.req;
                        Some((hdr, data, st, matches!(status, Status::Ok), matches!(ticket.kind, Kind::Read)))
                    }
                    Completion::DeviceBug(_) | Completion::Broken => {
                        self.rbroken = true;
                        return None;
                    }
                },
                Disk::Nvme(dev) => match dev.poll(&mut self.bus) {
                    nvme::Completion::Empty => None,
                    nvme::Completion::Done { ticket, status, .. } => {
                        let read = matches!(ticket.kind, nvme::Kind::Read);
                        let addr = ticket.data.get_addr();
                        let i = self.slots.iter().position(|s| s.addr == addr)?;
                        let slot = self.slots.get_mut(i)?;
                        slot.list = ticket.list;
                        let (hdr, st) = slot.held.take()?;
                        Some((hdr, ticket.data, st, status == 0, read))
                    }
                    nvme::Completion::DeviceBug(_) | nvme::Completion::Broken => {
                        self.rbroken = true;
                        return None;
                    }
                },
            };
            let Some((hdr, mut data, st, ok, read)) = done else {
                if arch::now_us().saturating_sub(start) > TIMEOUT_US {
                    self.rbroken = true;
                    return None;
                }
                crate::disk_waiting(&mut looked);
                core::hint::spin_loop();
                continue;
            };
            let addr = data.get_addr();
            let bytes = (read && ok).then(|| data.read_all(&mut self.bus));
            let i = self.slots.iter().position(|s| s.addr == addr)?;
            let slot = self.slots.get_mut(i)?;
            let rest = slot.rest.take()?;
            slot.req = Some(rejoin(hdr, data, rest, st));
            return Some((i, ok, bytes));
        }
    }

    /// One block at region block `rel`, read now (nothing else in flight).
    fn rblock(&mut self, start: u64, n: u64, rel: u64) -> Result<Vec<u8>, i64> {
        let sector = volume::at(start, n, rel * BLOCK_SECTORS, BLOCK_SECTORS).ok_or(EINVAL)?;
        if !self.rsubmit(0, Kind::Read, sector, 1, None, rel) {
            return Err(EIO);
        }
        match self.rwait() {
            Some((i, true, Some(b))) => {
                if let Some(s) = self.slots.get_mut(i) {
                    s.job = None;
                }
                Ok(b)
            }
            Some((i, _, _)) => {
                if let Some(s) = self.slots.get_mut(i) {
                    s.job = None;
                }
                Err(EIO)
            }
            None => Err(EIO),
        }
    }

    fn rio(&mut self, k: usize, off: u64, len: u64, mut io: Io) -> Result<u64, i64> {
        let (start, n) = self.region(k).ok_or(EINVAL)?;
        if self.rbroken || self.slots.is_empty() {
            return Err(EIO);
        }
        let size = volume::bytes(n);
        let write = matches!(io, Io::Write(_));
        if off >= size {
            return if write && len > 0 { Err(ENOSPC) } else { Ok(0) };
        }
        let len = len.min(size - off);
        if len == 0 {
            return Ok(0);
        }
        let end = off + len;
        let (b0, b1) = (off / BLOCK, end.div_ceil(BLOCK));
        // A write that covers part of its first or last block keeps the
        // rest of that block: read it first.
        let head = if write && off % BLOCK != 0 { Some(self.rblock(start, n, b0)?) } else { None };
        let tail = if write && end % BLOCK != 0 {
            if b1 - 1 == b0 && head.is_some() { head.clone() } else { Some(self.rblock(start, n, b1 - 1)?) }
        } else {
            None
        };
        let max = self.max_blocks();
        let mut next = b0;
        let mut inflight = 0usize;
        let mut err: Option<i64> = None;
        loop {
            // Fill every free slot.
            while err.is_none() && next < b1 {
                let Some(i) = self.slots.iter().position(|s| s.req.is_some()) else { break };
                let cnt = b1.saturating_sub(next).min(max);
                let Some(sector) = volume::at(start, n, next.saturating_mul(BLOCK_SECTORS), cnt.saturating_mul(BLOCK_SECTORS)) else {
                    err = Some(EINVAL);
                    break;
                };
                // Bytes `base .. base + span` of the region; at most 128 KiB.
                let base = next.saturating_mul(BLOCK);
                let span = cnt.saturating_mul(BLOCK);
                let submitted = match &mut io {
                    Io::Write(fill) => {
                        let mut piece = vec![0u8; span as usize];
                        if next == b0 {
                            if let Some(h) = &head {
                                copy(&mut piece, h);
                            }
                        }
                        if next.saturating_add(cnt) == b1 {
                            if let Some(t) = &tail {
                                let at = span.saturating_sub(BLOCK) as usize;
                                if let Some(d) = piece.get_mut(at..) {
                                    copy(d, t);
                                }
                            }
                        }
                        let lo = off.max(base);
                        let hi = end.min(base.saturating_add(span));
                        let Some(dst) = piece.get_mut(lo.saturating_sub(base) as usize..hi.saturating_sub(base) as usize) else {
                            err = Some(EINVAL);
                            break;
                        };
                        if !fill(lo.saturating_sub(off), dst) {
                            err = Some(EFAULT);
                            break;
                        }
                        self.rsubmit(i, Kind::Write, sector, cnt, Some(&piece), next)
                    }
                    Io::Read(_) => self.rsubmit(i, Kind::Read, sector, cnt, None, next),
                };
                if !submitted {
                    if inflight == 0 {
                        err = Some(EIO);
                    }
                    break;
                }
                inflight = inflight.saturating_add(1);
                next = next.saturating_add(cnt);
            }
            if inflight == 0 {
                break;
            }
            let Some((i, ok, bytes)) = self.rwait() else { return Err(EIO) };
            inflight = inflight.saturating_sub(1);
            let job = self.slots.get_mut(i).and_then(|s| s.job.take());
            if !ok {
                err.get_or_insert(EIO);
                continue;
            }
            if let (Io::Read(put), Some(b), Some((rel, cnt))) = (&mut io, bytes, job) {
                let base = rel.saturating_mul(BLOCK);
                let lo = off.max(base);
                let hi = end.min(base.saturating_add(cnt.saturating_mul(BLOCK)));
                let src = b.get(lo.saturating_sub(base) as usize..hi.saturating_sub(base) as usize);
                if err.is_none() && lo < hi && !src.is_some_and(|src| put(lo.saturating_sub(off), src)) {
                    err = Some(EFAULT);
                }
            }
        }
        match err {
            Some(e) => Err(e),
            None => Ok(len),
        }
    }
}

/// Copy as much of `src` as fits at the start of `dst`.
fn copy(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d = *s;
    }
}

/// A slot's buffers whole again, after a request used part of its data buffer.
fn rejoin(hdr: DmaBuf, data: DmaBuf, rest: DmaBuf, status: DmaBuf) -> Req {
    match DmaBuf::join(data, rest) {
        Ok(d) => Req { hdr, data: d, status },
        // Cannot happen: `rest` is what `split` left after `data`. The
        // slot then works with the smaller buffer.
        Err((d, _)) => Req { hdr, data: d, status },
    }
}
