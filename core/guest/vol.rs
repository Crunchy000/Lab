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
//! instance), the first namespace of an NVMe controller (verified
//! `src/nvme.rs`).
//!
//! Durability: a write counts as done when the device completes it. The
//! virtio-blk driver does not negotiate a cache flush yet, so that disk must
//! be write-through (QEMU `cache=writethrough` or `directsync`); on NVMe
//! every write is sent with Force Unit Access.

use alloc::vec;
use alloc::vec::Vec;

use crate::arch;
use crate::blk::{BlkDev, Completion, Kind, Req, Status, SECTOR};
use crate::hw::{Bus, DmaAlloc, NvmeRegs, Transport};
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
    /// Per process: a VM's raw disk (`raw`), not copies of `/data`.
    raw: Vec<bool>,
}

static mut VOL: Option<Vol> = None;

fn vol() -> Option<&'static mut Vol> {
    // SAFETY: called only by the core under its lock (system calls and boot).
    unsafe { (*core::ptr::addr_of_mut!(VOL)).as_mut() }
}

/// Bring up the disk and lay out the volumes: `kib[k]` for process `k`
/// (`None`: no volume); for a VM (`raw[k]`) that many KiB of raw disk,
/// otherwise room for two copies of that much `/data`. A message for the
/// boot log, or why not.
pub fn init(alloc: &mut DmaAlloc, kib: &[Option<u64>], raw: &[bool]) -> Result<alloc::string::String, &'static str> {
    if kib.iter().all(|k| k.is_none()) {
        return Err("no process asked for a volume");
    }
    // SAFETY: this bus touches only the block device's registers.
    let mut bus = unsafe { Bus::guest() };
    let (dev, what) = match Transport::find_blk(&mut bus) {
        Some(t) => (Disk::Virtio(BlkDev::init(&mut bus, t, alloc).map_err(|_| "virtio-blk init failed")?), "virtio-blk disk"),
        None => {
            let r = NvmeRegs::find(&mut bus).ok_or("no virtio-blk device and no NVMe controller")?;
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
            (Disk::Nvme(d), "NVMe disk")
        }
    };
    let req = Req {
        hdr: alloc.alloc(16, 16).ok_or("no DMA memory")?,
        data: alloc.alloc(CHUNK, 4096).ok_or("no DMA memory")?,
        status: alloc.alloc(1, 1).ok_or("no DMA memory")?,
    };
    let mut sizes = Vec::new();
    let mut slot_of = Vec::new();
    for (p, k) in kib.iter().enumerate() {
        match k {
            Some(kib) if raw.get(p).copied().unwrap_or(false) => {
                slot_of.push(Some(sizes.len()));
                // Whole 4 KiB requests, at least one.
                sizes.push(kib.saturating_mul(1024).div_ceil(CHUNK as u64).max(1).saturating_mul(CHUNK as u64 / 512));
            }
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
    let cap = match &dev {
        Disk::Virtio(d) => d.capacity(),
        Disk::Nvme(d) => d.capacity(),
    };
    let layout = Layout::new(&sizes, cap.min(volume::MAX_SECTORS)).ok_or("the volumes do not fit on the disk")?;
    let n = kib.len();
    unsafe { *core::ptr::addr_of_mut!(VOL) = Some(Vol { bus, dev, req: Some(req), spare: None, layout, newest: vec![None; n], slot_of, down: vec![false; n], raw: (0..n).map(|k| raw.get(k).copied().unwrap_or(false)).collect() }) };
    Ok(alloc::format!("{what}, {} sectors, {} volume(s)", cap, sizes.len()))
}

/// Process `k` has a volume for `/data` (a VM's raw disk is not one).
pub fn has(k: usize) -> bool {
    vol().is_some_and(|v| v.slot_of.get(k).copied().flatten().is_some() && !v.down.get(k).copied().unwrap_or(false) && !v.raw.get(k).copied().unwrap_or(false))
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

/// VM `k`'s volume as a raw disk: its whole region, in sectors (a multiple
/// of 8). A VM's volume holds no saved copies: the guest's own file system
/// is on it.
pub fn raw_sectors(k: usize) -> Option<u64> {
    let v = vol()?;
    if !v.raw.get(k).copied().unwrap_or(false) {
        return None;
    }
    let i = v.slot_of.get(k).copied().flatten()?;
    v.layout.region(i).map(|(_, n)| n)
}

/// One 4 KiB block of VM `k`'s raw disk at `sector` (from the start of its
/// region; a multiple of 8, the block inside the region) read into or
/// written from `buf`. False if not, or the device fails.
pub fn raw(k: usize, write: bool, sector: u64, buf: &mut [u8]) -> bool {
    if buf.len() != CHUNK as usize || sector % 8 != 0 {
        return false;
    }
    let Some(v) = vol() else { return false };
    if !v.raw.get(k).copied().unwrap_or(false) {
        return false;
    }
    let Some((s, n)) = v.slot_of.get(k).copied().flatten().and_then(|i| v.layout.region(i)) else { return false };
    if sector.checked_add(8).is_none_or(|e| e > n) {
        return false;
    }
    let Some(at) = s.checked_add(sector) else { return false };
    if write {
        v.io(Kind::Write, at, buf).is_some()
    } else {
        match v.io(Kind::Read, at, &[]) {
            Some(b) if b.len() == buf.len() => {
                for (d, x) in buf.iter_mut().zip(b) {
                    *d = x;
                }
                true
            }
            _ => false,
        }
    }
}

/// Bytes process `k`'s volume holds at most.
pub fn room(k: usize) -> u64 {
    let Some(v) = vol() else { return 0 };
    if v.raw.get(k).copied().unwrap_or(false) {
        return 0;
    }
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
                };
                let Req { hdr, data, status } = req;
                if let Err(data) = dev.submit(&mut self.bus, k, sector, data) {
                    self.req = Some(Req { hdr, data, status });
                    return None;
                }
                // The header and status buffers stay here while the device
                // holds the data buffer.
                self.spare = Some((hdr, status));
            }
        }
        let start = arch::now_us();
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
                    core::hint::spin_loop();
                }
                Some((mut req, ok)) => {
                    let out = match kind {
                        Kind::Read => req.data.read_all(&mut self.bus),
                        Kind::Write => Vec::new(),
                    };
                    self.req = Some(req);
                    return ok.then_some(out);
                }
            }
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
    // A VM's volume is its raw disk (`raw`), not saved copies of /data.
    if v.raw.get(k).copied().unwrap_or(false) {
        return None;
    }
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
    if v.raw.get(k).copied().unwrap_or(false) {
        return Err(-22);
    }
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
    let mut d = crate::sha256::Sha256::new();
    let _ = d.update(payload);
    let hdr = volume::encode(seq, payload.len() as u64, &d.finish());
    v.io(Kind::Write, s, &hdr).ok_or(-5i64)?;
    if let Some(x) = v.newest.get_mut(k) {
        *x = Some((h, seq));
    }
    Ok(())
}
