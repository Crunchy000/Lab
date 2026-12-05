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
//! Durability: a write counts as done when the device completes it. The
//! driver does not negotiate a cache flush yet, so the disk must be
//! write-through (QEMU `cache=writethrough` or `directsync`).

use alloc::vec;
use alloc::vec::Vec;

use crate::arch;
use crate::blk::{BlkDev, Completion, Kind, Req, Status, SECTOR};
use crate::hw::{Bus, DmaAlloc, Transport};
use crate::volume::{self, Layout};

const CHUNK: u32 = 8 * SECTOR; // 4 KiB per request
const TIMEOUT_US: u64 = 5_000_000;

struct Vol {
    bus: Bus,
    dev: BlkDev,
    req: Option<Req>,
    layout: Layout,
    /// Per process: the newest good copy's half and sequence number.
    newest: Vec<Option<(u8, u64)>>,
    /// Which process has which volume (index into `layout`).
    slot_of: Vec<Option<usize>>,
}

static mut VOL: Option<Vol> = None;

fn vol() -> Option<&'static mut Vol> {
    // SAFETY: called only by the core under its lock (system calls and boot).
    unsafe { (*core::ptr::addr_of_mut!(VOL)).as_mut() }
}

/// Bring up the disk and lay out the volumes: `kib[k]` for process `k`
/// (`None`: no volume). A message for the boot log, or why not.
pub fn init(alloc: &mut DmaAlloc, kib: &[Option<u64>]) -> Result<alloc::string::String, &'static str> {
    if kib.iter().all(|k| k.is_none()) {
        return Err("no process asked for a volume");
    }
    // SAFETY: this bus touches only the block device's registers.
    let mut bus = unsafe { Bus::guest() };
    let t = Transport::find_blk(&mut bus).ok_or("no virtio-blk device")?;
    let dev = BlkDev::init(&mut bus, t, alloc).map_err(|_| "virtio-blk init failed")?;
    let req = Req {
        hdr: alloc.alloc(16, 16).ok_or("no DMA memory")?,
        data: alloc.alloc(CHUNK, 4096).ok_or("no DMA memory")?,
        status: alloc.alloc(1, 1).ok_or("no DMA memory")?,
    };
    let mut sizes = Vec::new();
    let mut slot_of = Vec::new();
    for k in kib {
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
    let cap = dev.capacity();
    let layout = Layout::new(&sizes, cap.min(volume::MAX_SECTORS)).ok_or("the volumes do not fit on the disk")?;
    let n = kib.len();
    unsafe { *core::ptr::addr_of_mut!(VOL) = Some(Vol { bus, dev, req: Some(req), layout, newest: vec![None; n], slot_of }) };
    Ok(alloc::format!("{} sectors, {} volume(s)", cap, sizes.len()))
}

/// Process `k` has a volume.
pub fn has(k: usize) -> bool {
    vol().is_some_and(|v| v.slot_of.get(k).copied().flatten().is_some())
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
        if let Err(r) = self.dev.submit(&mut self.bus, kind, sector, req) {
            self.req = Some(r);
            return None;
        }
        let start = arch::now_us();
        loop {
            match self.dev.poll(&mut self.bus) {
                Completion::Empty => {
                    if arch::now_us().saturating_sub(start) > TIMEOUT_US {
                        return None; // the buffers stay with the device; the volume is gone
                    }
                    core::hint::spin_loop();
                }
                Completion::Done { mut ticket, status, .. } => {
                    let out = match kind {
                        Kind::Read => ticket.req.data.read_all(&mut self.bus),
                        Kind::Write => Vec::new(),
                    };
                    self.req = Some(ticket.req);
                    return matches!(status, Status::Ok).then_some(out);
                }
                Completion::DeviceBug(_) | Completion::Broken => return None,
            }
        }
    }

    /// `n` bytes from `sector` on, read 4 KiB at a time.
    fn read(&mut self, sector: u64, n: u64) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let mut s = sector;
        while (out.len() as u64) < n {
            let b = self.io(Kind::Read, s, &[])?;
            out.extend_from_slice(&b);
            s = s.checked_add(CHUNK as u64 / 512)?;
        }
        out.truncate(n as usize);
        Some(out)
    }

    /// The good copy in half `(s, n)`: (sequence number, payload).
    fn copy_in(&mut self, s: u64, n: u64) -> Option<(u64, Vec<u8>)> {
        let hdr = self.io(Kind::Read, s, &[])?;
        let (seq, plen, digest) = volume::decode(&hdr, n.clamp(volume::HDR_SECTORS, volume::MAX_SECTORS))?;
        let payload = self.read(s.checked_add(volume::HDR_SECTORS)?, plen)?;
        let mut h = crate::sha256::Sha256::new();
        let _ = h.update(&payload);
        (h.finish() == digest).then_some((seq, payload))
    }
}

/// Process `k`'s saved `/data`, if it has a volume and a good copy is on it
/// (`Some(empty)` for a new volume).
pub fn load(k: usize) -> Option<Vec<u8>> {
    let v = vol()?;
    let halves = v.halves(k)?;
    let mut best: Option<(u8, u64, Vec<u8>)> = None;
    for (h, &(s, n)) in halves.iter().enumerate() {
        if let Some((seq, p)) = v.copy_in(s, n) {
            if best.as_ref().is_none_or(|b| seq > b.1) {
                best = Some((h as u8, seq, p));
            }
        }
    }
    let slot = v.newest.get_mut(k)?;
    match best {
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
