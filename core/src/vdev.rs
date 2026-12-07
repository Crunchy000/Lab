//! Verified device side of a VM (`guest/vm.rs`): what the hypervisor's
//! virtio devices, its virtual GIC and its PSCI do on a guest's behalf.
//!
//! Stage 2 (`stage2.rs`) keeps a guest's own loads and stores inside its
//! RAM. The devices are different: the console, the disk and the network
//! card read and write the guest's memory with the core's privileges, at
//! addresses the guest wrote into its rings, so stage 2 does not stop them.
//! A device that followed a bad address would be a confused deputy: the
//! guest could have it read or overwrite the core, another process or
//! another VM, or fault the core. Proven here, for every value the guest
//! can put in its rings and registers:
//!
//! * **Guest memory.** Every byte a device reads or writes for a guest lies
//!   in that guest's RAM, `[RAM_IPA, RAM_IPA + ram)`, and is reached
//!   through the guest's window at the same offset. The only code that
//!   touches the window is `window_rd` and `window_wr` (TRUSTED, below),
//!   and their `requires` is that the offset is inside the RAM: Verus
//!   checks it at every call. `Gmem::at` is the one bounds check, exact in
//!   both directions (`holds`).
//! * **Rings.** A descriptor chain (`walk`) has at most `MAX_CHAIN`
//!   descriptors and no more than the queue has, every buffer it returns
//!   is inside the guest's RAM, and it has no flags but NEXT and WRITE. The avail and used rings are
//!   read and written only at their slots `< num` (`next_avail`,
//!   `put_used`). Copies to and from a chain's buffers (`gather`,
//!   `scatter`, `frame`) stay inside the buffers. Every loop here ends,
//!   with its bound proven: a guest cannot keep a core in a device.
//! * **Disk.** A request the device accepts (`blk_span`) is whole 4 KiB
//!   blocks, block-aligned, inside the guest's own disk of `cap` sectors.
//! * **vCPUs.** An SGI a guest sends (`sgi_targets`) and a vCPU it starts or
//!   asks about with PSCI (`psci_target`) is one of its own vCPUs, `< ncpu`.
//!   A trapped data access (`decode_abort`) names a register `x0..x30` or
//!   `xzr` and a size of 1, 2, 4 or 8 bytes, with its mask.
//! * **No panic.** All of this is verified code: the panic audit
//!   (`tools/panic_audit.py`) counts its sites as proven unreachable.
//!
//! Trusted (`guest/vm.rs`, `load`): the guest's window at `mmu::APP_START`
//! is open read-write over exactly its RAM, `ram` bytes on its own units in
//! order (`stage2::build` maps the same units at `RAM_IPA`, and `load`
//! checks `ram` is their size), and is the one installed while the device
//! runs (the device runs on the vCPU's thread, under its process's tables).

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

use crate::mmu::{APP_SIZE, APP_START, MAX_UNITS};
use crate::stage2::RAM_IPA;

verus! {

/// The most RAM a guest has: all the units a process may have.
pub const RAM_MAX: u64 = 0x3800_0000;

pub proof fn lemma_ram_max()
    ensures
        RAM_MAX == MAX_UNITS * APP_SIZE,
        APP_START + RAM_MAX <= u64::MAX,
{
}

// ------------------------------------------------------- guest memory ---

/// `[addr, addr + len)` is guest RAM, for a guest with `ram` bytes of it.
pub open spec fn holds(ram: u64, addr: u64, len: u64) -> bool {
    &&& RAM_IPA <= addr
    &&& addr - RAM_IPA + len <= ram
}

/// A guest's RAM, as the devices reach it.
pub struct Gmem {
    /// Bytes of RAM: what `load` opened the window over.
    pub ram: u64,
}

/// TRUSTED: byte `off` of the guest's RAM, through its window. The only
/// read of guest memory by a device.
#[verifier::external_body]
fn window_rd(mem: &Gmem, off: u64) -> u8
    requires
        off < mem.ram,
        mem.ram <= RAM_MAX,
{
    #[cfg(target_os = "none")]
    let b = unsafe { core::ptr::read_volatile(APP_START.wrapping_add(off) as *const u8) };
    // On the host (the fuzz targets in `../fuzz`), the window is the crate's
    // model of the process's memory, which records every access.
    #[cfg(not(target_os = "none"))]
    let b = crate::machine::raw_read(APP_START.wrapping_add(off), 1)[0];
    b
}

/// TRUSTED: write byte `off` of the guest's RAM, through its window. The
/// only write to guest memory by a device.
#[verifier::external_body]
fn window_wr(mem: &Gmem, off: u64, b: u8)
    requires
        off < mem.ram,
        mem.ram <= RAM_MAX,
{
    #[cfg(target_os = "none")]
    unsafe { core::ptr::write_volatile(APP_START.wrapping_add(off) as *mut u8, b) };
    #[cfg(not(target_os = "none"))]
    crate::machine::raw_write(APP_START.wrapping_add(off), &[b]);
}

/// TRUSTED: the device's writes to the guest's memory are seen before the
/// ones that follow (the used ring's entry before its index).
#[verifier::external_body]
pub fn fence() {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("dmb ish", options(nostack))
    };
}

impl Gmem {
    /// The window offset of `[ipa, ipa + len)`, if all of it is guest RAM.
    pub fn at(&self, ipa: u64, len: u64) -> (r: Option<u64>)
        ensures
            r.is_some() == (self.ram <= RAM_MAX && holds(self.ram, ipa, len)),
            r.is_some() ==> r.unwrap() == ipa - RAM_IPA,
    {
        if self.ram > RAM_MAX || ipa < RAM_IPA {
            return None;
        }
        let off = ipa - RAM_IPA;
        if len > self.ram || off > self.ram - len {
            return None;
        }
        Some(off)
    }

    /// Is `[ipa, ipa + len)` guest RAM?
    pub fn fits(&self, ipa: u64, len: u64) -> (r: bool)
        ensures
            r == (self.ram <= RAM_MAX && holds(self.ram, ipa, len)),
    {
        self.at(ipa, len).is_some()
    }

    /// The little-endian value of the `n` bytes (1 to 8) at `ipa`, if they
    /// are guest RAM.
    pub fn rd(&self, ipa: u64, n: u64) -> (r: Option<u64>)
        ensures
            r.is_some() == (1 <= n <= 8 && self.ram <= RAM_MAX && holds(self.ram, ipa, n)),
    {
        if n < 1 || n > 8 {
            return None;
        }
        let off = match self.at(ipa, n) {
            Some(o) => o,
            None => return None,
        };
        let mut v: u64 = 0;
        let mut i: u64 = 0;
        while i < n
            invariant
                1 <= n <= 8,
                i <= n,
                off + n <= self.ram,
                self.ram <= RAM_MAX,
            decreases n - i,
        {
            let b = window_rd(self, off + i);
            v = v | (b as u64) << (8 * i);
            i = i + 1;
        }
        Some(v)
    }

    /// Write the low `n` bytes (1 to 8) of `v` at `ipa`, little-endian.
    /// False, writing nothing, if they are not all guest RAM.
    pub fn wr(&self, ipa: u64, n: u64, v: u64) -> (r: bool)
        ensures
            r == (1 <= n <= 8 && self.ram <= RAM_MAX && holds(self.ram, ipa, n)),
    {
        if n < 1 || n > 8 {
            return false;
        }
        let off = match self.at(ipa, n) {
            Some(o) => o,
            None => return false,
        };
        let mut i: u64 = 0;
        while i < n
            invariant
                1 <= n <= 8,
                i <= n,
                off + n <= self.ram,
                self.ram <= RAM_MAX,
            decreases n - i,
        {
            window_wr(self, off + i, (v >> (8 * i)) as u8);
            i = i + 1;
        }
        true
    }
}

// -------------------------------------------------------------- rings ---

/// One virtqueue as the guest set it up (virtio 1.2 §2.7, split rings).
#[derive(Clone, Copy)]
pub struct Queue {
    pub num: u16,
    pub ready: bool,
    pub desc: u64,
    pub avail: u64,
    pub used: u64,
    /// The next avail ring entry the device has not taken.
    pub next: u16,
}

pub const NO_QUEUE: Queue = Queue { num: 0, ready: false, desc: 0, avail: 0, used: 0, next: 0 };

/// One descriptor of a chain, as read (once) from the guest's table.
#[derive(Clone, Copy)]
pub struct Desc {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
}

pub const DESC_NEXT: u16 = 1;
pub const DESC_WRITE: u16 = 2;
/// The longest chain a device takes: a disk request is a header, its data
/// and a status byte.
pub const MAX_CHAIN: usize = 16;

/// Every descriptor of `c` is a buffer in the guest's RAM, with no flags
/// but NEXT and WRITE.
pub open spec fn chain_ok(ram: u64, c: Seq<Desc>) -> bool {
    forall|j: int|
        0 <= j < c.len() ==> {
            &&& holds(ram, #[trigger] c[j].addr, c[j].len as u64)
            &&& c[j].flags & 0xfffc == 0
        }
}

/// The chain from descriptor `head` of `q`. `None` if a descriptor index
/// is past the queue, the chain is longer than the queue or `MAX_CHAIN`, a
/// descriptor is indirect or has a flag we do not know, or a descriptor or
/// its buffer is outside the guest's RAM.
pub fn walk(mem: &Gmem, q: &Queue, head: u64) -> (r: Option<Vec<Desc>>)
    ensures
        r.is_some() ==> {
            let c = r.unwrap()@;
            &&& 1 <= c.len() <= MAX_CHAIN
            &&& c.len() <= q.num
            &&& chain_ok(mem.ram, c)
        },
{
    let num = q.num as u64;
    let lim: u64 = if num < MAX_CHAIN as u64 { num } else { MAX_CHAIN as u64 };
    let mut out: Vec<Desc> = Vec::new();
    let mut i = head;
    let mut n: u64 = 0;
    while n < lim
        invariant
            lim <= MAX_CHAIN,
            lim <= num,
            num == q.num,
            n <= lim,
            out@.len() == n,
            chain_ok(mem.ram, out@),
        decreases lim - n,
    {
        if i >= num {
            return None;
        }
        // Entry i of the descriptor table: 16 bytes at desc + 16 i.
        let d = q.desc.wrapping_add(i * 16);
        let addr = match mem.rd(d, 8) {
            Some(a) => a,
            None => return None,
        };
        let len = match mem.rd(d.wrapping_add(8), 4) {
            Some(l) => l as u32,
            None => return None,
        };
        let flags = match mem.rd(d.wrapping_add(12), 2) {
            Some(f) => f as u16,
            None => return None,
        };
        let next = match mem.rd(d.wrapping_add(14), 2) {
            Some(x) => x,
            None => return None,
        };
        if flags & 0xfffc != 0 {
            return None;  // indirect (not offered) or unknown
        }
        if !mem.fits(addr, len as u64) {
            return None;
        }
        out.push(Desc { addr, len, flags });
        proof {
            assert(out@[n as int].addr == addr);
            assert(chain_ok(mem.ram, out@));
        }
        if flags & DESC_NEXT == 0 {
            return Some(out);
        }
        i = next;
        n = n + 1;
    }
    None
}

/// What the avail ring holds next.
pub enum Avail {
    /// Nothing new.
    Empty,
    /// The ring is outside the guest's RAM: the device stops.
    Bad,
    /// The head of the next chain, and its slot.
    Head(u64),
}

/// The next chain the guest made available on `q` (its slot is
/// `q.next % num`, inside the ring). A queue of no entries has none.
pub fn next_avail(mem: &Gmem, q: &Queue) -> (r: Avail) {
    let num = q.num as u64;
    if num == 0 {
        return Avail::Empty;
    }
    let idx = match mem.rd(q.avail.wrapping_add(2), 2) {
        Some(x) => x,
        None => return Avail::Bad,
    };
    if idx as u16 == q.next {
        return Avail::Empty;
    }
    let slot = (q.next as u64) % num;
    assert(slot < num && num <= 0xffff);
    match mem.rd(q.avail.wrapping_add(4).wrapping_add(slot * 2), 2) {
        Some(h) => Avail::Head(h),
        None => Avail::Bad,
    }
}

/// Return chain `head` to the guest on `q`'s used ring, `written` bytes
/// written into it: the entry at slot `idx % num`, then the index. False
/// if the ring is outside the guest's RAM (or the queue has no entries).
pub fn put_used(mem: &Gmem, q: &Queue, head: u64, written: u64) -> bool {
    let num = q.num as u64;
    if num == 0 {
        return false;
    }
    let idx = match mem.rd(q.used.wrapping_add(2), 2) {
        Some(x) => x,
        None => return false,
    };
    let slot = idx % num;
    assert(slot < num && num <= 0xffff);
    let e = q.used.wrapping_add(4).wrapping_add(slot * 8);
    if !(mem.wr(e, 4, head) && mem.wr(e.wrapping_add(4), 4, written)) {
        return false;
    }
    fence();
    mem.wr(q.used.wrapping_add(2), 2, idx.wrapping_add(1) & 0xffff)
}

/// Copy `buf.len()` bytes from the guest's buffers `data`, taken as one
/// run of bytes, starting `off` bytes in. False if the run is shorter or a
/// buffer is not guest RAM. Every byte read is in a buffer of `data`.
pub fn gather(mem: &Gmem, data: &[Desc], off: u64, buf: &mut Vec<u8>) -> (r: bool)
    ensures
        final(buf)@.len() == old(buf)@.len(),
{
    let n = buf.len() as u64;
    let mut base: u64 = 0;  // offset of the current buffer in the run
    let mut i: u64 = 0;
    let mut k: usize = 0;
    while k < data.len()
        invariant
            i <= n,
            n == buf@.len(),
            buf@.len() == old(buf)@.len(),
        decreases data@.len() - k,
    {
        let d = data[k];
        let len = d.len as u64;
        while i < n
            invariant
                i <= n,
                n == buf@.len(),
                buf@.len() == old(buf)@.len(),
            decreases n - i,
        {
            let at = off.wrapping_add(i);
            if at < base || at - base >= len {
                break;
            }
            // at - base < len: inside buffer d.
            match mem.rd(d.addr.wrapping_add(at - base), 1) {
                Some(v) => buf.set(i as usize, v as u8),
                None => return false,
            }
            i = i + 1;
        }
        base = base.wrapping_add(len);
        k = k + 1;
    }
    i == n
}

/// Copy `buf` into the guest's buffers `data`, taken as one run of bytes,
/// from `off` bytes in. False if the run is shorter or a buffer is not
/// guest RAM.
pub fn scatter(mem: &Gmem, data: &[Desc], off: u64, buf: &[u8]) -> bool {
    let n = buf.len() as u64;
    let mut base: u64 = 0;
    let mut i: u64 = 0;
    let mut k: usize = 0;
    while k < data.len()
        invariant
            i <= n,
            n == buf@.len(),
        decreases data@.len() - k,
    {
        let d = data[k];
        let len = d.len as u64;
        while i < n
            invariant
                i <= n,
                n == buf@.len(),
            decreases n - i,
        {
            let at = off.wrapping_add(i);
            if at < base || at - base >= len {
                break;
            }
            if !mem.wr(d.addr.wrapping_add(at - base), 1, buf[i as usize] as u64) {
                return false;
            }
            i = i + 1;
        }
        base = base.wrapping_add(len);
        k = k + 1;
    }
    i == n
}

/// `virtio_net_hdr` with VERSION_1: 12 bytes before each frame.
pub const NET_HDR: u64 = 12;
pub const MAX_FRAME: usize = 1514;

/// The frame a transmit chain carries, without its header: everything the
/// device reads, at most one Ethernet frame. `None` if longer, or a buffer
/// is not guest RAM.
pub fn frame(mem: &Gmem, chain: &[Desc]) -> (r: Option<Vec<u8>>)
    ensures
        r.is_some() ==> r.unwrap()@.len() <= MAX_FRAME,
{
    let mut f: Vec<u8> = Vec::new();
    let mut skip: u64 = NET_HDR;
    let mut k: usize = 0;
    while k < chain.len()
        invariant
            f@.len() <= MAX_FRAME,
        decreases chain@.len() - k,
    {
        let d = chain[k];
        if d.flags & DESC_WRITE == 0 {
            let len = d.len as u64;
            let mut j: u64 = 0;
            while j < len
                invariant
                    f@.len() <= MAX_FRAME,
                decreases len - j,
            {
                if skip > 0 {
                    skip = skip - 1;
                } else {
                    if f.len() >= MAX_FRAME {
                        return None;
                    }
                    match mem.rd(d.addr.wrapping_add(j), 1) {
                        Some(b) => f.push(b as u8),
                        None => return None,
                    }
                }
                j = j + 1;
            }
        }
        k = k + 1;
    }
    Some(f)
}

// --------------------------------------------------------------- disk ---

/// The disk's block: requests are whole blocks of it.
pub const CHUNK: u64 = 4096;
/// Sectors (512 bytes) to a block.
pub const SECTORS: u64 = 8;

/// The blocks a request of `total` bytes at `sector` covers, on a disk of
/// `cap` sectors: `Some(b)` only if it is `b` whole blocks, starts on a
/// block, and ends inside the disk.
pub fn blk_span(sector: u64, total: u64, cap: u64) -> (r: Option<u64>)
    ensures
        r.is_some() ==> {
            let b = r.unwrap();
            &&& total == b * CHUNK
            &&& sector % SECTORS == 0
            &&& sector + b * SECTORS <= cap
        },
{
    if total % CHUNK != 0 || sector % SECTORS != 0 {
        return None;
    }
    let b = total / CHUNK;
    if sector > cap {
        return None;
    }
    let room = (cap - sector) / SECTORS;
    if b > room {
        return None;
    }
    proof {
        assert(b * SECTORS <= cap - sector) by (nonlinear_arith)
            requires
                b <= room,
                room == (cap - sector) as int / 8,
                SECTORS == 8,
                cap >= sector,
        ;
        assert(total == b * CHUNK) by (nonlinear_arith)
            requires
                total % CHUNK == 0,
                b == total / CHUNK,
                CHUNK == 4096,
        ;
    }
    Some(b)
}

/// Block `j` of a request that `blk_span` accepted: its first sector, and
/// all eight of its sectors are on the disk.
pub fn blk_sector(sector: u64, blocks: u64, cap: u64, j: u64) -> (r: u64)
    requires
        sector + blocks * SECTORS <= cap,
        j < blocks,
    ensures
        r == sector + j * SECTORS,
        r + SECTORS <= cap,
{
    proof {
        assert(j * SECTORS + SECTORS <= blocks * SECTORS) by (nonlinear_arith)
            requires
                j < blocks,
                SECTORS == 8,
        ;
    }
    sector + j * SECTORS
}

// --------------------------------------------------------------- vCPUs ---

/// The most vCPUs a VM has.
pub const MAX_VCPUS: usize = 4;

/// The vCPUs an ICC_SGI1R_EL1 write `val` by vCPU `n` names, as a mask,
/// in a VM of `ncpu` vCPUs: with IRM (bit 40) every other vCPU, else the
/// target list if Aff1-3 and RS name our only cluster. Only the VM's own
/// vCPUs, and never the sender by IRM.
pub fn sgi_targets(val: u64, ncpu: usize, n: usize) -> (r: u32)
    requires
        1 <= ncpu <= MAX_VCPUS,
    ensures
        r < 1u32 << ncpu as u32,
        (val >> 40) & 1 != 0 && n < ncpu ==> r & (1u32 << n as u32) == 0,
{
    let c = ncpu as u32;
    let all: u32 = if c == 1 { 1 } else if c == 2 { 3 } else if c == 3 { 7 } else { 15 };
    assert(all < 1u32 << c) by (bit_vector)
        requires
            1 <= c <= 4,
            c == 1 ==> all == 1,
            c == 2 ==> all == 3,
            c == 3 ==> all == 7,
            c == 4 ==> all == 15,
    ;
    if (val >> 40) & 1 != 0 {
        if n < ncpu {
            let me: u32 = 1u32 << n as u32;
            let r = all & !me;
            assert(r < 1u32 << c && r & me == 0) by (bit_vector)
                requires
                    all < 1u32 << c,
                    r == all & !me,
            ;
            r
        } else {
            all
        }
    } else if val & 0x00ff_f0ff_00ff_0000 == 0 {
        let lo = (val & 0xffff) as u32;
        let r = lo & all;
        assert(r < 1u32 << c) by (bit_vector)
            requires
                all < 1u32 << c,
                r == lo & all,
        ;
        r
    } else {
        0
    }
}

/// The vCPU a PSCI call names by its MPIDR, in a VM of `ncpu`: affinity
/// 0.0.0.t, `t < ncpu`.
pub fn psci_target(mpidr: u64, ncpu: usize) -> (r: Option<usize>)
    requires
        ncpu <= MAX_VCPUS,
    ensures
        r.is_some() ==> r.unwrap() < ncpu,
{
    if mpidr & 0xff_00ff_ff00 != 0 {
        return None;
    }
    let t = (mpidr & 0xff) as usize;
    if t < ncpu {
        Some(t)
    } else {
        None
    }
}

/// A trapped data access, from its syndrome (ESR_EL2 ISS, EC 0x24, with
/// ISV set): the register (31 is xzr), its size in bytes, whether it
/// writes, and the mask of the bytes it moves.
pub struct Access {
    pub srt: usize,
    pub size: u32,
    pub write: bool,
    pub mask: u64,
}

/// `None` if the syndrome does not describe the access (no ISV).
pub fn decode_abort(esr: u64) -> (r: Option<Access>)
    ensures
        r.is_some() ==> {
            let a = r.unwrap();
            &&& a.srt <= 31
            &&& a.size == 1 ==> a.mask == 0xff
            &&& a.size == 2 ==> a.mask == 0xffff
            &&& a.size == 4 ==> a.mask == 0xffff_ffff
            &&& a.size == 8 ==> a.mask == u64::MAX
            &&& a.size == 1 || a.size == 2 || a.size == 4 || a.size == 8
        },
{
    let iss = esr & 0x1ff_ffff;
    if iss & 0x100_0000 == 0 {
        return None;
    }
    let sas = (iss >> 22u64) & 3;
    let rt = (iss >> 16u64) & 0x1f;
    assert(rt <= 31) by (bit_vector)
        requires
            rt == (iss >> 16u64) & 0x1f,
    ;
    let write = iss & 0x40 != 0;
    let (size, mask): (u32, u64) = if sas == 0 {
        (1, 0xff)
    } else if sas == 1 {
        (2, 0xffff)
    } else if sas == 2 {
        (4, 0xffff_ffff)
    } else {
        (8, u64::MAX)
    };
    Some(Access { srt: rt as usize, size, write, mask })
}

} // verus!
