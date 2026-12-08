//! A VM's devices (`vdev.rs`) against a guest that writes anything into its
//! rings and registers, with an independent reference for each function
//! written from the virtio 1.2 split virtqueue (§2.7), the GICv3 SGI
//! register (ICC_SGI1R_EL1), PSCI's MPIDR and the Arm ARM's data abort ISS.
//! The guest's RAM is the host model of the process's memory, which
//! records every access a device makes: beyond each function returning what
//! the reference says, every byte touched must lie in the guest's own RAM
//! (`[APP_START, APP_START + ram)` through its window), which is what
//! `vdev.rs` proves, and a write must touch only the bytes asked for.
#![no_main]

use core_fuzz::machine::{self, Touch};
use core_fuzz::mmu::APP_START;
use core_fuzz::stage2::RAM_IPA;
use core_fuzz::vdev::{self, Avail, Desc, Gmem, Queue, DESC_NEXT, DESC_WRITE, MAX_CHAIN, MAX_FRAME, NET_HDR, RAM_MAX};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;

/// The reference `holds`: `[ipa, ipa + len)` is in a RAM of `ram` bytes at RAM_IPA.
fn inside(ram: u64, ipa: u64, len: u64) -> bool {
    ram <= RAM_MAX && ipa >= RAM_IPA && (ipa - RAM_IPA) as u128 + len as u128 <= ram as u128
}

/// The guest's bytes at an IPA, read as the guest itself would.
fn peek(ipa: u64, n: usize) -> Vec<u8> {
    machine::peek(APP_START + (ipa - RAM_IPA), n)
}

fn le(b: &[u8]) -> u64 {
    b.iter().rev().fold(0, |a, &x| a << 8 | x as u64)
}

/// Reads of `n` bytes at `ipa`, as the reference device makes them.
fn rd(ram: u64, ipa: u64, n: u64) -> Option<u64> {
    ((1..=8).contains(&n) && inside(ram, ipa, n)).then(|| le(&peek(ipa, n as usize)))
}

/// Every access since the last call was inside the guest's RAM; returns them.
fn touched(ram: u64) -> Vec<Touch> {
    let t = machine::take_touched();
    for a in &t {
        assert!(a.addr >= APP_START && a.addr - APP_START + a.len <= ram.min(RAM_MAX), "a device touched {a:x?} outside the guest's {ram:#x} bytes of RAM");
    }
    t
}

/// The reference chain walk (§2.7.5): from `head`, at most min(num, MAX_CHAIN)
/// descriptors, each read whole from the table, flags only NEXT and WRITE,
/// buffer inside RAM; a chain that does not end within that is refused.
fn walk(ram: u64, q: &Queue, head: u64) -> Option<Vec<(u64, u32, u16)>> {
    let lim = (q.num as u64).min(MAX_CHAIN as u64);
    let mut out = Vec::new();
    let mut i = head;
    for _ in 0..lim {
        if i >= q.num as u64 {
            return None;
        }
        let d = q.desc.wrapping_add(i * 16);
        let (addr, len, flags, next) = (rd(ram, d, 8)?, rd(ram, d.wrapping_add(8), 4)? as u32, rd(ram, d.wrapping_add(12), 2)? as u16, rd(ram, d.wrapping_add(14), 2)?);
        if flags & !(DESC_NEXT | DESC_WRITE) != 0 || !inside(ram, addr, len as u64) {
            return None;
        }
        out.push((addr, len, flags));
        if flags & DESC_NEXT == 0 {
            return Some(out);
        }
        i = next;
    }
    None
}

/// An address the guest might write into a ring: inside its RAM (mostly
/// near the start, where the rings are), at its edges, or anywhere.
fn ipa(i: &mut Input, ram: u64) -> u64 {
    match i.below(6) {
        0 | 1 => RAM_IPA + (i.u16() as u64 % 0x2000),
        2 => RAM_IPA.saturating_add(ram.saturating_sub(i.below(24) as u64)),
        3 => RAM_IPA.wrapping_sub(i.below(24) as u64),
        4 => u64::MAX - i.below(64) as u64,
        _ => i.u64(),
    }
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    machine::fresh_app_memory();
    let ram = match i.below(6) {
        0 => 0,
        1 => 0x2000,
        2 => 0x10000,
        3 => RAM_MAX,
        4 => RAM_MAX + 1,
        _ => i.u64(),
    };
    let mem = Gmem { ram };
    // The guest's first 8 KiB: its rings, descriptors and buffers, as it wrote them.
    if ram >= 0x2000 {
        let fill = i.bytes(0x2000).to_vec();
        machine::poke(APP_START, &fill);
    }
    let mut step = 0;
    while !i.done() && step < 24 {
        step += 1;
        machine::take_touched();
        match i.below(10) {
            0 => {
                // Gmem: the bounds check and one-to-eight-byte accesses.
                let (a, n) = (ipa(&mut i, ram), [0, 1, 2, 4, 8, 9, 16, u64::MAX][i.below(8)]);
                let want = inside(ram, a, n).then(|| a - RAM_IPA);
                assert_eq!(mem.at(a, n), want, "at({a:#x}, {n})");
                assert_eq!(mem.fits(a, n), want.is_some());
                assert_eq!(mem.rd(a, n), rd(ram, a, n), "rd({a:#x}, {n})");
                touched(ram);
                let v = i.u64();
                let ok = (1..=8).contains(&n) && inside(ram, a, n);
                assert_eq!(mem.wr(a, n, v), ok, "wr({a:#x}, {n})");
                let t = touched(ram);
                if ok {
                    assert_eq!(peek(a, n as usize), v.to_le_bytes()[..n as usize], "wr({a:#x}, {n}, {v:#x}) wrote other bytes");
                    assert!(t.iter().all(|x| x.addr >= APP_START + (a - RAM_IPA) && x.addr + x.len <= APP_START + (a - RAM_IPA) + n), "wr touched bytes it was not asked to");
                } else {
                    assert!(t.is_empty(), "a refused write touched memory");
                }
            }
            1 | 2 | 3 => {
                // A queue as the guest set it up, and a chain from a head it names.
                let q = Queue {
                    num: [0, 1, 2, 4, 8, 16, 256, 32768, i.u16()][i.below(9)],
                    ready: true,
                    desc: ipa(&mut i, ram) & !15,
                    avail: ipa(&mut i, ram) & !1,
                    used: ipa(&mut i, ram) & !3,
                    next: i.u16(),
                };
                let head = [0, 1, q.num as u64, i.u16() as u64, i.u64()][i.below(5)];
                // Mostly, the guest first writes a chain there that is nearly
                // right: descriptors whose buffers are mostly in its RAM,
                // linked one after another or anywhere (a loop, past the table).
                if i.bool() && head < 0x200 && q.desc >= RAM_IPA && q.desc < RAM_IPA + 0x2000 {
                    let mut j = head;
                    for k in 0..i.below(MAX_CHAIN + 3) {
                        let d = q.desc + j * 16;
                        let last = i.below(4) == 0;
                        let next = if i.below(8) == 0 { i.u16() as u64 } else { j + 1 };
                        let addr = if i.below(6) == 0 { ipa(&mut i, ram) } else { RAM_IPA + 0x1000 + (i.u16() as u64 % 0x1000) };
                        let len = [0, 1, 12, 64, 1514, 0x1000, i.u16() as u32, u32::MAX][i.below(8)];
                        let mut flags = if last { 0 } else { DESC_NEXT } | if i.bool() { DESC_WRITE } else { 0 };
                        if i.below(16) == 0 {
                            flags |= 4 << i.below(14); // INDIRECT, or a flag nobody defined
                        }
                        let mut e = addr.to_le_bytes().to_vec();
                        e.extend_from_slice(&len.to_le_bytes());
                        e.extend_from_slice(&flags.to_le_bytes());
                        e.extend_from_slice(&(next as u16).to_le_bytes());
                        if inside(ram, d, 16) {
                            machine::poke(APP_START + (d - RAM_IPA), &e);
                        }
                        if last || k > 20 {
                            break;
                        }
                        j = next;
                    }
                }
                let want = walk(ram, &q, head);
                let got = vdev::walk(&mem, &q, head).map(|c| c.iter().map(|d| (d.addr, d.len, d.flags)).collect::<Vec<_>>());
                assert_eq!(got, want, "walk(num {}, desc {:#x}, head {head})", q.num, q.desc);
                touched(ram);
                // The avail ring: the guest's idx, and the head in slot next % num.
                let want = if q.num == 0 {
                    Some(None)
                } else {
                    match rd(ram, q.avail.wrapping_add(2), 2) {
                        None => None,
                        Some(idx) if idx as u16 == q.next => Some(None),
                        Some(_) => rd(ram, q.avail.wrapping_add(4).wrapping_add((q.next as u64 % q.num as u64) * 2), 2).map(Some),
                    }
                };
                let got = match vdev::next_avail(&mem, &q) {
                    Avail::Empty => Some(None),
                    Avail::Bad => None,
                    Avail::Head(h) => Some(Some(h)),
                };
                assert_eq!(got, want, "next_avail");
                touched(ram);
                // The used ring: the element at idx % num, then idx + 1.
                let (h, w) = (i.u64(), i.u64());
                let idx = rd(ram, q.used.wrapping_add(2), 2);
                let e = idx.map(|x| q.used.wrapping_add(4).wrapping_add((x % (q.num.max(1) as u64)) * 8));
                let ok = q.num != 0
                    && idx.is_some()
                    && inside(ram, e.unwrap(), 4)
                    && inside(ram, e.unwrap().wrapping_add(4), 4)
                    && inside(ram, q.used.wrapping_add(2), 2);
                let got = vdev::put_used(&mem, &q, h, w);
                touched(ram);
                if q.num != 0 && idx.is_some() && inside(ram, e.unwrap(), 4) && inside(ram, e.unwrap().wrapping_add(4), 4) {
                    // The element is written even if publishing idx then fails.
                    assert_eq!(le(&peek(e.unwrap(), 4)), h & 0xffff_ffff);
                    assert_eq!(le(&peek(e.unwrap().wrapping_add(4), 4)), w & 0xffff_ffff);
                }
                assert_eq!(got, ok, "put_used");
                if ok {
                    assert_eq!(le(&peek(q.used.wrapping_add(2), 2)), (idx.unwrap() + 1) & 0xffff, "used.idx");
                }
            }
            4 | 5 | 6 => {
                // Copies through a chain: the chain from a walk, or any descriptors.
                let chain: Vec<Desc> = (0..i.below(5))
                    .map(|_| Desc {
                        addr: ipa(&mut i, ram),
                        len: [0, 1, 12, 100, 1514, 4096, i.u16() as u32, u32::MAX][i.below(8)],
                        flags: [0, DESC_NEXT, DESC_WRITE, DESC_NEXT | DESC_WRITE][i.below(4)],
                    })
                    .collect();
                let off = [0, 1, 11, 12, 100, u64::MAX, i.u64(), i.u16() as u64][i.below(8)];
                let n = [0, 1, 16, 100, 2000][i.below(5)];
                // The stream of the chain's bytes: byte k is in the buffer whose
                // run of bytes holds it (lengths added up, in order). An
                // address past 2^64 wraps, as the device's arithmetic does: a
                // chain from `walk` never gets there (each buffer is inside
                // the RAM), and wherever it lands must still be in the RAM.
                let at = |k: u128| -> Option<(u64, bool)> {
                    let mut base = 0u128;
                    for d in &chain {
                        if k >= base && k < base + d.len as u128 {
                            let a = d.addr.wrapping_add((k - base) as u64);
                            return Some((a, inside(ram, a, 1)));
                        }
                        base += d.len as u128;
                    }
                    None
                };
                // gather: [off, off + n) of the stream into buf.
                let mut buf = vec![0xa5u8; n];
                let got = vdev::gather(&mem, &chain, off, &mut buf);
                let want = (0..n as u128).all(|k| at(off as u128 + k).is_some_and(|(_, ok)| ok));
                touched(ram);
                assert_eq!(got, want, "gather({off}, {n})");
                if want {
                    for (k, &b) in buf.iter().enumerate() {
                        let (a, _) = at(off as u128 + k as u128).unwrap();
                        assert_eq!(b, peek(a, 1)[0], "gather byte {k}");
                    }
                }
                // scatter: buf into [off, off + n) of the stream.
                let src: Vec<u8> = (0..n).map(|k| (k as u8) ^ 0x5a).collect();
                let got = vdev::scatter(&mem, &chain, off, &src);
                touched(ram);
                assert_eq!(got, want, "scatter({off}, {n})");
                if want {
                    // Read back where the stream says (a later byte wins where buffers overlap).
                    let mut last = std::collections::BTreeMap::new();
                    for k in 0..n {
                        last.insert(at(off as u128 + k as u128).unwrap().0, src[k]);
                    }
                    for (a, b) in last {
                        assert_eq!(peek(a, 1)[0], b, "scatter at {a:#x}");
                    }
                }
                // frame: the device-readable bytes after the 12-byte header, at most MAX_FRAME.
                let mut want = Some(Vec::new());
                let mut skip = NET_HDR;
                'outer: for d in chain.iter().filter(|d| d.flags & DESC_WRITE == 0) {
                    for j in 0..d.len as u64 {
                        if skip > 0 {
                            skip -= 1;
                            continue;
                        }
                        let f = want.as_mut().unwrap();
                        if f.len() >= MAX_FRAME || !inside(ram, d.addr.wrapping_add(j), 1) {
                            want = None;
                            break 'outer;
                        }
                        f.push(peek(d.addr.wrapping_add(j), 1)[0]);
                    }
                }
                assert_eq!(vdev::frame(&mem, &chain), want, "frame");
                touched(ram);
            }
            7 => {
                // A disk request: whole 4 KiB blocks, from a block, inside the disk.
                let sector = [0, 7, 8, 16, u64::MAX - 7, i.u64() & !7, i.u64()][i.below(7)];
                let total = [0, 512, 4096, 8192, 1 << 20, u64::MAX & !4095, i.u64()][i.below(7)];
                let cap = [0, 8, 64, 1 << 21, u64::MAX, i.u64()][i.below(6)];
                let want = (total % 4096 == 0 && sector % 8 == 0 && sector as u128 + (total / 4096) as u128 * 8 <= cap as u128).then(|| total / 4096);
                assert_eq!(vdev::blk_span(sector, total, cap), want, "blk_span({sector}, {total}, {cap})");
                if let Some(b) = want {
                    if b > 0 {
                        let j = i.u64() % b;
                        let s = vdev::blk_sector(sector, b, cap, j);
                        assert_eq!(s, sector + j * 8);
                        assert!(s + 8 <= cap);
                    }
                }
            }
            8 => {
                // ICC_SGI1R_EL1: IRM (bit 40) is every vCPU but the sender;
                // otherwise the target list (bits 15:0) at affinity 0.0.0 and
                // range 0 (RS, bits 47:44), and no vCPU of ours elsewhere.
                let val = match i.below(3) {
                    0 => i.u64(),
                    1 => i.u16() as u64 | (i.u8() as u64 & 0xf) << 24,
                    _ => 1 << 40 | i.u8() as u64,
                };
                let ncpu = 1 + i.below(vdev::MAX_VCPUS);
                let n = i.below(6);
                let all = (1u32 << ncpu) - 1;
                let want = if val >> 40 & 1 == 1 {
                    all & !(if n < 32 { 1u32 << n } else { 0 })
                } else if (val >> 16) & 0xff == 0 && (val >> 32) & 0xff == 0 && (val >> 44) & 0xf == 0 && (val >> 48) & 0xff == 0 {
                    (val & 0xffff) as u32 & all
                } else {
                    0
                };
                assert_eq!(vdev::sgi_targets(val, ncpu, n), want, "sgi_targets({val:#x}, {ncpu}, {n})");
                // PSCI: a vCPU is MPIDR Aff0 = its number, Aff1..3 zero.
                let mpidr = if i.bool() { i.u8() as u64 } else { i.u64() };
                let want = (mpidr & 0xff_00ff_ff00 == 0 && ((mpidr & 0xff) as usize) < ncpu).then(|| (mpidr & 0xff) as usize);
                assert_eq!(vdev::psci_target(mpidr, ncpu), want, "psci_target({mpidr:#x}, {ncpu})");
            }
            _ => {
                // A data abort's ISS: ISV (24), SAS (23:22), SRT (20:16), WnR (6).
                let esr = i.u64();
                        let want = (esr >> 24 & 1 == 1).then(|| {
                    let size = 1u32 << (esr >> 22 & 3);
                    let mask = if size == 8 { u64::MAX } else { (1u64 << (8 * size)) - 1 };
                    ((esr >> 16 & 31) as usize, size, esr >> 6 & 1 == 1, mask)
                });
                let got = vdev::decode_abort(esr).map(|a| (a.srt, a.size, a.write, a.mask));
                assert_eq!(got, want, "decode_abort({esr:#x})");
            }
        }
    }
    touched(ram);
});
