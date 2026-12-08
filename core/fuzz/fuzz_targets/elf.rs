//! The program loader's check of an ELF image (`elf.rs`) against a checker
//! written here from the ELF-64 specification and the loader's rules (in
//! `elf.rs`'s comment): on any bytes, and on images built from the input,
//! `check` accepts exactly what the reference accepts, with the same plan
//! (every PT_LOAD segment, its permission, the entry, the program headers'
//! address and the image's end), and otherwise refuses for the same reason.
//! Every accepted plan also keeps `plan_ok` (the proof's postcondition),
//! checked again here at run time.
#![no_main]

use core_fuzz::elf::{self, Bad, Plan, APP_END, MAX_SEGS};
use core_fuzz::mmu::{APP_START, P_R, P_RW, P_RX};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;

fn le(b: &[u8], at: u64, n: usize) -> u64 {
    let mut v = [0u8; 8];
    v[..n].copy_from_slice(&b[at as usize..at as usize + n]);
    u64::from_le_bytes(v)
}

#[derive(Debug, PartialEq)]
struct S(u64, u64, usize, usize, u32, u8);

#[derive(Debug, PartialEq)]
enum R {
    Ok { entry: u64, phdr: u64, phent: u64, phnum: u64, end: u64, segs: Vec<S> },
    Err(&'static str),
}

fn reference(b: &[u8]) -> R {
    let n = b.len() as u64;
    if n < 64 || n > elf::MAX_IMAGE as u64 || b[..6] != [0x7f, b'E', b'L', b'F', 2, 1] {
        return R::Err("NotElf");
    }
    let (entry, phoff, phent, phnum) = (le(b, 0x18, 8), le(b, 0x20, 8), le(b, 0x36, 2), le(b, 0x38, 2));
    if phent < 56 || phoff > n {
        return R::Err("Outside");
    }
    if !(APP_START..APP_END).contains(&entry) {
        return R::Err("Window");
    }
    let (mut segs, mut phdr, mut end) = (Vec::new(), 0u64, 0u64);
    for k in 0..phnum {
        let p = phoff + k * phent;
        if p + 56 > n {
            return R::Err("Outside");
        }
        if le(b, p, 4) != 1 {
            continue;
        }
        let flags = le(b, p + 4, 4) as u32;
        let (off, vaddr, filesz, memsz) = (le(b, p + 8, 8), le(b, p + 16, 8), le(b, p + 32, 8), le(b, p + 40, 8));
        if off as u128 + filesz as u128 > n as u128 {
            return R::Err("Outside");
        }
        if filesz > memsz || vaddr < APP_START || vaddr as u128 + memsz as u128 > APP_END as u128 {
            return R::Err("Window");
        }
        let perm = match (flags & 2 != 0, flags & 1 != 0) {
            (true, true) => return R::Err("WriteExec"),
            (true, false) => P_RW,
            (false, true) => P_RX,
            (false, false) => P_R,
        };
        if segs.len() == MAX_SEGS {
            return R::Err("TooMany");
        }
        // The headers' address: where the first segment that maps the file
        // from its start puts them.
        if off == 0 && phdr == 0 {
            if let Some(a) = vaddr.checked_add(phoff) {
                phdr = a;
            }
        }
        end = end.max(vaddr + memsz);
        segs.push(S(vaddr, memsz, off as usize, filesz as usize, flags, perm));
    }
    R::Ok { entry, phdr, phent, phnum, end, segs }
}

fn of(r: Result<Plan, Bad>) -> R {
    match r {
        Ok(p) => R::Ok {
            entry: p.entry,
            phdr: p.phdr,
            phent: p.phent,
            phnum: p.phnum,
            end: p.image_end,
            segs: p.segs.iter().map(|s| S(s.vaddr, s.memsz, s.off, s.filesz, s.flags, s.perm)).collect(),
        },
        Err(Bad::NotElf) => R::Err("NotElf"),
        Err(Bad::Outside) => R::Err("Outside"),
        Err(Bad::Window) => R::Err("Window"),
        Err(Bad::WriteExec) => R::Err("WriteExec"),
        Err(Bad::TooMany) => R::Err("TooMany"),
    }
}

/// An address near the window's edges, or any.
fn va(i: &mut Input) -> u64 {
    match i.below(8) {
        0 => APP_START,
        1 => APP_START - 1,
        2 => APP_END,
        3 => APP_END - 0x1000,
        4 => APP_START + i.u16() as u64 * 0x1000,
        5 => u64::MAX - i.u8() as u64,
        6 => APP_START + i.u64() % (APP_END - APP_START),
        _ => i.u64(),
    }
}

/// A size: small, a page multiple, the window, or any.
fn size(i: &mut Input, n: u64) -> u64 {
    match i.below(8) {
        0 => 0,
        1 => i.u8() as u64,
        2 => i.u16() as u64 * 0x1000,
        3 => APP_END - APP_START,
        4 => n,
        5 => n.wrapping_add(1),
        6 => u64::MAX - i.u8() as u64,
        _ => i.u64(),
    }
}

/// An ELF-64 little-endian image built from the input: a header, program
/// headers (mostly PT_LOAD) somewhere in the file, then contents.
fn build(i: &mut Input) -> Vec<u8> {
    let phent = [56u64, 64, 55, 0, 0xffff, 57][i.below(6)];
    let phnum = [0u64, 1, 2, 3, 15, 16, 17, 40, 0xffff][i.below(9)];
    let body = i.below(4) * 0x400 + i.below(64);
    let rows = (phnum.min(18) * phent.min(80)) as usize;
    let mut b = vec![0u8; 64 + rows + body];
    let n = b.len() as u64;
    let phoff = match i.below(8) {
        0 => n,
        1 => n + 1,
        2 => n - 56,
        3 => i.u16() as u64 % n,
        4 => u64::MAX - 8,
        _ => 64,
    };
    b[..16].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    if i.below(16) == 0 {
        let k = i.below(6);
        b[k] ^= 1 << (i.u8() % 8);
    }
    b[0x10..0x12].copy_from_slice(&2u16.to_le_bytes());
    b[0x12..0x14].copy_from_slice(&183u16.to_le_bytes());
    let entry = va(i);
    b[0x18..0x20].copy_from_slice(&entry.to_le_bytes());
    b[0x20..0x28].copy_from_slice(&phoff.to_le_bytes());
    b[0x36..0x38].copy_from_slice(&(phent as u16).to_le_bytes());
    b[0x38..0x3a].copy_from_slice(&(phnum as u16).to_le_bytes());
    let mut k = 0;
    while !i.done() && k < phnum.min(18) {
        let p = phoff.wrapping_add(k * phent);
        k += 1;
        if p.saturating_add(56) > n {
            continue;
        }
        let p = p as usize;
        let ty: u32 = [1, 1, 1, 0, 6, 0x7000_0000][i.below(6)];
        let flags: u32 = [4, 5, 6, 7, 0, 1, 2, 0xffff_fff8][i.below(8)];
        let off = match i.below(4) {
            0 | 1 => 0,
            2 => size(i, n),
            _ => i.below(n as usize + 2) as u64,
        };
        let vaddr = va(i);
        let filesz = match i.below(3) {
            0 => n.saturating_sub(off),
            _ => size(i, n),
        };
        let memsz = match i.below(3) {
            0 => filesz,
            1 => filesz.wrapping_add(i.u16() as u64),
            _ => size(i, n),
        };
        b[p..p + 4].copy_from_slice(&ty.to_le_bytes());
        b[p + 4..p + 8].copy_from_slice(&flags.to_le_bytes());
        for (at, v) in [(8, off), (16, vaddr), (24, vaddr), (32, filesz), (40, memsz), (48, 0x1000)] {
            b[p + at..p + at + 8].copy_from_slice(&v.to_le_bytes());
        }
    }
    let r = i.rest();
    let m = r.len().min(body);
    b[64 + rows..][..m].copy_from_slice(&r[..m]);
    b
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let b = if i.u8() & 1 == 0 { i.rest().to_vec() } else { build(&mut i) };
    let r = elf::check(&b);
    // `plan_ok`, the proof's postcondition, at run time.
    if let Ok(p) = &r {
        assert!(p.segs.len() <= MAX_SEGS && (APP_START..APP_END).contains(&p.entry));
        assert!(p.image_end <= APP_END && p.phent >= elf::PHENT_MIN as u64);
        for s in &p.segs {
            assert!(s.off + s.filesz <= b.len() && s.filesz as u64 <= s.memsz);
            assert!(APP_START <= s.vaddr && s.vaddr + s.memsz <= APP_END);
            assert!(s.flags & 3 != 3 && [P_R, P_RW, P_RX].contains(&s.perm));
        }
    }
    assert_eq!(of(r), reference(&b));
});
