//! `elf.rs`: what the core reads from a program image before it loads it.
//! After boot the image can come from a tenant's control task, so nothing
//! about it is trusted.
//!
//! Proven (ASSURANCE.md): for every byte string, `check` reads only inside
//! it and never panics or overflows; every segment it returns lies inside
//! the image and inside the first unit of the window, and is never both
//! writable and executable; the entry point is in the window; at most
//! `MAX_SEGS` segments come back.
//!
//! Not proven, and no host fuzz target reaches this module: that a good
//! image is accepted at all, that the plan says what the image's headers
//! say (the proof would hold for a `check` that refused everything, or
//! that read every field from the wrong offset), and which complaint a bad
//! image gets.
//!
//! Added here: images written by hand from the ELF-64 layout (System V ABI,
//! "ELF header" and "Program header"), and a second reading of them that
//! collects every complaint an image deserves. A good image must come back
//! as the plan its headers describe; a bad one must be refused with one of
//! its complaints (which one, when there are several, is not pinned down).
//! What `check` makes of a program with no loadable segment, and which of
//! two segments at file offset 0 gives the program headers their address,
//! are not pinned down either.

use crate::elf::{check, MAX_SEGS};
use crate::mmu::{APP_SIZE, APP_START, P_R, P_RW, P_RX};
use crate::support::{cases, Rng};

/// A program lies in the first unit of its window.
const END: u64 = APP_START + APP_SIZE;

// The ELF-64 layout: the offsets of the fields the core uses.
const EHDR: usize = 64;
const PHDR: usize = 56;
const PT_LOAD: u32 = 1;
const PT_NOTE: u32 = 4;
const PT_TLS: u32 = 7;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

/// One program header.
#[derive(Clone, Copy, Debug)]
struct Ph {
    ty: u32,
    flags: u32,
    off: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
}

/// An image, as a linker would describe it.
#[derive(Clone, Debug)]
struct Image {
    len: usize,
    entry: u64,
    phoff: u64,
    phent: u16,
    phs: Vec<Ph>,
}

impl Image {
    /// The image's bytes: the ELF header, then each program header where
    /// the header says it is, as far as the image reaches.
    fn bytes(&self) -> Vec<u8> {
        let mut b = vec![0u8; self.len];
        let mut put = |at: u128, bytes: &[u8]| {
            for (i, &x) in bytes.iter().enumerate() {
                if let Some(slot) = usize::try_from(at + i as u128).ok().and_then(|a| b.get_mut(a)) {
                    *slot = x;
                }
            }
        };
        put(0, &[0x7f, b'E', b'L', b'F', 2, 1, 1]); // 64-bit, little-endian, version 1
        put(0x10, &2u16.to_le_bytes()); // an executable
        put(0x12, &183u16.to_le_bytes()); // for AArch64
        put(0x14, &1u32.to_le_bytes());
        put(0x18, &self.entry.to_le_bytes());
        put(0x20, &self.phoff.to_le_bytes());
        put(0x34, &(EHDR as u16).to_le_bytes());
        put(0x36, &self.phent.to_le_bytes());
        put(0x38, &(self.phs.len() as u16).to_le_bytes());
        for (i, ph) in self.phs.iter().enumerate() {
            let at = self.phoff as u128 + i as u128 * self.phent as u128;
            put(at, &ph.ty.to_le_bytes());
            put(at + 4, &ph.flags.to_le_bytes());
            put(at + 8, &ph.off.to_le_bytes());
            put(at + 16, &ph.vaddr.to_le_bytes());
            put(at + 24, &ph.vaddr.to_le_bytes()); // the physical address: unused
            put(at + 32, &ph.filesz.to_le_bytes());
            put(at + 40, &ph.memsz.to_le_bytes());
            put(at + 48, &0x1000u64.to_le_bytes());
        }
        b
    }
}

/// A small static program as a linker lays one out: the headers and code
/// in a first segment at file offset 0, read-only data, then data with
/// room after it for what starts as zeros; and three headers that load
/// nothing.
fn program() -> Image {
    let load = |flags, off, filesz, memsz| Ph { ty: PT_LOAD, flags, off, vaddr: APP_START + off, filesz, memsz };
    Image {
        len: 0x5000,
        entry: APP_START + 0x400,
        phoff: EHDR as u64,
        phent: PHDR as u16,
        phs: vec![
            load(PF_R | PF_X, 0, 0x2000, 0x2000),
            load(PF_R, 0x2000, 0x1800, 0x1800),
            Ph { ty: PT_NOTE, flags: PF_R, off: 0x3000, vaddr: 0, filesz: 0x20, memsz: 0x20 },
            load(PF_R | PF_W, 0x4000, 0x800, 0x9000),
            Ph { ty: PT_TLS, flags: PF_R, off: 0x4000, vaddr: APP_START + 0x4000, filesz: 0x10, memsz: 0x40 },
            Ph { ty: PT_GNU_STACK, flags: PF_R | PF_W, off: 0, vaddr: 0, filesz: 0, memsz: 0 },
        ],
    }
}

/// What `check` said, in a form that can be compared.
#[derive(Debug, PartialEq)]
struct Plan {
    entry: u64,
    phdr: u64,
    phent: u64,
    phnum: u64,
    image_end: u64,
    /// (vaddr, memsz, off, filesz, flags, perm) of each segment, in order.
    segs: Vec<(u64, u64, u64, u64, u32, u8)>,
}

fn checked(b: &[u8]) -> Result<Plan, String> {
    match check(b) {
        Ok(p) => Ok(Plan { entry: p.entry, phdr: p.phdr, phent: p.phent, phnum: p.phnum, image_end: p.image_end, segs: p.segs.iter().map(|s| (s.vaddr, s.memsz, s.off as u64, s.filesz as u64, s.flags, s.perm)).collect() }),
        Err(bad) => Err(format!("{bad:?}")),
    }
}

// ----------------------------------------------------------- a good image --

#[test]
fn a_program_is_planned_as_its_headers_say() {
    let got = checked(&program().bytes()).expect("a well-formed program");
    let want = Plan {
        entry: APP_START + 0x400,
        phdr: APP_START + 64,
        phent: 56,
        phnum: 6,
        image_end: APP_START + 0x4000 + 0x9000,
        segs: vec![
            (APP_START, 0x2000, 0, 0x2000, PF_R | PF_X, P_RX),
            (APP_START + 0x2000, 0x1800, 0x2000, 0x1800, PF_R, P_R),
            (APP_START + 0x4000, 0x9000, 0x4000, 0x800, PF_R | PF_W, P_RW),
        ],
    };
    assert_eq!(got, want);
}

/// A segment's page permission is what its flags ask for, and reading is
/// never withheld: write gives read-write, execute gives read-execute.
#[test]
fn a_segments_permission_is_what_its_flags_ask() {
    for (flags, perm) in [(0, P_R), (PF_R, P_R), (PF_W, P_RW), (PF_R | PF_W, P_RW), (PF_X, P_RX), (PF_R | PF_X, P_RX), (PF_R | 0x8, P_R), (PF_W | 0xfff0_0000, P_RW)] {
        let mut image = program();
        image.phs[0].flags = flags;
        let plan = checked(&image.bytes()).unwrap_or_else(|e| panic!("flags {flags:#x}: {e}"));
        assert_eq!((plan.segs[0].4, plan.segs[0].5), (flags, perm), "flags {flags:#x}");
    }
}

/// The edges of what is allowed are allowed.
#[test]
fn a_program_may_fill_its_first_unit_and_its_image_exactly() {
    let edges: [(&str, fn(&mut Image)); 8] = [
        ("a segment that ends with the first unit", |i| i.phs[3].memsz = END - i.phs[3].vaddr),
        ("a segment that is the whole first unit", |i| (i.phs[1].vaddr, i.phs[1].memsz) = (APP_START, APP_SIZE)),
        ("an empty segment at the very end of the unit", |i| (i.phs[1].vaddr, i.phs[1].filesz, i.phs[1].memsz) = (END, 0, 0)),
        ("a segment whose bytes end with the image", |i| i.phs[3].filesz = i.len as u64 - i.phs[3].off),
        ("an empty segment at the very end of the image", |i| (i.phs[1].off, i.phs[1].filesz) = (i.len as u64, 0)),
        ("an entry point on the last byte of the unit", |i| i.entry = END - 1),
        ("an entry point on the first", |i| i.entry = APP_START),
        ("program headers that end with the image", |i| i.phoff = i.len as u64 - 6 * 56),
    ];
    for (what, change) in edges {
        let mut image = program();
        change(&mut image);
        assert_eq!(checked(&image.bytes()).map(|_| ()), Ok(()), "{what}");
    }
    let mut image = program();
    image.phs = (0..MAX_SEGS as u64).map(|k| Ph { ty: PT_LOAD, flags: PF_R, off: k * 16, vaddr: APP_START + k * 0x1000, filesz: 16, memsz: 16 }).collect();
    image.phs.push(Ph { ty: PT_NOTE, flags: 0, off: 0, vaddr: 0, filesz: 0, memsz: 0 });
    let plan = checked(&image.bytes()).expect("as many loadable segments as are allowed, and one that is not loadable");
    assert_eq!(plan.segs.len(), MAX_SEGS);
    // Program headers may be larger than the 56 bytes that are read.
    let mut image = program();
    image.phent = 64;
    assert_eq!(checked(&image.bytes()).map(|p| (p.phent, p.segs.len())), Ok((64, 3)));
}

// ---------------------------------------------------------------- refusals --

/// One thing wrong with an otherwise good program, and the complaint.
#[test]
fn a_bad_image_is_refused_for_what_is_wrong_with_it() {
    let defects: [(&str, &str, fn(&mut Image)); 21] = [
        ("Outside", "program headers smaller than a program header", |i| i.phent = 55),
        ("Outside", "program headers of no size", |i| i.phent = 0),
        ("Outside", "program headers that start past the end of the image", |i| i.phoff = i.len as u64 + 1),
        ("Outside", "program headers at the end of memory", |i| i.phoff = u64::MAX - 8),
        ("Outside", "a last program header that runs a byte past the image", |i| i.phoff = i.len as u64 - 6 * 56 + 1),
        ("Outside", "a segment whose bytes start past the image", |i| i.phs[1].off = i.len as u64 + 1),
        ("Outside", "a segment whose bytes run a byte past the image", |i| i.phs[3].filesz = i.len as u64 - i.phs[3].off + 1),
        ("Outside", "a segment whose file range wraps", |i| (i.phs[1].off, i.phs[1].filesz, i.phs[1].memsz) = (16, u64::MAX - 8, u64::MAX - 8)),
        ("Window", "an entry point below the window", |i| i.entry = APP_START - 1),
        ("Window", "an entry point in the core", |i| i.entry = 0x4000_0000),
        ("Window", "an entry point past the first unit", |i| i.entry = END),
        ("Window", "an entry point of 0", |i| i.entry = 0),
        ("Window", "a segment that starts below the window", |i| i.phs[0].vaddr = APP_START - 0x1000),
        ("Window", "a segment over the core's memory", |i| i.phs[1].vaddr = 0x4000_0000),
        ("Window", "a segment that runs a byte past the first unit", |i| i.phs[3].memsz = END - i.phs[3].vaddr + 1),
        ("Window", "a segment that starts past the first unit", |i| i.phs[1].vaddr = END + 0x1000),
        ("Window", "a segment whose memory range wraps", |i| i.phs[3].memsz = u64::MAX - 0x1000),
        ("Window", "a segment at the end of memory", |i| i.phs[1].vaddr = u64::MAX - 0x100),
        ("Window", "a segment with more bytes in the file than in memory", |i| i.phs[1].memsz = i.phs[1].filesz - 1),
        ("WriteExec", "a segment both writable and executable", |i| i.phs[0].flags = PF_R | PF_W | PF_X),
        ("WriteExec", "a writable and executable segment that is not even readable", |i| i.phs[3].flags = PF_W | PF_X),
    ];
    for (complaint, what, spoil) in defects {
        let mut image = program();
        spoil(&mut image);
        assert_eq!(checked(&image.bytes()).map(|_| ()), Err(complaint.to_string()), "{what}");
    }

    let mut image = program();
    image.phs = (0..MAX_SEGS as u64 + 1).map(|k| Ph { ty: PT_LOAD, flags: PF_R, off: 0, vaddr: APP_START + k * 0x1000, filesz: 16, memsz: 16 }).collect();
    assert_eq!(checked(&image.bytes()).map(|_| ()), Err("TooMany".to_string()), "one loadable segment more than are allowed");

    // Not an ELF the core can run.
    let good = program().bytes();
    let spoiled: [(&str, fn(&mut Vec<u8>)); 8] = [
        ("nothing", |b| b.clear()),
        ("less than an ELF header", |b| b.truncate(63)),
        ("a wrong first byte", |b| b[0] = 0x7e),
        ("a wrong magic", |b| b[1..4].copy_from_slice(b"elf")),
        ("a 32-bit ELF", |b| b[4] = 1),
        ("no class", |b| b[4] = 0),
        ("a big-endian ELF", |b| b[5] = 2),
        ("a script", |b| b[..20].copy_from_slice(b"#!/bin/sh\necho hello")),
    ];
    for (what, spoil) in spoiled {
        let mut b = good.clone();
        spoil(&mut b);
        assert_eq!(checked(&b).map(|_| ()), Err("NotElf".to_string()), "{what}");
    }
}

// ------------------------------------------------------- a second reading --

/// Read an image again, the plain way, in numbers too wide to wrap: the
/// plan it describes, or every complaint it deserves.
fn judge(b: &[u8]) -> Result<Plan, Vec<&'static str>> {
    if b.len() < EHDR || b[..4] != [0x7f, b'E', b'L', b'F'] || b[4] != 2 || b[5] != 1 {
        return Err(vec!["NotElf"]);
    }
    let field = |at: usize, size: usize| b[at..at + size].iter().rev().fold(0u128, |v, &x| v << 8 | x as u128);
    let (n, entry, phoff, phent, phnum) = (b.len() as u128, field(0x18, 8), field(0x20, 8), field(0x36, 2), field(0x38, 2));
    let (start, end) = (APP_START as u128, END as u128);
    let mut no = Vec::new();
    if !(start..end).contains(&entry) {
        no.push("Window");
    }
    if phent < PHDR as u128 || phoff > n {
        no.push("Outside");
        return Err(no);
    }
    let mut plan = Plan { entry: entry as u64, phdr: 0, phent: phent as u64, phnum: phnum as u64, image_end: 0, segs: Vec::new() };
    for i in 0..phnum {
        let at = phoff + i * phent;
        if at + PHDR as u128 > n {
            no.push("Outside");
            break;
        }
        let at = at as usize;
        if field(at, 4) != PT_LOAD as u128 {
            continue;
        }
        let (flags, off, vaddr, filesz, memsz) = (field(at + 4, 4) as u32, field(at + 8, 8), field(at + 16, 8), field(at + 32, 8), field(at + 40, 8));
        if off + filesz > n {
            no.push("Outside");
        }
        if filesz > memsz || vaddr < start || vaddr + memsz > end {
            no.push("Window");
        }
        if flags & PF_W != 0 && flags & PF_X != 0 {
            no.push("WriteExec");
        }
        if off == 0 && plan.phdr == 0 {
            plan.phdr = (vaddr + phoff) as u64;
        }
        plan.image_end = plan.image_end.max((vaddr + memsz) as u64);
        let perm = if flags & PF_W != 0 { P_RW } else if flags & PF_X != 0 { P_RX } else { P_R };
        plan.segs.push((vaddr as u64, memsz as u64, off as u64, filesz as u64, flags, perm));
    }
    if plan.segs.len() > MAX_SEGS {
        no.push("TooMany");
    }
    if no.is_empty() { Ok(plan) } else { Err(no) }
}

/// What every accepted plan promises the loader, whatever the image.
fn assert_safe(plan: &Plan, len: usize) {
    assert!((APP_START..END).contains(&plan.entry), "the entry point {:#x} is outside the first unit", plan.entry);
    assert!(plan.segs.len() <= MAX_SEGS && plan.image_end <= END);
    for &(vaddr, memsz, off, filesz, flags, perm) in &plan.segs {
        assert!(off as u128 + filesz as u128 <= len as u128, "a segment's bytes are outside the image");
        assert!(filesz <= memsz && vaddr >= APP_START && vaddr as u128 + memsz as u128 <= END as u128, "a segment at {vaddr:#x} of {memsz:#x} bytes is outside the first unit");
        assert!(flags & PF_W == 0 || flags & PF_X == 0, "a segment is writable and executable");
        assert!([P_R, P_RW, P_RX].contains(&perm) && (perm == P_RW) == (flags & PF_W != 0) && (perm == P_RX) == (flags & PF_X != 0));
    }
}

/// `check` against the second reading: the same plan for an image with
/// nothing wrong, one of its complaints for any other.
fn same_as_judged(b: &[u8], what: &dyn std::fmt::Debug) -> bool {
    let got = checked(b);
    match (&got, judge(b)) {
        (Ok(plan), Ok(want)) => {
            assert_safe(plan, b.len());
            // (Which segment at file offset 0 places the program headers is not pinned down.)
            let at_zero = want.segs.iter().filter(|s| s.2 == 0).count();
            let phdr = if at_zero > 1 { plan.phdr } else { want.phdr };
            assert_eq!(*plan, Plan { phdr, ..want }, "{what:?}");
            true
        }
        (Err(got), Err(no)) => {
            assert!(no.contains(&got.as_str()), "refused as {got}, which is none of {no:?}: {what:?}");
            false
        }
        (got, want) => panic!("check says {got:?}, the image deserves {want:?}: {what:?}"),
    }
}

/// A random image: a few segments placed inside the image and the first
/// unit, with now and then a field on or past an edge.
fn some_image(r: &mut Rng) -> Image {
    let len = EHDR + r.below(0x3000) as usize;
    let phent = if r.chance(1, 10) { r.pick(&[0, 1, 55, 57, 64, 0xffff]) } else { 56 };
    let count = if r.chance(1, 12) { MAX_SEGS as u64 + r.below(3) } else { 1 + r.below(6) };
    let phoff = if r.chance(1, 10) { r.near(&[0, len as u64, u64::MAX]) } else { r.below((len as u64).saturating_sub(count * phent as u64) + 1) };
    let wild = |r: &mut Rng, ok: u64, edges: &[u64]| if r.chance(1, 14) { r.near(edges) } else { ok };
    let mut offset_zero_taken = false;
    let phs = (0..count)
        .map(|_| {
            let off = if !offset_zero_taken && r.chance(1, 3) { 0 } else { 1 + r.below(len as u64) };
            offset_zero_taken |= off == 0;
            let filesz = r.below(len as u64 - off + 1);
            let memsz = filesz + r.pick(&[0, 0, 1, 0x1000, 0x10_0000]);
            let vaddr = APP_START + r.below((APP_SIZE - memsz) / 0x1000 + 1) * 0x1000;
            Ph {
                ty: if r.chance(1, 5) { r.pick(&[0, 2, PT_NOTE, PT_TLS, PT_GNU_STACK]) } else { PT_LOAD },
                flags: if r.chance(1, 12) { r.below(8) as u32 } else { r.pick(&[PF_R, PF_R | PF_W, PF_R | PF_X]) },
                off: wild(r, off, &[0, len as u64, u64::MAX]),
                vaddr: wild(r, vaddr, &[0, APP_START, END, u64::MAX]),
                filesz: wild(r, filesz, &[0, len as u64, u64::MAX]),
                memsz: wild(r, memsz, &[0, APP_SIZE, u64::MAX]),
            }
        })
        .collect();
    let entry = APP_START + r.below(APP_SIZE);
    Image { len, entry: wild(r, entry, &[0, APP_START, END, u64::MAX]), phoff, phent, phs }
}

/// Any image is planned as its headers say, or refused for something that
/// is wrong with it.
#[test]
fn any_image_is_planned_or_refused_as_its_headers_deserve() {
    let (mut accepted, mut refused) = (0, 0);
    cases(20_000, |r: &mut Rng| {
        let image = some_image(r);
        if same_as_judged(&image.bytes(), &image) {
            accepted += 1;
        } else {
            refused += 1;
        }
    });
    assert!(accepted > 2000 && refused > 2000, "{accepted} images accepted, {refused} refused");
}

/// Bytes nobody laid out: a good image cut short anywhere, with bytes
/// changed anywhere, or bytes that were never an image. `check` answers
/// (it does not panic), with the answer the bytes deserve.
#[test]
fn no_bytes_make_the_check_misbehave() {
    let good = program().bytes();
    for cut in 0..=good.len().min(0x400) {
        same_as_judged(&good[..cut], &format!("the program cut to {cut} bytes"));
    }
    let mut accepted = 0;
    cases(20_000, |r: &mut Rng| {
        let mut b = good.clone();
        for _ in 0..1 + r.below(4) {
            // Mostly in the headers, where every byte means something.
            let within = if r.chance(7, 8) { EHDR + 6 * PHDR } else { b.len() };
            let at = r.below(within as u64) as usize;
            b[at] = if r.chance(1, 2) { b[at] ^ 1 << r.below(8) } else { r.u64() as u8 };
        }
        accepted += same_as_judged(&b, &"the program with a few bytes changed") as u32;
    });
    assert!(accepted > 2000, "only {accepted} of the changed images were still programs");
    cases(2000, |r: &mut Rng| {
        let len = r.below(600) as usize;
        let mut b = r.bytes(len);
        if r.chance(1, 2) && b.len() >= 6 {
            b[..6].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1]);
        }
        same_as_judged(&b, &"random bytes");
    });
}
