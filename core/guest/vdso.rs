//! The vDSO: a page in every Linux-ABI process with the function
//! `__kernel_clock_gettime` in it, so that reading a clock is not a system
//! call.
//!
//! Clock reads were a third of the system calls a request cost (on one core,
//! 8 of about 24: 4 from the web server and 4 from `netd`, its TCP server then),
//! each a trap into
//! the core and a turn of its lock. Linux passes programs the address of an
//! ELF image as `AT_SYSINFO_EHDR` in the auxiliary vector; musl, Go's runtime
//! and glibc look the function up there and call it instead of making the
//! system call. This module builds that image, an ELF shared object of one
//! page:
//!
//! * the ELF header and two program headers (the page, read and execute; the
//!   dynamic table);
//! * the dynamic table, a hash table of one bucket, the symbol table (the
//!   function, `STT_FUNC`, `STB_GLOBAL`), its version (`LINUX_2.6.39`, as
//!   Linux's own vDSO on aarch64 has it; Go's runtime reads the version
//!   definitions without checking there are any) and the strings;
//! * the 16 bytes the code reads (`arch::clock_params`), then the code
//!   (`asm/vdso.S`, assembled among the core's read-only data and copied).
//!
//! The core loads it into each process at `vmem::VDSO`, read-only and
//! executable, when it loads the program (`load_app`), unless the program put
//! something on that page itself.
//!
//! Isolation does not rest on it. The page is the process's own memory and
//! its code runs at EL0 as the process's own: it reaches nothing the process
//! could not reach itself, and a process that rewrites its copy (mprotect
//! lets it) changes only its own clock. The numbers in it tell the process
//! nothing it could not already find out: EL0 reads the counter and its
//! frequency, and the boot's time is the difference of two clocks. A clock
//! read into memory the process does not have now faults at EL0, as on
//! Linux, where the core's system call refused it with EFAULT (it still
//! does, for a program that makes the call itself).

use alloc::vec::Vec;

/// Where every process has the page.
pub const ADDR: u64 = crate::vmem::VDSO;

/// The page's index in the window (`mmu::PageMap`).
pub const PAGE_INDEX: u64 = (ADDR - crate::mmu::APP_START) / PAGE as u64;

/// The vDSO's clock makes the system call once its thread has run this long
/// at EL0 since its last one: before every turn the core tells the thread
/// when that is (`arch::set_checkin`). The watchdog restarts a thread that
/// makes no system call for `WATCHDOG_US` of CPU time; a thread that reads
/// the clock now and then still makes one, as it did when every clock read
/// was a system call, and is not taken for hung. That is at most ten system
/// calls a second of CPU time, and none for a thread that makes others.
pub const CHECKIN_US: u64 = 100_000;

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(include_str!("asm/vdso.S"));
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(include_str!("asm/vdso_x86.S"));

#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
extern "C" {
    static vdso_clock_gettime: u8;
    static vdso_clock_gettime_end: u8;
}

/// The code, as assembled into the core's read-only data.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
fn code() -> &'static [u8] {
    let start = core::ptr::addr_of!(vdso_clock_gettime);
    let end = core::ptr::addr_of!(vdso_clock_gettime_end) as usize;
    unsafe { core::slice::from_raw_parts(start, end.saturating_sub(start as usize)) }
}


// The page's layout: offsets from its start, which is the image's virtual
// address 0, so every address in it is an offset.
const PAGE: usize = 4096;
const EHDR_SIZE: usize = 64;
const PHDR: usize = EHDR_SIZE;
const PHDR_SIZE: usize = 56;
const DYN: usize = PHDR + 2 * PHDR_SIZE;
const N_DYN: usize = 10;
const HASH: usize = DYN + N_DYN * 16;
/// After the hash table's five words and one of padding.
const SYMTAB: usize = HASH + 6 * 4;
const SYM_SIZE: usize = 24;
const VERSYM: usize = SYMTAB + 2 * SYM_SIZE;
const VERDEF: usize = VERSYM + 2 * 2;
/// A version definition (20 bytes) and its one name (8).
const VERDEF_SIZE: usize = 20 + 8;
const STRTAB: usize = VERDEF + 2 * VERDEF_SIZE;
// What each architecture's libcs look for: Arm's is `__kernel_clock_gettime`
// at version LINUX_2.6.39, x86-64's `__vdso_clock_gettime` at LINUX_2.6.
#[cfg(not(target_arch = "x86_64"))]
const STRINGS: &[u8] = b"\0__kernel_clock_gettime\0linux-vdso.so.1\0LINUX_2.6.39\0";
#[cfg(not(target_arch = "x86_64"))]
const SYMBOL: &[u8] = b"__kernel_clock_gettime";
#[cfg(not(target_arch = "x86_64"))]
const VER: &[u8] = b"LINUX_2.6.39";
#[cfg(target_arch = "x86_64")]
const STRINGS: &[u8] = b"\0__vdso_clock_gettime\0linux-vdso.so.1\0LINUX_2.6\0";
#[cfg(target_arch = "x86_64")]
const SYMBOL: &[u8] = b"__vdso_clock_gettime";
#[cfg(target_arch = "x86_64")]
const VER: &[u8] = b"LINUX_2.6";
const NAME: u32 = 1;
const SONAME: u32 = NAME + SYMBOL.len() as u32 + 1;
const VERSION: u32 = SONAME + 16;
/// US_MULT, then the boot's microseconds since the epoch: the code reads
/// them at its own address less 16 (`asm/vdso.S`).
const DATA: usize = (STRTAB + STRINGS.len() + 15) / 16 * 16;
const CODE: usize = DATA + 16;

/// `word` is at `off` in the strings, with its terminating zero.
const fn string_at(off: u32, word: &[u8]) -> bool {
    let o = off as usize;
    if o + word.len() >= STRINGS.len() || STRINGS[o + word.len()] != 0 {
        return false;
    }
    let mut i = 0;
    while i < word.len() {
        if STRINGS[o + i] != word[i] {
            return false;
        }
        i += 1;
    }
    true
}
const _: () = assert!(string_at(NAME, SYMBOL) && string_at(SONAME, b"linux-vdso.so.1") && string_at(VERSION, VER));

/// The System V ABI's ELF hash, which the hash table and the version
/// definitions use.
const fn elf_hash(s: &[u8]) -> u32 {
    let mut h: u32 = 0;
    let mut i = 0;
    while i < s.len() {
        h = (h << 4).wrapping_add(s[i] as u32);
        let g = h & 0xf000_0000;
        h ^= g >> 24;
        h &= !g;
        i += 1;
    }
    h
}
const HASH_SONAME: u32 = elf_hash(b"linux-vdso.so.1");
const HASH_VERSION: u32 = elf_hash(VER);
// What Go's runtime looks for (runtime/vdso_linux_arm64.go, and for
// amd64 `__vdso_clock_gettime` at LINUX_2.6, runtime/vdso_linux_amd64.go).
#[cfg(not(target_arch = "x86_64"))]
const _: () = assert!(elf_hash(SYMBOL) == 0xb0c_d725 && HASH_VERSION == 0x75f_cb89);
#[cfg(target_arch = "x86_64")]
const _: () = assert!(elf_hash(SYMBOL) == 0xd35_ec75 && HASH_VERSION == 0x3ae_75f6);

fn w16(p: &mut Vec<u8>, v: u16) {
    p.extend_from_slice(&v.to_le_bytes());
}

fn w32(p: &mut Vec<u8>, v: u32) {
    p.extend_from_slice(&v.to_le_bytes());
}

fn w64(p: &mut Vec<u8>, v: u64) {
    p.extend_from_slice(&v.to_le_bytes());
}

/// The image has reached `off` exactly (the layout above holds).
fn at(p: &[u8], off: usize) -> Option<()> {
    (p.len() == off).then_some(())
}

/// The page's bytes up to the end of the code (the rest of the page is
/// zero). None: no vDSO, for a timer `arch::clock_params` cannot serve (or,
/// never, if the layout above were wrong).
pub fn image() -> Option<Vec<u8>> {
    let (us_mult, epoch_us) = crate::arch::clock_params()?;
    let code = code();
    let mut p: Vec<u8> = Vec::with_capacity(PAGE);
    // ELF header: a 64-bit little-endian System V shared object.
    p.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    w16(&mut p, 3); // ET_DYN
    w16(&mut p, if cfg!(target_arch = "x86_64") { 62 } else { 183 }); // EM_X86_64, EM_AARCH64
    w32(&mut p, 1); // EV_CURRENT
    w64(&mut p, 0); // no entry point
    w64(&mut p, PHDR as u64);
    w64(&mut p, 0); // no section headers
    w32(&mut p, 0); // flags
    w16(&mut p, EHDR_SIZE as u16);
    w16(&mut p, PHDR_SIZE as u16);
    w16(&mut p, 2); // program headers
    w16(&mut p, 64); // the size a section header would have
    w16(&mut p, 0);
    w16(&mut p, 0);
    at(&p, PHDR)?;
    // Program headers: the page (PT_LOAD, read and execute), then the
    // dynamic table (PT_DYNAMIC, read).
    for (kind, flags, off, size, align) in [(1u32, 5u32, 0u64, PAGE as u64, PAGE as u64), (2, 4, DYN as u64, (N_DYN * 16) as u64, 8)] {
        w32(&mut p, kind);
        w32(&mut p, flags);
        for v in [off, off, off, size, size, align] {
            w64(&mut p, v); // offset, address, physical address, sizes, alignment
        }
    }
    at(&p, DYN)?;
    // The dynamic table: where the rest is.
    for (tag, val) in [
        (4u64, HASH as u64),           // DT_HASH
        (5, STRTAB as u64),            // DT_STRTAB
        (6, SYMTAB as u64),            // DT_SYMTAB
        (10, STRINGS.len() as u64),    // DT_STRSZ
        (11, SYM_SIZE as u64),         // DT_SYMENT
        (14, SONAME as u64),           // DT_SONAME
        (0x6fff_fff0, VERSYM as u64),  // DT_VERSYM
        (0x6fff_fffc, VERDEF as u64),  // DT_VERDEF
        (0x6fff_fffd, 2),              // DT_VERDEFNUM
        (0, 0),                        // DT_NULL
    ] {
        w64(&mut p, tag);
        w64(&mut p, val);
    }
    at(&p, HASH)?;
    // The hash table: one bucket, whose chain is the one symbol (1); two
    // symbols; then padding.
    for v in [1u32, 2, 1, 0, 0, 0] {
        w32(&mut p, v);
    }
    at(&p, SYMTAB)?;
    // The symbols: the null symbol, then the function.
    p.extend_from_slice(&[0; SYM_SIZE]);
    w32(&mut p, NAME);
    p.push(0x12); // STB_GLOBAL, STT_FUNC
    p.push(0); // default visibility
    w16(&mut p, 1); // defined: any section but 0 (there are no section headers)
    w64(&mut p, CODE as u64);
    w64(&mut p, code.len() as u64);
    at(&p, VERSYM)?;
    // Their versions: none for the null symbol, LINUX_2.6.39 for the function.
    w16(&mut p, 0);
    w16(&mut p, 2);
    at(&p, VERDEF)?;
    // The version definitions, each followed by its name: the object itself
    // (index 1, VER_FLG_BASE), then LINUX_2.6.39 (index 2).
    for (flags, ndx, hash, name, next) in [(1u16, 1u16, HASH_SONAME, SONAME, VERDEF_SIZE as u32), (0, 2, HASH_VERSION, VERSION, 0)] {
        w16(&mut p, 1); // version of the structure
        w16(&mut p, flags);
        w16(&mut p, ndx);
        w16(&mut p, 1); // names
        w32(&mut p, hash);
        w32(&mut p, 20); // the name follows
        w32(&mut p, next);
        w32(&mut p, name);
        w32(&mut p, 0); // no more names
    }
    at(&p, STRTAB)?;
    p.extend_from_slice(STRINGS);
    p.resize(DATA, 0);
    w64(&mut p, us_mult);
    w64(&mut p, epoch_us);
    at(&p, CODE)?;
    p.extend_from_slice(code);
    (p.len() <= PAGE).then_some(p)
}
