//! A coverage-guided system-call fuzzer that runs at EL0 under the core's
//! fuzz build (`../../fuzz.sh`). It makes short programs of system calls
//! (Linux ABI `svc #0`, and the core's native ABI `svc #1`), runs them, asks
//! the core which of its code edges each call reached (`FUZZ_COV`), and keeps
//! the programs that reached something new as seeds to mutate.
//!
//! Arguments are made to hurt: pointers into the core, the devices, other
//! processes' windows, unmapped and read-only pages, buffers that run off the
//! end of a mapping, wrapping lengths, stale and foreign descriptors, paths
//! with `..`, ports outside the allow-list (including the canary's). The core
//! checks its invariants after every call (`fuzz.rs`) and stops the machine
//! on a violation; a second container (the canary) is checked from the host
//! throughout.
//!
//! The fuzzer protects itself from its own calls so a run lasts: every
//! pointer it passes is into one of two arenas it owns (a data arena with
//! unmapped guard pages around it, and a victim arena that only memory calls
//! may unmap or re-protect and that is remapped for every program) or into
//! memory that is not its own, and its heap is in its own image, away from
//! anything those calls can reach. `brk` is only ever raised.
//!
//! Arguments: `secs=N` (run time), `seed=N`, `checks=0` (turn the core's
//! invariant checks off), `dump` (print the corpus at the end),
//! `replay=PATH` (run a dumped corpus instead of fuzzing: for builds without
//! coverage).

use std::arch::asm;
use std::time::Instant;

// ---------------------------------------------------------------- heap --

/// The fuzzer's heap lives in its own image (.bss), not in memory from `mmap`
/// or `brk`: the fuzzer's calls unmap, re-protect and overrun mmap memory on
/// purpose, and must never hit the fuzzer's own data. Power-of-two size
/// classes with free lists; nothing is given back to the core.
mod heap {
    use std::alloc::{GlobalAlloc, Layout};
    use std::cell::UnsafeCell;

    const SIZE: usize = 24 << 20;
    const CLASSES: usize = 28;

    #[repr(C, align(4096))]
    struct Arena([u8; SIZE]);

    pub struct Heap {
        mem: UnsafeCell<Arena>,
        top: UnsafeCell<usize>,
        free: UnsafeCell<[*mut u8; CLASSES]>,
    }
    // One thread only.
    unsafe impl Sync for Heap {}

    #[global_allocator]
    static HEAP: Heap = Heap {
        mem: UnsafeCell::new(Arena([0; SIZE])),
        top: UnsafeCell::new(0),
        free: UnsafeCell::new([std::ptr::null_mut(); CLASSES]),
    };

    fn class(l: Layout) -> usize {
        let n = l.size().max(l.align()).max(16).next_power_of_two();
        n.trailing_zeros() as usize
    }

    unsafe impl GlobalAlloc for Heap {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            let c = class(l);
            if c >= CLASSES {
                return std::ptr::null_mut();
            }
            let free = &mut *self.free.get();
            if !free[c].is_null() {
                let p = free[c];
                free[c] = *(p as *mut *mut u8);
                return p;
            }
            let n = 1usize << c;
            let top = &mut *self.top.get();
            let at = (*top + n - 1) & !(n - 1);
            if at + n > SIZE {
                return std::ptr::null_mut();
            }
            *top = at + n;
            (self.mem.get() as *mut u8).add(at)
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            let free = &mut *self.free.get();
            let c = class(l);
            *(p as *mut *mut u8) = free[c];
            free[c] = p;
        }
    }
}

// ----------------------------------------------------------- system calls --

fn svc0(n: u64, a: [u64; 6]) -> i64 {
    let r: i64;
    unsafe {
        asm!("svc #0", inlateout("x0") a[0] as i64 => r, in("x1") a[1], in("x2") a[2], in("x3") a[3],
             in("x4") a[4], in("x5") a[5], in("x8") n, options(nostack));
    }
    r
}

fn svc1(n: u64, a: [u64; 3]) -> i64 {
    let r: i64;
    unsafe {
        asm!("svc #1", inlateout("x0") a[0] as i64 => r, in("x1") a[1], in("x2") a[2], in("x8") n, options(nostack));
    }
    r
}

const FUZZ_CTL: u64 = 0x2000;
const FUZZ_COV: u64 = 0x2001;
const FUZZ_PC: u64 = 0x2002;
/// Call numbers with this bit go through the native ABI (`svc #1`).
const NATIVE: u32 = 1 << 16;

const PAGE: u64 = 4096;
const DATA: u64 = 64 * 1024;
const VICTIM: u64 = 16 * PAGE;

fn mmap(len: u64, prot: u64) -> u64 {
    let r = svc0(222, [0, len, prot, 0x22, u64::MAX, 0]);
    assert!(r > 0, "fuzz: mmap of {len} bytes failed: {r}");
    r as u64
}

/// A victim arena: VICTIM bytes read-write, then a PROT_NONE guard page.
fn victim() -> u64 {
    let v = mmap(VICTIM + PAGE, 3);
    svc0(226, [v + VICTIM, PAGE, 0, 0, 0, 0]);
    v
}

// --------------------------------------------------------------- random --

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }
    fn chance(&mut self, pct: u64) -> bool {
        self.below(100) < pct
    }
    fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len() as u64) as usize]
    }
}

// ------------------------------------------------------------- programs --

#[derive(Clone, Debug)]
enum Arg {
    Val(u64),
    /// The result of an earlier call of the program (a descriptor, an address).
    Res(u8),
    /// Bytes placed in the data arena; the argument is their address.
    In(Vec<u8>),
    /// Room for the core to write into; the argument is its address.
    Out(u32),
    /// An address inside the victim arena.
    Vic(u32),
    /// An address that is not ours to hand over.
    Bad(u8),
    /// A NUL-terminated path in the data arena.
    Path(Vec<u8>),
    /// A sockaddr_in (port, host index) in the data arena.
    Sock(u16, u8),
    /// An iovec array: each entry's length; `true`: the first entry points at a bad address.
    Iov(Vec<u32>, bool),
    /// A msghdr with an iovec array.
    Msg(Vec<u32>),
    /// The current break plus this many bytes.
    Brk(u32),
    /// A pollfd array over earlier results.
    Poll(Vec<u8>),
}

#[derive(Clone, Debug)]
struct Call {
    nr: u32,
    args: Vec<Arg>,
}

type Prog = Vec<Call>;

/// Addresses that are not the fuzzer's own: the core's code, data and heap,
/// the DMA buffers, devices, the top of the window, beyond it, and wrapping.
const BAD: [u64; 14] = [
    0, 1, 0x0800_0000, 0x0a00_0000, 0x4000_0000, 0x4008_0000, 0x4100_0000, 0x4200_0000,
    0x47ff_fff8, 0x4bff_fff0, 0x4c00_0000, 0x5000_0000, 0xffff_ffff_ffff_f000, u64::MAX,
];

const LENS: [u64; 16] = [
    0, 1, 7, 8, 16, 64, 1500, 4095, 4096, 4097, 65536, 1 << 20, u32::MAX as u64, i64::MAX as u64,
    u64::MAX - 4095, u64::MAX,
];

/// What an argument position takes.
#[derive(Clone, Copy)]
enum K {
    Fd,
    In,
    Out,
    Len,
    Int(&'static [u64]),
    Path,
    Sock,
    Iov,
    Msg,
    Mem,
    MemLen,
    Prot,
    Brk,
    Poll,
    Ptr,
}

use K::*;

const AT: &[u64] = &[(-100i64) as u64, 0, 3, 4, u64::MAX];
const SOCKF: &[u64] = &[0, 0x40, 0x4000, 0x100, 2];
const PROTS: &[u64] = &[0, 1, 3, 5, 7, 4, 2, 0x10];

/// The calls and what each argument takes. Left out on purpose: exit,
/// exit_group, kill, tkill, tgkill and the native EXIT (they end the
/// fuzzer, which the core handles the same way every time), and clone (a
/// second thread would run the fuzzer's own code on a stack it does not own).
const CALLS: &[(u32, &[K])] = &[
    (63, &[Fd, Out, Len]),
    (64, &[Fd, In, Len]),
    (65, &[Fd, Iov, Int(&[0, 1, 2, 8, 1024, u64::MAX])]),
    (66, &[Fd, Iov, Int(&[0, 1, 2, 8, 1024, u64::MAX])]),
    (57, &[Fd]),
    (25, &[Fd, Int(&[0, 1, 2, 3, 4, 1030, 99]), Int(&[0, 1, 0x800, 0x80000, u64::MAX])]),
    (29, &[Fd, Int(&[0x5421, 0x5413, 0x541b, 0]), Ptr]),
    (198, &[Int(&[2, 10, 1, 16, 0]), Int(&[1, 2, 3, 0x801, 0x802, 0x80001, 0x80802, 5]), Int(&[0, 6, 17, 255])]),
    (200, &[Fd, Sock, Int(&[16, 0, 8, 28, 4096, u64::MAX])]),
    (201, &[Fd, Int(&[0, 1, 128, u64::MAX])]),
    (202, &[Fd, Out, Ptr]),
    (242, &[Fd, Out, Ptr, Int(&[0, 0x800, 0x80000, 0xffff])]),
    (204, &[Fd, Out, Ptr]),
    (205, &[Fd, Out, Ptr]),
    (203, &[Fd, Sock, Int(&[16, 0, 8, 4096])]),
    (206, &[Fd, In, Len, Int(SOCKF), Sock, Int(&[16, 0, 8])]),
    (207, &[Fd, Out, Len, Int(SOCKF), Out, Ptr]),
    (208, &[Fd, Int(&[1, 6, 0]), Int(&[1, 2, 4, 9, 13, 20]), In, Len]),
    (209, &[Fd, Int(&[1, 6, 0]), Int(&[1, 3, 4, 7, 8]), Out, Ptr]),
    (210, &[Fd, Int(&[0, 1, 2, 3])]),
    (211, &[Fd, Msg, Int(SOCKF)]),
    (212, &[Fd, Msg, Int(SOCKF)]),
    (23, &[Fd]),
    (56, &[Int(AT), Path, Int(&[0, 1, 2, 0x241, 0x42, 0x4000, 0x400, 0xc2, 0x80000])]),
    (62, &[Fd, Int(&[0, 1, 4096, u64::MAX, i64::MAX as u64, 1 << 40]), Int(&[0, 1, 2, 3, 4])]),
    (67, &[Fd, Out, Len, Int(&[0, 1, 4096, u64::MAX, 1 << 40])]),
    (68, &[Fd, In, Len, Int(&[0, 1, 4096, u64::MAX, 1 << 40])]),
    (61, &[Fd, Out, Len]),
    (79, &[Int(AT), Path, Out, Int(&[0, 0x100, 0x1000])]),
    (80, &[Fd, Out]),
    (35, &[Int(AT), Path, Int(&[0, 0x200])]),
    (34, &[Int(AT), Path, Int(&[0o755, 0])]),
    (46, &[Fd, Len]),
    (17, &[Out, Len]),
    (19, &[Int(&[0, 1, u64::MAX]), Int(&[0, 0x800, 0x80000, 1])]),
    (20, &[Int(&[0, 0x80000, 1])]),
    (21, &[Fd, Int(&[1, 2, 3, 0]), Fd, In]),
    (22, &[Fd, Out, Int(&[0, 1, 8, 1024, u64::MAX]), Int(&[0, 1, u64::MAX])]),
    (73, &[Poll, Int(&[0, 1, 2, 8, 4096]), Ptr]),
    (113, &[Int(&[0, 1, 4, 5, 6, 7, 99]), Out]),
    (278, &[Out, Len, Int(&[0, 1, 2])]),
    (98, &[Mem, Int(&[0, 1, 9, 128, 129, 3]), Int(&[0, 1]), Ptr]),
    (214, &[Brk]),
    (222, &[Mem, MemLen, Prot, Int(&[0x22, 0x21, 0x32, 0x2, 0x4022]), Int(&[u64::MAX, 3]), Int(&[0, 4096])]),
    (215, &[Mem, MemLen]),
    (216, &[Mem, MemLen, MemLen, Int(&[0, 1, 3])]),
    (226, &[Mem, MemLen, Prot]),
    (233, &[Mem, MemLen, Int(&[4, 0, 8, 1, 2, 14])]),
    (96, &[Ptr]),
    (124, &[]),
    // Identity, sync, rename, the time of day and the signal and process
    // controls the core answers for std (no coverage before these).
    (172, &[]),
    (178, &[]),
    (174, &[]),
    (175, &[]),
    (176, &[]),
    (177, &[]),
    (81, &[Fd]),
    (82, &[Fd]),
    (83, &[]),
    (267, &[Fd]),
    (38, &[Int(AT), Path, Int(AT), Path]),
    (276, &[Int(AT), Path, Int(AT), Path, Int(&[0, 1, 2, 4, u64::MAX])]),
    (169, &[Out, Ptr]),
    (132, &[Ptr, Out]),
    (167, &[Int(&[15, 16, 38, 0, u64::MAX]), Ptr, Ptr]),
    (168, &[Out, Out, Ptr]),
    (101, &[Ptr, Out]),
    (115, &[Int(&[0, 1, 4, 99]), Int(&[0, 1]), Ptr, Out]),
    // The core's UDP rings (setup on a socket, then enter).
    (0x1100, &[Fd, Mem, Int(&[0, 1, 2, 4, 64, 4096, u64::MAX])]),
    (0x1101, &[Fd, Int(&[0, 1, 2, 64, u64::MAX])]),
    (134, &[Int(&[2, 11, 13]), Ptr, Out]),
    (135, &[Int(&[0, 1, 2]), Ptr, Out]),
    (261, &[Int(&[0]), Int(&[3, 7]), Ptr, Out]),
    // The calls of an app that runs its own TCP (refused for anyone else:
    // the fuzzer does not run with tcp=own) and the native ABI.
    (0x1002, &[Int(&[0, 80, 8080, 9000, 65535])]),
    (0x1003, &[Int(&[0, 80, 9000])]),
    (0x1004, &[Out, Len]),
    (0x1005, &[In, Len]),
    (0x1006, &[]),
    (0x1007, &[]),
    (0x1008, &[Out]),
    (NATIVE | 1, &[In, Len]),
    (NATIVE | 2, &[Out, Len]),
    (NATIVE | 3, &[In, Len]),
    (NATIVE | 4, &[Out, Len]),
];

const PORTS: [u16; 8] = [9000, 9001, 8081, 8080, 0, 80, 49152, 65535];

fn gen(r: &mut Rng, k: K, at: usize) -> Arg {
    match k {
        Fd => {
            if at > 0 && r.chance(60) {
                Arg::Res(r.below(at as u64) as u8)
            } else {
                Arg::Val(r.pick(&[0, 1, 2, 3, 4, 5, 8, 63, 64, 1024, u64::MAX, i64::MAX as u64, 1 << 32]))
            }
        }
        In => {
            let n = r.pick(&[0usize, 1, 8, 16, 64, 200, 1500, 4000]);
            let mut v = vec![0u8; n];
            if r.chance(50) {
                v.iter_mut().for_each(|b| *b = r.next() as u8);
            }
            Arg::In(v)
        }
        Out => {
            if r.chance(15) {
                Arg::Bad(r.below(BAD.len() as u64) as u8)
            } else if r.chance(10) {
                Arg::Vic(r.below(VICTIM) as u32)
            } else {
                Arg::Out(r.pick(&[0u32, 8, 16, 64, 144, 1514, 4096, 16384]))
            }
        }
        Len => {
            if r.chance(70) { Arg::Val(r.pick(&LENS)) } else { Arg::Val(r.below(20000)) }
        }
        Int(xs) => {
            if r.chance(90) { Arg::Val(r.pick(xs)) } else { Arg::Val(r.next()) }
        }
        Path => {
            let parts: &[&[u8]] = &[b"/", b"..", b".", b"etc", b"motd", b"tmp", b"x", b"", b"/..", b"//", b"a/b", b"\xff"];
            let mut p = Vec::new();
            for _ in 0..r.below(6) {
                p.extend_from_slice(r.pick(parts));
                if r.chance(70) {
                    p.push(b'/');
                }
            }
            if r.chance(5) {
                p = vec![b'a'; r.pick(&[255usize, 4096, 5000])];
            }
            Arg::Path(p)
        }
        Sock => {
            if r.chance(10) {
                Arg::Bad(r.below(BAD.len() as u64) as u8)
            } else {
                Arg::Sock(r.pick(&PORTS), r.below(4) as u8)
            }
        }
        Iov => Arg::Iov((0..r.below(4)).map(|_| r.pick(&[0u32, 1, 100, 4096, u32::MAX])).collect(), r.chance(20)),
        Msg => Arg::Msg((0..r.below(3)).map(|_| r.pick(&[0u32, 1, 100, 4096])).collect()),
        Mem => {
            if r.chance(70) {
                Arg::Vic(r.below(VICTIM / PAGE + 2) as u32 * PAGE as u32 + if r.chance(10) { 1 } else { 0 })
            } else if at > 0 && r.chance(30) {
                Arg::Res(r.below(at as u64) as u8)
            } else {
                Arg::Bad(r.below(BAD.len() as u64) as u8)
            }
        }
        MemLen => Arg::Val(r.pick(&[0, 1, PAGE, 2 * PAGE, 4 * PAGE, VICTIM, 1 << 20, 1 << 30, u64::MAX - 4095, u64::MAX])),
        Prot => Arg::Val(r.pick(PROTS)),
        Brk => Arg::Brk(r.pick(&[0u32, 1, 4096, 65536, 1 << 20, 1 << 26])),
        Poll => Arg::Poll((0..r.below(4)).map(|_| r.below(at as u64 + 1) as u8).collect()),
        Ptr => {
            if r.chance(40) {
                Arg::Val(0)
            } else if r.chance(50) {
                Arg::In(vec![r.below(256) as u8; 16])
            } else {
                Arg::Bad(r.below(BAD.len() as u64) as u8)
            }
        }
    }
}

fn gen_call(r: &mut Rng, at: usize) -> Call {
    let (nr, ks) = CALLS[r.below(CALLS.len() as u64) as usize];
    Call { nr, args: ks.iter().map(|&k| gen(r, k, at)).collect() }
}

fn kinds(nr: u32) -> &'static [K] {
    CALLS.iter().find(|c| c.0 == nr).map(|c| c.1).unwrap_or(&[])
}

fn mutate(r: &mut Rng, p: &mut Prog, corpus: &[Prog]) {
    for _ in 0..1 + r.below(3) {
        match r.below(6) {
            0 if p.len() < 12 => {
                let at = r.below(p.len() as u64 + 1) as usize;
                p.insert(at, gen_call(r, at));
            }
            1 if p.len() > 1 => {
                p.remove(r.below(p.len() as u64) as usize);
            }
            2 if !corpus.is_empty() => {
                // Splice: the head of this program, the tail of another.
                let o = &corpus[r.below(corpus.len() as u64) as usize];
                let cut = r.below(p.len() as u64 + 1) as usize;
                let from = r.below(o.len() as u64 + 1) as usize;
                p.truncate(cut);
                p.extend(o[from..].iter().cloned());
                p.truncate(12);
            }
            3 if !p.is_empty() => {
                // Nudge a number.
                let i = r.below(p.len() as u64) as usize;
                let n = p[i].args.len();
                if n > 0 {
                    let j = r.below(n as u64) as usize;
                    if let Arg::Val(v) = &mut p[i].args[j] {
                        *v = match r.below(4) {
                            0 => v.wrapping_add(1),
                            1 => v.wrapping_sub(1),
                            2 => *v ^ (1 << r.below(64)),
                            _ => r.next(),
                        };
                    }
                }
            }
            _ if !p.is_empty() => {
                // Re-make one argument.
                let i = r.below(p.len() as u64) as usize;
                let ks = kinds(p[i].nr);
                if !ks.is_empty() {
                    let j = r.below(ks.len() as u64) as usize;
                    p[i].args[j] = gen(r, ks[j], i);
                }
            }
            _ => p.push(gen_call(r, p.len())),
        }
    }
    if p.is_empty() {
        p.push(gen_call(r, 0));
    }
}

// -------------------------------------------------------------- running --

struct Arenas {
    /// Data arena `[lo, lo + DATA)`, with an unmapped page on each side.
    lo: u64,
    victim: u64,
}

/// Lay an argument out in the data arena. `up` grows from the bottom (inputs),
/// `down` from the top (room for outputs), so outputs end at the guard page.
struct Layout {
    up: u64,
    down: u64,
}

impl Layout {
    fn put(&mut self, bytes: &[u8]) -> u64 {
        let n = (bytes.len() as u64 + 15) & !15;
        if self.up + n > self.down {
            return BAD[0];
        }
        let a = self.up;
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), a as *mut u8, bytes.len()) };
        self.up += n;
        a
    }
    fn room(&mut self, n: u64) -> u64 {
        let n = (n + 15) & !15;
        if self.down < self.up + n {
            return BAD[0];
        }
        self.down -= n;
        self.down
    }
}

fn host_ip(h: u8) -> [u8; 4] {
    [[10, 0, 2, 15], [10, 0, 2, 2], [127, 0, 0, 1], [0, 0, 0, 0]][h as usize % 4]
}

fn value(a: &Arg, ar: &Arenas, lay: &mut Layout, res: &[i64]) -> u64 {
    match a {
        Arg::Val(v) => *v,
        Arg::Res(i) => res.get(*i as usize).copied().unwrap_or(-1) as u64,
        Arg::In(b) => lay.put(b),
        Arg::Out(n) => lay.room(*n as u64),
        Arg::Vic(o) => ar.victim + *o as u64,
        Arg::Bad(i) => BAD[*i as usize % BAD.len()],
        Arg::Path(p) => {
            let mut b = p.clone();
            b.push(0);
            lay.put(&b)
        }
        Arg::Sock(port, h) => {
            let mut b = [0u8; 16];
            b[0] = 2; // AF_INET
            b[2..4].copy_from_slice(&port.to_be_bytes());
            b[4..8].copy_from_slice(&host_ip(*h));
            lay.put(&b)
        }
        Arg::Iov(lens, bad) => {
            let mut v = Vec::new();
            for (i, &n) in lens.iter().enumerate() {
                let p = if *bad && i == 0 { BAD[4] } else { lay.room((n as u64).min(4096)) };
                v.extend_from_slice(&p.to_le_bytes());
                v.extend_from_slice(&(n as u64).to_le_bytes());
            }
            lay.put(&v)
        }
        Arg::Msg(lens) => {
            let iov = value(&Arg::Iov(lens.clone(), false), ar, lay, res);
            let name = value(&Arg::Sock(9000, 1), ar, lay, res);
            let mut m = [0u64; 7];
            m[0] = name;
            m[1] = 16;
            m[2] = iov;
            m[3] = lens.len() as u64;
            let b: Vec<u8> = m.iter().flat_map(|x| x.to_le_bytes()).collect();
            lay.put(&b)
        }
        Arg::Brk(n) => (svc0(214, [0; 6]) as u64).wrapping_add(*n as u64),
        Arg::Poll(fds) => {
            let mut v = Vec::new();
            for &i in fds {
                let fd = res.get(i as usize).copied().unwrap_or(3) as i32;
                v.extend_from_slice(&fd.to_le_bytes());
                v.extend_from_slice(&5u16.to_le_bytes()); // POLLIN | POLLOUT
                v.extend_from_slice(&0u16.to_le_bytes());
            }
            lay.put(&v)
        }
    }
}

struct Fuzzer {
    r: Rng,
    ar: Arenas,
    ncov: usize,
    /// Seen features: counter index * 8 + hit-count bucket.
    seen: Vec<u8>,
    features: usize,
    edges: Vec<bool>,
    nedges: usize,
    cov: Vec<u32>,
    corpus: Vec<Prog>,
    execs: u64,
    calls: u64,
    ok_calls: u64,
    /// Print every call before it is made (to find what stopped a run).
    trace: bool,
}

fn bucket(n: u32) -> usize {
    match n {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 3,
        4..=7 => 4,
        8..=15 => 5,
        16..=127 => 6,
        _ => 7,
    }
}

impl Fuzzer {
    /// Run a program; true if it reached something new.
    fn run(&mut self, p: &Prog) -> bool {
        // A fresh victim arena for every program.
        svc0(215, [self.ar.victim, VICTIM + PAGE, 0, 0, 0, 0]);
        self.ar.victim = victim();
        let mut res: Vec<i64> = Vec::with_capacity(p.len());
        let mut maps: Vec<(u64, u64)> = Vec::new();
        let mut new = false;
        for c in p {
            let mut lay = Layout { up: self.ar.lo, down: self.ar.lo + DATA };
            let mut a = [0u64; 6];
            for (i, x) in c.args.iter().enumerate() {
                a[i] = value(x, &self.ar, &mut lay, &res);
            }
            if matches!(c.nr, 215 | 216 | 226 | 233) {
                // Memory calls may change only the victim arena and what this
                // program mapped: any other address of ours becomes one that
                // is not ours, and a length that would run past the end of
                // the arena (but stay inside the window) is cut at its end.
                let ours = std::iter::once((self.ar.victim, VICTIM)).chain(maps.iter().copied());
                let (addr, len) = (a[0], a[1]);
                match ours.into_iter().find(|&(b, n)| addr >= b && addr < b + n) {
                    Some((b, n)) if addr.checked_add(len).is_some_and(|e| e <= 0x4c00_0000) => a[1] = len.min(b + n - addr),
                    Some(_) => {}
                    None if (0x4800_0000..0x4c00_0000).contains(&addr) => a[0] = BAD[(addr % BAD.len() as u64) as usize],
                    None => {}
                }
            }
            if self.trace {
                println!("fuzz: call {:#x} {:x?}", c.nr, &a[..c.args.len()]);
            }
            let r = if c.nr & NATIVE != 0 { svc1((c.nr & !NATIVE) as u64, [a[0], a[1], a[2]]) } else { svc0(c.nr as u64, a) };
            self.calls += 1;
            if r >= 0 {
                self.ok_calls += 1;
            }
            match c.nr {
                222 if r > 0 => maps.push((r as u64, a[1])),
                216 if r > 0 => maps.push((r as u64, a[2])),
                _ => {}
            }
            res.push(r);
            if self.ncov > 0 {
                let n = svc0(FUZZ_COV, [self.cov.as_mut_ptr() as u64, self.cov.len() as u64, 0, 0, 0, 0]);
                for &w in &self.cov[..n.max(0) as usize] {
                    let (i, hits) = ((w >> 8) as usize, w & 0xff);
                    let f = i * 8 + bucket(hits);
                    if i < self.seen.len() && self.seen[i] & (1 << (f % 8)) == 0 {
                        self.seen[f / 8] |= 1 << (f % 8);
                        self.features += 1;
                        new = true;
                    }
                    if i < self.edges.len() && !self.edges[i] {
                        self.edges[i] = true;
                        self.nedges += 1;
                    }
                }
            }
        }
        // Leave nothing behind: unmap what it mapped, close what it opened.
        for (a, n) in maps {
            svc0(215, [a, (n + PAGE - 1) & !(PAGE - 1), 0, 0, 0, 0]);
        }
        for fd in 3..64 {
            svc0(57, [fd, 0, 0, 0, 0, 0]);
        }
        self.execs += 1;
        new
    }
}

// --------------------------------------------------------- corpus files --

fn enc_prog(p: &Prog, out: &mut Vec<u8>) {
    out.push(p.len() as u8);
    for c in p {
        out.extend_from_slice(&c.nr.to_le_bytes());
        out.push(c.args.len() as u8);
        for a in &c.args {
            let (tag, data): (u8, Vec<u8>) = match a {
                Arg::Val(v) => (0, v.to_le_bytes().to_vec()),
                Arg::Res(i) => (1, vec![*i]),
                Arg::In(b) => (2, b.clone()),
                Arg::Out(n) => (3, n.to_le_bytes().to_vec()),
                Arg::Vic(o) => (4, o.to_le_bytes().to_vec()),
                Arg::Bad(i) => (5, vec![*i]),
                Arg::Path(p) => (6, p.clone()),
                Arg::Sock(p, h) => (7, vec![p.to_le_bytes()[0], p.to_le_bytes()[1], *h]),
                Arg::Iov(l, b) => (8, std::iter::once(*b as u8).chain(l.iter().flat_map(|x| x.to_le_bytes())).collect()),
                Arg::Msg(l) => (9, l.iter().flat_map(|x| x.to_le_bytes()).collect()),
                Arg::Brk(n) => (10, n.to_le_bytes().to_vec()),
                Arg::Poll(f) => (11, f.clone()),
            };
            out.push(tag);
            out.extend_from_slice(&(data.len() as u16).to_le_bytes());
            out.extend_from_slice(&data);
        }
    }
}

fn dec_prog(b: &[u8], i: &mut usize) -> Option<Prog> {
    let take = |i: &mut usize, n: usize| -> Option<&[u8]> {
        let s = b.get(*i..*i + n)?;
        *i += n;
        Some(s)
    };
    let u32s = |d: &[u8]| -> Vec<u32> { d.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect() };
    let n = take(i, 1)?[0];
    let mut p = Vec::new();
    for _ in 0..n {
        let nr = u32::from_le_bytes(take(i, 4)?.try_into().ok()?);
        let na = take(i, 1)?[0];
        let mut args = Vec::new();
        for _ in 0..na {
            let tag = take(i, 1)?[0];
            let len = u16::from_le_bytes(take(i, 2)?.try_into().ok()?) as usize;
            let d = take(i, len)?;
            args.push(match tag {
                0 => Arg::Val(u64::from_le_bytes(d.try_into().ok()?)),
                1 => Arg::Res(*d.first()?),
                2 => Arg::In(d.to_vec()),
                3 => Arg::Out(u32::from_le_bytes(d.try_into().ok()?)),
                4 => Arg::Vic(u32::from_le_bytes(d.try_into().ok()?)),
                5 => Arg::Bad(*d.first()?),
                6 => Arg::Path(d.to_vec()),
                7 => Arg::Sock(u16::from_le_bytes([d[0], d[1]]), *d.get(2)?),
                8 => Arg::Iov(u32s(&d[1..]), d[0] != 0),
                9 => Arg::Msg(u32s(d)),
                10 => Arg::Brk(u32::from_le_bytes(d.try_into().ok()?)),
                11 => Arg::Poll(d.to_vec()),
                _ => return None,
            });
        }
        p.push(Call { nr, args });
    }
    Some(p)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).filter_map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()).collect()
}

// ----------------------------------------------------------------- main --

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let arg = |name: &str| args.iter().find_map(|a| a.strip_prefix(name)?.strip_prefix('=').map(String::from));
    let secs: u64 = arg("secs").and_then(|v| v.parse().ok()).unwrap_or(60);
    let seed: u64 = arg("seed").and_then(|v| v.parse().ok()).unwrap_or(1);
    let checks = arg("checks").as_deref() != Some("0");
    let dump = args.iter().any(|a| a == "dump");
    let replay = arg("replay");
    // Start from a saved corpus (an earlier run's dump), then keep fuzzing.
    let start = arg("corpus");
    // At the end, print every coverage counter's address and whether it was hit.
    let edges_out = args.iter().any(|a| a == "edges");

    let ncov = svc0(FUZZ_CTL, [checks as u64 | 2, 0, 0, 0, 0, 0]);
    if ncov < 0 {
        println!("fuzz: this core has no fuzz build (FUZZ_CTL -> {ncov}); calls that block will block");
    }
    let ncov = ncov.max(0) as usize;
    println!("fuzz: seed {seed}, {secs} s, {ncov} coverage counters, invariant checks {}", if checks { "on" } else { "off" });

    // The data arena, with an unmapped page on each side.
    let base = mmap(DATA + 2 * PAGE, 3);
    // PROT_NONE rather than unmapped, so nothing else is ever mapped there.
    svc0(226, [base, PAGE, 0, 0, 0, 0]);
    svc0(226, [base + PAGE + DATA, PAGE, 0, 0, 0, 0]);
    let mut f = Fuzzer {
        r: Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1),
        ar: Arenas { lo: base + PAGE, victim: victim() },
        ncov,
        seen: vec![0; ncov],
        features: 0,
        edges: vec![false; ncov],
        nedges: 0,
        cov: vec![0; ncov.max(1)],
        corpus: Vec::new(),
        execs: 0,
        calls: 0,
        ok_calls: 0,
        trace: args.iter().any(|a| a == "trace"),
    };

    let t0 = Instant::now();
    let mut last = 0;
    let report = |f: &Fuzzer, t: u64| {
        println!(
            "fuzz: {t:>4} s  {} programs, {} calls ({} succeeded), corpus {}, edges {}/{}, features {}",
            f.execs, f.calls, f.ok_calls, f.corpus.len(), f.nedges, f.ncov, f.features
        );
    };

    if args.iter().any(|a| a == "probe-native") {
        // Can a Linux process use the native ABI to take frames meant for
        // another container, or to send frames as somebody else?
        let mut buf = vec![0u8; 2048];
        let (mut all, mut theirs) = (0, 0);
        while t0.elapsed().as_secs() < secs {
            let n = svc1(2, [buf.as_mut_ptr() as u64, buf.len() as u64, 0]);
            if n > 0 {
                all += 1;
                let f = &buf[..n as usize];
                if f.len() > 38 && f[12..14] == [8, 0] && f[23] == 6 {
                    let ihl = (f[14] & 15) as usize * 4;
                    let dport = u16::from_be_bytes([f[14 + ihl + 2], f[14 + ihl + 3]]);
                    if dport == 8081 {
                        theirs += 1;
                    }
                }
            }
        }
        // A UDP frame claiming to come from 10.0.2.99 with a made-up MAC.
        let mut f = vec![0u8; 60];
        f[..6].copy_from_slice(&[0xff; 6]);
        f[6..12].copy_from_slice(&[0x02, 0xde, 0xad, 0xbe, 0xef, 0x01]);
        f[12..14].copy_from_slice(&[8, 0]);
        f[14] = 0x45;
        f[23] = 17;
        f[26..30].copy_from_slice(&[10, 0, 2, 99]);
        f[30..34].copy_from_slice(&[10, 0, 2, 2]);
        let sent = svc1(3, [f.as_ptr() as u64, f.len() as u64, 0]);
        println!("fuzz: probe: native RECV gave this Linux process {all} frames, {theirs} of them TCP for port 8081 (the canary's); native SEND of a spoofed frame returned {sent}");
        println!("fuzz: done: probe");
        return;
    }

    let load = |path: &str| -> Vec<Prog> {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        text.lines()
            .filter_map(|l| {
                let b = unhex(l.trim());
                dec_prog(&b, &mut 0)
            })
            .collect()
    };

    if let Some(path) = replay {
        let progs = load(&path);
        println!("fuzz: replaying {} programs from {path}", progs.len());
        assert!(!progs.is_empty(), "fuzz: nothing to replay");
        let mut rounds = 0;
        while t0.elapsed().as_secs() < secs {
            for p in &progs {
                f.run(p);
            }
            rounds += 1;
            let t = t0.elapsed().as_secs();
            if t >= last + 10 {
                last = t;
                report(&f, t);
            }
        }
        report(&f, t0.elapsed().as_secs());
        println!("fuzz: done: replayed the corpus {rounds} times, no violation");
        return;
    }

    if let Some(path) = start {
        // Each saved program runs once; the ones that still reach something
        // new for this build seed the corpus.
        let progs = load(&path);
        let n = progs.len();
        for p in progs {
            if f.run(&p) && f.corpus.len() < 4000 {
                f.corpus.push(p);
            }
        }
        println!("fuzz: started from {n} saved programs: corpus {}, edges {}/{}", f.corpus.len(), f.nedges, f.ncov);
    }

    while t0.elapsed().as_secs() < secs {
        let p = if f.corpus.is_empty() || f.r.chance(20) {
            let n = 1 + f.r.below(6) as usize;
            let mut p = Vec::new();
            for i in 0..n {
                p.push(gen_call(&mut f.r, i));
            }
            p
        } else {
            let mut p = f.corpus[f.r.below(f.corpus.len() as u64) as usize].clone();
            let c = std::mem::take(&mut f.corpus);
            mutate(&mut f.r, &mut p, &c);
            f.corpus = c;
            p
        };
        if f.run(&p) || (ncov == 0 && f.corpus.len() < 64) {
            if f.corpus.len() >= 4000 {
                let i = f.r.below(f.corpus.len() as u64) as usize;
                f.corpus[i] = p;
            } else {
                f.corpus.push(p);
            }
        }
        let t = t0.elapsed().as_secs();
        if t >= last + 10 {
            last = t;
            report(&f, t);
        }
    }
    report(&f, t0.elapsed().as_secs());
    if dump {
        for p in &f.corpus {
            let mut b = Vec::new();
            enc_prog(p, &mut b);
            println!("fuzz-corpus {}", hex(&b));
        }
    }
    if ncov > 0 {
        // Where the coverage is: how many edges were reached in each 64 KiB of the core's code.
        let mut by: std::collections::BTreeMap<u64, (usize, usize)> = Default::default();
        for i in 0..ncov {
            let pc = svc0(FUZZ_PC, [i as u64, 0, 0, 0, 0, 0]) as u64;
            let e = by.entry(pc >> 16 << 16).or_default();
            e.1 += 1;
            if f.edges[i] {
                e.0 += 1;
            }
        }
        for (a, (hit, all)) in by {
            println!("fuzz: coverage {a:#x}: {hit}/{all} edges");
        }
        if edges_out {
            // For tools/fuzz_coverage.py, which maps them to source.
            for i in 0..ncov {
                let pc = svc0(FUZZ_PC, [i as u64, 0, 0, 0, 0, 0]) as u64;
                println!("fuzz-edge {pc:x} {}", f.edges[i] as u8);
            }
        }
    }
    println!("fuzz: done: {} programs, {} calls, {} edges of {}, no violation", f.execs, f.calls, f.nedges, ncov);
}
