//! wsh: a tiny shell for the browser core, as a static aarch64 program that
//! talks to its kernel only through Linux system calls (`svc #0`, number in
//! x8). No libc and no allocator, so it needs only a small part of A64.
//!
//! The terminal is in raw mode: wsh echoes what it reads and edits the line
//! itself.

#![no_std]
#![no_main]

use core::arch::asm;

// aarch64 Linux system call numbers.
const SYS_UNLINKAT: u64 = 35;
const SYS_OPENAT: u64 = 56;
const SYS_CLOSE: u64 = 57;
const SYS_GETDENTS64: u64 = 61;
const SYS_READ: u64 = 63;
const SYS_WRITE: u64 = 64;
const SYS_EXIT: u64 = 93;
const SYS_CLOCK_GETTIME: u64 = 113;
const SYS_UNAME: u64 = 160;

const AT_FDCWD: u64 = -100i64 as u64;
const O_WRONLY: u64 = 1;
const O_CREAT: u64 = 0o100;
const O_TRUNC: u64 = 0o1000;
const O_APPEND: u64 = 0o2000;
const O_DIRECTORY: u64 = 0o200000;

#[inline(always)]
unsafe fn svc(n: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64 {
    let r: i64;
    asm!("svc #0", in("x8") n, inlateout("x0") a0 as i64 => r, in("x1") a1, in("x2") a2, in("x3") a3,
         options(nostack));
    r
}

fn write(fd: u64, b: &[u8]) -> i64 {
    unsafe { svc(SYS_WRITE, fd, b.as_ptr() as u64, b.len() as u64, 0) }
}

fn out(b: &[u8]) {
    write(1, b);
}

fn num(mut v: u64) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    out(&buf[i..]);
}

fn snum(v: i64) {
    if v < 0 {
        out(b"-");
        num(v.unsigned_abs());
    } else {
        num(v as u64);
    }
}

/// A NUL-terminated copy of `name` for path arguments.
fn cpath(name: &[u8], buf: &mut [u8; 64]) -> u64 {
    let n = name.len().min(63);
    buf[..n].copy_from_slice(&name[..n]);
    buf[n] = 0;
    buf.as_ptr() as u64
}

fn err(what: &[u8], r: i64) {
    out(what);
    out(b": error ");
    snum(r);
    out(b"\r\n");
}

fn read_line(line: &mut [u8; 128]) -> usize {
    let mut n = 0;
    loop {
        let mut c = [0u8; 1];
        let r = unsafe { svc(SYS_READ, 0, c.as_mut_ptr() as u64, 1, 0) };
        if r <= 0 {
            continue;
        }
        match c[0] {
            b'\r' | b'\n' => {
                out(b"\r\n");
                return n;
            }
            0x7f | 0x08 => {
                if n > 0 {
                    n -= 1;
                    out(b"\x08 \x08");
                }
            }
            0x03 => {
                out(b"^C\r\n");
                return 0;
            }
            b if b >= 0x20 && b < 0x7f && n < line.len() => {
                line[n] = b;
                n += 1;
                out(&c);
            }
            _ => {}
        }
    }
}

/// The first word of `s` and the rest, spaces trimmed.
fn word(s: &[u8]) -> (&[u8], &[u8]) {
    let mut i = 0;
    while i < s.len() && s[i] == b' ' {
        i += 1;
    }
    let s = &s[i..];
    let mut j = 0;
    while j < s.len() && s[j] != b' ' {
        j += 1;
    }
    let mut k = j;
    while k < s.len() && s[k] == b' ' {
        k += 1;
    }
    (&s[..j], &s[k..])
}

fn ls() {
    let mut p = [0u8; 64];
    let fd = unsafe { svc(SYS_OPENAT, AT_FDCWD, cpath(b"/", &mut p), O_DIRECTORY, 0) };
    if fd < 0 {
        return err(b"ls", fd);
    }
    let mut buf = [0u8; 512];
    loop {
        let n = unsafe { svc(SYS_GETDENTS64, fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64, 0) };
        if n <= 0 {
            break;
        }
        let mut o = 0usize;
        while o + 19 < n as usize {
            let reclen = u16::from_le_bytes([buf[o + 16], buf[o + 17]]) as usize;
            let name = &buf[o + 19..o + reclen];
            let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
            out(&name[..end]);
            out(b"\r\n");
            o += reclen;
        }
    }
    unsafe { svc(SYS_CLOSE, fd as u64, 0, 0, 0) };
}

fn cat(name: &[u8]) {
    let mut p = [0u8; 64];
    let fd = unsafe { svc(SYS_OPENAT, AT_FDCWD, cpath(name, &mut p), 0, 0) };
    if fd < 0 {
        return err(b"cat", fd);
    }
    let mut buf = [0u8; 256];
    loop {
        let n = unsafe { svc(SYS_READ, fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64, 0) };
        if n <= 0 {
            break;
        }
        // Turn \n into \r\n for the raw terminal.
        let mut s = 0;
        for i in 0..n as usize {
            if buf[i] == b'\n' {
                out(&buf[s..i]);
                out(b"\r\n");
                s = i + 1;
            }
        }
        out(&buf[s..n as usize]);
    }
    unsafe { svc(SYS_CLOSE, fd as u64, 0, 0, 0) };
}

fn put(name: &[u8], text: &[u8], flags: u64) {
    let mut p = [0u8; 64];
    let fd = unsafe { svc(SYS_OPENAT, AT_FDCWD, cpath(name, &mut p), O_WRONLY | O_CREAT | flags, 0o644) };
    if fd < 0 {
        return err(b"write", fd);
    }
    let r = write(fd as u64, text);
    if r < 0 {
        err(b"write", r);
    }
    write(fd as u64, b"\n");
    unsafe { svc(SYS_CLOSE, fd as u64, 0, 0, 0) };
}

fn uptime() {
    let mut ts = [0u64; 2];
    unsafe { svc(SYS_CLOCK_GETTIME, 1, ts.as_mut_ptr() as u64, 0, 0) };
    out(b"up ");
    num(ts[0]);
    out(b".");
    let ms = ts[1] / 1_000_000;
    if ms < 100 {
        out(b"0");
    }
    if ms < 10 {
        out(b"0");
    }
    num(ms);
    out(b" s\r\n");
}

fn uname() {
    // struct utsname: six fields of 65 bytes.
    let mut u = [0u8; 390];
    unsafe { svc(SYS_UNAME, u.as_mut_ptr() as u64, 0, 0, 0) };
    for f in [0usize, 2, 4] {
        let s = &u[f * 65..f * 65 + 65];
        let end = s.iter().position(|&b| b == 0).unwrap_or(65);
        out(&s[..end]);
        out(b" ");
    }
    out(b"\r\n");
}

/// Integer work whose answers rustc also works out at compile time: the
/// interpreter's results must match the compiler's.
const fn mix(a: u64, b: u64, c: u32) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut i = 0;
    while i < 40 {
        let x = a.wrapping_mul(i + 1) ^ b.rotate_left(c.wrapping_add(i as u32) % 64);
        h = (h ^ x).wrapping_mul(0x100_0000_01b3);
        h ^= (h >> 29) | (x.leading_zeros() as u64) << 7;
        h = h.wrapping_add((x as u32).swap_bytes() as u64 + x.reverse_bits() % 977);
        h ^= (((a as i64).wrapping_mul(-3) >> (i % 63)) as u64) / (b | 1);
        h = h.wrapping_add(((h as u128 * x as u128) >> 64) as u64);
        h ^= ((a as i32).wrapping_div((c as i32) | 1) as i64 as u64) % 1_000_003;
        h = h.wrapping_add((b as u16).count_ones() as u64 + (a as u8).trailing_zeros() as u64);
        h ^= ((x as i8) as i64 as u64) << 3 ^ ((x >> 16) as i16 as i64 as u64);
        i += 1;
    }
    h
}

const fn sorted_sum(seed: u64) -> u64 {
    let mut v = [0u32; 24];
    let mut s = seed;
    let mut i = 0;
    while i < 24 {
        s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        v[i] = (s >> 33) as u32;
        i += 1;
    }
    let mut a = 0;
    while a < 24 {
        let mut b = 0;
        while b + 1 < 24 - a {
            if v[b] > v[b + 1] {
                let t = v[b];
                v[b] = v[b + 1];
                v[b + 1] = t;
            }
            b += 1;
        }
        a += 1;
    }
    let mut h = 0u64;
    let mut k = 0;
    while k < 24 {
        h = h.wrapping_mul(31).wrapping_add(v[k] as u64);
        k += 1;
    }
    h
}

fn selftest() {
    const CASES: [(u64, u64, u32); 4] = [(1, 2, 3), (u64::MAX, 0x8000_0000_0000_0000, 63), (0x1234_5678_9abc_def0, 7, 17), (0, u64::MAX, 0)];
    const WANT: [u64; 4] = [mix(CASES[0].0, CASES[0].1, CASES[0].2), mix(CASES[1].0, CASES[1].1, CASES[1].2), mix(CASES[2].0, CASES[2].1, CASES[2].2), mix(CASES[3].0, CASES[3].1, CASES[3].2)];
    const SORTED: u64 = sorted_sum(42);
    let mut fails = 0;
    for k in 0..4 {
        let (a, b, c) = core::hint::black_box(CASES[k]);
        if mix(a, b, c) != WANT[k] {
            fails += 1;
        }
    }
    if sorted_sum(core::hint::black_box(42)) != SORTED {
        fails += 1;
    }
    if fails == 0 {
        out(b"selftest: 5/5 match the compiler\r\n");
    } else {
        out(b"selftest: FAILED ");
        num(fails);
        out(b"\r\n");
    }
}

const HELP: &[u8] = b"commands:\r
  help                this list\r
  echo TEXT           print TEXT\r
  ls                  list files\r
  cat FILE            print a file\r
  write FILE TEXT     replace FILE with TEXT\r
  append FILE TEXT    add TEXT to FILE\r
  rm FILE             delete a file\r
  uptime              time since boot (the core's clock)\r
  uname               who is running this\r
  selftest            check the CPU's integer results against the compiler's\r
  badptr              ask the core to read memory outside the app (refused)\r
  poke                store into the core's memory (the app is stopped)\r
  exit                end the shell (the core starts it again)\r
";

fn run(line: &[u8]) -> bool {
    let (cmd, rest) = word(line);
    match cmd {
        b"" => {}
        b"help" => out(HELP),
        b"echo" => {
            out(rest);
            out(b"\r\n");
        }
        b"ls" => ls(),
        b"cat" => cat(rest),
        b"write" | b"append" => {
            let (name, text) = word(rest);
            put(name, text, if cmd == b"write" { O_TRUNC } else { O_APPEND });
        }
        b"rm" => {
            let mut p = [0u8; 64];
            let r = unsafe { svc(SYS_UNLINKAT, AT_FDCWD, cpath(rest, &mut p), 0, 0) };
            if r < 0 {
                err(b"rm", r);
            }
        }
        b"uptime" => uptime(),
        b"uname" => uname(),
        b"selftest" => selftest(),
        b"badptr" => {
            // The core's memory starts at 0x4000_0000. The verified
            // syscall check (sys.rs) refuses it: -14 is EFAULT.
            let r = unsafe { svc(SYS_WRITE, 1, 0x4000_0000, 16, 0) };
            out(b"write(1, 0x40000000, 16) = ");
            snum(r);
            out(b"\r\n");
        }
        b"poke" => {
            out(b"storing to 0x40000000...\r\n");
            unsafe { core::ptr::write_volatile(0x4000_0000 as *mut u64, 0xdead) };
            out(b"still running?!\r\n");
        }
        b"exit" => return false,
        _ => {
            out(cmd);
            out(b": not found (try help)\r\n");
        }
    }
    true
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    out(b"wsh: aarch64 EL0 shell on the verified core (help lists commands)\r\n");
    let mut line = [0u8; 128];
    loop {
        out(b"$ ");
        let n = read_line(&mut line);
        if !run(&line[..n]) {
            break;
        }
    }
    unsafe { svc(SYS_EXIT, 0, 0, 0, 0) };
    loop {}
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    out(b"wsh: panic\r\n");
    unsafe { svc(SYS_EXIT, 101, 0, 0, 0) };
    loop {}
}
