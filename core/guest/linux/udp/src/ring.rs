//! The core's UDP rings, from the app's side: a submission ring and a
//! completion ring in this process's memory, one `ring_enter` syscall for a
//! batch of sends and receives. Layout (little-endian):
//!
//!   header (64 bytes): sq_tail (app) | sq_head (core) | cq_tail (core) | cq_head (app) | entries
//!   entries x 32-byte submissions: op u8, 3 spare, len u32, buf u64, user_data u64, ip [4], port u16, 2 spare
//!   entries x 32-byte completions: user_data u64, res i32, flags u32, ip [4], port u16, 10 spare

use std::sync::atomic::{AtomicU32, Ordering};

pub const OP_SEND: u8 = 1;
pub const OP_RECV: u8 = 2;

/// Linux's numbers for the two plain calls the checks make themselves.
#[cfg(target_arch = "aarch64")]
pub const SOCKET: u64 = 198;
#[cfg(target_arch = "aarch64")]
pub const CLOSE: u64 = 57;
#[cfg(target_arch = "x86_64")]
pub const SOCKET: u64 = 41;
#[cfg(target_arch = "x86_64")]
pub const CLOSE: u64 = 3;

pub unsafe fn sys(n: u64, a0: u64, a1: u64, a2: u64) -> i64 {
    let r: i64;
    #[cfg(target_arch = "aarch64")]
    std::arch::asm!("svc #0", inlateout("x0") a0 as i64 => r, in("x1") a1, in("x2") a2, in("x8") n, options(nostack));
    // x86-64: the call's number in rax (the core's own calls are numbers
    // from 424 up, which the x86-64 core takes as they are), arguments in
    // rdi, rsi, rdx; `syscall` overwrites rcx and r11.
    #[cfg(target_arch = "x86_64")]
    std::arch::asm!("syscall", inlateout("rax") n as i64 => r, in("rdi") a0, in("rsi") a1, in("rdx") a2,
                    lateout("rcx") _, lateout("r11") _, options(nostack));
    r
}

pub fn setup(fd: i32, area: u64, entries: u32) -> i64 {
    unsafe { sys(0x1100, fd as u64, area, entries as u64) }
}

pub fn enter(fd: i32, wait: bool) -> i64 {
    unsafe { sys(0x1101, fd as u64, wait as u64, 0) }
}

pub struct Cqe {
    pub user_data: u64,
    pub res: i32,
    #[allow(dead_code)]
    pub flags: u32,
    pub ip: [u8; 4],
    pub port: u16,
}

pub struct Ring {
    #[allow(dead_code)]
    pub fd: i32,
    pub entries: u32,
    mem: Vec<u64>,
    sq_tail: u32,
    cq_head: u32,
}

impl Ring {
    pub fn new(fd: i32, entries: u32) -> Result<Ring, i64> {
        let mem = vec![0u64; (64 + entries as usize * 64) / 8];
        let r = setup(fd, mem.as_ptr() as u64, entries);
        if r < 0 {
            return Err(r);
        }
        Ok(Ring { fd, entries, mem, sq_tail: 0, cq_head: 0 })
    }

    pub fn base(&self) -> *mut u8 {
        self.mem.as_ptr() as *mut u8
    }

    fn hdr(&self, off: usize) -> &AtomicU32 {
        unsafe { &*(self.base().add(off) as *const AtomicU32) }
    }

    /// Room for another submission (the core has not caught up otherwise).
    #[allow(dead_code)]
    pub fn sq_room(&self) -> u32 {
        self.entries - self.sq_tail.wrapping_sub(self.hdr(4).load(Ordering::Acquire))
    }

    pub fn push(&mut self, op: u8, buf: &[u8], len: usize, user_data: u64, ip: [u8; 4], port: u16) {
        self.push_raw(op, buf.as_ptr() as u64, len, user_data, ip, port)
    }

    pub fn push_raw(&mut self, op: u8, buf: u64, len: usize, user_data: u64, ip: [u8; 4], port: u16) {
        let i = (self.sq_tail % self.entries) as usize;
        let mut e = [0u8; 32];
        e[0] = op;
        e[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        e[8..16].copy_from_slice(&buf.to_le_bytes());
        e[16..24].copy_from_slice(&user_data.to_le_bytes());
        e[24..28].copy_from_slice(&ip);
        e[28..30].copy_from_slice(&port.to_le_bytes());
        unsafe { std::ptr::copy_nonoverlapping(e.as_ptr(), self.base().add(64 + i * 32), 32) };
        self.sq_tail = self.sq_tail.wrapping_add(1);
        self.hdr(0).store(self.sq_tail, Ordering::Release);
    }

    /// Raw: set the app's sq_tail to anything (for the misbehaving-app checks).
    pub fn set_sq_tail(&mut self, v: u32) {
        self.sq_tail = v;
        self.hdr(0).store(v, Ordering::Release);
    }

    pub fn write_sqe_raw(&mut self, bytes: [u8; 32]) {
        let i = (self.sq_tail % self.entries) as usize;
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), self.base().add(64 + i * 32), 32) };
        self.sq_tail = self.sq_tail.wrapping_add(1);
        self.hdr(0).store(self.sq_tail, Ordering::Release);
    }

    pub fn pop(&mut self) -> Option<Cqe> {
        let tail = self.hdr(8).load(Ordering::Acquire);
        if tail == self.cq_head {
            return None;
        }
        let i = (self.cq_head % self.entries) as usize;
        let mut c = [0u8; 32];
        unsafe { std::ptr::copy_nonoverlapping(self.base().add(64 + self.entries as usize * 32 + i * 32), c.as_mut_ptr(), 32) };
        self.cq_head = self.cq_head.wrapping_add(1);
        self.hdr(12).store(self.cq_head, Ordering::Release);
        Some(Cqe {
            user_data: u64::from_le_bytes(c[0..8].try_into().unwrap()),
            res: i32::from_le_bytes(c[8..12].try_into().unwrap()),
            flags: u32::from_le_bytes(c[12..16].try_into().unwrap()),
            ip: c[16..20].try_into().unwrap(),
            port: u16::from_le_bytes(c[20..22].try_into().unwrap()),
        })
    }
}
