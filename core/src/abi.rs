//! Verified decoding and encoding of the structures system calls pass in app
//! memory: `timespec`, `iovec` arrays, `msghdr`, `sockaddr_in`,
//! `epoll_event`, `pollfd` and plain 32-bit words.
//!
//! The glue (once `guest/linux.rs`, `guest/sock.rs` and the thread calls in
//! `guest/core.rs`; now the capability ABI's `guest/cap.rs`) used to slice and index the bytes it read and do the
//! size arithmetic itself, with `unwrap`s that held only because a length
//! had been checked a few lines earlier. Here each one is a verified
//! function, so for every value the app can pass:
//!
//! * nothing panics or wraps: no index out of bounds, no failed `unwrap`, no
//!   overflow in a size, count, offset or time conversion;
//! * every read and write of app memory goes through the verified
//!   `sys::read_user` / `sys::write_user`, so it touches only bytes the app
//!   could read (write) itself;
//! * each decoded field is exactly the little-endian bytes at its offset.

#![allow(unused_imports)]

use crate::mmu::{PageMap, APP_END};
use crate::sys::{read_user, write_user};

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

pub open spec fn le16(s: Seq<u8>, i: int) -> int {
    s[i] + s[i + 1] * 0x100
}

pub open spec fn le32(s: Seq<u8>, i: int) -> int {
    s[i] + s[i + 1] * 0x100 + s[i + 2] * 0x1_0000 + s[i + 3] * 0x100_0000
}

pub open spec fn le64(s: Seq<u8>, i: int) -> int {
    le32(s, i) + le32(s, i + 4) * 0x1_0000_0000
}

pub const EFAULT: i64 = 14;
pub const EINVAL: i64 = 22;
pub const EAFNOSUPPORT: i64 = 97;

/// The 32-bit little-endian word at `b[i..i + 4]`.
pub fn rd32(b: &[u8], i: usize) -> (r: u32)
    requires
        i + 4 <= b@.len(),
    ensures
        r as int == le32(b@, i as int),
{
    b[i] as u32 + b[i + 1] as u32 * 0x100 + b[i + 2] as u32 * 0x1_0000 + b[i + 3] as u32 * 0x100_0000
}

/// The 64-bit little-endian word at `b[i..i + 8]`.
pub fn rd64(b: &[u8], i: usize) -> (r: u64)
    requires
        i + 8 <= b@.len(),
    ensures
        r as int == le64(b@, i as int),
{
    let n = b.len();
    assert(i + 8 <= n);
    rd32(b, i) as u64 + rd32(b, i + 4) as u64 * 0x1_0000_0000
}

/// `v` as 4 little-endian bytes.
pub fn le32_bytes(v: u32) -> (r: [u8; 4])
    ensures
        le32(r@, 0) == v as int,
{
    let r = [(v % 0x100) as u8, (v / 0x100 % 0x100) as u8, (v / 0x1_0000 % 0x100) as u8, (v / 0x100_0000) as u8];
    assert(le32(r@, 0) == v as int);
    r
}

/// `v` as 8 little-endian bytes.
pub fn le64_bytes(v: u64) -> (r: [u8; 8])
    ensures
        le64(r@, 0) == v as int,
{
    let lo = le32_bytes((v % 0x1_0000_0000) as u32);
    let hi = le32_bytes((v / 0x1_0000_0000) as u32);
    let r = [lo[0], lo[1], lo[2], lo[3], hi[0], hi[1], hi[2], hi[3]];
    assert(le32(r@, 0) == le32(lo@, 0));
    assert(le32(r@, 4) == le32(hi@, 0));
    r
}

/// The u32 at `addr` in app memory.
pub fn read_u32(pm: &PageMap, addr: u64) -> (r: Option<u32>)
    requires
        pm.wf(),
    ensures
        r is Some ==> crate::sys::user_may(*pm, addr, 4, false),
{
    match read_user(pm, addr, 4) {
        Some(b) => Some(rd32(b.as_slice(), 0)),
        None => None,
    }
}

/// Store `v` at `addr` in app memory.
pub fn write_u32(pm: &PageMap, addr: u64, v: u32) -> (ok: bool)
    requires
        pm.wf(),
    ensures
        ok ==> crate::sys::user_may(*pm, addr, 4, true),
{
    let b = le32_bytes(v);
    write_user(pm, addr, 4, &b)
}

/// Store `v` at `addr` in app memory.
pub fn write_u64(pm: &PageMap, addr: u64, v: u64) -> (ok: bool)
    requires
        pm.wf(),
    ensures
        ok ==> crate::sys::user_may(*pm, addr, 8, true),
{
    let b = le64_bytes(v);
    write_user(pm, addr, 8, &b)
}

/// `a` microseconds from `now`, saturating: `u64::MAX` (never) rather than wrap.
pub fn deadline(now: u64, a: u64) -> (r: u64)
    ensures
        r == if now as int + a as int > u64::MAX { u64::MAX as int } else { now + a },
{
    if a > u64::MAX - now { u64::MAX } else { now + a }
}

/// A `struct timespec` (i64 seconds, i64 nanoseconds) at `addr`, in
/// microseconds rounded up, saturating at `u64::MAX`. Negative seconds or
/// nanoseconds outside `0..1e9` are EINVAL (as errno, positive).
pub fn read_timespec_us(pm: &PageMap, addr: u64) -> (r: Result<u64, i64>)
    requires
        pm.wf(),
    ensures
        r matches Err(e) ==> e == EFAULT || e == EINVAL,
{
    let b = match read_user(pm, addr, 16) {
        Some(b) => b,
        None => return Err(EFAULT),
    };
    let sec = rd64(b.as_slice(), 0);
    let nsec = rd64(b.as_slice(), 8);
    // As i64: a set top bit is negative.
    if sec >= 0x8000_0000_0000_0000 || nsec >= 1_000_000_000 {
        return Err(EINVAL);
    }
    let us_frac = (nsec + 999) / 1000;
    if sec > (u64::MAX - us_frac) / 1_000_000 {
        return Ok(u64::MAX);
    }
    assert(sec * 1_000_000 <= u64::MAX - us_frac) by (nonlinear_arith)
        requires
            sec <= (u64::MAX - us_frac) / 1_000_000,
    ;
    Ok(sec * 1_000_000 + us_frac)
}

/// An `iovec` array (`base`, `len` pairs of u64) of `cnt` entries at `addr`;
/// more than `max` entries is EINVAL.
pub fn read_iovecs(pm: &PageMap, addr: u64, cnt: u64, max: u64) -> (r: Result<Vec<(u64, u64)>, i64>)
    requires
        pm.wf(),
        max <= 1024,
    ensures
        r matches Ok(v) ==> v@.len() == cnt && cnt <= max,
        r matches Err(e) ==> e == EFAULT || e == EINVAL,
{
    if cnt > max {
        return Err(EINVAL);
    }
    let b = match read_user(pm, addr, cnt * 16) {
        Some(b) => b,
        None => return Err(EFAULT),
    };
    let mut v: Vec<(u64, u64)> = Vec::new();
    let mut i: u64 = 0;
    while i < cnt
        invariant
            i <= cnt <= max <= 1024,
            b@.len() == cnt * 16,
            v@.len() == i,
        decreases cnt - i,
    {
        let o = (i * 16) as usize;
        v.push((rd64(b.as_slice(), o), rd64(b.as_slice(), o + 8)));
        i = i + 1;
    }
    Ok(v)
}

/// The fields of a `struct msghdr` the core uses.
pub struct MsgHdr {
    /// `msg_name` (0: none) and `msg_namelen`.
    pub name: u64,
    pub namelen: u32,
    /// `msg_iov` and `msg_iovlen`.
    pub iov: u64,
    pub iovlen: u64,
}

pub const MSGHDR: u64 = 56;

/// The `struct msghdr` at `msg`.
pub fn read_msghdr(pm: &PageMap, msg: u64) -> (r: Option<MsgHdr>)
    requires
        pm.wf(),
    ensures
        r is Some ==> crate::sys::user_may(*pm, msg, MSGHDR, false),
{
    let b = match read_user(pm, msg, MSGHDR) {
        Some(b) => b,
        None => return None,
    };
    Some(MsgHdr { name: rd64(b.as_slice(), 0), namelen: rd32(b.as_slice(), 8), iov: rd64(b.as_slice(), 16), iovlen: rd64(b.as_slice(), 24) })
}

/// What recvmsg reports back in the app's `msghdr`: `msg_namelen`,
/// `msg_controllen` (0, no control data) and `msg_flags`.
pub fn write_msghdr_result(pm: &PageMap, msg: u64, namelen: u32, flags: u32) -> (ok: bool)
    requires
        pm.wf(),
{
    if msg > APP_END {
        return false;
    }
    write_u32(pm, msg + 8, namelen) && write_u64(pm, msg + 40, 0) && write_u32(pm, msg + 48, flags)
}

/// A `sockaddr_in` for `ip`, `port`: family AF_INET, port big-endian.
pub fn sockaddr(ip: [u8; 4], port: u16) -> (r: [u8; 16])
    ensures
        le16(r@, 0) == 2,
        r@[2] == port / 0x100,
        r@[3] == port % 0x100,
        r@.subrange(4, 8) == ip@,
{
    let r = [2u8, 0, (port / 0x100) as u8, (port % 0x100) as u8, ip[0], ip[1], ip[2], ip[3], 0, 0, 0, 0, 0, 0, 0, 0];
    assert(r@.subrange(4, 8) =~= ip@);
    r
}

/// The `sockaddr_in` at `addr` of length `len`: (address, port). EINVAL if
/// shorter than a `sockaddr_in`, EAFNOSUPPORT unless AF_INET.
pub fn read_sockaddr_in(pm: &PageMap, addr: u64, len: u64) -> (r: Result<([u8; 4], u16), i64>)
    requires
        pm.wf(),
    ensures
        r matches Err(e) ==> e == EFAULT || e == EINVAL || e == EAFNOSUPPORT,
{
    if len < 16 {
        return Err(EINVAL);
    }
    let b = match read_user(pm, addr, 16) {
        Some(b) => b,
        None => return Err(EFAULT),
    };
    if b[0] != 2 || b[1] != 0 {
        return Err(EAFNOSUPPORT);
    }
    Ok(([b[4], b[5], b[6], b[7]], b[2] as u16 * 0x100 + b[3] as u16))
}

/// Write a `sockaddr_in` and its length at the app's `addr`/`lenp`, as
/// accept(2), getsockname(2) and recvfrom(2) do: at most `*lenp` bytes of
/// it, then 16 in `*lenp`. A null `addr` means "not wanted".
pub fn put_sockaddr(pm: &PageMap, addr: u64, lenp: u64, ip: [u8; 4], port: u16) -> (ok: bool)
    requires
        pm.wf(),
{
    if addr == 0 {
        return true;
    }
    let cap = match read_u32(pm, lenp) {
        Some(c) => c,
        None => return false,
    };
    let sa = sockaddr(ip, port);
    let n: usize = if cap < 16 { cap as usize } else { 16 };
    let mut part: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < n
        invariant
            i <= n <= 16,
            part@.len() == i,
        decreases n - i,
    {
        part.push(sa[i]);
        i = i + 1;
    }
    write_user(pm, addr, n as u64, part.as_slice()) && write_u32(pm, lenp, 16)
}

/// The size of aarch64's `struct epoll_event` (x86-64 packs it:
/// `abi_x86.rs`).
pub const EPOLL_EVENT: u64 = 16;

/// A `struct epoll_event` at `addr` (16 bytes on aarch64: events at 0,
/// data at 8): (events, data).
pub fn read_epoll_event(pm: &PageMap, addr: u64) -> (r: Option<(u32, u64)>)
    requires
        pm.wf(),
{
    match read_user(pm, addr, 16) {
        Some(b) => Some((rd32(b.as_slice(), 0), rd64(b.as_slice(), 8))),
        None => None,
    }
}

/// Append a `struct epoll_event` to `out`.
pub fn push_epoll_event(out: &mut Vec<u8>, events: u32, data: u64)
    ensures
        final(out)@.len() == old(out)@.len() + 16,
{
    let e = le32_bytes(events);
    let d = le64_bytes(data);
    out.push(e[0]);
    out.push(e[1]);
    out.push(e[2]);
    out.push(e[3]);
    out.push(0);
    out.push(0);
    out.push(0);
    out.push(0);
    let mut i: usize = 0;
    while i < 8
        invariant
            i <= 8,
            out@.len() == old(out)@.len() + 8 + i,
        decreases 8 - i,
    {
        out.push(d[i]);
        i = i + 1;
    }
}

/// ppoll(2) on the std fds, as std calls it at startup to find closed ones:
/// the `n` `pollfd`s at `fds` (n at most 64) get `revents` 0 for fds 0-2
/// and POLLNVAL for any other. Returns how many are ready, or -errno.
pub fn ppoll_std(pm: &PageMap, fds: u64, n: u64) -> (r: i64)
    requires
        pm.wf(),
    ensures
        r >= 0 ==> r <= n,
{
    if n > 64 {
        return -EINVAL;
    }
    let mut v = match read_user(pm, fds, n * 8) {
        Some(v) => v,
        None => return -EFAULT,
    };
    let mut ready: i64 = 0;
    let mut i: u64 = 0;
    while i < n
        invariant
            i <= n <= 64,
            v@.len() == n * 8,
            0 <= ready <= i,
        decreases n - i,
    {
        let o = (i * 8) as usize;
        let fd = rd32(v.as_slice(), o);
        // POLLNVAL unless fd (as an int) is 0, 1 or 2.
        let nval = fd > 2;
        v.set(o + 6, if nval { 0x20u8 } else { 0 });
        v.set(o + 7, 0);
        if nval {
            ready = ready + 1;
        }
        i = i + 1;
    }
    if write_user(pm, fds, n * 8, v.as_slice()) {
        ready
    } else {
        -EFAULT
    }
}

/// Add a byte count to a running total of a vectored call, saturating
/// rather than wrapping (each part is at most what one call moves).
pub fn add_total(total: i64, r: i64) -> (s: i64)
    requires
        total >= 0,
        r >= 0,
    ensures
        s >= total,
{
    if r > i64::MAX - total { i64::MAX } else { total + r }
}

} // verus!
