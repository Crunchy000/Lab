//! The system-call structures (`abi.rs`) and the user-copy checks under
//! them (`sys.rs`), in a process whose pages have any permissions and whose
//! memory holds any bytes: every decoder reads exactly the little-endian
//! fields at its offsets, and only when the process could read every byte
//! itself; every encoder writes exactly the bytes it should, and only where
//! the process could write; errors are the documented errno for the first
//! thing wrong. Every byte the core touches (recorded by the host model of
//! app memory) is one the process may touch that way.
#![no_main]

use core_fuzz::abi;
use core_fuzz::machine::{fresh_app_memory, peek, poke, take_touched};
use core_fuzz::mmu::{self, PageMap, APP_END, APP_SIZE, APP_START, P_NONE, P_R, P_RW, P_RX};
use core_fuzz::sys;
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;

const PAGE: u64 = 4096;

struct M {
    perm: Vec<u8>,
    end: u64,
}

impl M {
    fn may(&self, a: u64, len: u64, write: bool) -> bool {
        if a < APP_START || a as u128 + len as u128 > self.end as u128 {
            return false;
        }
        if len == 0 {
            return true;
        }
        let ok = |p: u8| if write { p == P_RW } else { p != P_NONE };
        ((a - APP_START) / PAGE..=(a + len - 1 - APP_START) / PAGE).all(|k| ok(self.perm[k as usize]))
    }
}

fn le(b: &[u8]) -> u64 {
    b.iter().rev().fold(0, |v, &x| v << 8 | x as u64)
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    fresh_app_memory();
    let units = 1 + i.below(2) as u64;
    let mut pm = PageMap::new(mmu::unit_bases(i.below(8) as u64, units));
    let end = APP_START + units * APP_SIZE;
    let n = (end - APP_START) / PAGE;
    let mut m = M { perm: vec![P_NONE; n as usize], end };
    // A few runs of pages with permissions, and bytes in them.
    let hot = [0u64, 1, 2, 3, 15, 16, n - 2, n - 1];
    for _ in 0..1 + i.below(6) {
        let lo = if i.bool() { hot[i.below(hot.len())] } else { i.below(n as usize) as u64 };
        let hi = (lo + 1 + i.below(4) as u64).min(n);
        let p = [P_NONE, P_R, P_RW, P_RX][i.below(4)];
        pm.set(lo, hi, p);
        m.perm[lo as usize..hi as usize].fill(p);
    }
    let fill: Vec<u8> = (0..64).map(|_| i.u8()).collect();
    for k in 0..n.min(32) {
        poke(APP_START + k * PAGE - 32 + if k == 0 { 32 } else { 0 }, &fill);
    }
    poke(end - 64, &fill);
    // An address near a page edge, the window's edges, or any.
    let addr = |i: &mut Input| -> u64 {
        match i.below(6) {
            0 => APP_START + i.below(20) as u64 * PAGE - i.below(17) as u64 + 8,
            1 => end - i.below(40) as u64,
            2 => [0, APP_START - 1, APP_END, u64::MAX - 7, u64::MAX][i.below(5)],
            3 => APP_START + i.u64() % (end - APP_START),
            _ => APP_START + i.below(4) as u64 * PAGE + i.below(64) as u64,
        }
    };
    let _ = take_touched();
    let mut steps = 0;
    while !i.done() && steps < 24 {
        steps += 1;
        let a = addr(&mut i);
        match i.u8() % 16 {
            0 => {
                let want = m.may(a, 4, false).then(|| le(&peek(a, 4)) as u32);
                assert_eq!(abi::read_u32(&pm, a), want);
            }
            1 => {
                let v = i.u64() as u32;
                let ok = m.may(a, 4, true);
                assert_eq!(abi::write_u32(&pm, a, v), ok);
                if ok {
                    assert_eq!(peek(a, 4), v.to_le_bytes());
                }
            }
            2 => {
                let v = i.u64();
                let ok = m.may(a, 8, true);
                assert_eq!(abi::write_u64(&pm, a, v), ok);
                if ok {
                    assert_eq!(peek(a, 8), v.to_le_bytes());
                }
            }
            3 => {
                let (now, d) = (i.u64(), [0, 1, u64::MAX, i.u64()][i.below(4)]);
                assert_eq!(abi::deadline(now, d), now.saturating_add(d));
            }
            4 => {
                if m.may(a, 16, true) && i.bool() {
                    let sec: i64 = [0, 1, -1, i64::MAX, i64::MIN, i.u64() as i64, 18_446_744_073_709][i.below(7)];
                    let ns: i64 = [0, 1, 999, 1000, 999_999_999, 1_000_000_000, -1, i.u64() as i64][i.below(8)];
                    poke(a, &sec.to_le_bytes());
                    poke(a + 8, &ns.to_le_bytes());
                }
                let want = if !m.may(a, 16, false) {
                    Err(abi::EFAULT)
                } else {
                    let b = peek(a, 16);
                    let (sec, ns) = (le(&b[..8]) as i64, le(&b[8..]) as i64);
                    if sec < 0 || !(0..1_000_000_000).contains(&ns) {
                        Err(abi::EINVAL)
                    } else {
                        Ok((sec as u128 * 1_000_000 + (ns as u128).div_ceil(1000)).min(u64::MAX as u128) as u64)
                    }
                };
                assert_eq!(abi::read_timespec_us(&pm, a), want);
            }
            5 => {
                let cnt = [0, 1, 2, 3, 64, 1024, 1025, u64::MAX / 8, i.u64()][i.below(9)];
                let max = [0, 1, 64, 1024][i.below(4)];
                let want = if cnt > max {
                    Err(abi::EINVAL)
                } else if !m.may(a, cnt * 16, false) {
                    Err(abi::EFAULT)
                } else {
                    let b = peek(a, (cnt * 16) as usize);
                    Ok(b.chunks(16).map(|c| (le(&c[..8]), le(&c[8..]))).collect::<Vec<_>>())
                };
                assert_eq!(abi::read_iovecs(&pm, a, cnt, max), want);
            }
            6 => {
                let got = abi::read_msghdr(&pm, a).map(|h| (h.name, h.namelen, h.iov, h.iovlen));
                let want = m.may(a, abi::MSGHDR, false).then(|| {
                    let b = peek(a, 56);
                    (le(&b[..8]), le(&b[8..12]) as u32, le(&b[16..24]), le(&b[24..32]))
                });
                assert_eq!(got, want);
            }
            7 => {
                let (nl, fl) = (i.u64() as u32, i.u64() as u32);
                let before = if a <= APP_END - 56 && a >= APP_START { peek(a, 56) } else { vec![] };
                // Three writes in order; the result is whether all three were made.
                let w = [(8, 4), (40, 8), (48, 4)];
                let made = if a > APP_END { 0 } else { w.iter().take_while(|&&(o, l)| m.may(a + o, l, true)).count() };
                assert_eq!(abi::write_msghdr_result(&pm, a, nl, fl), made == 3);
                if !before.is_empty() {
                    let mut want = before.clone();
                    let vals = [nl as u64, 0, fl as u64];
                    for (k, &(o, l)) in w.iter().enumerate().take(made) {
                        want[o as usize..(o + l) as usize].copy_from_slice(&vals[k].to_le_bytes()[..l as usize]);
                    }
                    assert_eq!(peek(a, 56), want);
                }
            }
            8 => {
                let (ip, port) = ([i.u8(), i.u8(), i.u8(), i.u8()], i.u16());
                let mut want = [0u8; 16];
                want[..2].copy_from_slice(&2u16.to_le_bytes());
                want[2..4].copy_from_slice(&port.to_be_bytes());
                want[4..8].copy_from_slice(&ip);
                assert_eq!(abi::sockaddr(ip, port), want);
            }
            9 => {
                let len = [0, 15, 16, 17, u64::MAX][i.below(5)];
                if m.may(a, 16, true) && i.bool() {
                    poke(a, &[[2, 2, 10, 2][i.below(4)], [0, 0, 0, 1][i.below(4)]]);
                }
                let want = if len < 16 {
                    Err(abi::EINVAL)
                } else if !m.may(a, 16, false) {
                    Err(abi::EFAULT)
                } else {
                    let b = peek(a, 16);
                    if b[0] != 2 || b[1] != 0 {
                        Err(abi::EAFNOSUPPORT)
                    } else {
                        Ok(([b[4], b[5], b[6], b[7]], u16::from_be_bytes([b[2], b[3]])))
                    }
                };
                assert_eq!(abi::read_sockaddr_in(&pm, a, len), want);
            }
            10 => {
                let lenp = if i.bool() { addr(&mut i) } else { a.wrapping_add(16) };
                if m.may(lenp, 4, true) && i.bool() {
                    poke(lenp, &[0u32, 4, 15, 16, 17, u32::MAX][i.below(6)].to_le_bytes());
                }
                let a = if i.below(8) == 0 { 0 } else { a };
                let (ip, port) = ([i.u8(), i.u8(), i.u8(), i.u8()], i.u16());
                let sa = abi::sockaddr(ip, port);
                let want = if a == 0 {
                    true
                } else if !m.may(lenp, 4, false) {
                    false
                } else {
                    let cap = le(&peek(lenp, 4)).min(16);
                    m.may(a, cap, true) && m.may(lenp, 4, true)
                };
                let cap = if a != 0 && m.may(lenp, 4, false) { le(&peek(lenp, 4)).min(16) } else { 0 };
                let wrote_sa = a != 0 && m.may(lenp, 4, false) && m.may(a, cap, true);
                assert_eq!(abi::put_sockaddr(&pm, a, lenp, ip, port), want);
                if wrote_sa {
                    // The address went in first; the length after it, if it could.
                    let got = peek(a, cap as usize);
                    let overlap = (lenp as u128) < a as u128 + cap as u128 && (a as u128) < lenp as u128 + 4;
                    if !overlap {
                        assert_eq!(got, sa[..cap as usize]);
                    }
                    if want {
                        assert_eq!(le(&peek(lenp, 4)), 16);
                    }
                }
            }
            11 => {
                let want = m.may(a, 16, false).then(|| {
                    let b = peek(a, 16);
                    (le(&b[..4]) as u32, le(&b[8..]))
                });
                assert_eq!(abi::read_epoll_event(&pm, a), want);
                let mut out = vec![0xee; i.below(3)];
                let k = out.len();
                let (ev, d) = (i.u64() as u32, i.u64());
                abi::push_epoll_event(&mut out, ev, d);
                assert_eq!(out[k..k + 4], ev.to_le_bytes());
                assert_eq!(out[k + 4..k + 8], [0; 4]);
                assert_eq!(out[k + 8..], d.to_le_bytes());
            }
            12 => {
                let n = [0, 1, 3, 64, 65, u64::MAX][i.below(6)];
                if n <= 64 && m.may(a, n * 8, true) {
                    for k in 0..n {
                        let fd: i32 = [0, 1, 2, 3, -1, i.u64() as i32][i.below(6)];
                        poke(a + k * 8, &fd.to_le_bytes());
                    }
                }
                let want = if n > 64 {
                    -abi::EINVAL
                } else if !m.may(a, n * 8, false) {
                    -abi::EFAULT
                } else {
                    let b = peek(a, (n * 8) as usize);
                    let bad = b.chunks(8).filter(|c| le(&c[..4]) > 2).count() as i64;
                    if m.may(a, n * 8, true) { bad } else { -abi::EFAULT }
                };
                let before = if n <= 64 && m.may(a, n * 8, false) { peek(a, (n * 8) as usize) } else { vec![] };
                assert_eq!(abi::ppoll_std(&pm, a, n), want);
                if want >= 0 {
                    // revents: POLLNVAL for an fd other than 0, 1, 2; the rest of each pollfd kept.
                    let after = peek(a, (n * 8) as usize);
                    for (c, d) in before.chunks(8).zip(after.chunks(8)) {
                        assert_eq!(c[..6], d[..6]);
                        assert_eq!(le(&d[6..]), if le(&c[..4]) > 2 { 0x20 } else { 0 });
                    }
                }
            }
            14 => {
                // A ring area cleared at registration (guest/sock.rs).
                let len = [0, 1, 64, PAGE, 64 + 256 * 64, u64::MAX][i.below(6)];
                let ok = m.may(a, len, true);
                assert_eq!(sys::clear_user(&pm, a, len), ok);
                if ok {
                    assert!(peek(a, len as usize).iter().all(|&b| b == 0));
                }
            }
            13 => {
                // An ELF segment placed by the loader: data, then zeros to memsz.
                let memsz = [0, 1, 16, PAGE, PAGE + 3, 3 * PAGE, u64::MAX][i.below(7)];
                let n = i.below(40);
                let d = i.bytes(n).to_vec();
                let ok = d.len() as u64 <= memsz && m.may(a, memsz, true);
                assert_eq!(sys::load_segment(&pm, a, memsz, &d), ok);
                if ok {
                    assert_eq!(peek(a, d.len()), d);
                    assert!(peek(a + d.len() as u64, (memsz - d.len() as u64) as usize).iter().all(|&b| b == 0));
                }
            }
            _ => {
                let (t, r) = (i.u64() >> 1, [0, 1, i64::MAX, i.u64() as i64 & i64::MAX][i.below(4)]);
                assert_eq!(abi::add_total(t as i64, r), (t as i64).saturating_add(r));
                assert_eq!(sys::user_range(a, 16), a >= APP_START && a as u128 + 16 <= APP_END as u128);
            }
        }
        // Every byte the core touched, the process could touch so.
        for t in take_touched() {
            assert!(m.may(t.addr, t.len, t.write), "the core {} {:#x}+{} for the process", if t.write { "wrote" } else { "read" }, t.addr, t.len);
        }
    }
});
