//! `abi.rs`: the structures a Linux program passes to system calls, read
//! from and written to its memory: words, `timespec`, `iovec`, `msghdr`,
//! `sockaddr_in`, `epoll_event` and `pollfd`.
//!
//! Proven (ASSURANCE.md): whatever the program passes, nothing panics or
//! wraps; every access to its memory goes through `sys.rs`'s checked
//! functions; each decoded field is the little-endian bytes at its offset.
//!
//! Not proven: that the offsets and sizes are the ones Linux uses on
//! aarch64 (a field read from the wrong place is still "the bytes at its
//! offset"), the conversions, the error each bad argument gets, and what
//! is written back to the program.
//!
//! Added here: each structure written into a program's memory by hand, as
//! the Linux headers lay it out, and read by the core's function; each
//! answer the core writes, compared byte for byte with what Linux would
//! leave there, the bytes around it included.

use crate::abi::*;
use crate::machine;
use crate::mmu::*;
use crate::support::{cases, Rng};

// Linux's numbers (include/uapi/asm-generic/errno*.h, poll.h, socket.h).
const EFAULT: i64 = 14;
const EINVAL: i64 = 22;
const EAFNOSUPPORT: i64 = 97;
const POLLNVAL: u16 = 0x20;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

/// Two pages the program can write, then one it can only read, then
/// nothing; nothing before them either.
const RW: u64 = APP_START + 16 * 4096;
const RO: u64 = RW + 2 * 4096;
const HOLE: u64 = RW + 3 * 4096;

fn process() -> PageMap {
    machine::fresh_app_memory();
    let mut pm = PageMap::new(unit_bases(0, 1));
    pm.set(16, 18, P_RW);
    pm.set(18, 19, P_R);
    pm
}

/// The first `n` bytes of `v`, little-endian.
fn le(v: u64, n: usize) -> Vec<u8> {
    v.to_le_bytes()[..n].to_vec()
}

/// Lay a structure out in the program's memory: `(offset, bytes)` for each
/// field, over a background that is not zero.
fn lay(addr: u64, size: usize, fields: &[(u64, Vec<u8>)]) {
    machine::poke(addr, &vec![0xa5; size]);
    for (off, bytes) in fields {
        machine::poke(addr + off, bytes);
    }
}

// ------------------------------------------------------------------ words --

#[test]
fn words_are_little_endian() {
    cases(2000, |r: &mut Rng| {
        let b = r.bytes(24);
        let i = r.below(17) as usize;
        assert_eq!(rd32(&b, i), u32::from_le_bytes(b[i..i + 4].try_into().unwrap()));
        assert_eq!(rd64(&b, i), u64::from_le_bytes(b[i..i + 8].try_into().unwrap()));
        let v = r.near(&[0, 0xff, 0x100, u32::MAX as u64, 1 << 32, u64::MAX]);
        assert_eq!(le32_bytes(v as u32), (v as u32).to_le_bytes());
        assert_eq!(le64_bytes(v), v.to_le_bytes());
    });
}

/// A word is read where the program could read it and written where it
/// could write it; a word that lies across the edge of what it has is
/// neither read nor written in part.
#[test]
fn a_word_is_read_and_written_only_where_the_program_could() {
    let pm = process();
    machine::poke(RW + 100, &[0x44, 0x33, 0x22, 0x11]);
    machine::poke(RO + 8, &[1, 0, 0, 0x80]);
    machine::poke(RW + 4094, &[0xdd, 0xcc, 0xbb, 0xaa]);
    assert_eq!(read_u32(&pm, RW + 100), Some(0x1122_3344));
    assert_eq!(read_u32(&pm, RO + 8), Some(0x8000_0001), "memory it can only read");
    assert_eq!(read_u32(&pm, RW + 4094), Some(0xaabb_ccdd), "across two of its pages");
    for (addr, what) in [(HOLE, "an unmapped page"), (HOLE - 2, "a word that runs into an unmapped page"), (RW - 2, "a word that starts in one"), (0, "address 0"), (u64::MAX - 1, "the end of memory")] {
        assert_eq!(read_u32(&pm, addr), None, "reading {what}");
    }

    machine::poke(RW + 200, &[0xee; 24]);
    assert!(write_u32(&pm, RW + 204, 0x0102_0304));
    assert!(write_u64(&pm, RW + 212, 0x1112_1314_1516_1718));
    assert_eq!(machine::peek(RW + 200, 24), [0xee, 0xee, 0xee, 0xee, 4, 3, 2, 1, 0xee, 0xee, 0xee, 0xee, 0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11, 0xee, 0xee, 0xee, 0xee]);

    let before = machine::app_memory();
    for (addr, what) in [(RO, "a read-only page"), (RO - 2, "a word that runs into a read-only page"), (HOLE - 2, "a word that runs into an unmapped page"), (RW - 1, "a word that starts below its pages"), (u64::MAX - 2, "the end of memory")] {
        assert!(!write_u32(&pm, addr, 7) && !write_u64(&pm, addr, 7), "writing {what}");
    }
    assert!(machine::app_memory() == before, "a refused write changed the program's memory");
}

// ------------------------------------------------------------------- time --

/// Waits are in microseconds from a clock that never wraps: a deadline
/// past the end of time is "never", not "long ago".
#[test]
fn deadlines_and_totals_saturate() {
    let edges = [0, 1, 1_000_000, i64::MAX as u64, u64::MAX];
    cases(2000, |r: &mut Rng| {
        let (now, a) = (r.near(&edges), r.near(&edges));
        assert_eq!(deadline(now, a), now.saturating_add(a), "deadline({now}, {a})");
        let (total, more) = (r.near(&edges) >> 1, r.near(&edges) >> 1);
        assert_eq!(add_total(total as i64, more as i64), (total as i64).saturating_add(more as i64), "add_total({total}, {more})");
    });
}

/// `struct timespec` is two 64-bit signed numbers: seconds, nanoseconds.
/// The core waits at least that long: microseconds, rounded up.
#[test]
fn a_timespec_becomes_microseconds_rounded_up() {
    let pm = process();
    let timespec = |addr: u64, sec: i64, nsec: i64| {
        lay(addr, 16, &[(0, le(sec as u64, 8)), (8, le(nsec as u64, 8))]);
        read_timespec_us(&pm, addr)
    };
    let table = [
        (0, 0, 0),
        (0, 1, 1),
        (0, 999, 1),
        (0, 1000, 1),
        (0, 1001, 2),
        (0, 999_999_999, 1_000_000),
        (1, 0, 1_000_000),
        (5, 500_000_000, 5_500_000),
        (86_400, 1, 86_400_000_001),
        (i64::MAX, 0, u64::MAX),
        (i64::MAX, 999_999_999, u64::MAX),
    ];
    for (sec, nsec, us) in table {
        assert_eq!(timespec(RW + 64, sec, nsec), Ok(us), "{sec} s {nsec} ns");
    }
    for (sec, nsec, what) in [(-1, 0, "a negative time"), (i64::MIN, 0, "the most negative time"), (0, -1, "negative nanoseconds"), (0, 1_000_000_000, "a whole second of nanoseconds"), (3, i64::MAX, "nanoseconds without end")] {
        assert_eq!(timespec(RW + 64, sec, nsec), Err(EINVAL), "{what}");
    }
    cases(3000, |r: &mut Rng| {
        let sec = r.near(&[0, 1, (u64::MAX / 1_000_000) - 1, u64::MAX / 1_000_000, u64::MAX / 1_000_000 + 1, i64::MAX as u64]) & i64::MAX as u64;
        let nsec = r.below(1_000_000_000);
        let us = sec as u128 * 1_000_000 + (nsec as u128 + 999) / 1000;
        assert_eq!(timespec(RW + 4090, sec as i64, nsec as i64), Ok(u64::try_from(us).unwrap_or(u64::MAX)), "{sec} s {nsec} ns");
    });

    machine::poke(RO, &[0; 16]);
    assert_eq!(read_timespec_us(&pm, RO), Ok(0), "from memory it can only read");
    for (addr, what) in [(HOLE, "an unmapped page"), (HOLE - 8, "half in an unmapped page"), (0, "address 0")] {
        assert_eq!(read_timespec_us(&pm, addr), Err(EFAULT), "a timespec in {what}");
    }
}

// ------------------------------------------------------------------ iovec --

/// `struct iovec` is a pointer and a length, 16 bytes. The array is read
/// whole or not at all, and only as many entries as the caller allows.
#[test]
fn an_iovec_array_is_read_whole_or_not_at_all() {
    let pm = process();
    cases(300, |r: &mut Rng| {
        let cnt = r.pick(&[0, 1, 2, 3, 8, 64, 255]);
        let want: Vec<(u64, u64)> = (0..cnt).map(|_| (r.near(&[0, RW, u64::MAX]), r.near(&[0, 1, 4096, u64::MAX]))).collect();
        let at = RW + r.pick(&[0, 8, 2 * 4096 - cnt * 16]);
        machine::poke(at, &want.iter().flat_map(|&(base, len)| [base.to_le_bytes(), len.to_le_bytes()].concat()).collect::<Vec<u8>>());
        let max = r.pick(&[cnt, cnt + 1, 1024]);
        assert_eq!(read_iovecs(&pm, at, cnt, max), Ok(want), "{cnt} entries at {at:#x}");
        if cnt > 0 {
            assert_eq!(read_iovecs(&pm, at, cnt, cnt - 1), Err(EINVAL), "{cnt} entries where {} are allowed", cnt - 1);
        }
    });
    for cnt in [1025, 1 << 32, 1 << 60, u64::MAX] {
        assert_eq!(read_iovecs(&pm, RW, cnt, 1024), Err(EINVAL), "{cnt} entries");
    }
    assert_eq!(read_iovecs(&pm, HOLE - 3 * 16, 4, 1024), Err(EFAULT), "the last entry in an unmapped page");
    assert_eq!(read_iovecs(&pm, HOLE - 3 * 16 - 8, 4, 1024), Err(EFAULT), "half of the last entry in an unmapped page");
    assert_eq!(read_iovecs(&pm, RW - 16, 2, 1024), Err(EFAULT), "the first entry in an unmapped page");
    assert_eq!(read_iovecs(&pm, HOLE - 4 * 16, 4, 1024).map(|v| v.len()), Ok(4), "up to the last byte it can read");
}

// ----------------------------------------------------------------- msghdr --

/// `struct msghdr` on a 64-bit Linux (include/linux/socket.h,
/// `user_msghdr`): name pointer at 0, name length (32 bits) at 8, iovec
/// pointer at 16, iovec count at 24, control pointer at 32, control length
/// at 40, flags (32 bits) at 48; 56 bytes.
#[test]
fn a_msghdr_is_read_and_answered_as_linux_lays_it_out() {
    let pm = process();
    let fields = [(0, le(0x4801_2000, 8)), (8, le(28, 4)), (16, le(0x4801_3000, 8)), (24, le(3, 8)), (32, le(0x4801_4000, 8)), (40, le(64, 8)), (48, le(0x40, 4))];
    for at in [RW + 128, RW + 4096 - 20, HOLE - 56] {
        lay(at, 56, &fields);
        let m = read_msghdr(&pm, at).expect("it is readable");
        assert_eq!((m.name, m.namelen, m.iov, m.iovlen), (0x4801_2000, 28, 0x4801_3000, 3), "msghdr at {at:#x}");
    }
    for (at, what) in [(HOLE - 55, "its last byte in an unmapped page"), (HOLE, "an unmapped page"), (RW - 1, "its first byte in one"), (0, "address 0")] {
        assert!(read_msghdr(&pm, at).is_none(), "a msghdr with {what}");
    }

    // recvmsg's answer: the name length, no control data, the flags. Every
    // other byte of the program's msghdr is left as it was.
    let at = RW + 4096 - 20;
    lay(at, 72, &fields);
    let mut want = machine::peek(at, 72);
    assert!(write_msghdr_result(&pm, at, 16, 0x8000_0020));
    want[8..12].copy_from_slice(&le(16, 4));
    want[40..48].copy_from_slice(&le(0, 8));
    want[48..52].copy_from_slice(&le(0x8000_0020, 4));
    assert_eq!(machine::peek(at, 72), want);

    let before = machine::app_memory();
    for (at, what) in [(RO, "memory it can only read"), (HOLE, "an unmapped page"), (0, "address 0"), (APP_END - 4, "the end of every window"), (u64::MAX - 48, "the end of memory"), (u64::MAX - 4, "the last bytes of memory, where the fields' addresses would wrap"), (u64::MAX, "the last byte of memory")] {
        assert!(!write_msghdr_result(&pm, at, 16, 0), "answering in {what}");
    }
    assert!(machine::app_memory() == before, "a refused answer changed the program's memory");
}

// ---------------------------------------------------------------- sockaddr --

/// `struct sockaddr_in`: family (16 bits, the machine's byte order), port
/// and address in network byte order, eight bytes of padding; 16 bytes.
#[test]
fn a_sockaddr_in_is_family_then_port_and_address_in_network_order() {
    let pm = process();
    assert_eq!(sockaddr([192, 0, 2, 7], 0x1234), [2, 0, 0x12, 0x34, 192, 0, 2, 7, 0, 0, 0, 0, 0, 0, 0, 0]);
    cases(500, |r: &mut Rng| {
        let ip = [r.u64() as u8, r.u64() as u8, r.u64() as u8, r.u64() as u8];
        let port = r.near(&[0, 1, 0xff, 0x100, 0xffff]) as u16;
        let sa = sockaddr(ip, port);
        assert_eq!((&sa[..2], &sa[2..4], &sa[4..8], &sa[8..]), (&AF_INET.to_le_bytes()[..], &port.to_be_bytes()[..], &ip[..], &[0u8; 8][..]));
        let at = RW + r.pick(&[0, 4090, 2 * 4096 - 16]);
        machine::poke(at, &sa);
        machine::poke(at + 8, &r.bytes(8));
        let len = r.pick(&[16, 17, 28, 128, u64::MAX]);
        assert_eq!(read_sockaddr_in(&pm, at, len), Ok((ip, port)), "at {at:#x}, length {len}: the padding and the length beyond 16 are ignored");
    });

    let at = RW + 64;
    machine::poke(at, &sockaddr([10, 0, 0, 1], 80));
    for len in [0, 1, 8, 15] {
        assert_eq!(read_sockaddr_in(&pm, at, len), Err(EINVAL), "a sockaddr of {len} bytes");
    }
    for (family, what) in [(AF_INET6, "IPv6"), (1, "a Unix socket"), (0, "no family"), (0x0102, "a family whose low byte alone says IPv4"), (0x0200, "IPv4 in the wrong byte order")] {
        machine::poke(at, &family.to_le_bytes());
        assert_eq!(read_sockaddr_in(&pm, at, 16), Err(EAFNOSUPPORT), "{what}");
    }
    for (at, what) in [(HOLE, "an unmapped page"), (HOLE - 15, "its last byte in an unmapped page"), (0, "address 0")] {
        assert_eq!(read_sockaddr_in(&pm, at, 16), Err(EFAULT), "a sockaddr in {what}");
    }
}

/// How accept, getsockname and recvfrom hand an address back: as much of
/// it as the program made room for, and the length it has in full, so that
/// the program can tell it was cut short. No room wanted, nothing written.
#[test]
fn an_address_is_handed_back_as_far_as_the_program_made_room() {
    let pm = process();
    let (addr, lenp) = (RW + 256, RW + 512);
    let sa = sockaddr([203, 0, 113, 9], 443);
    for room in [0u32, 1, 8, 15, 16, 17, 128, u32::MAX] {
        machine::fresh_app_memory();
        machine::poke(addr - 4, &[0xee; 40]);
        machine::poke(lenp - 4, &[0xdd; 12]);
        machine::poke(lenp, &room.to_le_bytes());
        let mut want = machine::app_memory();
        assert!(put_sockaddr(&pm, addr, lenp, [203, 0, 113, 9], 443), "room for {room} bytes");
        want.write(addr, &sa[..(room as usize).min(16)]);
        want.write(lenp, &16u32.to_le_bytes());
        assert!(machine::app_memory() == want, "room for {room} bytes: what is in the program's memory");
    }

    machine::fresh_app_memory();
    assert!(put_sockaddr(&pm, 0, 0, [1, 2, 3, 4], 5), "no address wanted");
    assert!(put_sockaddr(&pm, 0, HOLE, [1, 2, 3, 4], 5), "no address wanted, whatever the length pointer");
    assert!(machine::take_touched().is_empty(), "the core touched the program's memory for an address it did not want");

    machine::poke(lenp, &16u32.to_le_bytes());
    machine::poke(RO + 64, &16u32.to_le_bytes());
    let before = machine::app_memory();
    assert!(!put_sockaddr(&pm, addr, HOLE, [1, 2, 3, 4], 5), "the length is in an unmapped page");
    assert!(!put_sockaddr(&pm, addr, HOLE - 2, [1, 2, 3, 4], 5), "the length runs into an unmapped page");
    assert!(!put_sockaddr(&pm, RO, lenp, [1, 2, 3, 4], 5), "room in memory it can only read");
    assert!(!put_sockaddr(&pm, HOLE - 8, lenp, [1, 2, 3, 4], 5), "room that runs into an unmapped page");
    assert!(!put_sockaddr(&pm, 8, lenp, [1, 2, 3, 4], 5), "room at address 8");
    assert!(machine::app_memory() == before, "a refused answer changed the program's memory");
}

// ------------------------------------------------------------------ epoll --

/// `struct epoll_event` on aarch64 is not packed: the events (32 bits) at
/// 0, the program's 64-bit word at 8; 16 bytes.
#[test]
fn an_epoll_event_is_sixteen_bytes_on_aarch64() {
    let pm = process();
    cases(300, |r: &mut Rng| {
        let (events, data) = (r.near(&[0, 1, 0x8000_0000, u32::MAX as u64]) as u32, r.near(&[0, u64::MAX]));
        let at = RW + r.pick(&[0, 4090, 2 * 4096 - 16]);
        lay(at, 16, &[(0, le(events as u64, 4)), (8, le(data, 8))]);
        assert_eq!(read_epoll_event(&pm, at), Some((events, data)), "at {at:#x}");

        let already = r.below(40) as usize;
        let mut out = r.bytes(already);
        let before = out.clone();
        push_epoll_event(&mut out, events, data);
        assert_eq!(out, [&before[..], &events.to_le_bytes(), &[0; 4], &data.to_le_bytes()].concat(), "the event is appended, its padding zero");
    });
    for (at, what) in [(HOLE, "an unmapped page"), (HOLE - 15, "its last byte in an unmapped page"), (RW - 1, "its first byte in one")] {
        assert_eq!(read_epoll_event(&pm, at), None, "an event with {what}");
    }
}

// ------------------------------------------------------------------- poll --

/// A Rust program polls descriptors 0, 1 and 2 when it starts, to learn
/// whether they are open. `struct pollfd` is the descriptor (32 bits), the
/// events asked about (16) and the events found (16): the core says
/// "nothing yet" for the three that exist and "not a descriptor" for any
/// other, and answers with how many it flagged.
#[test]
fn ppoll_at_startup_finds_the_three_standard_descriptors_open() {
    let pm = process();
    let pollfds = |fds: &[u32]| fds.iter().flat_map(|fd| [&fd.to_le_bytes()[..], &[0x01, 0x00, 0xff, 0xff]].concat()).collect::<Vec<u8>>();
    let fds = [0, 1, 2, 3, 100, 2, 7];
    let at = RW + 4096 - 12;
    machine::poke(at - 4, &[0xee; 64]);
    machine::poke(at, &pollfds(&fds));
    let mut want = machine::app_memory();
    assert_eq!(ppoll_std(&pm, at, fds.len() as u64), 3, "three of them are not descriptors");
    for (i, &fd) in fds.iter().enumerate() {
        want.write(at + i as u64 * 8 + 6, &(if fd <= 2 { 0 } else { POLLNVAL }).to_le_bytes());
    }
    assert!(machine::app_memory() == want, "only the events found are written");

    assert_eq!(ppoll_std(&pm, at, 0), 0, "no descriptors asked about");
    machine::poke(RW, &pollfds(&[1; 64]));
    assert_eq!(ppoll_std(&pm, RW, 64), 0);
    let before = machine::app_memory();
    machine::take_touched();
    for n in [65, 1 << 32, u64::MAX / 8 + 1, u64::MAX] {
        assert_eq!(ppoll_std(&pm, RW, n), -EINVAL, "{n} descriptors");
    }
    assert!(machine::take_touched().is_empty(), "too many descriptors, and the core read some");
    machine::poke(RO, &pollfds(&[5, 6]));
    let before_ro = machine::app_memory();
    for (at, n, what) in [(HOLE, 1, "an unmapped page"), (HOLE - 12, 2, "an array that runs into one"), (RO, 2, "memory it can only read, where the answer cannot be written"), (0, 1, "address 0")] {
        assert_eq!(ppoll_std(&pm, at, n), -EFAULT, "pollfds in {what}");
    }
    assert!(machine::app_memory() == before_ro && before_ro.read(RW, 512) == before.read(RW, 512), "a refused poll changed the program's memory");
}
