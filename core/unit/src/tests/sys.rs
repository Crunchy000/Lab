//! `sys.rs`: the system call boundary. Every buffer a program names is
//! checked before the core reads or writes it on the program's behalf.
//!
//! Proven (ASSURANCE.md): the core touches a program's memory only through
//! `read_user`, `write_user`, `clear_user` and `load_segment`, and each
//! touches only `[addr, addr + len)`, and only when the page map allows
//! all of it: mapped pages to read, read-write pages to write. So a system
//! call never does more than the program could do itself, whatever it
//! passes.
//!
//! Not proven: what the copies do. The three functions that move the bytes
//! are trusted bodies; the proof says where they may reach, not that the
//! right bytes arrive. Nor does it say that a buffer the program does have
//! is accepted.
//!
//! Added here: the four functions over a memory that remembers every
//! access the core makes to it (`machine.rs`). A buffer is accepted exactly
//! when the program could reach all of it, by a reference that works in
//! numbers too wide to wrap; an accepted call moves exactly the bytes it
//! should and leaves every other byte alone; a refused one touches nothing.

use crate::machine::{self, Touch};
use crate::mmu::*;
use crate::support::{cases, Rng};
use crate::sys::*;

/// A process with pages of every kind in short runs, so that a buffer of a
/// few pages crosses every kind of boundary; and the same permissions as a
/// plain list.
struct Proc {
    pm: PageMap,
    perm: Vec<u8>,
    end: u64,
}

fn process(r: &mut Rng) -> Proc {
    let n = 1 + r.below(2);
    let pages = n * UNIT_PAGES;
    let mut pm = PageMap::new(unit_bases(r.below(TOTAL_UNITS - n + 1), n));
    let mut perm = vec![P_NONE; pages as usize];
    let mut lo = 0;
    while lo < pages {
        let hi = (lo + 1 + r.below(6)).min(pages);
        let p = r.pick(&[P_NONE, P_R, P_RW, P_RW, P_RW, P_RX]);
        pm.set(lo, hi, p);
        perm[lo as usize..hi as usize].fill(p);
        lo = hi;
    }
    Proc { pm, perm, end: APP_START + n * APP_SIZE }
}

impl Proc {
    /// Could the program read (write) every byte of `[addr, addr + len)`
    /// itself? `len` is at least 1.
    fn could(&self, addr: u64, len: u64, write: bool) -> bool {
        let (first, last) = (addr as u128, addr as u128 + len as u128 - 1);
        first >= APP_START as u128
            && last < self.end as u128
            && (first / 4096..=last / 4096).all(|page| {
                let p = self.perm[(page - APP_START as u128 / 4096) as usize];
                if write { p == P_RW } else { p != P_NONE }
            })
    }

    /// A buffer a program might name: mostly short and near the end of a
    /// page somewhere in the window, so that it often crosses into the
    /// next; sometimes a few pages long; sometimes on the edges of the
    /// window or of the address space.
    fn buffer(&self, r: &mut Rng) -> (u64, u64) {
        let page = APP_START + r.below((self.end - APP_START) / 4096) * 4096;
        let addr = match r.below(8) {
            0 => r.near(&[0, APP_START, self.end, APP_END, u64::MAX]),
            1 => self.end - r.below(3 * 4096),
            2 | 3 => page + r.pick(&[0, 1, 2048]),
            _ => page + 4096 - 1 - r.below(64),
        };
        let len = match r.below(16) {
            0 => r.near(&[4096, self.end - APP_START, u64::MAX]).max(1),
            1 => self.end.wrapping_sub(addr).wrapping_add(r.below(3)).wrapping_sub(1).max(1),
            2 => 1 + r.below(3 * 4096),
            _ => 1 + r.below(200),
        };
        (addr, len)
    }
}

/// Fill the memory around a buffer with bytes that are not zero and differ
/// from place to place, so that a copy from the wrong place shows.
fn fill_around(addr: u64, len: u64) {
    let from = addr - 64;
    let bytes: Vec<u8> = (from..addr + len + 64).map(|a| (a.wrapping_mul(31) >> 3) as u8 | 1).collect();
    machine::poke(from, &bytes);
}

fn inside(t: &Touch, addr: u64, len: u64) -> bool {
    t.addr >= addr && t.addr - addr <= len && t.len <= len - (t.addr - addr)
}

/// The core reads a buffer exactly when the program could read all of it,
/// and what it gets is what is there.
#[test]
fn the_core_reads_what_the_program_could_read_and_nothing_else() {
    let mut read = 0;
    cases(60, |r: &mut Rng| {
        let p = process(r);
        for _ in 0..200 {
            let (addr, len) = p.buffer(r);
            let could = p.could(addr, len, false);
            machine::fresh_app_memory();
            if could {
                fill_around(addr, len);
            }
            let before = machine::app_memory();
            let got = read_user(&p.pm, addr, len);
            let touched = machine::take_touched();
            if could {
                assert_eq!(got, Some(machine::peek(addr, len as usize)), "read_user({addr:#x}, {len:#x})");
                assert!(touched.iter().all(|t| !t.write && inside(t, addr, len)), "read_user({addr:#x}, {len:#x}) touched {touched:?}");
                read += 1;
            } else {
                assert_eq!(got, None, "read_user({addr:#x}, {len:#x}): the program could not read all of that itself");
                assert!(touched.is_empty(), "a refused read touched {touched:?}");
            }
            assert!(machine::app_memory() == before, "a read changed the program's memory");
        }
    });
    assert!(read > 1000, "only {read} buffers were read");
}

/// The core writes a buffer exactly when the bytes fit what the program
/// offered and the program could write all of them itself. Then exactly
/// those bytes change.
#[test]
fn the_core_writes_only_where_the_program_could_write() {
    let mut written = 0;
    cases(60, |r: &mut Rng| {
        let p = process(r);
        for _ in 0..200 {
            let (addr, len) = p.buffer(r);
            let src = r.bytes(len.min(3 * 4096) as usize);
            let len = src.len() as u64;
            let cap = if r.chance(1, 6) { r.below(len + 1) } else { len + r.below(3) };
            let could = len <= cap && p.could(addr, len, true);
            machine::fresh_app_memory();
            if could {
                fill_around(addr, len);
            }
            let mut want = machine::app_memory();
            let got = write_user(&p.pm, addr, cap, &src);
            let touched = machine::take_touched();
            if could {
                assert!(got, "write_user({addr:#x}, {len:#x} bytes of {cap:#x}): the program could write that itself");
                assert!(touched.iter().all(|t| inside(t, addr, len)), "write_user({addr:#x}, {len:#x}) touched {touched:?}");
                want.write(addr, &src);
                written += 1;
            } else {
                assert!(!got, "write_user({addr:#x}, {len:#x} bytes of {cap:#x})");
                assert!(touched.is_empty(), "a refused write touched {touched:?}");
            }
            assert!(machine::app_memory() == want, "write_user({addr:#x}, {len:#x}): the program's memory is not what it should be");
        }
    });
    assert!(written > 500, "only {written} buffers were written");
}

/// `clear_user` zeroes a buffer the program could write, all of it and
/// nothing more.
#[test]
fn the_core_zeroes_only_where_the_program_could_write() {
    let mut cleared = 0;
    cases(60, |r: &mut Rng| {
        let p = process(r);
        for _ in 0..200 {
            let (addr, len) = p.buffer(r);
            let could = p.could(addr, len, true);
            machine::fresh_app_memory();
            if could {
                fill_around(addr, len);
            }
            let mut want = machine::app_memory();
            let got = clear_user(&p.pm, addr, len);
            let touched = machine::take_touched();
            assert_eq!(got, could, "clear_user({addr:#x}, {len:#x})");
            if could {
                assert!(touched.iter().all(|t| inside(t, addr, len)), "clear_user({addr:#x}, {len:#x}) touched {touched:?}");
                want.zero(addr, len);
                cleared += 1;
            } else {
                assert!(touched.is_empty(), "a refused clear touched {touched:?}");
            }
            assert!(machine::app_memory() == want, "clear_user({addr:#x}, {len:#x}): the program's memory is not what it should be");
        }
    });
    assert!(cleared > 500, "only {cleared} buffers were cleared");
}

/// A segment of a program is `memsz` bytes: the first of them come from the
/// image and the rest are zeros (its `.bss`), whatever was there before.
/// It is placed only on pages mapped read-write, all `memsz` of them.
#[test]
fn a_segment_is_its_data_then_zeros_and_is_placed_only_on_writable_pages() {
    let mut placed = 0;
    cases(60, |r: &mut Rng| {
        let p = process(r);
        for _ in 0..200 {
            let (vaddr, memsz) = p.buffer(r);
            let most = memsz.min(3 * 4096);
            let from_image = match r.below(8) {
                0 => 0,
                1 => most,
                2 => most + 1 + r.below(3),
                _ => r.below(most + 1),
            };
            let data = r.bytes(from_image as usize);
            let could = data.len() as u64 <= memsz && p.could(vaddr, memsz, true);
            machine::fresh_app_memory();
            if could {
                fill_around(vaddr, memsz);
            }
            let mut want = machine::app_memory();
            let got = load_segment(&p.pm, vaddr, memsz, &data);
            let touched = machine::take_touched();
            assert_eq!(got, could, "load_segment({vaddr:#x}, {memsz:#x}, {:#x} bytes of data)", data.len());
            if could {
                assert!(touched.iter().all(|t| inside(t, vaddr, memsz)), "load_segment({vaddr:#x}, {memsz:#x}) touched {touched:?}");
                want.zero(vaddr, memsz);
                want.write(vaddr, &data);
                placed += 1;
            } else {
                assert!(touched.is_empty(), "a refused segment touched {touched:?}");
            }
            assert!(machine::app_memory() == want, "load_segment({vaddr:#x}, {memsz:#x}, {:#x} bytes): the program's memory is not what it should be", data.len());
        }
    });
    assert!(placed > 500, "only {placed} segments were placed");
}

/// The buffers an attack would name, each refused by every one of the four
/// functions without touching memory. The process can write its first two
/// pages and its last one, can only read its third, and has nothing else.
#[test]
fn buffers_a_program_must_not_be_served() {
    let mut pm = PageMap::new(unit_bases(0, 1));
    pm.set(0, 2, P_RW);
    pm.set(2, 3, P_R);
    pm.set(UNIT_PAGES - 1, UNIT_PAGES, P_RW);
    let (rw, ro, hole, end) = (APP_START, APP_START + 2 * 4096, APP_START + 3 * 4096, APP_START + APP_SIZE);
    let refused = [
        (rw, u64::MAX - rw + 1, "a length that wraps the address space to 0"),
        (rw, u64::MAX, "a length that wraps to just below the buffer"),
        (rw + 16, u64::MAX - 8, "a length that wraps to inside the buffer"),
        (rw, 3 * 4096 + 1, "a buffer that runs on into an unmapped page"),
        (hole - 1, 2, "two bytes across the edge of an unmapped page"),
        (hole, 1, "an unmapped page of its own window"),
        (rw - 1, 2, "a buffer that starts a byte below the window, in the core's memory"),
        (CORE_START, 4096, "the core's memory"),
        (0, 4096, "address 0"),
        (0x0900_0000, 4, "a device's registers"),
        (end - 4096, 4097, "a buffer that runs a byte past the end of the window"),
        (end, 1, "the first byte past its window: another process's unit"),
        (APP_END - 1, 1, "the last byte any window can have, which this one does not"),
        (APP_END, 1, "past every window"),
        (1 << 32, 1, "past the 4 GiB the tables cover"),
        (u64::MAX, 1, "the last byte there is"),
    ];
    machine::fresh_app_memory();
    for (addr, len, what) in refused {
        assert_eq!(read_user(&pm, addr, len), None, "reading {what}");
        assert!(!clear_user(&pm, addr, len), "zeroing {what}");
        assert!(!load_segment(&pm, addr, len, &[1]), "loading a segment over {what}");
        if len <= 4 * 4096 {
            assert!(!write_user(&pm, addr, len, &vec![7; len as usize]), "writing {what}");
        }
    }
    assert!(machine::take_touched().is_empty(), "a refused call touched the program's memory");

    // What a program may read it may not always write.
    let read_only = [
        (ro, 4096, "a read-only page"),
        (ro, 1, "the first byte of a read-only page"),
        (ro + 4095, 1, "the last byte of a read-only page"),
        (ro - 2, 4, "four bytes across the edge of a read-only page"),
    ];
    for (addr, len, what) in read_only {
        assert!(read_user(&pm, addr, len).is_some(), "reading {what}");
        machine::take_touched();
        assert!(!write_user(&pm, addr, len, &vec![7; len as usize]), "writing {what}");
        assert!(!clear_user(&pm, addr, len), "zeroing {what}");
        assert!(!load_segment(&pm, addr, len, &[1]), "loading a segment over {what}");
        assert!(machine::take_touched().is_empty(), "a refused call touched the program's memory");
    }
    assert!(machine::app_memory().is_empty(), "something was written");

    // What the core writes must fit the room the program offered.
    assert!(!write_user(&pm, rw, 3, &[1, 2, 3, 4]), "four bytes into a buffer of three");
    assert!(machine::take_touched().is_empty());
    assert!(write_user(&pm, rw, 4, &[1, 2, 3, 4]));
    assert_eq!(machine::peek(rw, 5), [1, 2, 3, 4, 0]);
    // The edges of what it has: all of it is served.
    assert!(read_user(&pm, rw, 3 * 4096).is_some() && clear_user(&pm, end - 4096, 4096) && clear_user(&pm, rw, 2 * 4096));
}

/// `user_range`: is the buffer inside the largest window there can be? A
/// first check for callers with no page map at hand; it must not wrap.
#[test]
fn the_window_check_never_wraps() {
    let edges = [0, APP_START, APP_END, APP_END - APP_START, 1 << 32, u64::MAX];
    let mut inside = 0;
    cases(1, |r: &mut Rng| {
        for _ in 0..100_000 {
            let addr = if r.chance(1, 2) { APP_START + r.below(APP_END - APP_START + 2) } else { r.near(&edges) };
            let len = match r.below(3) {
                0 => r.near(&edges),
                1 => APP_END.wrapping_sub(addr).wrapping_add(r.below(3)).wrapping_sub(1),
                _ => r.below(1 << 20),
            };
            let want = addr >= APP_START && addr as u128 + len as u128 <= APP_END as u128;
            assert_eq!(user_range(addr, len), want, "user_range({addr:#x}, {len:#x})");
            inside += want as u32;
        }
    });
    assert!(inside > 10_000, "only {inside} of the ranges tried were inside");
}
