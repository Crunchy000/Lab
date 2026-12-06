//! `files.rs`: the bytes of every file a container creates or changes, and
//! the limits on them.
//!
//! Proven (ASSURANCE.md): the overlay never holds more than its cap, no
//! file is longer than its store's limit, files and directories never
//! number more than `MAX_ENTRIES`; the byte count is exactly the sum of the
//! files' lengths; a refused request changes nothing; a read returns exactly
//! `[off, off + len)` cut at the end; a write puts exactly its bytes at
//! `off` and zero-fills any gap; no offset or length overflows.
//!
//! Added here: the same against a plain model (with the trusted `Pages`
//! underneath, which the proofs take at its word), which error a refusal
//! gives and in what order, each limit met exactly and passed by one, and
//! which store gets which limits.
//!
//! No test here holds a file as large as a limit, and none assumes how one
//! limit relates to another: what a request should get is worked out from
//! the limits by `longest_file` and `answer` below. (`MAX_FILE` has been
//! 8 MiB and 1 GiB; a test that filled a file to it would have had to go.)

use crate::files::*;
use crate::support::{cases, Rng};

/// The longest file a store with this cap takes: a store is small, with
/// small files, unless the core asked for more than `SMALL_BYTES`.
fn longest_file(cap: u64) -> u64 {
    if cap > SMALL_BYTES {
        MAX_FILE as u64
    } else {
        SMALL_FILE as u64
    }
}

/// What a request gets that would leave a file `len` bytes long, `more`
/// than it is now, in a store with `room` bytes left: too long is said
/// before no room.
fn answer(len: u64, more: u64, limit: u64, room: u64) -> Result<(), i64> {
    if len > limit {
        Err(EFBIG)
    } else if more > room {
        Err(ENOSPC)
    } else {
        Ok(())
    }
}

/// A store as a container sees it from outside: every file's bytes.
fn snapshot(s: &Store, ids: usize) -> Vec<Option<Vec<u8>>> {
    (0..ids).map(|id| s.size(id).map(|n| s.read(id, 0, n).expect("a file that has a size can be read"))).collect()
}

// ------------------------------------------------------------------ reads --

#[test]
fn a_read_returns_the_bytes_asked_for_cut_at_the_end() {
    let mut s = Store::new();
    let id = s.create(b"0123456789").expect("room");
    assert_eq!(s.read(id, 0, 10).as_deref(), Some(&b"0123456789"[..]));
    assert_eq!(s.read(id, 3, 4).as_deref(), Some(&b"3456"[..]));
    assert_eq!(s.read(id, 8, 100).as_deref(), Some(&b"89"[..]), "cut at the end of the file");
    assert_eq!(s.read(id, 10, 1).as_deref(), Some(&b""[..]), "at the end there is nothing");
    assert_eq!(s.read(id, 11, 1).as_deref(), Some(&b""[..]), "past the end there is nothing");
    assert_eq!(s.read(id, 0, 0).as_deref(), Some(&b""[..]));
}

/// A program chooses the offset and the length.
#[test]
fn no_offset_or_length_reads_outside_the_file() {
    let mut s = Store::new();
    let id = s.create(b"0123456789").expect("room");
    assert_eq!(s.read(id, 0, usize::MAX).as_deref(), Some(&b"0123456789"[..]));
    assert_eq!(s.read(id, 9, usize::MAX).as_deref(), Some(&b"9"[..]));
    assert_eq!(s.read(id, u64::MAX, usize::MAX).as_deref(), Some(&b""[..]));
    assert_eq!(s.read(id, 1 << 32, 4).as_deref(), Some(&b""[..]), "an offset that would be in range if cut to 32 bits");
    assert_eq!(s.read(id, (1 << 32) + 2, 4).as_deref(), Some(&b""[..]));
}

/// `span` is the same cut for the read-only base image: every offset and
/// length over small files, and the extremes.
#[test]
fn the_part_of_a_file_a_read_covers_is_inside_the_file() {
    let edges = [0u64, 1, 2, 3, 4, 5, 6, 7, 8, 9, 1 << 31, 1 << 32, (1 << 32) + 3, u64::MAX - 1, u64::MAX];
    for size in 0..8usize {
        for off in edges {
            for len in edges {
                let len = len.min(usize::MAX as u64) as usize;
                let (a, b) = span(off, len, size);
                let want_a = off.min(size as u64) as usize;
                let want_b = (want_a as u128 + len as u128).min(size as u128) as usize;
                assert_eq!((a, b), (want_a, want_b), "span({off}, {len}, {size})");
                assert!(a <= b && b <= size);
            }
        }
    }
}

// ----------------------------------------------------------------- writes --

#[test]
fn a_write_puts_its_bytes_at_the_offset_and_nowhere_else() {
    let mut s = Store::new();
    let a = s.create(b"aaaaaaaaaa").expect("room");
    let b = s.create(b"bbbbbbbbbb").expect("room");
    assert_eq!(s.write(a, 3, b"XYZ"), Ok(3));
    assert_eq!(s.read(a, 0, 100).as_deref(), Some(&b"aaaXYZaaaa"[..]));
    assert_eq!(s.read(b, 0, 100).as_deref(), Some(&b"bbbbbbbbbb"[..]), "the other file is untouched");
    assert_eq!(s.write(a, 8, b"1234"), Ok(4), "a write over the end grows the file");
    assert_eq!(s.read(a, 0, 100).as_deref(), Some(&b"aaaXYZaa1234"[..]));
    assert_eq!(s.used(), 22);
}

#[test]
fn a_write_past_the_end_fills_the_gap_with_zeros() {
    let mut s = Store::new();
    let id = s.create(b"ab").expect("room");
    assert_eq!(s.write(id, 5, b"z"), Ok(1));
    assert_eq!(s.read(id, 0, 100).as_deref(), Some(&b"ab\0\0\0z"[..]));
    assert_eq!(s.used(), 6, "the gap is paid for");
}

/// What was cut off a file does not come back when the file grows again.
#[test]
fn a_file_cut_short_and_grown_again_reads_zeros() {
    let mut s = Store::new();
    let id = s.create(&[0xee; 10_000]).expect("room");
    assert_eq!(s.truncate(id, 100), Ok(()));
    assert_eq!(s.used(), 100);
    assert_eq!(s.truncate(id, 10_000), Ok(()));
    let got = s.read(id, 0, 10_000).expect("the file");
    assert!(got[..100].iter().all(|&b| b == 0xee));
    assert!(got[100..].iter().all(|&b| b == 0), "the bytes that were cut off are gone");
    // The same when it grows by a write far past the end.
    assert_eq!(s.truncate(id, 0), Ok(()));
    assert_eq!(s.write(id, 9_999, b"!"), Ok(1));
    let got = s.read(id, 0, 10_000).expect("the file");
    assert!(got[..9_999].iter().all(|&b| b == 0));
}

// ----------------------------------------------------------------- limits --

/// Every store has a limit on one file, the same for a write, for a
/// truncate and for a file copied in. Exactly the limit is not too long
/// (it is refused only if the store has no room for it), one byte more is.
#[test]
fn no_file_is_longer_than_its_stores_limit() {
    let caps = [0, 1, 100, SMALL_BYTES - 1, SMALL_BYTES, SMALL_BYTES + 1, MAX_BYTES - 1, MAX_BYTES, MAX_BYTES + 1, u64::MAX];
    for cap in caps {
        let mut s = Store::with_cap(cap);
        let room = s.cap_bytes();
        let limit = longest_file(cap);
        let id = s.create(&[]).expect("an empty file needs no bytes");

        assert_eq!(s.truncate(id, limit + 1), Err(EFBIG), "cap {cap}: one byte longer than the limit");
        assert_eq!(s.write(id, limit, b"x"), Err(EFBIG), "cap {cap}: a byte just past the limit");
        assert_eq!(s.write(id, limit - 1, b"xy"), Err(EFBIG), "cap {cap}: a write that ends past the limit");
        assert_eq!(s.write(id, u64::MAX, b"x"), Err(EFBIG), "cap {cap}: an offset that would wrap");
        assert_eq!(s.truncate(id, u64::MAX), Err(EFBIG));
        assert_eq!((s.size(id), s.used()), (Some(0), 0), "cap {cap}: the refusals changed nothing");

        // Exactly the limit. (Growing a file adds holes, not bytes: this
        // takes no time and no memory, however long the file.)
        let fits = answer(limit, limit, limit, room);
        assert_eq!(s.truncate(id, limit), fits, "cap {cap}: a file of exactly the limit");
        assert_eq!(s.write(id, limit - 1, b"x"), fits.map(|()| 1), "cap {cap}: the last byte a file may have");
        if fits.is_ok() {
            assert_eq!((s.size(id), s.used()), (Some(limit as usize), limit));
            assert_eq!(s.read(id, limit - 2, 10), Some(vec![0, b'x']), "cap {cap}: the end of the file");
            assert_eq!(s.write(id, limit, b"y"), Err(EFBIG), "cap {cap}: and not one byte more");
        } else {
            assert_eq!((s.size(id), s.used()), (Some(0), 0));
        }
    }
}

/// Which store gets which limits. A store holds 16 MiB in files of up to
/// 8 MiB unless the core asks for more, and never more than 1 GiB whatever
/// it asks (the core asks for what fits the container's heap share, or its
/// scratch disk). Only a store of more than `SMALL_BYTES` takes long files.
#[test]
fn a_store_is_small_unless_the_core_asks_for_more() {
    assert_eq!(Store::new().cap_bytes(), SMALL_BYTES);
    assert_eq!(Store::with_cap(0).cap_bytes(), 0);
    assert_eq!(Store::with_cap(SMALL_BYTES + 1).cap_bytes(), SMALL_BYTES + 1);
    assert_eq!(Store::with_cap(MAX_BYTES - 1).cap_bytes(), MAX_BYTES - 1);
    assert_eq!(Store::with_cap(MAX_BYTES).cap_bytes(), MAX_BYTES);
    assert_eq!(Store::with_cap(MAX_BYTES + 1).cap_bytes(), MAX_BYTES, "no cap is above MAX_BYTES");
    assert_eq!(Store::with_cap(u64::MAX).cap_bytes(), MAX_BYTES);

    // The limit on a file shows in what is refused as too long.
    let too_long = |mut s: Store, len: u64| {
        let id = s.create(&[]).expect("an empty file needs no bytes");
        s.truncate(id, len) == Err(EFBIG)
    };
    let (small, long) = (SMALL_FILE as u64, MAX_FILE as u64);
    assert!(too_long(Store::new(), small + 1) && !too_long(Store::new(), small));
    for cap in [0, 1, SMALL_BYTES - 1, SMALL_BYTES] {
        assert!(too_long(Store::with_cap(cap), small + 1), "a store of {cap} bytes takes no long file");
        assert!(!too_long(Store::with_cap(cap), small));
    }
    for cap in [SMALL_BYTES + 1, MAX_BYTES, u64::MAX] {
        assert!(too_long(Store::with_cap(cap), long + 1), "a store of {cap} bytes");
        assert_eq!(too_long(Store::with_cap(cap), small + 1), small + 1 > long, "a store of {cap} bytes takes long files");
    }
}

/// A base file is copied into the overlay when it is first changed: one
/// over the limit is refused whole.
#[test]
fn no_file_over_the_limit_is_copied_in() {
    // Little room, so a file of exactly the limit is refused too, for space,
    // and nothing as large as the limit is ever stored.
    let cap = 100;
    let mut s = Store::with_cap(cap);
    let limit = longest_file(cap) as usize;
    // Zeros that are never touched: no memory is used for them.
    let too_big = vec![0u8; limit + 1];
    assert_eq!(s.create(&too_big), Err(EFBIG));
    assert_eq!(s.create(&too_big[..limit]).map(|_| ()), answer(limit as u64, limit as u64, limit as u64, cap));
    assert_eq!(s.used(), 0);
    assert_eq!(s.size(0), None, "and no file was made");
}

#[test]
fn the_overlay_never_holds_more_than_its_cap() {
    let mut s = Store::with_cap(1000);
    assert_eq!(s.cap_bytes(), 1000);
    let a = s.create(&[1; 600]).expect("room");
    assert_eq!(s.create(&[2; 401]), Err(ENOSPC), "600 + 401 is over");
    let b = s.create(&[2; 400]).expect("600 + 400 is exactly the cap");
    assert_eq!(s.used(), 1000);
    assert_eq!(s.write(a, 600, b"x"), Err(ENOSPC), "growing a file by one byte is over");
    assert_eq!(s.truncate(b, 401), Err(ENOSPC));
    assert_eq!(s.write(a, 0, b"overwrite"), Ok(9), "a write that grows nothing costs nothing");
    assert_eq!(s.used(), 1000);
    // Bytes given back can be used again, and no more than were given back.
    assert_eq!(s.truncate(b, 300), Ok(()));
    assert_eq!(s.write(a, 600, &[3; 101]), Err(ENOSPC));
    assert_eq!(s.write(a, 600, &[3; 100]), Ok(100));
    assert!(s.remove(b));
    assert_eq!(s.used(), 700, "a deleted file's bytes are given back");
}

/// A store with no room at all still takes empty files, and nothing else.
#[test]
fn a_store_with_no_room_takes_no_byte() {
    let mut s = Store::with_cap(0);
    let id = s.create(&[]).expect("an empty file needs no bytes");
    assert_eq!(s.write(id, 0, b"x"), Err(ENOSPC));
    assert_eq!(s.truncate(id, 1), Err(ENOSPC));
    assert_eq!(s.create(b"x"), Err(ENOSPC));
    assert_eq!(s.used(), 0);
}

#[test]
fn files_and_directories_together_never_number_more_than_max_entries() {
    let mut s = Store::new();
    let half = MAX_ENTRIES as usize / 2;
    for _ in 0..half {
        assert!(s.add_dir());
    }
    let ids: Vec<usize> = (0..MAX_ENTRIES as usize - half).map(|_| s.create(&[]).expect("room")).collect();
    assert_eq!(s.create(&[]), Err(ENOSPC), "one file too many");
    assert!(!s.add_dir(), "one directory too many");
    // An entry given back makes room for exactly one, of either kind.
    assert!(s.remove(ids[0]));
    assert!(s.add_dir());
    assert!(!s.add_dir());
    s.drop_dir();
    assert!(s.create(&[]).is_ok());
    assert_eq!(s.create(&[]), Err(ENOSPC));
}

#[test]
fn a_full_table_of_entries_is_reported_before_a_file_that_is_too_big() {
    let mut s = Store::new();
    for _ in 0..MAX_ENTRIES {
        assert!(s.add_dir());
    }
    let too_big = vec![0u8; longest_file(s.cap_bytes()) as usize + 1];
    assert_eq!(s.create(&too_big), Err(ENOSPC));
    s.drop_dir();
    assert_eq!(s.create(&too_big), Err(EFBIG));
}

// ---------------------------------------------------------- file numbers --

#[test]
fn a_file_number_from_outside_names_a_file_or_nothing() {
    let mut s = Store::new();
    let a = s.create(b"a").expect("room");
    let b = s.create(b"b").expect("room");
    assert!(s.remove(a));
    for id in [a, b + 1, 1 << 20, usize::MAX] {
        assert_eq!(s.size(id), None, "file {id}");
        assert_eq!(s.read(id, 0, 1), None);
        assert_eq!(s.write(id, 0, b"x"), Err(ENOENT));
        assert_eq!(s.truncate(id, 0), Err(ENOENT));
        assert!(!s.remove(id));
    }
    assert_eq!(s.read(b, 0, 1).as_deref(), Some(&b"b"[..]));
    assert_eq!(s.used(), 1, "and nothing was charged or given back");
}

#[test]
fn a_new_file_takes_the_lowest_free_number() {
    let mut s = Store::new();
    let ids: Vec<usize> = (0..4).map(|_| s.create(&[]).expect("room")).collect();
    assert_eq!(ids, [0, 1, 2, 3]);
    assert!(s.remove(2) && s.remove(1));
    assert_eq!(s.create(b"x"), Ok(1));
    assert_eq!(s.create(b"y"), Ok(2));
    assert_eq!(s.create(b"z"), Ok(4));
}

/// Two containers have two stores: the same file number in each is two
/// different files.
#[test]
fn one_stores_file_numbers_do_not_reach_anothers_files() {
    let mut mine = Store::new();
    let mut yours = Store::new();
    let a = mine.create(b"mine").expect("room");
    let b = yours.create(b"yours").expect("room");
    assert_eq!(a, b);
    assert_eq!(mine.write(a, 0, b"MINE"), Ok(4));
    assert!(mine.remove(a));
    assert_eq!(yours.read(b, 0, 10).as_deref(), Some(&b"yours"[..]));
}

// ------------------------------------------------------------------ model --

/// What the store must do, written the obvious way.
struct Model {
    files: Vec<Option<Vec<u8>>>,
    dirs: u64,
    cap: u64,
    limit: u64,
}

impl Model {
    fn used(&self) -> u64 {
        self.files.iter().flatten().map(|f| f.len() as u64).sum()
    }
    fn entries(&self) -> u64 {
        self.files.iter().flatten().count() as u64 + self.dirs
    }
    fn create(&mut self, data: &[u8]) -> Result<usize, i64> {
        if self.entries() >= MAX_ENTRIES {
            return Err(ENOSPC);
        }
        if data.len() as u64 > self.limit {
            return Err(EFBIG);
        }
        if self.used() + data.len() as u64 > self.cap {
            return Err(ENOSPC);
        }
        let id = self.files.iter().position(Option::is_none).unwrap_or(self.files.len());
        if id == self.files.len() {
            self.files.push(None);
        }
        self.files[id] = Some(data.to_vec());
        Ok(id)
    }
    fn resize(&mut self, id: usize, end: u128) -> Result<(), i64> {
        let used = self.used();
        let Some(Some(f)) = self.files.get_mut(id) else { return Err(ENOENT) };
        if end > self.limit as u128 {
            return Err(EFBIG);
        }
        if end > f.len() as u128 && used + (end as u64 - f.len() as u64) > self.cap {
            return Err(ENOSPC);
        }
        f.resize(end as usize, 0);
        Ok(())
    }
    fn write(&mut self, id: usize, off: u64, data: &[u8]) -> Result<usize, i64> {
        let len = match self.files.get(id) {
            Some(Some(f)) => f.len() as u128,
            _ => return Err(ENOENT),
        };
        let end = off as u128 + data.len() as u128;
        self.resize(id, end.max(len))?;
        let f = self.files[id].as_mut().expect("checked");
        f[off as usize..end as usize].copy_from_slice(data);
        Ok(data.len())
    }
}

/// Any mix of calls with offsets and lengths on every edge, under a cap
/// small enough to be hit. After every call the store and the model agree
/// on the answer, on every file's bytes and on what is in use.
#[test]
fn the_store_agrees_with_a_plain_model() {
    cases(200, |r: &mut Rng| {
        let cap = r.pick(&[0u64, 1, 5_000, 20_000]);
        let mut s = Store::with_cap(cap);
        let mut m = Model { files: Vec::new(), dirs: 0, cap, limit: longest_file(cap) };
        for _ in 0..150 {
            let id = r.below(m.files.len() as u64 + 2) as usize;
            let off = r.near(&[0, 4095, 4096, 8192, cap, SMALL_FILE as u64, MAX_FILE as u64, u64::MAX]);
            let len = r.near(&[0, 1, 4096, cap]).min(3 * 4096) as usize;
            match r.below(12) {
                0 | 1 => {
                    let data = r.bytes(len);
                    assert_eq!(s.create(&data), m.create(&data), "create of {len} bytes");
                }
                // (The glue never writes nothing, so nothing is said here about what that does.)
                2..=5 if len > 0 => {
                    let data = r.bytes(len);
                    assert_eq!(s.write(id, off, &data), m.write(id, off, &data), "write({id}, {off}, {len} bytes)");
                }
                6 | 7 => assert_eq!(s.truncate(id, off), m.resize(id, off as u128), "truncate({id}, {off})"),
                8 => {
                    let want = matches!(m.files.get(id), Some(Some(_)));
                    assert_eq!(s.remove(id), want, "remove({id})");
                    if want {
                        m.files[id] = None;
                    }
                }
                9 => {
                    let want = m.entries() < MAX_ENTRIES;
                    assert_eq!(s.add_dir(), want);
                    m.dirs += want as u64;
                }
                10 => {
                    s.drop_dir();
                    m.dirs = m.dirs.saturating_sub(1);
                }
                _ => {
                    let want = m.files.get(id).and_then(Option::as_ref).map(|f| {
                        let a = off.min(f.len() as u64) as usize;
                        f[a..(a + len).min(f.len())].to_vec()
                    });
                    assert_eq!(s.read(id, off, len), want, "read({id}, {off}, {len})");
                }
            }
            assert_eq!(s.used(), m.used(), "what is in use is the sum of the files' lengths");
            assert!(s.used() <= cap);
            let mut want = m.files.clone();
            want.resize(m.files.len() + 2, None);
            assert_eq!(snapshot(&s, m.files.len() + 2), want);
        }
    });
}
