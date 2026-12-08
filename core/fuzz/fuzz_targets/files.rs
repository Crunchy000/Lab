//! The overlay store (`files::Store`) and the piece storage under it
//! (`pages::Pages`, trusted) against a plain model, under random sequences
//! of creates, reads, writes, truncates, removes and directories, in stores
//! of every size `with_cap` gives (and `new`'s). Offsets and lengths cluster
//! around the 4 KiB piece edges, the 2 MiB edges of the piece table's
//! leaves and every limit (`SMALL_FILE`, `MAX_FILE`, the cap, `MAX_ENTRIES`),
//! and runs of zeros (which pieces do not store) are common. Every result,
//! error code included, and every file's bytes must match the model, and
//! the limits must hold. The model keeps a file as its length and its
//! non-zero bytes, so a file of a GiB of holes costs it nothing.
#![no_main]

use core_fuzz::files::{self, Store, EFBIG, ENOENT, ENOSPC, MAX_BYTES, MAX_ENTRIES, MAX_FILE, SMALL_BYTES, SMALL_FILE};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;

#[derive(Clone, Default)]
struct F {
    len: u64,
    nz: BTreeMap<u64, u8>,
}

impl F {
    fn of(d: &[u8]) -> F {
        let mut f = F::default();
        f.put(0, d);
        f
    }
    fn put(&mut self, off: u64, d: &[u8]) {
        for (k, &b) in d.iter().enumerate() {
            let a = off + k as u64;
            if b == 0 {
                self.nz.remove(&a);
            } else {
                self.nz.insert(a, b);
            }
        }
        self.len = self.len.max(off + d.len() as u64);
    }
    fn cut(&mut self, n: u64) {
        self.nz.split_off(&n);
        self.len = n;
    }
    fn get(&self, a: usize, b: usize) -> Vec<u8> {
        let mut v = vec![0u8; b - a];
        for (&k, &x) in self.nz.range(a as u64..b as u64) {
            v[k as usize - a] = x;
        }
        v
    }
}

fn off(i: &mut Input, max_file: u64) -> u64 {
    let base = [0u64, 4096, 65536, 1 << 20, 2 << 20, 4 << 20, SMALL_FILE as u64, max_file, MAX_FILE as u64, u64::MAX][i.below(10)];
    let d = i.u8() as i64 - 128;
    if d < 0 { base.saturating_sub(-d as u64) } else { base.saturating_add(d as u64) }
}

fn data(i: &mut Input) -> Vec<u8> {
    let n = [0usize, 1, 7, 4095, 4096, 4097, 9000][i.below(7)];
    let v = i.u8();
    if i.bool() { vec![v; n] } else { (0..n).map(|k| if k % 3 == 0 { 0 } else { v ^ k as u8 }).collect() }
}

fuzz_target!(|bytes: &[u8]| {
    let mut i = Input(bytes);
    let (mut s, cap, max_file) = if i.bool() {
        (Store::new(), SMALL_BYTES, SMALL_FILE as u64)
    } else {
        let c = [0, 4096, 100_000, SMALL_BYTES, SMALL_BYTES + 1, MAX_BYTES, MAX_BYTES + 1, u64::MAX, i.u64()][i.below(9)];
        let s = Store::with_cap(c);
        (s, c.min(MAX_BYTES), if c > SMALL_BYTES { MAX_FILE as u64 } else { SMALL_FILE as u64 })
    };
    assert_eq!(s.cap_bytes(), cap);
    let mut m: Vec<Option<F>> = Vec::new();
    let mut dirs = 0u64;
    let mut step = 0;
    while !i.done() && step < 80 {
        step += 1;
        let id = match i.below(4) {
            0 => usize::MAX,
            _ => i.below(m.len() + 2),
        };
        let used: u64 = m.iter().flatten().map(|f| f.len).sum();
        let entries = m.iter().flatten().count() as u64 + dirs;
        let live = m.get(id).is_some_and(|f| f.is_some());
        match i.u8() % 8 {
            0 | 1 => {
                // One file too long for a small store, now and then.
                let d = if i.u8() == 0xff && max_file == SMALL_FILE as u64 { vec![1u8; SMALL_FILE + 1] } else { data(&mut i) };
                let n = d.len() as u64;
                let want = if entries >= MAX_ENTRIES {
                    Err(ENOSPC)
                } else if n > max_file {
                    Err(EFBIG)
                } else if n > cap - used {
                    Err(ENOSPC)
                } else {
                    Ok(m.iter().position(|f| f.is_none()).unwrap_or(m.len()))
                };
                assert_eq!(s.create(&d), want, "create({n} bytes)");
                if let Ok(k) = want {
                    if k == m.len() {
                        m.push(None);
                    }
                    m[k] = Some(F::of(&d));
                }
            }
            2 => {
                let (o, mut n) = (off(&mut i, max_file), [0, 1, 4096, 70_000, usize::MAX][i.below(5)]);
                if m.get(id).and_then(|f| f.as_ref()).is_some_and(|f| f.len > 1 << 20) {
                    n = n.min(70_000); // not a GiB of holes in one go
                }
                let got = s.read(id, o, n);
                let want = m.get(id).and_then(|f| f.as_ref()).map(|f| {
                    let (a, b) = files::span(o, n, f.len as usize);
                    // The reference for `span`: the part of [o, o + n) inside the file.
                    let a2 = o.min(f.len);
                    let b2 = (o as u128 + n as u128).min(f.len as u128).max(a2 as u128) as u64;
                    assert_eq!((a as u64, b as u64), (a2, b2), "span({o}, {n}, {})", f.len);
                    f.get(a, b)
                });
                assert_eq!(got, want, "read({id}, {o}, {n})");
            }
            3 | 4 => {
                let (o, d) = (off(&mut i, max_file), data(&mut i));
                let n = d.len() as u64;
                let want = if !live {
                    Err(ENOENT)
                } else if o > max_file || n > max_file - o {
                    Err(EFBIG)
                } else {
                    let f = m[id].as_ref().unwrap();
                    let grow = (o + n).saturating_sub(f.len);
                    if grow > cap - used { Err(ENOSPC) } else { Ok(d.len()) }
                };
                assert_eq!(s.write(id, o, &d), want, "write({id}, {o}, {n} bytes)");
                if want.is_ok() {
                    m[id].as_mut().unwrap().put(o, &d);
                }
            }
            5 => {
                let n = off(&mut i, max_file);
                let want = if !live {
                    Err(ENOENT)
                } else if n > max_file {
                    Err(EFBIG)
                } else {
                    let f = m[id].as_ref().unwrap();
                    if n > f.len && n - f.len > cap - used { Err(ENOSPC) } else { Ok(()) }
                };
                assert_eq!(s.truncate(id, n), want, "truncate({id}, {n})");
                if want.is_ok() {
                    let f = m[id].as_mut().unwrap();
                    if n < f.len {
                        f.cut(n);
                    } else {
                        f.len = n;
                    }
                }
            }
            6 => {
                assert_eq!(s.remove(id), live, "remove({id})");
                if live {
                    m[id] = None;
                }
            }
            _ => {
                // Directories: one, a run of them (to fill the entries), or one fewer.
                match i.below(3) {
                    0 => {
                        assert_eq!(s.add_dir(), entries < MAX_ENTRIES, "add_dir with {entries} entries");
                        if entries < MAX_ENTRIES {
                            dirs += 1;
                        }
                    }
                    1 => {
                        for _ in 0..MAX_ENTRIES {
                            let e = m.iter().flatten().count() as u64 + dirs;
                            assert_eq!(s.add_dir(), e < MAX_ENTRIES);
                            if e < MAX_ENTRIES {
                                dirs += 1;
                            }
                        }
                    }
                    _ => {
                        s.drop_dir();
                        dirs = dirs.saturating_sub(1);
                    }
                }
            }
        }
        let total: u64 = m.iter().flatten().map(|f| f.len).sum();
        assert_eq!(s.used(), total);
        assert!(total <= cap && cap <= MAX_BYTES);
        assert_eq!(s.cap_bytes(), cap);
        for k in 0..m.len() + 1 {
            let f = m.get(k).and_then(|f| f.as_ref());
            assert_eq!(s.size(k), f.map(|f| f.len as usize), "size of file {k}");
            let Some(f) = f else { continue };
            assert!(f.len <= max_file);
            if f.len <= 1 << 20 {
                assert!(s.read(k, 0, f.len as usize).unwrap() == f.get(0, f.len as usize), "file {k}'s bytes");
            } else {
                // Every non-zero byte (a few), and the last page.
                for (&a, &x) in f.nz.iter().take(16) {
                    assert_eq!(s.read(k, a, 1).unwrap(), vec![x], "file {k}, byte {a}");
                }
                let a = f.len as usize - 4096;
                assert!(s.read(k, a as u64, 4096).unwrap() == f.get(a, f.len as usize), "file {k}'s last page");
            }
        }
    }
});
