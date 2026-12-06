//! The overlay store (`files::Store`) and the piece storage under it
//! (`pages::Pages`, trusted) against a plain model, under random sequences
//! of creates, reads, writes, truncates and removes. Offsets and lengths
//! cluster around the 4 KiB piece edges and the 2 MiB edges of the piece
//! table's leaves, and runs of zeros (which pieces do not store) are common. Every result and every file's bytes must match the
//! model exactly, and the limits must hold.
#![no_main]

use core_fuzz::files::{self, Store};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;

fn off(i: &mut Input) -> u64 {
    let base = [0u64, 4096, 8192, 65536, 1 << 20, 2 << 20, 4 << 20, 8 << 20][i.below(8)];
    let d = i.u8() as i64 - 128;
    (base as i64 + d).max(0) as u64
}

fn data(i: &mut Input) -> Vec<u8> {
    let n = [0usize, 1, 7, 4095, 4096, 4097, 9000][i.below(7)];
    let v = i.u8();
    if i.bool() { vec![v; n] } else { (0..n).map(|k| if k % 3 == 0 { 0 } else { v ^ k as u8 }).collect() }
}

fuzz_target!(|bytes: &[u8]| {
    let mut i = Input(bytes);
    let mut s = Store::new();
    let mut m: Vec<Option<Vec<u8>>> = Vec::new();
    let mut step = 0;
    while !i.done() && step < 60 {
        step += 1;
        let id = i.below(m.len() + 2);
        match i.u8() % 5 {
            0 => {
                let d = data(&mut i);
                if let Ok(k) = s.create(&d) {
                    if k < m.len() {
                        assert!(m[k].is_none(), "create reused a live file");
                        m[k] = Some(d);
                    } else {
                        assert_eq!(k, m.len());
                        m.push(Some(d));
                    }
                }
            }
            1 => {
                let (o, n) = (off(&mut i), i.below(70_000));
                let got = s.read(id, o, n);
                let want = m.get(id).and_then(|f| f.as_ref()).map(|f| {
                    let (a, b) = files::span(o, n, f.len());
                    f[a..b].to_vec()
                });
                assert_eq!(got, want, "read({id}, {o}, {n})");
            }
            2 => {
                let (o, d) = (off(&mut i), data(&mut i));
                if s.write(id, o, &d).is_ok() {
                    let f = m[id].as_mut().expect("write to a file the model lacks");
                    let end = o as usize + d.len();
                    if f.len() < end {
                        f.resize(end, 0);
                    }
                    f[o as usize..end].copy_from_slice(&d);
                }
            }
            3 => {
                let n = off(&mut i);
                if s.truncate(id, n).is_ok() {
                    m[id].as_mut().expect("truncate of a file the model lacks").resize(n as usize, 0);
                }
            }
            _ => {
                if s.remove(id) {
                    m[id] = None;
                }
            }
        }
        let total: usize = m.iter().flatten().map(|f| f.len()).sum();
        assert_eq!(s.used() as usize, total);
        assert!(total as u64 <= files::MAX_BYTES);
        for (k, f) in m.iter().enumerate() {
            assert_eq!(s.size(k), f.as_ref().map(|f| f.len()));
            if let Some(f) = f {
                assert!(f.len() <= files::MAX_FILE);
                assert_eq!(s.read(k, 0, f.len()).as_deref(), Some(&f[..]), "file {k}'s bytes");
            }
        }
    }
});
