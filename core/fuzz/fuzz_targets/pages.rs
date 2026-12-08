//! A file's bytes in pieces (`pages.rs`, trusted) against a `Vec<u8>`, with
//! pieces from the heap and from a `Backing` (the scratch region in a
//! process's own memory) mixed: the backing here hands out blocks, refuses,
//! or answers with a null block, at the input's choice. Offsets and lengths
//! cluster at the 4 KiB piece edges and the 2 MiB leaf edges. While the
//! blocks' owner is live, every operation must match the model byte for
//! byte. Then the owner stops being live (another process is active): a
//! piece in a block must read as zeros and nothing may write any block, and
//! every block must go back to the backing exactly once when the file goes.
#![no_main]

use core_fuzz::pages::{self, Backing, Pages, LEAF_BYTES, PIECE};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;
use std::sync::Mutex;

const OWNER: u8 = 3;

struct Pool {
    /// What `alloc` answers, in turn: 0 a block, 1 none, 2 a null block.
    modes: Vec<u8>,
    next: usize,
    live: bool,
    /// Blocks handed out and not yet given back, by address.
    out: BTreeMap<usize, Box<[u8; PIECE]>>,
    /// Blocks given back, poisoned, freed when the input ends.
    back: Vec<Box<[u8; PIECE]>>,
}

static POOL: Mutex<Pool> = Mutex::new(Pool { modes: Vec::new(), next: 0, live: true, out: BTreeMap::new(), back: Vec::new() });

fn alloc() -> Option<(*mut u8, u8)> {
    let mut p = POOL.lock().unwrap();
    let mode = if p.modes.is_empty() { 1 } else { p.modes[p.next % p.modes.len()] };
    p.next += 1;
    match mode {
        0 => {
            let mut b = Box::new([0u8; PIECE]);
            let at = b.as_mut_ptr();
            p.out.insert(at as usize, b);
            Some((at, OWNER))
        }
        1 => None,
        _ => Some((std::ptr::null_mut(), OWNER)),
    }
}

fn live(owner: u8) -> bool {
    assert_eq!(owner, OWNER, "a block's owner changed");
    POOL.lock().unwrap().live
}

fn free(at: *mut u8, owner: u8) {
    assert_eq!(owner, OWNER);
    let mut p = POOL.lock().unwrap();
    let mut b = p.out.remove(&(at as usize)).expect("a block given back twice, or never handed out");
    b.fill(0xa5);
    p.back.push(b);
}

static BACKING: Backing = Backing { alloc, live, free };

fn pos(i: &mut Input, n: usize) -> usize {
    let base = [0, PIECE, 2 * PIECE, LEAF_BYTES, 2 * LEAF_BYTES, n][i.below(6)];
    (base as i64 + i.u8() as i64 - 128).clamp(0, n as i64) as usize
}

fn bytes(i: &mut Input) -> Vec<u8> {
    let n = [0, 1, 100, PIECE - 1, PIECE, PIECE + 1, 3 * PIECE][i.below(7)];
    let v = i.u8();
    match i.below(3) {
        0 => vec![v; n],
        1 => vec![0; n],
        _ => (0..n).map(|k| if k % 5 == 0 { 0 } else { v.wrapping_add(k as u8) }).collect(),
    }
}

fn same(p: &Pages, m: &[u8]) {
    assert_eq!(p.len(), m.len());
    assert!(p.read(0, m.len()) == m, "the file's bytes differ from the model");
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    pages::set_backing(&BACKING);
    {
        let mut p = POOL.lock().unwrap();
        p.modes = (0..1 + i.below(4)).map(|_| i.below(3) as u8).collect();
        p.next = 0;
        p.live = true;
        assert!(p.out.is_empty());
        p.back.clear();
    }
    let mut m: Vec<u8> = if i.bool() {
        let n = [0, 1, PIECE, PIECE + 1, LEAF_BYTES, LEAF_BYTES + 3][i.below(6)];
        let v = i.u8();
        (0..n).map(|k| if (k / PIECE) % 3 == 1 { 0 } else { v ^ (k as u8) }).collect()
    } else {
        Vec::new()
    };
    let mut p = if m.is_empty() && i.bool() { Pages::new() } else { Pages::from_slice(&m) };
    same(&p, &m);
    let mut step = 0;
    while !i.done() && step < 40 {
        step += 1;
        match i.u8() % 8 {
            0 => {
                let n = (m.len() + [0, 1, PIECE, LEAF_BYTES, i.u16() as usize][i.below(5)]).min(3 * LEAF_BYTES);
                p.grow(n);
                if n > m.len() {
                    m.resize(n, 0);
                }
            }
            1 => {
                let n = pos(&mut i, m.len() + 2);
                p.truncate(n);
                m.truncate(n);
            }
            2 | 3 => {
                let d = bytes(&mut i);
                if d.len() <= m.len() {
                    let at = pos(&mut i, m.len() - d.len());
                    p.write(at, &d);
                    m[at..at + d.len()].copy_from_slice(&d);
                }
            }
            4 => {
                let (a, b) = (pos(&mut i, m.len()), pos(&mut i, m.len()));
                let (a, b) = (a.min(b), a.max(b));
                assert!(p.read(a, b) == m[a..b], "read({a}, {b})");
            }
            5 => {
                if !m.is_empty() {
                    let k = pos(&mut i, m.len() - 1);
                    let v = if i.bool() { 0 } else { i.u8() };
                    assert_eq!(p.get(k), m[k], "get({k})");
                    p.set(k, v);
                    m[k] = v;
                    assert_eq!(p.get(k), v, "get({k}) after set");
                }
            }
            6 => {
                if m.len() < 3 * LEAF_BYTES {
                    for _ in 0..[1, 2, 7][i.below(3)] {
                        let v = if i.bool() { 0 } else { i.u8() };
                        p.push(v);
                        m.push(v);
                    }
                }
            }
            _ => same(&p, &m),
        }
    }
    same(&p, &m);

    // Another process is active: blocks read as zeros, and nothing touches them.
    let snapshot: Vec<(usize, Vec<u8>)> = {
        let mut pool = POOL.lock().unwrap();
        pool.live = false;
        pool.out.iter().map(|(&a, b)| (a, b.to_vec())).collect()
    };
    if !m.is_empty() {
        let got = p.read(0, m.len());
        for (k, (g, w)) in got.chunks(PIECE).zip(m.chunks(PIECE)).enumerate() {
            assert!(g == w || g.iter().all(|&b| b == 0), "piece {k}: neither its bytes nor zeros while not live");
            let j = i.below(g.len());
            assert_eq!(p.get(k * PIECE + j), g[j], "get and read disagree while not live");
        }
        // Writes while not live (within the file, as their contracts ask).
        for _ in 0..i.below(4) {
            let n = p.len();
            if n == 0 {
                break;
            }
            let k = pos(&mut i, n - 1);
            match i.below(4) {
                0 => p.set(k, i.u8() | 1),
                1 => p.write(k, &[0x77; 9][..9.min(n - k)]),
                2 => p.truncate(k),
                _ => p.set(k, 0),
            }
        }
    }
    {
        let pool = POOL.lock().unwrap();
        for (a, before) in &snapshot {
            if let Some(b) = pool.out.get(a) {
                assert!(b[..] == before[..], "a block was written while its owner was not live");
            }
        }
        for b in pool.out.values() {
            if !snapshot.iter().any(|(a, _)| *a == b.as_ptr() as usize) {
                assert!(b.iter().all(|&x| x == 0), "a new block was written while its owner was not live");
            }
        }
    }
    drop(p);
    let mut pool = POOL.lock().unwrap();
    assert!(pool.out.is_empty(), "{} blocks never given back", pool.out.len());
    pool.back.clear();
});
