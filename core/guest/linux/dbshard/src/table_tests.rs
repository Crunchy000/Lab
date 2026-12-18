//! The page table (`table`): its objects, and an `Image` read and written
//! at random against a plain model of the file, with checkpoints (some
//! with writes while they are built), restores from the root alone, and a
//! cache too small to hold the database.

use std::boxed::Box;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::string::{String, ToString};
use std::task::{Context, Poll, Waker};
use std::vec::Vec;
use std::vec;

use crate::table::{self, chunk_key, leaf_key, Hash, Image, Lower, Miss, Root, Table, CHUNK, LEAF_CHUNKS, NONE, PAGE};
use std::sync::{Arc, Mutex};
use crate::{log::Error, sha256, Cond, Env, PutErr};

#[derive(Default)]
struct Store {
    objects: RefCell<BTreeMap<String, Vec<u8>>>,
    gets: RefCell<u64>,
    puts: RefCell<u64>,
}

impl Env for Store {
    fn now_ms(&self) -> u64 {
        0
    }
    async fn sleep_ms(&self, _ms: u64) {}
    async fn get(&self, key: &str) -> Result<Option<(Vec<u8>, String)>, String> {
        *self.gets.borrow_mut() += 1;
        Ok(self.objects.borrow().get(key).map(|b| (b.clone(), "\"e\"".to_string())))
    }
    async fn put(&self, key: &str, body: &[u8], cond: Cond<'_>) -> Result<String, PutErr> {
        *self.puts.borrow_mut() += 1;
        let mut o = self.objects.borrow_mut();
        if matches!(cond, Cond::Absent) && o.contains_key(key) {
            return Err(PutErr::Conflict);
        }
        o.insert(key.to_string(), body.to_vec());
        Ok("\"e\"".to_string())
    }
    async fn list(&self, prefix: &str, _after: Option<&str>) -> Result<Vec<String>, String> {
        Ok(self.objects.borrow().keys().filter(|k| k.starts_with(prefix)).cloned().collect())
    }
}

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = Box::pin(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = Pin::as_mut(&mut f).poll(&mut cx) {
            return v;
        }
    }
}

const P: &str = "db/t/";

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

/// The file as it should be: its size and every page that is not zeros.
#[derive(Clone, Default)]
struct Model {
    size: u64,
    pages: BTreeMap<u64, Vec<u8>>,
}

impl Model {
    fn write(&mut self, off: u64, data: &[u8]) {
        for (i, &b) in data.iter().enumerate() {
            let at = off + i as u64;
            let p = self.pages.entry(at / PAGE as u64).or_insert_with(|| vec![0; PAGE]);
            p[(at % PAGE as u64) as usize] = b;
        }
        self.size = self.size.max(off + data.len() as u64);
    }
    fn set_size(&mut self, n: u64) {
        if n < self.size {
            self.pages.retain(|&p, _| p * (PAGE as u64) < n);
            if let Some(b) = self.pages.get_mut(&(n / PAGE as u64)) {
                b[(n % PAGE as u64) as usize..].fill(0);
            }
        }
        self.size = n;
    }
    fn read(&self, off: u64, len: usize) -> Vec<u8> {
        (0..len as u64)
            .map(|i| {
                let at = off + i;
                if at >= self.size {
                    return 0;
                }
                self.pages.get(&(at / PAGE as u64)).map_or(0, |p| p[(at % PAGE as u64) as usize])
            })
            .collect()
    }
}

/// Fetch every chunk `img` faulted on, as the db task does.
fn serve_faults(st: &Store, img: &mut Image) -> usize {
    let f = img.faults();
    for (_, h) in &f {
        let b = block_on(table::fetch(st, P, h)).expect("a chunk the table names is in the store");
        img.fill(h, b).unwrap();
    }
    f.len()
}

fn read(st: &Store, img: &mut Image, off: u64, len: usize) -> Vec<u8> {
    let mut buf = vec![0xaa; len];
    for _ in 0..4 {
        match img.read(off, &mut buf) {
            Ok(()) => return buf,
            Err(Miss::Fault) => assert!(serve_faults(st, img) > 0, "a fault names a chunk"),
            Err(Miss::Full) => panic!("a read is never full"),
        }
    }
    panic!("a read that faults again once its chunks are in");
}

fn write(st: &Store, img: &mut Image, off: u64, data: &[u8]) -> Result<(), Miss> {
    for _ in 0..4 {
        match img.write(off, data) {
            Err(Miss::Fault) => assert!(serve_faults(st, img) > 0),
            r => return r,
        }
    }
    panic!("a write that faults again once its chunks are in");
}

fn store_root(st: &Store, img: &mut Image, during: impl FnOnce(&mut Image)) -> Root {
    let plan = img.plan();
    during(img);
    let built = block_on(plan.build(st, P, |h| img.cached(h).map(|b| b.to_vec()))).unwrap();
    let root = built.table.root();
    img.adopt(&plan, built);
    root
}

#[derive(Clone, Debug)]
enum Op {
    Write(u64, Vec<u8>),
    Size(u64),
}

/// An offset near one of a few places: the start, a chunk's edge, a
/// leaf's edge (256 MiB) and past a second.
fn offset(r: &mut Rng) -> u64 {
    let near = [0u64, CHUNK as u64, 7 * CHUNK as u64, LEAF_CHUNKS * CHUNK as u64, 2 * LEAF_CHUNKS * CHUNK as u64 + 3 * PAGE as u64][r.below(5) as usize];
    (near + r.below(3 * PAGE as u64)).saturating_sub(PAGE as u64 + r.below(PAGE as u64))
}

/// A disk that holds a few chunks and gives every seventh back damaged.
#[derive(Default)]
struct Disk {
    held: Mutex<(BTreeMap<Hash, Vec<u8>>, u64)>,
}

impl Lower for Disk {
    fn get(&self, h: &Hash, out: &mut [u8]) -> bool {
        let mut g = self.held.lock().unwrap();
        g.1 += 1;
        let damage = g.1 % 7 == 0;
        let Some(b) = g.0.get(h) else { return false };
        out.copy_from_slice(b);
        if damage {
            out[g.1 as usize % CHUNK] ^= 1;
        }
        true
    }
    fn put(&self, h: &Hash, b: &[u8]) {
        let mut g = self.held.lock().unwrap();
        if g.0.len() >= 6 {
            let first = *g.0.keys().next().unwrap();
            g.0.remove(&first);
        }
        g.0.insert(*h, b.to_vec());
    }
}

fn run(seed: u64, steps: usize, disk: Option<Arc<Disk>>) -> (u64, u64) {
    let mut r = Rng(seed | 1);
    let st = Store::default();
    let max = 600 << 20;
    // A cache of two chunks: the database never fits.
    let mut img = Image::new(Table::empty(), 2 * CHUNK, max);
    if let Some(d) = &disk {
        img.set_lower(d.clone());
    }
    let mut m = Model::default();
    let mut root: Option<Root> = None;
    // What happened since the root (to replay on a restore), and the model
    // as of the root.
    let mut since: Vec<Op> = Vec::new();
    let mut at_root = Model::default();
    let mut lower = (0u64, 0u64);
    for step in 0..steps {
        match r.below(20) {
            0..=8 => {
                let off = offset(&mut r);
                let len = match r.below(4) {
                    0 => PAGE,
                    1 => 2 * PAGE,
                    _ => 1 + r.below(2 * PAGE as u64 - 1) as usize,
                };
                let len = if r.below(4) == 0 { (PAGE - (off % PAGE as u64) as usize).min(len) } else { len };
                let data: Vec<u8> = (0..len).map(|_| 1 + r.below(255) as u8).collect();
                write(&st, &mut img, off, &data).unwrap();
                m.write(off, &data);
                since.push(Op::Write(off, data));
            }
            9..=12 => {
                let off = if r.below(3) == 0 { m.size.saturating_sub(r.below(2 * PAGE as u64)) } else { offset(&mut r) };
                let len = 1 + r.below(3 * PAGE as u64 - 1) as usize;
                assert_eq!(read(&st, &mut img, off, len), m.read(off, len), "seed {seed} step {step}: {len} bytes at {off}");
            }
            13 | 14 => {
                let n = match r.below(3) {
                    0 => m.size.saturating_sub(r.below(3 * CHUNK as u64)),
                    1 => m.size + r.below(CHUNK as u64),
                    _ => offset(&mut r),
                };
                img.set_size(n).unwrap();
                m.set_size(n);
                since.push(Op::Size(n));
            }
            15 | 16 => {
                // A checkpoint, sometimes with writes while it is built.
                let extra: Vec<(u64, Vec<u8>)> = (0..r.below(3)).map(|_| (offset(&mut r), (0..PAGE).map(|_| 1 + r.below(255) as u8).collect())).collect();
                let before = m.clone();
                let mut ex = Vec::new();
                let new = store_root(&st, &mut img, |img| {
                    for (off, d) in &extra {
                        // Into the overlay without a fault: whole pages.
                        let off = off - off % PAGE as u64;
                        img.write(off, d).unwrap();
                        ex.push((off, d.clone()));
                    }
                });
                for (off, d) in ex {
                    m.write(off, &d);
                }
                root = Some(new);
                at_root = before;
                since = Vec::new();
                for (off, d) in extra {
                    since.push(Op::Write(off - off % PAGE as u64, d));
                }
            }
            17 => {
                // A restore on another node: the root, then what came after.
                let mut fresh = match &root {
                    Some(rt) => Image::new(block_on(Table::load(&st, P, rt)).unwrap(), 3 * CHUNK, max),
                    None => Image::new(Table::empty(), 3 * CHUNK, max),
                };
                if let Some(d) = &disk {
                    fresh.set_lower(d.clone());
                }
                let gets = *st.gets.borrow();
                assert_eq!(fresh.size(), at_root.size);
                assert_eq!(*st.gets.borrow(), gets, "a restore reads no chunk");
                for op in &since {
                    match op {
                        Op::Write(off, d) => write(&st, &mut fresh, *off, d).unwrap(),
                        Op::Size(n) => fresh.set_size(*n).unwrap(),
                    }
                }
                assert_eq!(fresh.size(), m.size, "seed {seed} step {step}: the size after a restore");
                for (&p, _) in m.pages.iter().chain(at_root.pages.iter()) {
                    let off = p * PAGE as u64;
                    assert_eq!(read(&st, &mut fresh, off, PAGE), m.read(off, PAGE), "seed {seed} step {step}: page {p} after a restore");
                }
                let (h0, b0) = img.lower_counts();
                img = fresh;
                lower.0 += h0;
                lower.1 += b0;
            }
            _ => {
                // Every page the model has, and every page it had.
                for (&p, _) in m.pages.iter().chain(at_root.pages.iter()) {
                    let off = p * PAGE as u64;
                    assert_eq!(read(&st, &mut img, off, PAGE), m.read(off, PAGE), "seed {seed} step {step}: page {p}");
                }
            }
        }
        assert_eq!(img.size(), m.size, "seed {seed} step {step}");
    }
    let (h, b) = img.lower_counts();
    (lower.0 + h, lower.1 + b)
}

#[test]
fn an_image_reads_as_its_file_through_checkpoints_restores_and_a_two_chunk_cache() {
    for seed in 1..=30 {
        run(seed, 300, None);
    }
}

#[test]
fn a_disk_under_the_cache_serves_chunks_and_what_it_damages_is_fetched_again() {
    let (mut hits, mut bad) = (0, 0);
    for seed in 100..=110 {
        let (h, b) = run(seed, 300, Some(Arc::new(Disk::default())));
        hits += h;
        bad += b;
    }
    assert!(hits > 100 && bad > 10, "{hits} chunks from the disk, {bad} damaged ones refused");
}

#[test]
fn roots_leaves_and_chunks_are_checked_by_name() {
    let st = Store::default();
    let mut img = Image::new(Table::empty(), 4 * CHUNK, 1 << 40);
    img.write(0, &[7; PAGE]).unwrap();
    img.write(LEAF_CHUNKS * CHUNK as u64 + 5, b"far").unwrap();
    let root = store_root(&st, &mut img, |_| {});
    assert_eq!(Root::decode(&root.encode()), Ok(root.clone()));
    assert_eq!(root.leaves.len(), 2);
    assert!(table::is_root(&root.encode()));
    // Damaged roots.
    let mut b = root.encode();
    b.pop();
    assert!(Root::decode(&b).is_err());
    let mut b = root.encode();
    b[13] ^= 0xff;
    assert!(Root::decode(&b).is_err(), "a size its leaves do not fit");
    // Two chunks and two leaves stored; zeros never.
    let o = st.objects.borrow().clone();
    assert_eq!(o.keys().filter(|k| k.starts_with("db/t/chunk/")).count(), 2);
    assert_eq!(o.keys().filter(|k| k.starts_with("db/t/table/")).count(), 2);
    // A leaf swapped for another: named, refused.
    let (a, b) = (leaf_key(P, &root.leaves[0]), leaf_key(P, &root.leaves[1]));
    let mut swapped = o.clone();
    let la = swapped[&a].clone();
    swapped.insert(b.clone(), la);
    *st.objects.borrow_mut() = swapped;
    match block_on(Table::load(&st, P, &root)) {
        Err(Error::Broken(e)) => assert!(e.contains(&b) && e.contains("SHA-256"), "{e}"),
        r => panic!("{:?}", r.map(|t| t.size())),
    }
    st.objects.borrow_mut().remove(&b);
    match block_on(Table::load(&st, P, &root)) {
        Err(Error::Broken(e)) => assert!(e.contains(&b) && e.contains("missing"), "{e}"),
        r => panic!("{:?}", r.map(|t| t.size())),
    }
    *st.objects.borrow_mut() = o.clone();
    // A chunk not of its name: refused by fill and by fetch.
    let t = block_on(Table::load(&st, P, &root)).unwrap();
    let h = t.chunk(0);
    assert_ne!(h, NONE);
    let mut fresh = Image::new(t, 4 * CHUNK, 1 << 40);
    assert!(fresh.fill(&h, vec![8; CHUNK]).is_err());
    st.objects.borrow_mut().insert(chunk_key(P, &h), vec![8; CHUNK]);
    match block_on(table::fetch(&st, P, &h)) {
        Err(Error::Broken(e)) => assert!(e.contains(&table::hex(&h)), "{e}"),
        r => panic!("{:?}", r.map(|b| b.len())),
    }
    let mut buf = [0u8; 4];
    assert_eq!(fresh.read(0, &mut buf), Err(Miss::Fault), "a page of a chunk not in memory: a fault");
    assert_eq!(fresh.faults(), vec![(0, h)]);
    *st.objects.borrow_mut() = o;
    let b = block_on(table::fetch(&st, P, &h)).unwrap();
    fresh.fill(&h, b).unwrap();
    fresh.read(0, &mut buf).unwrap();
    assert_eq!(buf, [7; 4]);
    // Past the largest size.
    assert_eq!(Image::new(Table::empty(), 0, 100).write(99, b"ab"), Err(Miss::Full));
}

#[test]
fn a_checkpoint_writes_only_what_changed_and_the_same_bytes_once() {
    let st = Store::default();
    let mut img = Image::new(Table::empty(), 64 * CHUNK, 1 << 40);
    for c in 0..40u64 {
        img.write(c * CHUNK as u64, &[c as u8 + 1; PAGE]).unwrap();
    }
    store_root(&st, &mut img, |_| {});
    let puts = *st.puts.borrow();
    assert_eq!(puts, 40 + 1, "40 chunks and a leaf");
    assert_eq!(img.overlay_bytes(), 0, "the overlay folded");
    // One page changed: one chunk and the leaf.
    img.write(3 * CHUNK as u64 + 9, b"x").unwrap();
    store_root(&st, &mut img, |_| {});
    assert_eq!(*st.puts.borrow() - puts, 2);
    // Two databases' worth of the same bytes share chunks: a page set
    // back is the chunk that was there, already stored.
    let puts = *st.puts.borrow();
    img.write(3 * CHUNK as u64 + 9, &[4]).unwrap();
    let root = store_root(&st, &mut img, |_| {});
    assert_eq!(*st.puts.borrow() - puts, 2, "a put of the old chunk (already there) and the leaf");
    // Shrunk to a chunk and a half: the rest of the table gone, and the
    // half chunk cut.
    img.set_size(CHUNK as u64 + CHUNK as u64 / 2).unwrap();
    let small = store_root(&st, &mut img, |_| {});
    let t = block_on(Table::load(&st, P, &small)).unwrap();
    assert_eq!(t.size(), CHUNK as u64 * 3 / 2);
    assert!((2..LEAF_CHUNKS).all(|c| t.chunk(c) == NONE));
    let b = block_on(table::fetch(&st, P, &t.chunk(1))).unwrap();
    assert!(b[CHUNK / 2..].iter().all(|&x| x == 0) && b[..PAGE].iter().all(|&x| x == 2));
    assert_ne!(sha256(&[&root.encode()]), sha256(&[&small.encode()]));
}
