//! The store on a file: what was synced comes back after a reopen (a
//! crash), whatever was written after the last sync; a forgotten version
//! never comes back; compaction frees space and loses nothing live.

use crate::store::*;
use std::collections::BTreeMap;

const EXT: u64 = 4 << 20;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        // Compressible-ish but distinct: some chunks repeat across objects.
        let seed = self.below(6);
        (0..n).map(|i| ((i as u64 / 7).wrapping_mul(seed * 31 + 7) >> 2) as u8 ^ (seed as u8)).collect()
    }
}

fn tmp(name: &str) -> String {
    let d = std::env::temp_dir().join(format!("objstore-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_file(&d);
    d.to_string_lossy().into_owned()
}

fn open(path: &str, size: u64) -> Store {
    Store::open(Disk::open(path, Some(size)).unwrap(), EXT).unwrap_or_else(|e| panic!("open: {e}"))
}

/// Store `data` as a new version of `key`; in an unversioned bucket the
/// versions before it are forgotten. Synced as the server does: chunks,
/// sync, version, sync.
fn put(s: &mut Store, bucket: &str, key: &str, data: &[u8], versioned: bool) -> u64 {
    let vid = s.stamp();
    let mut v = Version {
        vid,
        bucket: bucket.into(),
        key: key.into(),
        delete_marker: false, null: true,
        size: data.len() as u64,
        mtime_ms: now_ms(),
        etag: hex(&sha(data)[..16]),
        ctype: "application/octet-stream".into(),
        meta: vec![("x-amz-meta-a".into(), "b".into())],
        body: Body::Inline { off: 0, len: 0 },
        recs: vec![],
    };
    let old: Vec<u64> = s.objects.get(&(bucket.to_string(), key.to_string())).map(|vs| vs.iter().map(|v| v.vid).collect()).unwrap_or_default();
    s.maybe_gc().ok().unwrap();
    if data.len() <= INLINE / 4 {
        s.put_version(v, Some(data)).ok().unwrap();
    } else {
        let mut cs = Vec::new();
        for c in data.chunks(CHUNK) {
            cs.push(match s.put_chunk(c) { Ok(x) => x, Err(e) => panic!("put_chunk: {e} {:?}", s.stats()) });
        }
        s.sync().ok().unwrap();
        v.body = Body::Chunks(cs.clone());
        s.put_version(v, None).ok().unwrap();
        s.unpin(&cs);
    }
    if !versioned {
        for o in old {
            s.forget(bucket, key, o).ok().unwrap();
        }
    }
    s.sync().ok().unwrap();
    vid
}

fn get(s: &Store, bucket: &str, key: &str) -> Option<Vec<u8>> {
    let v = s.objects.get(&(bucket.to_string(), key.to_string()))?.last()?;
    Some(match &v.body {
        Body::Inline { .. } => s.read_inline_checked(v).ok().unwrap(),
        Body::Chunks(cs) => cs.iter().flat_map(|c| s.read_chunk(c).ok().unwrap()).collect(),
    })
}

#[test]
fn what_was_synced_comes_back_after_a_reopen() {
    let p = tmp("reopen");
    let mut s = open(&p, 64 << 20);
    s.put_bucket(BucketRec { name: "b".into(), stamp: 0, exists: true, versioning: 0, created_ms: 1 }).ok().unwrap();
    let small = b"hello".to_vec();
    let big: Vec<u8> = (0..3_500_000u32).map(|i| (i * 7 + i / 1000) as u8).collect();
    put(&mut s, "b", "small", &small, false);
    put(&mut s, "b", "big", &big, false);
    drop(s);
    let s = open(&p, 64 << 20);
    assert!(s.bucket("b").is_some());
    assert_eq!(get(&s, "b", "small").unwrap(), small);
    assert_eq!(get(&s, "b", "big").unwrap(), big);
    assert!(s.scrub().is_empty());
    let _ = std::fs::remove_file(&p);
}

/// Random puts, overwrites, deletes and multipart uploads, with a reopen
/// after each step from a copy of the file cut at a random point past the
/// last sync (as a crash leaves it): every synced object is there as the
/// model says, nothing forgotten comes back, and compaction keeps it so.
#[test]
fn a_crash_at_any_point_keeps_every_synced_version_and_no_forgotten_one() {
    for seed in 1..=6u64 {
        let mut r = Rng(seed * 0x9e3779b97f4a7c15);
        let p = tmp(&format!("crash{seed}"));
        let size = 48 << 20; // 11 extents of 4 MiB
        let mut s = open(&p, size);
        let mut model: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for step in 0..120 {
            let key = format!("k{}", r.below(12));
            match r.below(10) {
                0..=5 => {
                    let n = match r.below(4) {
                        0 => r.below(100) as usize,
                        1 => r.below(300_000) as usize,
                        _ => (r.below(3) + 1) as usize * CHUNK + r.below(5000) as usize,
                    };
                    let d = r.bytes(n);
                    put(&mut s, "b", &key, &d, false);
                    model.insert(key, d);
                }
                6 | 7 => {
                    let old: Vec<u64> = s.objects.get(&("b".to_string(), key.clone())).map(|vs| vs.iter().map(|v| v.vid).collect()).unwrap_or_default();
                    for o in old {
                        s.forget("b", &key, o).ok().unwrap();
                    }
                    s.sync().ok().unwrap();
                    model.remove(&key);
                }
                8 => {
                    s.maybe_gc().ok().unwrap();
                    // Multipart: two parts, the first replaced once.
                    let id = s.create_upload("b", &key, "x/y", vec![]).ok().unwrap();
                    let a = r.bytes(CHUNK + 10);
                    let b = r.bytes(2000);
                    let a2 = r.bytes(CHUNK / 2);
                    for (n, d) in [(1u32, &a), (2, &b), (1, &a2)] {
                        let cs: Vec<ChunkRef> = d.chunks(CHUNK).map(|c| s.put_chunk(c).ok().unwrap()).collect();
                        s.sync().ok().unwrap();
                        s.put_part(id, n, "e", d.len() as u64, cs.clone()).ok().unwrap();
                        s.unpin(&cs);
                        s.sync().ok().unwrap();
                    }
                    if r.below(2) == 0 {
                        let u = s.uploads.get(&id).unwrap().clone();
                        let cs: Vec<ChunkRef> = u.parts.values().flat_map(|p| p.chunks.clone()).collect();
                        let all: Vec<u8> = [a2.clone(), b.clone()].concat();
                        let old: Vec<u64> = s.objects.get(&("b".to_string(), key.clone())).map(|vs| vs.iter().map(|v| v.vid).collect()).unwrap_or_default();
                        let vid = s.stamp();
                        let v = Version {
                            vid,
                            bucket: "b".into(),
                            key: key.clone(),
                            delete_marker: false, null: true,
                            size: all.len() as u64,
                            mtime_ms: 0,
                            etag: "m-2".into(),
                            ctype: "x/y".into(),
                            meta: vec![],
                            body: Body::Chunks(cs),
                            recs: vec![],
                        };
                        s.put_version(v, None).ok().unwrap();
                        s.end_upload(id).ok().unwrap();
                        for o in old {
                            s.forget("b", &key, o).ok().unwrap();
                        }
                        s.sync().ok().unwrap();
                        model.insert(key, all);
                    } else {
                        s.end_upload(id).ok().unwrap();
                        s.sync().ok().unwrap();
                    }
                }
                _ => {
                    s.gc(50, 2).ok().unwrap();
                }
            }
            if step % 10 == 9 {
                // Unsynced writes past the last sync, then a crash that keeps
                // a random part of them.
                let junk: Vec<u8> = (0..200_000).map(|_| r.below(256) as u8).collect();
                let cs = s.put_chunk(&junk).ok().unwrap();
                let at = s.chunks[&cs.hash].loc.at as usize;
                drop(s);
                let mut f = std::fs::read(&p).unwrap();
                match r.below(3) {
                    0 => f[at + 5] ^= 0xff,   // its header torn
                    1 => f[at + 1000] ^= 0xff, // its data torn
                    _ => {}                    // all of it made it
                }
                std::fs::write(&p, &f).unwrap();
                s = open(&p, size);
                for (k, want) in &model {
                    assert_eq!(get(&s, "b", k).as_ref(), Some(want), "seed {seed} step {step}: {k}");
                }
                for (b, k) in s.objects.keys() {
                    assert!(b == "b" && model.contains_key(k), "seed {seed} step {step}: {k} came back");
                }
                assert!(s.scrub().is_empty());
            }
        }
        let st = s.stats();
        assert!(st.compacted > 0 || st.free > 0, "{st:?}");
        let _ = std::fs::remove_file(&p);
    }
}

/// Records written after the last sync and then torn (the tail of the open
/// extent garbled) are dropped at the next start; everything synced stays.
#[test]
fn a_torn_tail_is_dropped_and_synced_records_stay() {
    let p = tmp("torn");
    let mut s = open(&p, 32 << 20);
    put(&mut s, "b", "a", b"first", false);
    let d = vec![9u8; 3000];
    put(&mut s, "b", "b", &d, false);
    // An unsynced version, then garble it on the "disk".
    let vid = s.stamp();
    let v = Version { vid, bucket: "b".into(), key: "c".into(), delete_marker: false, null: true, size: 3, mtime_ms: 0, etag: "x".into(), ctype: String::new(), meta: vec![], body: Body::Inline { off: 0, len: 0 }, recs: vec![] };
    let v = s.put_version(v, Some(b"new")).ok().unwrap();
    let at = v.recs[0].at;
    drop(s);
    let mut f = std::fs::read(&p).unwrap();
    f[at as usize + 140] ^= 0xff; // its payload
    std::fs::write(&p, &f).unwrap();
    let mut s = open(&p, 32 << 20);
    assert_eq!(get(&s, "b", "a").unwrap(), b"first");
    assert_eq!(get(&s, "b", "b").unwrap(), d);
    assert!(get(&s, "b", "c").is_none(), "a torn version is not believed");
    // Writing goes on after it, and a reopen sees the new record, not the torn one.
    put(&mut s, "b", "d", b"after", false);
    drop(s);
    let s = open(&p, 32 << 20);
    assert_eq!(get(&s, "b", "d").unwrap(), b"after");
    let _ = std::fs::remove_file(&p);
}

/// Overwriting the same keys again and again fills extents with dead
/// versions; compaction frees them, and the region never fills.
#[test]
fn compaction_frees_overwritten_space() {
    let p = tmp("gc");
    let size = 40 << 20; // 9 extents
    let mut s = open(&p, size);
    let mut last = Vec::new();
    for i in 0..200u32 {
        let d: Vec<u8> = (0..(CHUNK + 1000)).map(|j| (j as u32 ^ i) as u8).collect();
        put(&mut s, "b", &format!("k{}", i % 3), &d, false);
        if i % 3 == 2 {
            s.gc(50, 4).ok().unwrap();
        }
        last = d;
    }
    let st = s.stats();
    assert!(st.compacted > 10, "{st:?}");
    drop(s);
    let s = open(&p, size);
    assert_eq!(get(&s, "b", "k1").unwrap(), last);
    assert_eq!(s.stats().versions, 3);
    let _ = std::fs::remove_file(&p);
}

/// A fence keeps its highest epoch through reopens and through compaction
/// of the extent its record was in; a lower epoch written later (records
/// only go forward) never lowers it.
#[test]
fn a_fence_keeps_its_highest_epoch_through_reopens_and_compaction() {
    let p = tmp("fence");
    let size = 40 << 20;
    let mut s = open(&p, size);
    assert_eq!(s.fence("b", "db1/"), 0);
    s.put_fence("b", "db1/", 7 << 8 | 2).ok().unwrap();
    s.put_fence("b", "db2/", 3).ok().unwrap();
    s.put_fence("b", "db1/", 9 << 8 | 1).ok().unwrap();
    s.put_fence("b", "db1/", 5).ok().unwrap(); // the server never does this; the scan keeps the highest
    s.sync().ok().unwrap();
    drop(s);
    let mut s = open(&p, size);
    assert_eq!(s.fence("b", "db1/"), 9 << 8 | 1);
    assert_eq!(s.fence("b", "db2/"), 3);
    assert_eq!(s.fence("other", "db1/"), 0);
    // Fill and compact around the fence records.
    for i in 0..60u32 {
        let d: Vec<u8> = (0..(CHUNK + 1000)).map(|j| (j as u32 ^ i) as u8).collect();
        put(&mut s, "b", &format!("k{}", i % 2), &d, false);
        if i % 2 == 1 {
            s.gc(50, 4).ok().unwrap();
        }
    }
    assert!(s.stats().compacted > 3);
    drop(s);
    let s = open(&p, size);
    assert_eq!(s.fence("b", "db1/"), 9 << 8 | 1);
    assert_eq!(s.fence("b", "db2/"), 3);
    let _ = std::fs::remove_file(&p);
}

/// A chunk record a killed process left torn (its write cut short) is in
/// the index after a reopen, since the scan does not read chunk payloads.
/// A peer's version naming it must not be taken on its strength: the
/// version is refused until the chunk comes again, and then reads back.
#[test]
fn a_torn_chunk_is_not_trusted_for_a_peers_version() {
    let data: Vec<u8> = (0..CHUNK as u32).map(|i| (i * 13 + i / 777) as u8).collect();
    // The peer: its version record, as its journal sends it.
    let pp = tmp("torn-chunk-peer");
    let mut peer = open(&pp, 32 << 20);
    peer.put_bucket(BucketRec { name: "b".into(), stamp: 0, exists: true, versioning: 0, created_ms: 1 }).ok().unwrap();
    peer.journal = Some(Vec::new());
    put(&mut peer, "b", "k", &data, false);
    let j = peer.journal.take().unwrap();
    let mut d = Dec(&j);
    let mut rec = None;
    while let (Some(tag), Some(p)) = (d.u8(), d.bytes()) {
        if tag == J_VERSION {
            rec = Some(p.to_vec());
        }
    }
    let rec = rec.expect("the peer's journal holds its version");
    // This node: the same chunk written, never synced, and torn.
    let p = tmp("torn-chunk");
    let mut s = open(&p, 32 << 20);
    s.put_bucket(BucketRec { name: "b".into(), stamp: 0, exists: true, versioning: 0, created_ms: 1 }).ok().unwrap();
    s.sync().ok().unwrap();
    let c = s.put_chunk(&data).ok().unwrap();
    let at = s.chunks.get(&c.hash).unwrap().loc.at;
    drop(s);
    let mut f = std::fs::read(&p).unwrap();
    for b in &mut f[at as usize + 4096..at as usize + 8192] {
        *b = 0; // the end of its write never landed
    }
    std::fs::write(&p, &f).unwrap();
    let mut s = open(&p, 32 << 20);
    assert!(s.chunks.contains_key(&c.hash), "the scan indexes the torn chunk");
    assert!(s.apply_version(&rec).is_err(), "a version must not be taken on a torn chunk");
    assert!(!s.chunk_ok(&c.hash));
    // The chunk comes again (from the peer): now the version is taken.
    let c2 = s.put_chunk(&data).ok().unwrap();
    s.sync().ok().unwrap();
    s.apply_version(&rec).ok().unwrap();
    s.unpin(&[c2]);
    s.sync().ok().unwrap();
    assert_eq!(get(&s, "b", "k").unwrap(), data);
    let _ = std::fs::remove_file(&p);
    let _ = std::fs::remove_file(&pp);
}

/// The superblock's note (a cluster's removed nodes) comes back after a
/// reopen, also after more records and more reopens, and a note whose
/// superblock write was torn leaves the one before; records written after
/// a note are still newer than every one before it.
#[test]
fn the_superblock_note_survives_reopens_and_a_torn_write() {
    let p = tmp("note");
    let mut s = open(&p, 32 << 20);
    assert_eq!(s.super_note(), [0; NOTE]);
    s.put_bucket(BucketRec { name: "b".into(), stamp: 0, exists: true, versioning: 0, created_ms: 1 }).ok().unwrap();
    put(&mut s, "b", "k1", b"one", false);
    let mut n1 = [0u8; NOTE];
    n1[..3].copy_from_slice(b"abc");
    s.set_super_note(n1).ok().unwrap();
    put(&mut s, "b", "k2", b"two", false);
    drop(s);
    let mut s = open(&p, 32 << 20);
    assert_eq!(s.super_note(), n1);
    assert_eq!(get(&s, "b", "k1").unwrap(), b"one");
    assert_eq!(get(&s, "b", "k2").unwrap(), b"two", "a record written after the note is kept");
    put(&mut s, "b", "k3", b"three", false);
    drop(s);
    let mut s = open(&p, 32 << 20);
    assert_eq!(s.super_note(), n1, "kept through a second reopen");
    // A second note, its superblock write torn: the first comes back.
    let mut n2 = n1;
    n2[0] = b'x';
    s.set_super_note(n2).ok().unwrap();
    let mut f = std::fs::read(&p).unwrap();
    let newest = (0..2).max_by_key(|c| u64::from_le_bytes(f[c * 4096 + 16..c * 4096 + 24].try_into().unwrap())).unwrap();
    f[newest * 4096 + 30] ^= 0xff;
    drop(s);
    std::fs::write(&p, &f).unwrap();
    let s = open(&p, 32 << 20);
    assert_eq!(s.super_note(), n1, "a torn note leaves the one before");
    for k in ["k1", "k2", "k3"] {
        assert!(get(&s, "b", k).is_some(), "{k} lost");
    }
    let _ = std::fs::remove_file(&p);
}
