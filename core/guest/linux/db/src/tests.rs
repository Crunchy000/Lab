//! The database side on the host, with the same SQLite build as the core's
//! (no OS layer, this crate's VFS), against a store that keeps S3's rules
//! for conditional puts.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::future::Future;
use std::rc::Rc;
use std::string::{String, ToString};
use std::task::{Context, Poll, Waker};
use std::vec::Vec;
use std::{format, vec};

use dbshard::{Cond, Env, PutErr};

use crate::pages;
use crate::shelf::{Config, Shelf};
use crate::sql::{Db, Limits, Stmt, Value};
use crate::wire::{self, Answer};

#[derive(Default)]
struct Store {
    objects: BTreeMap<String, (Vec<u8>, String)>,
    etags: u64,
    clock: u64,
    /// Every put fails without storing while set.
    down: bool,
    /// The next put stores, then fails, and the store goes down.
    lose_answers: bool,
    /// Gets of chunks so far, and of anything.
    chunk_gets: u64,
    gets: u64,
}

#[derive(Clone, Default)]
struct Fake(Rc<RefCell<Store>>);

impl Env for Fake {
    fn now_ms(&self) -> u64 {
        self.0.borrow().clock
    }
    async fn sleep_ms(&self, ms: u64) {
        self.0.borrow_mut().clock += ms;
    }
    async fn get(&self, key: &str) -> Result<Option<(Vec<u8>, String)>, String> {
        let mut s = self.0.borrow_mut();
        s.gets += 1;
        if key.contains("/chunk/") {
            s.chunk_gets += 1;
        }
        Ok(s.objects.get(key).cloned())
    }
    async fn put(&self, key: &str, body: &[u8], cond: Cond<'_>) -> Result<String, PutErr> {
        let mut s = self.0.borrow_mut();
        if s.down {
            return Err(PutErr::Other("down".into()));
        }
        let ok = match (cond, s.objects.get(key)) {
            (Cond::Absent, None) => true,
            (Cond::Match(e), Some((_, c))) => e == c,
            _ => false,
        };
        if !ok {
            return Err(PutErr::Conflict);
        }
        s.etags += 1;
        let etag = format!("\"{}\"", s.etags);
        s.objects.insert(key.to_string(), (body.to_vec(), etag.clone()));
        if s.lose_answers {
            s.lose_answers = false;
            s.down = true;
            return Err(PutErr::Other("no answer".into()));
        }
        Ok(etag)
    }
    async fn list(&self, prefix: &str, after: Option<&str>) -> Result<Vec<String>, String> {
        Ok(self.0.borrow().objects.keys().filter(|k| k.starts_with(prefix) && after.map_or(true, |a| k.as_str() > a)).cloned().collect())
    }
}

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = std::boxed::Box::pin(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn st(sql: &str, params: Vec<Value>) -> Stmt {
    Stmt { sql: sql.into(), params }
}

fn q(sql: &str) -> Stmt {
    st(sql, vec![])
}

fn rows(db: &mut Db, sql: &str) -> Vec<Vec<Value>> {
    db.batch(&[q(sql)]).unwrap().remove(0).rows
}

// ------------------------------------------------------------------ SQLite

#[test]
fn a_batch_is_one_transaction() {
    let mut db = Db::open(vec![], Limits::default()).unwrap();
    let r = db
        .batch(&[
            q("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT, score REAL, pic BLOB)"),
            st("INSERT INTO t (name, score, pic) VALUES (?, ?, ?)", vec![Value::Text("ada".into()), Value::Real(1.5), Value::Blob(vec![0, 1, 255])]),
            st("INSERT INTO t (name, score, pic) VALUES (?, ?, ?)", vec![Value::Text("bo".into()), Value::Null, Value::Null]),
            q("SELECT id, name, score, pic FROM t ORDER BY id"),
        ])
        .unwrap();
    assert_eq!(r[1].changes, 1);
    assert_eq!(r[2].last_row_id, 2);
    assert_eq!(r[3].columns, vec!["id", "name", "score", "pic"]);
    assert_eq!(r[3].rows[0], vec![Value::Int(1), Value::Text("ada".into()), Value::Real(1.5), Value::Blob(vec![0, 1, 255])]);
    assert_eq!(r[3].rows[1][2], Value::Null);
    // An error in the third statement: nothing of the batch is kept.
    let e = db.batch(&[q("INSERT INTO t (name) VALUES ('cy')"), q("UPDATE t SET score = 9"), q("SELEKT 1")]).unwrap_err();
    assert!(e.starts_with("statement 3: "), "{e}");
    assert_eq!(rows(&mut db, "SELECT count(*), sum(score) FROM t"), vec![vec![Value::Int(2), Value::Real(1.5)]]);
    // Parameters must match.
    assert!(db.batch(&[st("SELECT ?", vec![])]).unwrap_err().contains("1 parameters, 0 given"));
    assert!(db.batch(&[q("SELECT 1; SELECT 2")]).unwrap_err().contains("more than one statement"));
    // Foreign keys are on, as in D1.
    db.batch(&[q("CREATE TABLE p (id INTEGER PRIMARY KEY)"), q("CREATE TABLE c (p INTEGER REFERENCES p(id))")]).unwrap();
    assert!(db.batch(&[q("INSERT INTO c VALUES (5)")]).unwrap_err().contains("FOREIGN KEY"));
}

#[test]
fn a_batch_cannot_leave_its_transaction_or_its_database() {
    let mut db = Db::open(vec![], Limits::default()).unwrap();
    db.batch(&[q("CREATE TABLE t (x)")]).unwrap();
    for bad in ["COMMIT", "ROLLBACK", "BEGIN", "SAVEPOINT a", "ATTACH 'other' AS o", "PRAGMA journal_mode=DELETE", "PRAGMA writable_schema=1", "PRAGMA max_page_count=999999999"] {
        let e = db.batch(&[q("INSERT INTO t VALUES (1)"), q(bad)]).unwrap_err();
        assert!(e.starts_with("statement 2: "), "{bad}: {e}");
    }
    assert_eq!(rows(&mut db, "SELECT count(*) FROM t"), vec![vec![Value::Int(0)]]);
    // Reading the schema is allowed.
    assert_eq!(rows(&mut db, "PRAGMA table_info(t)").len(), 1);
    assert_eq!(rows(&mut db, "PRAGMA integrity_check"), vec![vec![Value::Text("ok".into())]]);
}

#[test]
fn a_runaway_batch_or_a_full_database_ends_in_an_error() {
    let mut db = Db::open(vec![], Limits { max_bytes: 256 << 10, steps_k: 1000, ..Limits::default() }).unwrap();
    let e = db.batch(&[q("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n) SELECT count(*) FROM n")]).unwrap_err();
    assert!(e.contains("ran too long"), "{e}");
    db.batch(&[q("CREATE TABLE t (b BLOB)")]).unwrap();
    let e = db.batch(&[q("INSERT INTO t SELECT randomblob(1000) FROM (WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1000) SELECT i FROM n)")]).unwrap_err();
    assert!(e.contains("full"), "{e}");
    // Still usable after both.
    assert_eq!(rows(&mut db, "SELECT count(*) FROM t"), vec![vec![Value::Int(0)]]);
}

#[test]
fn replaying_the_groups_gives_the_database_byte_for_byte() {
    let mut db = Db::open(vec![], Limits::default()).unwrap();
    // Deletes give pages back at each commit, so the file shrinks too.
    db.exec_raw("PRAGMA auto_vacuum=FULL").unwrap();
    let mut replica: Vec<u8> = Vec::new();
    let (mut biggest, mut shrank) = (0, false);
    let mut seed = 12345u64;
    let mut rnd = |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    db.batch(&[q("CREATE TABLE t (k INTEGER PRIMARY KEY, v BLOB)"), q("CREATE INDEX tv ON t (v)")]).unwrap();
    for round in 0..300 {
        let mut b = Vec::new();
        for _ in 0..1 + rnd(4) {
            let k = rnd(500) as i64;
            b.push(match rnd(5) {
                0 | 1 => st("INSERT OR REPLACE INTO t VALUES (?, randomblob(?))", vec![Value::Int(k), Value::Int(rnd(3000) as i64)]),
                2 => st("DELETE FROM t WHERE k < ?", vec![Value::Int(k / 4)]),
                3 => st("UPDATE t SET v = randomblob(10) WHERE k % 7 = ?", vec![Value::Int(k % 7)]),
                _ => q("SELECT count(*) FROM t"),
            });
        }
        if rnd(10) == 0 {
            b.push(q("SELEKT")); // the whole batch rolls back
        }
        let _ = db.batch(&b);
        if round % 50 == 49 {
            db.batch(&[q("DELETE FROM t WHERE k % 2 = 0")]).unwrap();
        }
        if let Some(g) = pages::take(db.file()).unwrap() {
            pages::apply(&mut replica, &g).unwrap();
        }
        assert_eq!(replica, db.image(), "round {round}");
        shrank |= replica.len() < biggest;
        biggest = biggest.max(replica.len());
    }
    assert!(shrank, "the file never shrank: the truncation was not tested");
    // The replica opens as the same database.
    let mut r = Db::open(replica, Limits::default()).unwrap();
    assert_eq!(rows(&mut r, "SELECT count(*), sum(length(v)) FROM t"), rows(&mut db, "SELECT count(*), sum(length(v)) FROM t"));
    assert_eq!(rows(&mut r, "PRAGMA integrity_check"), vec![vec![Value::Text("ok".into())]]);
}

#[test]
fn a_damaged_group_is_refused() {
    let mut db = Db::open(vec![], Limits::default()).unwrap();
    db.batch(&[q("CREATE TABLE t (x)")]).unwrap();
    let g = pages::take(db.file()).unwrap().unwrap();
    let mut b = Vec::new();
    assert!(pages::apply(&mut b, &g[..g.len() - 1]).is_err());
    assert!(pages::apply(&mut b, &[&g[..], b"x"].concat()).is_err());
    assert!(pages::apply(&mut b, b"LABPG1").is_err());
}

// -------------------------------------------------------------------- wire

#[test]
fn the_wire_round_trips() {
    let req = br#"{"batch":[{"sql":"INSERT INTO t VALUES (?, ?, ?, ?, ?)","params":[1, 2.5, "x", null, {"blob":"AAH/"}]},{"sql":"SELECT 1","params":[true]}]}"#;
    let b = wire::parse_request(req).unwrap();
    assert_eq!(b[0].params, vec![Value::Int(1), Value::Real(2.5), Value::Text("x".into()), Value::Null, Value::Blob(vec![0, 1, 255])]);
    assert_eq!(b[1].params, vec![Value::Int(1)]);
    for bad in [&br#"{}"#[..], br#"{"batch":[]}"#, br#"{"batch":[{"params":[]}]}"#, br#"{"batch":[{"sql":"x","params":[[1]]}]}"#, br#"{"batch":[{"sql":"x","params":[{"blob":"A"}]}]}"#, b"not json"] {
        assert!(wire::parse_request(bad).is_err(), "{}", String::from_utf8_lossy(bad));
    }
    for n in 0..20 {
        let v: Vec<u8> = (0..n).map(|i| (i * 37) as u8).collect();
        assert_eq!(wire::b64_decode(&wire::b64_encode(&v)), Some(v));
    }
    let mut db = Db::open(vec![], Limits::default()).unwrap();
    let a = Answer::Results(db.batch(&[q("SELECT 1 AS one, x'00ff' AS b, 0.5 AS h, NULL AS n")]).unwrap());
    let s = String::from_utf8(wire::encode_answer(&a)).unwrap();
    assert_eq!(s, r#"{"results":[{"changes":0,"columns":["one","b","h","n"],"last_row_id":0,"rows":[[1,{"blob":"AP8="},0.5,null]]}]}"#);
    assert_eq!(String::from_utf8(wire::encode_answer(&Answer::Retry("moved".into()))).unwrap(), r#"{"error":"moved","kind":"retry"}"#);
    let h = String::from_utf8(wire::http_answer(&Answer::Retry("moved".into()))).unwrap();
    assert_eq!(h, "HTTP/1.1 503 Service Unavailable\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n20\r\n{\"error\":\"moved\",\"kind\":\"retry\"}\r\n0\r\n\r\n");
}

#[test]
fn a_request_head_is_read_and_checked() {
    let r = b"POST / HTTP/1.1\r\nContent-Length: 12\r\nx-y: z\r\n\r\n{\"batch\":[]}";
    assert_eq!(wire::request_head(r), Some(Ok((r.len() - 12, 12))));
    // Not all of it yet: wait.
    for n in 0..r.len() - 12 {
        assert_eq!(wire::request_head(&r[..n]), None, "{n}");
    }
    for bad in [
        &b"GET / HTTP/1.1\r\ncontent-length: 1\r\n\r\n"[..],
        b"POST /x HTTP/1.1\r\ncontent-length: 1\r\n\r\n",
        b"POST / HTTP/1.1\r\n\r\n",
        b"POST / HTTP/1.1\r\ncontent-length: -1\r\n\r\n",
        b"POST / HTTP/1.1\r\ncontent-length: 1\r\ncontent-length: 1\r\n\r\n",
        b"POST / HTTP/1.1\r\ncontent-length: 1\r\ntransfer-encoding: chunked\r\n\r\n",
        b"POST / HTTP/1.1\r\nno colon\r\n\r\n",
    ] {
        assert!(matches!(wire::request_head(bad), Some(Err(_))), "{}", String::from_utf8_lossy(bad));
    }
    assert!(matches!(wire::request_head(&[b'a'; wire::MAX_HEAD + 1]), Some(Err(_))));
}

// -------------------------------------------------- the shelf on the store

fn cfg() -> Config {
    Config { snap_every: 5, ..Config::default() }
}

fn results(a: &Answer) -> &Vec<crate::sql::Out> {
    match a {
        Answer::Results(r) => r,
        other => panic!("{other:?}"),
    }
}

#[test]
fn groups_are_stored_and_a_new_owner_restores_them() {
    let store = Fake::default();
    let mut a = Shelf::new("app", cfg());
    let g = block_on(a.group(&store, 1, &[vec![q("CREATE TABLE t (x)")], vec![q("INSERT INTO t VALUES (1)")], vec![q("SELEKT")]], || true));
    assert!(matches!(g[2], Answer::Sql(_)));
    // One record for the group (after the seal).
    assert!(store.0.borrow().objects.contains_key("db/app/log/00000000000000000002"));
    assert!(!store.0.borrow().objects.contains_key("db/app/log/00000000000000000003"));
    for i in 2..12 {
        block_on(a.group(&store, 1, &[vec![st("INSERT INTO t VALUES (?)", vec![Value::Int(i)])]], || true));
        block_on(a.snapshot_if_due(&store)).unwrap();
    }
    assert!(store.0.borrow().objects.keys().any(|k| k.starts_with("db/app/snap/")));
    // A read-only group stores nothing.
    let n = store.0.borrow().objects.len();
    let g = block_on(a.group(&store, 1, &[vec![q("SELECT count(*) FROM t")]], || true));
    assert_eq!(results(&g[0])[0].rows, vec![vec![Value::Int(11)]]);
    assert_eq!(store.0.borrow().objects.len(), n);
    // ... and is refused if the lease ran out meanwhile.
    let g = block_on(a.group(&store, 1, &[vec![q("SELECT count(*) FROM t")]], || false));
    assert!(matches!(g[0], Answer::Retry(_)));
    assert!(!a.is_open());

    // B takes over (epoch 2): the snapshot and the records after it.
    let mut b = Shelf::new("app", cfg());
    let g = block_on(b.group(&store, 2, &[vec![q("SELECT count(*), sum(x) FROM t")]], || true));
    assert_eq!(results(&g[0])[0].rows, vec![vec![Value::Int(11), Value::Int(66)]]);
    block_on(b.group(&store, 2, &[vec![q("INSERT INTO t VALUES (100)")]], || true));
}

#[test]
fn an_old_owner_is_refused_and_drops_what_it_held() {
    let store = Fake::default();
    let mut a = Shelf::new("app", cfg());
    block_on(a.group(&store, 1, &[vec![q("CREATE TABLE t (x)"), q("INSERT INTO t VALUES (1)")]], || true));
    let mut b = Shelf::new("app", cfg());
    block_on(b.group(&store, 2, &[vec![q("INSERT INTO t VALUES (2)")]], || true));
    // A, still thinking it owns the shard: its commit is refused, nothing applied.
    let g = block_on(a.group(&store, 1, &[vec![q("INSERT INTO t VALUES (3)")], vec![q("SELECT 1")]], || true));
    assert!(g.iter().all(|x| matches!(x, Answer::Retry(_))), "{g:?}");
    assert!(!a.is_open());
    // When A gets the shard again (epoch 3), it restores B's commit.
    let g = block_on(a.group(&store, 3, &[vec![q("SELECT group_concat(x) FROM t")]], || true));
    assert_eq!(results(&g[0])[0].rows, vec![vec![Value::Text("1,2".into())]]);
}

/// A node warming up to take a database restores it while the owner still
/// writes, and writes nothing; when it takes the lease it reads only what
/// came since, seals, and holds every commit. The old owner's next commit
/// is refused.
#[test]
fn a_database_warmed_up_ahead_of_its_lease_catches_up_when_taken() {
    let store = Fake::default();
    let mut a = Shelf::new("app", cfg());
    block_on(a.group(&store, 1, &[vec![q("CREATE TABLE t (x)"), q("INSERT INTO t VALUES (1)")]], || true));
    let mut b = Shelf::new("app", cfg());
    let n = store.0.borrow().objects.len();
    let line = block_on(b.warm(&store)).unwrap().unwrap();
    assert!(line.starts_with("warmed up ahead of its lease: no snapshot, 1 records after it"), "{line}");
    assert!(b.is_warm() && !b.is_open());
    assert_eq!(store.0.borrow().objects.len(), n, "warming writes nothing");
    assert_eq!(block_on(b.warm(&store)).unwrap(), None, "once");
    // A goes on writing, past a snapshot.
    for i in 2..9 {
        block_on(a.group(&store, 1, &[vec![st("INSERT INTO t VALUES (?)", vec![Value::Int(i)])]], || true));
        block_on(a.snapshot_if_due(&store)).unwrap();
    }
    // B takes the lease (epoch 2): what came since, then its seal.
    let g = block_on(b.group(&store, 2, &[vec![q("SELECT count(*), sum(x) FROM t")]], || true));
    assert_eq!(results(&g[0])[0].rows, vec![vec![Value::Int(8), Value::Int(36)]]);
    let note = b.note().unwrap();
    assert!(note.contains("warmed up") && note.contains("7 records since"), "{note}");
    assert!(!b.is_warm() && b.is_open());
    let g = block_on(a.group(&store, 1, &[vec![q("INSERT INTO t VALUES (99)")]], || true));
    assert!(matches!(g[0], Answer::Retry(_)), "{g:?}");
    block_on(b.group(&store, 2, &[vec![q("INSERT INTO t VALUES (100)")]], || true));
    // A restore from the store agrees.
    let mut c = Shelf::new("app", cfg());
    let g = block_on(c.group(&store, 3, &[vec![q("SELECT count(*), sum(x) FROM t")]], || true));
    assert_eq!(results(&g[0])[0].rows, vec![vec![Value::Int(9), Value::Int(136)]]);
    // A warm-up let go is not used.
    let mut d = Shelf::new("app", cfg());
    block_on(d.warm(&store)).unwrap();
    d.drop_warm();
    assert!(!d.is_warm());
}

/// A standby follows the owner: restored once, then each step reads only
/// the records stored since; taking the database over it reads nothing more
/// than the seal needs.
#[test]
fn a_standby_follows_its_owner_and_takes_over_with_nothing_to_read() {
    let store = Fake::default();
    let mut a = Shelf::new("app", cfg());
    block_on(a.group(&store, 1, &[vec![q("CREATE TABLE t (x)")]], || true));
    let mut s = Shelf::new("app", cfg());
    assert!(block_on(s.follow(&store)).unwrap().is_some(), "the first step restores");
    let at = s.warm_last().unwrap();
    for i in 0..12 {
        block_on(a.group(&store, 1, &[vec![st("INSERT INTO t VALUES (?)", vec![Value::Int(i)])]], || true));
        block_on(a.snapshot_if_due(&store)).unwrap();
        assert_eq!(block_on(s.follow(&store)).unwrap(), None);
        assert_eq!(s.warm_last(), Some(at + i as u64 + 1), "a record behind at most");
    }
    // Nothing new: one read.
    let gets = store.0.borrow().gets;
    block_on(s.follow(&store)).unwrap();
    assert_eq!(store.0.borrow().gets, gets + 1);
    // A stops; S takes the database: nothing to catch up on.
    let g = block_on(s.group(&store, 2, &[vec![q("SELECT count(*), sum(x) FROM t")]], || true));
    assert_eq!(results(&g[0])[0].rows, vec![vec![Value::Int(12), Value::Int(66)]]);
    let note = s.note().unwrap();
    assert!(note.contains(", 0 records since"), "{note}");
}

#[test]
fn a_node_that_gets_its_shard_back_keeps_what_it_holds_if_no_one_wrote() {
    let store = Fake::default();
    let mut a = Shelf::new("app", cfg());
    block_on(a.group(&store, 1, &[vec![q("CREATE TABLE t (x)")]], || true));
    let gets = store.0.borrow().objects.len();
    // Epoch 2, the same node: a reseal, no restore.
    block_on(a.group(&store, 2, &[vec![q("INSERT INTO t VALUES (1)")]], || true));
    assert!(a.is_open());
    assert_eq!(store.0.borrow().objects.len(), gets + 2); // the seal and the commit
}

#[test]
fn an_unanswered_commit_is_unknown_and_reopening_finds_it() {
    let store = Fake::default();
    let mut a = Shelf::new("app", Config { log: dbshard::log::Config { put_deadline_ms: 100, seal_tries: 16 }, ..cfg() });
    block_on(a.group(&store, 1, &[vec![q("CREATE TABLE t (x)")]], || true));
    store.0.borrow_mut().lose_answers = true;
    let g = block_on(a.group(&store, 1, &[vec![q("INSERT INTO t VALUES (7)")], vec![q("SELEKT")]], || true));
    assert!(matches!(g[0], Answer::Unknown(_)) && matches!(g[1], Answer::Retry(_)), "{g:?}");
    store.0.borrow_mut().down = false;
    // It had stored: the database, opened again, holds it.
    let g = block_on(a.group(&store, 1, &[vec![q("SELECT x FROM t")]], || true));
    assert_eq!(results(&g[0])[0].rows, vec![vec![Value::Int(7)]]);
    // With the store down, a commit is unknown too, and nothing is kept in memory.
    store.0.borrow_mut().down = true;
    let g = block_on(a.group(&store, 1, &[vec![q("INSERT INTO t VALUES (8)")]], || true));
    assert!(matches!(g[0], Answer::Unknown(_)));
    store.0.borrow_mut().down = false;
    let g = block_on(a.group(&store, 1, &[vec![q("SELECT count(*) FROM t")]], || true));
    assert_eq!(results(&g[0])[0].rows, vec![vec![Value::Int(1)]]);
}

/// Random and mutated requests: the head and the batch are read without a
/// panic, and a head taken is one the request really has.
#[test]
fn random_requests_never_panic() {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let good = br#"POST / HTTP/1.1
content-length: 63

{"batch":[{"sql":"SELECT ?","params":[1,"x",{"blob":"AA=="}]}]}"#
        .iter()
        .flat_map(|&c| if c == b'\n' { vec![b'\r', b'\n'] } else { vec![c] })
        .collect::<Vec<u8>>();
    let (at, len) = wire::request_head(&good).unwrap().unwrap();
    assert_eq!(wire::parse_request(&good[at..at + len]).unwrap().len(), 1);
    for _ in 0..1_000_000 {
        let mut b = good.clone();
        match next() % 4 {
            0 => {
                let n = (next() % 96) as usize;
                b = (0..n).map(|_| next() as u8).collect();
            }
            _ => {
                for _ in 0..1 + next() % 4 {
                    let i = (next() as usize) % b.len().max(1);
                    match next() % 3 {
                        0 if !b.is_empty() => b[i] = next() as u8,
                        1 if !b.is_empty() => {
                            b.remove(i);
                        }
                        _ => b.insert(i.min(b.len()), next() as u8),
                    }
                }
            }
        }
        if let Some(Ok((at, len))) = wire::request_head(&b) {
            assert!(at <= b.len() && b[..at].ends_with(b"\r\n\r\n"));
            if at + len <= b.len() {
                let _ = wire::parse_request(&b[at..at + len]);
            }
        }
        let _ = wire::parse_request(&b);
    }
}

#[test]
fn a_database_many_times_its_cache_is_restored_from_its_table_and_read_as_needed() {
    use dbshard::table::CHUNK;
    let store = Fake::default();
    // Chunks of 256 KiB, eight in memory (2 MiB): a database of some 6 MiB.
    let small = Config { snap_every: 1000, limits: Limits { cache_bytes: 8 * CHUNK, ..Limits::default() }, ..Config::default() };
    let mut a = Shelf::new("big", small.clone());
    block_on(a.group(&store, 1, &[vec![q("CREATE TABLE t (k INTEGER PRIMARY KEY, v BLOB)")]], || true));
    for i in 0..30 {
        let g = block_on(a.group(&store, 1, &[vec![st("WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < 200) INSERT INTO t SELECT ? * 200 + x, randomblob(1008) FROM n", vec![Value::Int(i)])]], || true));
        results(&g[0]);
    }
    // A checkpoint folds it all into the table.
    assert!(block_on(a.snapshot_if_due(&store)).unwrap().is_none(), "not due yet");
    let big = Config { snap_every: 1, ..small.clone() };
    let mut a2 = Shelf::new("big", big);
    let g = block_on(a2.group(&store, 2, &[vec![q("SELECT count(*), sum(length(v)) FROM t")]], || true));
    assert_eq!(results(&g[0])[0].rows, vec![vec![Value::Int(6000), Value::Int(6000 * 1008)]], "restored from the log alone");
    block_on(a2.group(&store, 2, &[vec![q("UPDATE t SET v = zeroblob(5) WHERE k = 7")]], || true));
    let seq = block_on(a2.snapshot_if_due(&store)).unwrap().expect("a checkpoint");
    let o = store.0.borrow().objects.clone();
    let chunks = o.keys().filter(|k| k.starts_with("db/big/chunk/")).count();
    assert!(chunks >= 20, "{chunks} chunks");
    assert!(o.contains_key(&format!("db/big/snap/{seq:020}")));
    let (changed, cached) = a2.memory().unwrap();
    assert_eq!(changed, 0, "the changed pages folded");
    assert!(cached <= 8 * CHUNK, "{cached} bytes cached");

    // A new owner: the root and its leaf, then page 1's chunk; a lookup by
    // key reads a few chunks; a scan reads them all, faulting forward.
    let mut b = Shelf::new("big", small.clone());
    let before = store.0.borrow().chunk_gets;
    let g = block_on(b.group(&store, 3, &[vec![q("SELECT length(v) FROM t WHERE k = 4321")]], || true));
    assert_eq!(results(&g[0])[0].rows, vec![vec![Value::Int(1008)]]);
    let lookup = store.0.borrow().chunk_gets - before;
    assert!(lookup <= 4, "a lookup by key read {lookup} chunks");
    let g = block_on(b.group(&store, 3, &[vec![q("SELECT count(*), sum(length(v)) FROM t")]], || true));
    assert_eq!(results(&g[0])[0].rows, vec![vec![Value::Int(6000), Value::Int(5999 * 1008 + 5)]]);
    let g = block_on(b.group(&store, 3, &[vec![q("PRAGMA integrity_check")]], || true));
    assert_eq!(results(&g[0])[0].rows, vec![vec![Value::Text("ok".into())]]);
    let (_, cached) = b.memory().unwrap();
    assert!(cached <= 8 * CHUNK, "{cached} bytes cached after the batches");
    // Writes after the restore, and a damaged chunk named, not used.
    block_on(b.group(&store, 3, &[vec![q("DELETE FROM t WHERE k > 3000")]], || true));
    let g = block_on(b.group(&store, 3, &[vec![q("SELECT count(*) FROM t")]], || true));
    assert_eq!(results(&g[0])[0].rows, vec![vec![Value::Int(3000)]]);
    let k = o.keys().find(|k| k.starts_with("db/big/chunk/")).unwrap().clone();
    store.0.borrow_mut().objects.get_mut(&k).unwrap().0[100] ^= 1;
    let mut c = Shelf::new("big", small.clone());
    let g = block_on(c.group(&store, 4, &[vec![q("SELECT count(*), sum(length(v)) FROM t")]], || true));
    match &g[0] {
        Answer::Retry(e) => assert!(e.contains(&k[13..]) || e.contains("SHA-256"), "{e}"),
        // The damaged chunk was not one this read needs (a page freed by
        // the delete): the answer is right.
        Answer::Results(r) => assert_eq!(r[0].rows, vec![vec![Value::Int(3000), Value::Int(3000 * 1008)]]),
        other => panic!("{other:?}"),
    }
    store.0.borrow_mut().objects.get_mut(&k).unwrap().0[100] ^= 1;
    // With two chunks of cache a batch may hold eight (2 MiB): a scan of
    // 3 MiB is given up, `retry`, rather than hold all of it.
    let tiny = Config { limits: Limits { cache_bytes: 2 * CHUNK, ..Limits::default() }, ..small.clone() };
    let mut t = Shelf::new("big", tiny);
    let g = block_on(t.group(&store, 5, &[vec![q("SELECT count(*) FROM t WHERE length(v) > 0")]], || true));
    match &g[0] {
        Answer::Retry(e) => assert!(e.contains("more of the database"), "{e}"),
        other => panic!("{other:?}"),
    }
    assert!(t.memory().unwrap().1 <= 2 * CHUNK);
}

/// A region in memory, which a test can damage.
struct MemRegion(crate::vfs::Lock<Vec<u8>>);

impl crate::disk::Region for MemRegion {
    fn size(&self) -> u64 {
        self.0.with(|v| v.len() as u64)
    }
    fn read(&self, off: u64, buf: &mut [u8]) -> bool {
        self.0.with(|v| {
            let o = off as usize;
            buf.copy_from_slice(&v[o..o + buf.len()]);
        });
        true
    }
    fn write(&self, off: u64, buf: &[u8]) -> bool {
        self.0.with(|v| v[off as usize..off as usize + buf.len()].copy_from_slice(buf));
        true
    }
}

#[test]
fn the_disk_cache_serves_chunks_again_and_what_it_damages_is_fetched_from_the_store() {
    use crate::disk::Disk;
    use dbshard::table::CHUNK;
    use std::sync::Arc;
    let store = Fake::default();
    let mk = || Config { snap_every: 1, limits: Limits { cache_bytes: 2 * CHUNK, ..Limits::default() }, ..Config::default() };
    let mut a = Shelf::new("d", mk());
    block_on(a.group(&store, 1, &[vec![q("CREATE TABLE t (k INTEGER PRIMARY KEY, v BLOB)")]], || true));
    block_on(a.group(&store, 1, &[vec![q("WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < 3000) INSERT INTO t SELECT x, randomblob(1000) FROM n")]], || true));
    block_on(a.snapshot_if_due(&store)).unwrap().expect("a checkpoint");
    // A node with a disk of 64 slots: its first scan fetches every chunk
    // from the store; after a restart (the disk's map kept, as a new
    // database on the same node) none.
    let disk = Arc::new(Disk::new(MemRegion(crate::vfs::Lock::new(vec![0u8; 64 * CHUNK]))));
    let with = || Config { lower: Some(disk.clone()), ..mk() };
    let scan = |s: &mut Shelf, epoch| {
        let g = block_on(s.group(&store, epoch, &[vec![q("SELECT count(*), sum(length(v)) FROM t")]], || true));
        assert_eq!(results(&g[0])[0].rows, vec![vec![Value::Int(3000), Value::Int(3_000_000)]]);
    };
    let mut b = Shelf::new("d", with());
    let g0 = store.0.borrow().chunk_gets;
    scan(&mut b, 2);
    let first = store.0.borrow().chunk_gets - g0;
    assert!(first >= 10, "{first} chunks from the store");
    let (_, used, _, writes, _) = disk.counts();
    assert!(used as u64 >= first && writes >= first, "{used} slots used");
    let mut c = Shelf::new("d", with());
    let g1 = store.0.borrow().chunk_gets;
    scan(&mut c, 3);
    assert_eq!(store.0.borrow().chunk_gets - g1, 0, "all from the disk");
    // The disk damaged behind the node's back: those chunks come from the
    // store again, and the answer is right.
    if let Some(r) = disk_region(&disk) {
        r.0.with(|v| {
            for s in 0..64 {
                v[s * CHUNK + 4096 + 7] ^= 0x55;
            }
        });
    }
    let mut d = Shelf::new("d", with());
    let g2 = store.0.borrow().chunk_gets;
    scan(&mut d, 4);
    assert!(store.0.borrow().chunk_gets - g2 >= first - 1, "damaged chunks fetched again");
}

fn disk_region(d: &crate::disk::Disk<MemRegion>) -> Option<&MemRegion> {
    Some(d.region())
}
