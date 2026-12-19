#!/usr/bin/env python3
"""Planted bugs: each one changes the lease or the log in a way that would
lose a commit, show a stale read, let two nodes own a database, or take
a page table's object that is not the one named, and the tests
(src/tests.rs, src/table_tests.rs) must fail with it. Run from this directory:

    python3 planted.py [TARGET]        # TARGET defaults to x86_64-unknown-linux-gnu
"""
import os
import subprocess
import sys

TARGET = sys.argv[1] if len(sys.argv) > 1 else "x86_64-unknown-linux-gnu"

BUGS = [
    ("takes over after half a lease", "src/lease.rs",
     "if now.saturating_sub(seen.since) < wait {",
     "if now.saturating_sub(seen.since) < wait / 2 {"),
    ("counts its lease from the answer, not from sending", "src/lease.rs",
     "                self.pending = None;\n                self.mine(&b, etag, sent)",
     "                self.pending = None;\n                self.mine(&b, etag, env.now_ms())"),
    ("no margin for clocks that run at different rates", "src/lease.rs",
     "let valid_until = sent + self.cfg.lease_ms - self.cfg.margin_ms();",
     "let valid_until = sent + self.cfg.lease_ms + self.cfg.margin_ms();"),
    ("takes a lease as gone when told any run is gone", "src/lease.rs",
     "seen.body.as_ref().is_some_and(|b| b.owner == node && node != self.me)",
     "seen.body.as_ref().is_some_and(|_| node != self.me)"),
    ("counts every other node's lease as gone, whatever its address", "src/lease.rs",
     "b.owner != self.me && self.addr.is_some() && b.addr == self.addr",
     "b.owner != self.me"),
    ("takes over without giving the warming node its lease first", "src/lease.rs",
     "if wait > 0 && self.claim.as_ref().is_some_and(|c| c.epoch == epoch && c.node != self.me) {",
     "if false {"),
    ("a standby takes a database its owner gave up idle", "src/lease.rs",
     "State::Other(Seen { body: Some(b), .. }) if self.live_only && b.lease_ms == 0 => Ok(()),",
     "State::Other(Seen { body: Some(b), .. }) if self.live_only && b.lease_ms == u64::MAX => Ok(()),"),
    ("opens a database without sealing its log", "src/log.rs",
     "        log.seal(env, epoch, &mut out).await?;\n",
     "        log.epoch = epoch;\n"),
    ("a warming node serves without reading what was added since it restored", "src/log.rs",
     "                self.head = Self::take(out, &b, key, seq, &self.head)?;\n                self.next = seq + 1;",
     "                let _ = (b, key, seq);"),
    ("takes a number someone else holds as its own commit", "src/log.rs",
     "Ok(Some(other)) => return Err(Taken(other)),",
     "Ok(Some(_)) => return Ok(()),"),
    ("restores records that do not follow the one before", "src/log.rs",
     "if &r.prev != prev {",
     "if false && &r.prev != prev {"),
    ("restores past a missing record", "src/log.rs",
     "Some(_) => return Err(Error::Broken(format!(\"{}: missing (the next is {key})\", log_key(prefix, next)))),",
     "Some(s) => next = s,"),
    ("keeps a chunk without checking it is the one of that name", "src/table.rs",
     "    b.len() == CHUNK && &sha256(&[b]) == h\n",
     "    b.len() == CHUNK\n"),
    ("takes a leaf without checking it is the one of that name", "src/table.rs",
     "    if &sha256(&[b]) != want {",
     "    if false && &sha256(&[b]) != want {"),
    ("drops from the overlay a page written while the checkpoint was built", "src/table.rs",
     "plan.pages.get(p).map_or(true, |(pw, _)| pw != w)",
     "plan.pages.get(p).is_none()"),
    ("reads the table's old bytes past where the database shrank", "src/table.rs",
     "self.low.min(self.table.size).saturating_sub(start)",
     "self.table.size.saturating_sub(start)"),
    ("uses a chunk from the disk without checking it", "src/table.rs",
     "        if !chunk_ok(&b, h) {\n            self.lower_bad += 1;",
     "        if false {\n            self.lower_bad += 1;"),
    ("folds the old chunk's bytes past where the database shrank", "src/table.rs",
     "let keep = self.low.min(self.base.size).min(self.size).saturating_sub(cs)",
     "let keep = self.base.size.min(self.size).saturating_sub(cs)"),
]


def main():
    caught = 0
    for name, path, old, new in BUGS:
        src = open(path).read()
        assert src.count(old) == 1, f"{name}: the code it changes is not there once"
        open(path, "w").write(src.replace(old, new))
        try:
            r = subprocess.run(["cargo", "test", "--release", "-q", "--target", TARGET],
                               capture_output=True, text=True)
        finally:
            open(path, "w").write(src)
        ok = r.returncode != 0 and "test result: FAILED" in r.stdout + r.stderr
        caught += ok
        print(f"{'caught ' if ok else 'MISSED '} {name}", flush=True)
    print(f"{caught} of {len(BUGS)} planted bugs caught")
    sys.exit(0 if caught == len(BUGS) else 1)


if __name__ == "__main__":
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    main()
