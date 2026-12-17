//! Verified descriptor table of the capability ABI (`svc #2`): the only
//! things a task on that ABI can name. `guest/cap.rs` is the glue: it reads
//! the task's arguments, calls these, and makes the call each descriptor
//! allows (a link's bytes through the verified link table, `linktab.rs`; a
//! file's bytes from the read-only filesystem view, `vfs.rs`).
//!
//! A descriptor is one of: the three standard streams; a listener the task
//! was granted (`listen=NAME`), or a clone's copy of it; the accepting end
//! of a link it accepted, or the connecting end of one it opened
//! (`link=NAME`: the gateway); the frames of its own TCP (`tcp=own`: the
//! gateway); a directory it was granted (`dir=HOST::GUEST:ro`) or one
//! opened beneath it; a file opened beneath one. A directory granted
//! writable (`tmp=`: a run's ephemeral files, `guest/tmp.rs`) and what is
//! opened beneath it for writing carry a write right.
//!
//! Proven here, for every sequence of calls with any arguments:
//!
//! * **Confined to its directories.** Every directory or file a table holds
//!   is a canonical path (absolute; no empty, `.` or `..` component:
//!   `policy::canon`) at or beneath one of the directories the task was
//!   granted (`roots`). Every way a path gets in (`grant_dir`, `open`,
//!   `restore`) checks it at run time against the table's own roots, so no
//!   caller can add one that is not; `beneath` builds the path an open asks
//!   for from the directory descriptor it names, with the verified
//!   `policy::normalize`. (`wf`, `confined`.)
//! * **Writes only where a writable directory was granted.** A directory
//!   or file descriptor carries a path, a position and a write right, and
//!   the only change to one is its position (`set_pos`). Every descriptor
//!   with the write right is at or beneath a directory the task was
//!   granted writable (`wroots`, `grant_tmp`), checked at run time as
//!   every path is (`open`, `restore`); one granted read-only
//!   (`grant_dir`) never gives a write right to anything beneath it. The
//!   glue writes only through a descriptor with the right, and only to the
//!   run's own ephemeral store (`guest/tmp.rs`). (`wf`, `wconfined`.)
//! * **One slot at a time.** Each call changes at most the slot it names (or
//!   the lowest free one, for a new descriptor), and never changes what kind
//!   of thing a live slot is, or which listener or link it names; at most
//!   `MAX_FDS` slots (`slots.rs`).
//! * **A clone starts with nothing of its template's but what it may
//!   have.** `for_clone` keeps the numbers, drops every link end (its
//!   template's connections, either end) and network descriptor, and gives each listener only as the copy the
//!   caller names for it, or not at all.
//! * **A restored table holds only what the task may hold.** `restore`
//!   (a saved layer's table, from the layer store) takes every input: it
//!   gives back a table with no link end or network descriptor, whose listeners are among the
//!   layer's own, whose paths pass the same check as an open against the
//!   task's own roots, or nothing; and nothing past the table's bytes.
//! * **Only the gateway reaches the card.** A table is made knowing
//!   whether its task runs its own TCP (`tcp=own`: `owns`, fixed for the
//!   table's life); one that does not never holds `Fd::Net`, however it was
//!   made (`new`, `for_clone`, `restore`), so `net_claim`, `net_take`,
//!   `net_send` and `net_info`, which the glue makes only on `Fd::Net`, are
//!   the gateway's alone. (`wf`, `no_net`.)
//!
//! Trusted (the glue): which call is made with which descriptor's contents.
//! What it can reach that way is bounded here and in `linktab.rs`, which
//! answers a link or listener only for the task that holds it.

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

use crate::slots::Slots;

verus! {

/// The most descriptors a task holds (`nr::MAX_FDS`).
pub const MAX_FDS: usize = 256;

/// What a descriptor is.
pub enum Fd {
    /// Standard input: always at its end.
    Stdin,
    /// Standard output and error: the task's log.
    Stdout,
    Stderr,
    /// A listener it takes connections from: the listener's number.
    Listener { li: usize, nonblock: bool },
    /// The accepting end of a link.
    Link { id: usize, nonblock: bool },
    /// The connecting end of a link the task opened (`link=NAME` on its
    /// command line: the gateway), always non-blocking.
    Conn { id: usize },
    /// The frames of the TCP the task runs itself (`tcp=own`: the gateway).
    Net,
    /// A directory: granted (`name`: the guest name wasi-libc sees it as),
    /// or opened beneath one. `write`: what is beneath it may be created,
    /// written and removed through it.
    Dir { path: Vec<u8>, name: Option<Vec<u8>>, write: bool },
    /// A file opened beneath a directory, and where its next sequential
    /// read or write starts. `write`: it may be written (`append`: each
    /// write at its end).
    File { path: Vec<u8>, pos: u64, write: bool, append: bool },
}

/// A path the filesystem view takes as it is: `/`, or canonical.
pub open spec fn ok_path(p: Seq<u8>) -> bool {
    p == seq![47u8] || (p.len() > 1 && crate::policy::canon(p))
}

/// `p` is `r` or beneath it.
pub open spec fn under(p: Seq<u8>, r: Seq<u8>) -> bool {
    ||| r == seq![47u8]
    ||| p == r
    ||| (p.len() > r.len() && p.take(r.len() as int) == r && p[r.len() as int] == 47)
}

pub open spec fn inside(p: Seq<u8>, roots: Seq<Seq<u8>>) -> bool {
    exists|k: int| 0 <= k < roots.len() && #[trigger] under(p, roots[k])
}

/// What every path in a table is: canonical, at or beneath a root.
pub open spec fn admitted(p: Seq<u8>, roots: Seq<Seq<u8>>) -> bool {
    ok_path(p) && inside(p, roots)
}

pub open spec fn fd_ok(f: Fd, roots: Seq<Seq<u8>>) -> bool {
    match f {
        Fd::Dir { path, .. } => admitted(path@, roots),
        Fd::File { path, .. } => admitted(path@, roots),
        _ => true,
    }
}

/// A descriptor with the write right is at or beneath a writable root.
pub open spec fn wfd_ok(f: Fd, wroots: Seq<Seq<u8>>) -> bool {
    match f {
        Fd::Dir { path, write, .. } => write ==> inside(path@, wroots),
        Fd::File { path, write, .. } => write ==> inside(path@, wroots),
        _ => true,
    }
}

/// Every live slot of `s` is `wfd_ok`.
pub open spec fn wconfined(s: Seq<Option<Fd>>, wroots: Seq<Seq<u8>>) -> bool {
    forall|i: int| #![trigger s[i]] 0 <= i < s.len() && s[i] is Some ==> wfd_ok(s[i]->Some_0, wroots)
}

/// Every live slot of `s` is `fd_ok`.
pub open spec fn confined(s: Seq<Option<Fd>>, roots: Seq<Seq<u8>>) -> bool {
    forall|i: int| #![trigger s[i]] 0 <= i < s.len() && s[i] is Some ==> fd_ok(s[i]->Some_0, roots)
}

/// No slot of `s` is the network descriptor.
pub open spec fn no_net(s: Seq<Option<Fd>>) -> bool {
    forall|i: int| #![trigger s[i]] 0 <= i < s.len() && s[i] is Some ==> !(s[i]->Some_0 is Net)
}

/// `b` is `a` copied: the same kind, listener or link, and paths.
pub open spec fn same(a: Fd, b: Fd) -> bool {
    match (a, b) {
        (Fd::Stdin, Fd::Stdin) => true,
        (Fd::Stdout, Fd::Stdout) => true,
        (Fd::Stderr, Fd::Stderr) => true,
        (Fd::Listener { li: x, nonblock: m }, Fd::Listener { li: y, nonblock: n }) => x == y && m == n,
        (Fd::Link { id: x, nonblock: m }, Fd::Link { id: y, nonblock: n }) => x == y && m == n,
        (Fd::Conn { id: x }, Fd::Conn { id: y }) => x == y,
        (Fd::Net, Fd::Net) => true,
        (Fd::Dir { path: p, name: m, write: u }, Fd::Dir { path: q, name: n, write: w }) => p@ == q@ && u == w && match (m, n) {
            (Some(x), Some(y)) => x@ == y@,
            (None, None) => true,
            _ => false,
        },
        (Fd::File { path: p, pos: x, write: u, append: a }, Fd::File { path: q, pos: y, write: w, append: b }) => p@ == q@ && x == y && u == w && a == b,
        _ => false,
    }
}

/// The same kind of thing, naming the same listener, link or path (its
/// flags and position aside).
pub open spec fn same_thing(a: Fd, b: Fd) -> bool {
    match (a, b) {
        (Fd::Stdin, Fd::Stdin) => true,
        (Fd::Stdout, Fd::Stdout) => true,
        (Fd::Stderr, Fd::Stderr) => true,
        (Fd::Listener { li: x, .. }, Fd::Listener { li: y, .. }) => x == y,
        (Fd::Link { id: x, .. }, Fd::Link { id: y, .. }) => x == y,
        (Fd::Conn { id: x }, Fd::Conn { id: y }) => x == y,
        (Fd::Net, Fd::Net) => true,
        (Fd::Dir { path: p, .. }, Fd::Dir { path: q, .. }) => p@ == q@,
        (Fd::File { path: p, .. }, Fd::File { path: q, .. }) => p@ == q@,
        _ => false,
    }
}

/// `new` is `old` with `x` put in slot `i`, the lowest that was free (or
/// one past the end), and nothing else changed.
pub open spec fn put(old: Seq<Option<Fd>>, new: Seq<Option<Fd>>, i: int, x: Fd) -> bool {
    &&& 0 <= i <= old.len()
    &&& new.len() == if i < old.len() { old.len() } else { old.len() + 1 }
    &&& (i < old.len() ==> old[i] is None)
    &&& forall|j: int| 0 <= j < i ==> old[j] is Some
    &&& new[i] == Some(x)
    &&& forall|j: int| 0 <= j < old.len() && j != i ==> new[j] == old[j]
}

/// `p` passes `is_ok_path`.
fn is_ok_path(p: &[u8]) -> (r: bool)
    ensures
        r ==> ok_path(p@),
{
    let n = p.len();
    if n == 0 || p[0] != 47 {
        return false;
    }
    if n == 1 {
        assert(p@ =~= seq![47u8]);
        return true;
    }
    let mut i: usize = 0;
    while i < n
        invariant
            n == p@.len(),
            n > 1,
            i <= n,
            p@[0] == 47,
            forall|j: int|
                #![trigger p@[j]]
                0 <= j < i && p@[j] == 47 ==> {
                    &&& j + 1 < p@.len()
                    &&& p@[j + 1] != 47
                    &&& !crate::policy::is_dot(p@, j + 1)
                    &&& !crate::policy::is_dotdot(p@, j + 1)
                },
        decreases n - i,
    {
        if p[i] == 47 {
            if n - i < 2 {
                return false;
            }
            if p[i + 1] == 47 {
                return false;
            }
            if p[i + 1] == 46 && (n - i == 2 || p[i + 2] == 47) {
                return false;
            }
            if p[i + 1] == 46 && n - i > 2 && p[i + 2] == 46 && (n - i == 3 || p[i + 3] == 47) {
                return false;
            }
        }
        i += 1;
    }
    true
}

/// `p` is `r` or beneath it.
fn is_under(p: &[u8], r: &[u8]) -> (b: bool)
    ensures
        b ==> under(p@, r@),
{
    let pn = p.len();
    let rn = r.len();
    if rn == 1 && r[0] == 47 {
        assert(r@ =~= seq![47u8]);
        return true;
    }
    if pn < rn {
        return false;
    }
    let mut i: usize = 0;
    while i < rn
        invariant
            pn == p@.len(),
            rn == r@.len(),
            rn <= pn,
            i <= rn,
            forall|j: int| 0 <= j < i ==> p@[j] == r@[j],
        decreases rn - i,
    {
        if p[i] != r[i] {
            return false;
        }
        i += 1;
    }
    if pn == rn {
        assert(p@ =~= r@);
        return true;
    }
    if p[rn] == 47 {
        assert(p@.take(rn as int) =~= r@);
        true
    } else {
        false
    }
}

fn copy_bytes(v: &[u8]) -> (r: Vec<u8>)
    ensures
        r@ == v@,
{
    let mut out: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < v.len()
        invariant
            i <= v@.len(),
            out@ == v@.take(i as int),
        decreases v@.len() - i,
    {
        out.push(v[i]);
        i += 1;
        assert(out@ =~= v@.take(i as int));
    }
    assert(v@.take(v@.len() as int) =~= v@);
    out
}

proof fn lemma_inside_more(p: Seq<u8>, a: Seq<Seq<u8>>, b: Seq<Seq<u8>>)
    requires
        inside(p, a),
        a.len() <= b.len(),
        forall|k: int| 0 <= k < a.len() ==> b[k] == a[k],
    ensures
        inside(p, b),
{
    let k = choose|k: int| 0 <= k < a.len() && #[trigger] under(p, a[k]);
    assert(b[k] == a[k]);
    assert(under(p, b[k]));
}

proof fn lemma_confined_more(s: Seq<Option<Fd>>, a: Seq<Seq<u8>>, b: Seq<Seq<u8>>)
    requires
        confined(s, a),
        a.len() <= b.len(),
        forall|k: int| 0 <= k < a.len() ==> b[k] == a[k],
    ensures
        confined(s, b),
{
    assert forall|i: int| #![trigger s[i]] 0 <= i < s.len() && s[i] is Some implies fd_ok(s[i]->Some_0, b) by {
        match s[i]->Some_0 {
            Fd::Dir { path, .. } => lemma_inside_more(path@, a, b),
            Fd::File { path, .. } => lemma_inside_more(path@, a, b),
            _ => {},
        }
    }
}

proof fn lemma_wconfined_more(s: Seq<Option<Fd>>, a: Seq<Seq<u8>>, b: Seq<Seq<u8>>)
    requires
        wconfined(s, a),
        a.len() <= b.len(),
        forall|k: int| 0 <= k < a.len() ==> b[k] == a[k],
    ensures
        wconfined(s, b),
{
    assert forall|i: int| #![trigger s[i]] 0 <= i < s.len() && s[i] is Some implies wfd_ok(s[i]->Some_0, b) by {
        match s[i]->Some_0 {
            Fd::Dir { path, write, .. } => if write { lemma_inside_more(path@, a, b) },
            Fd::File { path, write, .. } => if write { lemma_inside_more(path@, a, b) },
            _ => {},
        }
    }
}

/// Reads byte `at` of `b`, and where the next starts.
fn rd_u8(b: &[u8], at: usize) -> (r: Option<(u8, usize)>)
    ensures
        r is Some ==> at < b@.len() && r->Some_0.1 == at + 1,
{
    if at < b.len() {
        Some((b[at], at + 1))
    } else {
        None
    }
}

fn rd_u16(b: &[u8], at: usize) -> (r: Option<(u16, usize)>)
    ensures
        r is Some ==> r->Some_0.1 <= b@.len() && r->Some_0.1 > at,
{
    let (lo, at) = rd_u8(b, at)?;
    let (hi, at) = rd_u8(b, at)?;
    Some(((lo as u16) | ((hi as u16) << 8u16), at))
}

/// A u16 length, then that many bytes.
fn rd_text(b: &[u8], at: usize) -> (r: Option<(Vec<u8>, usize)>)
    ensures
        r is Some ==> r->Some_0.1 <= b@.len() && r->Some_0.1 > at,
{
    let (n, at) = rd_u16(b, at)?;
    let n = n as usize;
    if n > b.len() - at {
        return None;
    }
    let end = at + n;
    let mut out: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < n
        invariant
            end == at + n,
            end <= b@.len(),
            i <= n,
        decreases n - i,
    {
        out.push(b[at + i]);
        i += 1;
    }
    Some((out, end))
}

fn rd_u64(b: &[u8], at: usize) -> (r: Option<(u64, usize)>)
    ensures
        r is Some ==> r->Some_0.1 <= b@.len() && r->Some_0.1 > at,
{
    if b.len() < 8 || at > b.len() - 8 {
        return None;
    }
    let end = at + 8;
    let mut v: u64 = 0;
    let mut k: usize = 0;
    while k < 8
        invariant
            end == at + 8,
            end <= b@.len(),
            k <= 8,
        decreases 8 - k,
    {
        v = v | ((b[at + k] as u64) << ((8 * k) as u64));
        k += 1;
    }
    Some((v, end))
}

/// A task's descriptors.
pub struct Caps {
    fds: Slots<Fd>,
    /// The directories it was granted, each `ok_path`: everything it opens
    /// is at or beneath one.
    roots: Vec<Vec<u8>>,
    /// Those of them granted writable (`grant_tmp`): everything it holds
    /// with the write right is at or beneath one.
    wroots: Vec<Vec<u8>>,
    /// The task runs its own TCP (`tcp=own`: the gateway). Only such a
    /// table holds `Fd::Net`.
    own: bool,
}

impl Caps {
    pub closed spec fn slots(self) -> Seq<Option<Fd>> {
        self.fds.seq()
    }

    pub closed spec fn rootv(self) -> Seq<Seq<u8>> {
        self.roots@.map_values(|r: Vec<u8>| r@)
    }

    pub closed spec fn wrootv(self) -> Seq<Seq<u8>> {
        self.wroots@.map_values(|r: Vec<u8>| r@)
    }

    /// The task runs its own TCP: set when the table is made, never after.
    pub closed spec fn owns(self) -> bool {
        self.own
    }

    pub closed spec fn inner(self) -> bool {
        &&& self.fds.wf()
        &&& self.fds.cap_of() <= MAX_FDS
        &&& self.fds.seq().len() <= self.fds.cap_of()
    }

    /// Holds for every table: what the functions below make, and keep.
    pub open spec fn wf(self) -> bool {
        &&& self.inner()
        &&& self.slots().len() <= MAX_FDS
        &&& confined(self.slots(), self.rootv())
        &&& wconfined(self.slots(), self.wrootv())
        &&& (!self.owns() ==> no_net(self.slots()))
    }

    /// A task's table at its start: its three standard streams. `own`:
    /// the task runs its own TCP, so may open its network descriptor.
    pub fn new(own: bool) -> (c: Caps)
        ensures
            c.wf(),
            c.owns() == own,
            c.rootv().len() == 0,
            c.slots() == seq![Some(Fd::Stdin), Some(Fd::Stdout), Some(Fd::Stderr)],
    {
        let mut v: Vec<Option<Fd>> = Vec::new();
        v.push(Some(Fd::Stdin));
        v.push(Some(Fd::Stdout));
        v.push(Some(Fd::Stderr));
        let roots: Vec<Vec<u8>> = Vec::new();
        let wroots: Vec<Vec<u8>> = Vec::new();
        assert(roots@.map_values(|r: Vec<u8>| r@) =~= Seq::<Seq<u8>>::empty());
        assert(wroots@.map_values(|r: Vec<u8>| r@) =~= Seq::<Seq<u8>>::empty());
        match Slots::from_vec(v, MAX_FDS) {
            Ok(fds) => {
                let c = Caps { fds, roots, wroots, own };
                assert(c.slots() =~= seq![Some(Fd::Stdin), Some(Fd::Stdout), Some(Fd::Stderr)]);
                c
            },
            Err(_) => {
                assert(false);
                Caps { fds: Slots::new(MAX_FDS), roots, wroots, own }
            },
        }
    }

    /// Nothing at all (a task between runs).
    pub fn none() -> (c: Caps)
        ensures
            c.wf(),
            c.slots().len() == 0,
            c.rootv().len() == 0,
            !c.owns(),
    {
        let roots: Vec<Vec<u8>> = Vec::new();
        let wroots: Vec<Vec<u8>> = Vec::new();
        assert(roots@.map_values(|r: Vec<u8>| r@) =~= Seq::<Seq<u8>>::empty());
        assert(wroots@.map_values(|r: Vec<u8>| r@) =~= Seq::<Seq<u8>>::empty());
        Caps { fds: Slots::new(0), roots, wroots, own: false }
    }

    /// One past the highest slot in use.
    pub fn len(&self) -> (n: usize)
        requires
            self.wf(),
        ensures
            n == self.slots().len(),
            n <= MAX_FDS,
    {
        self.fds.len()
    }

    /// Descriptor `fd`.
    pub fn get(&self, fd: u64) -> (r: Option<&Fd>)
        requires
            self.wf(),
        ensures
            r is Some <==> (fd < self.slots().len() && self.slots()[fd as int] is Some),
            r is Some ==> self.slots()[fd as int] == Some(*r.unwrap()),
    {
        if fd < MAX_FDS as u64 {
            self.fds.get(fd as usize)
        } else {
            None
        }
    }

    /// Put `x` in the lowest free slot.
    fn add(&mut self, x: Fd) -> (r: Option<usize>)
        requires
            old(self).wf(),
            fd_ok(x, old(self).rootv()),
            wfd_ok(x, old(self).wrootv()),
            x is Net ==> old(self).owns(),
        ensures
            final(self).wf(),
            final(self).owns() == old(self).owns(),
            final(self).rootv() == old(self).rootv(),
            final(self).wrootv() == old(self).wrootv(),
            final(self).roots@ == old(self).roots@,
            final(self).wroots@ == old(self).wroots@,
            r is Some ==> put(old(self).slots(), final(self).slots(), r->Some_0 as int, x),
            r is None ==> final(self).slots() == old(self).slots(),
    {
        let ghost s0 = self.fds.seq();
        let r = self.fds.insert(x);
        match r {
            Ok(i) => {
                let ghost s1 = self.fds.seq();
                assert(s1[i as int] == Some(x));
                assert forall|j: int| #![trigger s1[j]] 0 <= j < s1.len() && s1[j] is Some implies fd_ok(s1[j]->Some_0, self.rootv()) by {
                    if j != i {
                        assert(s1[j] == s0[j]);
                    }
                }
                assert forall|j: int| #![trigger s1[j]] 0 <= j < s1.len() && s1[j] is Some implies wfd_ok(s1[j]->Some_0, self.wrootv()) by {
                    if j != i {
                        assert(s1[j] == s0[j]);
                    }
                }
                Some(i)
            },
            Err(_) => None,
        }
    }

    /// Grant listener `li` (`listen=`), as the lowest free descriptor.
    pub fn grant_listener(&mut self, li: usize) -> (r: Option<usize>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).rootv() == old(self).rootv(),
            r is Some ==> put(old(self).slots(), final(self).slots(), r->Some_0 as int, Fd::Listener { li, nonblock: false }),
            r is None ==> final(self).slots() == old(self).slots(),
    {
        self.add(Fd::Listener { li, nonblock: false })
    }

    /// Grant directory `path` (`dir=HOST::GUEST:ro`: HOST in the task's
    /// view, GUEST its `name`), read-only, as the lowest free descriptor;
    /// everything beneath it becomes the task's to open. Nothing, if
    /// `path` is not canonical or the table is full.
    pub fn grant_dir(&mut self, path: Vec<u8>, name: Vec<u8>) -> (r: Option<usize>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).wrootv() == old(self).wrootv(),
            r is Some ==> ok_path(path@) && final(self).rootv() == old(self).rootv().push(path@),
            r is Some ==> {
                let s = final(self).slots();
                let i = r->Some_0 as int;
                &&& 0 <= i < s.len()
                &&& s[i] is Some
                &&& same(s[i]->Some_0, Fd::Dir { path, name: Some(name), write: false })
                &&& forall|j: int| 0 <= j < old(self).slots().len() && j != i ==> s[j] == old(self).slots()[j]
                &&& (i < old(self).slots().len() ==> old(self).slots()[i] is None)
            },
            r is None ==> final(self).slots() == old(self).slots() && final(self).rootv() == old(self).rootv(),
    {
        if !is_ok_path(path.as_slice()) {
            return None;
        }
        let ghost r0 = self.rootv();
        let ghost rs0 = self.roots@;
        let root = copy_bytes(path.as_slice());
        self.roots.push(root);
        let ghost r1 = self.rootv();
        assert(r1 =~= r0.push(path@));
        assert(under(path@, r1[r0.len() as int]));
        assert(inside(path@, r1));
        proof {
            lemma_confined_more(self.fds.seq(), r0, r1);
        }
        let r = self.add(Fd::Dir { path, name: Some(name), write: false });
        if r.is_none() {
            self.roots.pop();
            assert(self.roots@ =~= rs0);
            assert(self.rootv() =~= r0);
        }
        r
    }

    /// Grant directory `path` writable (`tmp=`: the run's ephemeral files,
    /// shown as `name`), as the lowest free descriptor: everything beneath
    /// it becomes the task's to open, and to open for writing. Nothing, if
    /// `path` is not canonical or the table is full.
    pub fn grant_tmp(&mut self, path: Vec<u8>, name: Vec<u8>) -> (r: Option<usize>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            r is Some ==> ok_path(path@) && final(self).rootv() == old(self).rootv().push(path@) && final(self).wrootv() == old(self).wrootv().push(path@),
            r is Some ==> {
                let s = final(self).slots();
                let i = r->Some_0 as int;
                &&& 0 <= i < s.len()
                &&& s[i] is Some
                &&& same(s[i]->Some_0, Fd::Dir { path, name: Some(name), write: true })
                &&& forall|j: int| 0 <= j < old(self).slots().len() && j != i ==> s[j] == old(self).slots()[j]
                &&& (i < old(self).slots().len() ==> old(self).slots()[i] is None)
            },
            r is None ==> final(self).slots() == old(self).slots() && final(self).rootv() == old(self).rootv() && final(self).wrootv() == old(self).wrootv(),
    {
        if !is_ok_path(path.as_slice()) {
            return None;
        }
        let ghost r0 = self.rootv();
        let ghost rs0 = self.roots@;
        let ghost w0 = self.wrootv();
        let ghost ws0 = self.wroots@;
        self.roots.push(copy_bytes(path.as_slice()));
        self.wroots.push(copy_bytes(path.as_slice()));
        let ghost r1 = self.rootv();
        let ghost w1 = self.wrootv();
        assert(r1 =~= r0.push(path@));
        assert(w1 =~= w0.push(path@));
        assert(under(path@, r1[r0.len() as int]));
        assert(under(path@, w1[w0.len() as int]));
        assert(inside(path@, r1));
        assert(inside(path@, w1));
        proof {
            lemma_confined_more(self.fds.seq(), r0, r1);
            lemma_wconfined_more(self.fds.seq(), w0, w1);
        }
        let r = self.add(Fd::Dir { path, name: Some(name), write: true });
        if r.is_none() {
            self.roots.pop();
            self.wroots.pop();
            assert(self.roots@ =~= rs0);
            assert(self.rootv() =~= r0);
            assert(self.wroots@ =~= ws0);
            assert(self.wrootv() =~= w0);
        }
        r
    }

    /// Set the non-blocking flag of listener or link `fd`. `Some(false)`:
    /// another kind, unchanged; `None`: no such descriptor.
    pub fn set_nonblock(&mut self, fd: u64, nb: bool) -> (r: Option<bool>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).rootv() == old(self).rootv(),
            r is None <==> (fd >= old(self).slots().len() || old(self).slots()[fd as int] is None),
            r != Some(true) ==> final(self).slots() == old(self).slots(),
            r == Some(true) ==> {
                &&& final(self).slots().len() == old(self).slots().len()
                &&& forall|j: int| 0 <= j < old(self).slots().len() && j != fd ==> final(self).slots()[j] == old(self).slots()[j]
                &&& match old(self).slots()[fd as int] {
                    Some(Fd::Listener { li, .. }) => final(self).slots()[fd as int] == Some(Fd::Listener { li, nonblock: nb }),
                    Some(Fd::Link { id, .. }) => final(self).slots()[fd as int] == Some(Fd::Link { id, nonblock: nb }),
                    _ => false,
                }
            },
    {
        if fd >= MAX_FDS as u64 {
            return None;
        }
        let i = fd as usize;
        let what: Option<(bool, usize)> = match self.fds.get(i) {
            Some(Fd::Listener { li, .. }) => Some((true, *li)),
            Some(Fd::Link { id, .. }) => Some((false, *id)),
            Some(_) => return Some(false),
            None => return None,
        };
        match what {
            Some((true, li)) => {
                let _ = self.fds.replace(i, Fd::Listener { li, nonblock: nb });
            },
            Some((false, id)) => {
                let _ = self.fds.replace(i, Fd::Link { id, nonblock: nb });
            },
            None => {},
        }
        Some(true)
    }

    /// Set file `fd`'s position. False, and nothing changed, if it is not
    /// a file.
    pub fn set_pos(&mut self, fd: u64, pos: u64) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).rootv() == old(self).rootv(),
            r <==> (fd < old(self).slots().len() && old(self).slots()[fd as int] is Some && old(self).slots()[fd as int]->Some_0 is File),
            !r ==> final(self).slots() == old(self).slots(),
            r ==> {
                &&& final(self).slots().len() == old(self).slots().len()
                &&& forall|j: int| 0 <= j < old(self).slots().len() && j != fd ==> final(self).slots()[j] == old(self).slots()[j]
                &&& match old(self).slots()[fd as int] {
                    Some(Fd::File { path, write, append, .. }) => final(self).slots()[fd as int] == Some(Fd::File { path, pos, write, append }),
                    _ => false,
                }
            },
    {
        if fd >= MAX_FDS as u64 {
            return false;
        }
        let i = fd as usize;
        match self.fds.get(i) {
            Some(Fd::File { .. }) => {},
            _ => return false,
        }
        let ghost s0 = self.fds.seq();
        let out = self.fds.replace(i, Fd::Stdin);
        match out {
            Some(Fd::File { path, write, append, .. }) => {
                let _ = self.fds.replace(i, Fd::File { path, pos, write, append });
                let ghost s2 = self.fds.seq();
                assert(s2 =~= s0.update(i as int, s2[i as int]));
                assert forall|j: int| #![trigger s2[j]] 0 <= j < s2.len() && s2[j] is Some implies fd_ok(s2[j]->Some_0, self.rootv()) by {
                    if j != i {
                        assert(s2[j] == s0[j]);
                    } else {
                        assert(fd_ok(s0[j]->Some_0, self.rootv()));
                    }
                }
                assert forall|j: int| #![trigger s2[j]] 0 <= j < s2.len() && s2[j] is Some implies wfd_ok(s2[j]->Some_0, self.wrootv()) by {
                    if j != i {
                        assert(s2[j] == s0[j]);
                    } else {
                        assert(wfd_ok(s0[j]->Some_0, self.wrootv()));
                    }
                }
                true
            },
            _ => {
                assert(false);
                false
            },
        }
    }

    /// The accepting end of link `id`, as the lowest free descriptor.
    pub fn accepted(&mut self, id: usize, nonblock: bool) -> (r: Option<usize>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).rootv() == old(self).rootv(),
            r is Some ==> put(old(self).slots(), final(self).slots(), r->Some_0 as int, Fd::Link { id, nonblock }),
            r is None ==> final(self).slots() == old(self).slots(),
    {
        self.add(Fd::Link { id, nonblock })
    }

    /// The connecting end of link `id`, as the lowest free descriptor.
    pub fn connected(&mut self, id: usize) -> (r: Option<usize>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).rootv() == old(self).rootv(),
            r is Some ==> put(old(self).slots(), final(self).slots(), r->Some_0 as int, Fd::Conn { id }),
            r is None ==> final(self).slots() == old(self).slots(),
    {
        self.add(Fd::Conn { id })
    }

    /// The task's own frames, as the lowest free descriptor; none unless
    /// the task runs its own TCP (`owns`).
    pub fn net(&mut self) -> (r: Option<usize>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).rootv() == old(self).rootv(),
            r is Some ==> old(self).owns(),
            r is Some ==> put(old(self).slots(), final(self).slots(), r->Some_0 as int, Fd::Net),
            r is None ==> final(self).slots() == old(self).slots(),
    {
        if !self.own {
            return None;
        }
        self.add(Fd::Net)
    }

    /// Does the table take `p` as a path (`admitted`)?
    pub fn admits(&self, p: &[u8]) -> (r: bool)
        requires
            self.wf(),
        ensures
            r ==> admitted(p@, self.rootv()),
    {
        if !is_ok_path(p) {
            return false;
        }
        let n = self.roots.len();
        let mut k: usize = 0;
        while k < n
            invariant
                n == self.roots@.len(),
                k <= n,
                ok_path(p@),
            decreases n - k,
        {
            if is_under(p, self.roots[k].as_slice()) {
                assert(self.rootv()[k as int] == self.roots@[k as int]@);
                assert(under(p@, self.rootv()[k as int]));
                return true;
            }
            k += 1;
        }
        false
    }

    /// Does the table take `p` as a path it may write (`admitted`, and at or
    /// beneath a writable root)?
    pub fn admits_write(&self, p: &[u8]) -> (r: bool)
        requires
            self.wf(),
        ensures
            r ==> admitted(p@, self.rootv()) && inside(p@, self.wrootv()),
    {
        if !self.admits(p) {
            return false;
        }
        let n = self.wroots.len();
        let mut k: usize = 0;
        while k < n
            invariant
                n == self.wroots@.len(),
                k <= n,
                admitted(p@, self.rootv()),
            decreases n - k,
        {
            if is_under(p, self.wroots[k].as_slice()) {
                assert(self.wrootv()[k as int] == self.wroots@[k as int]@);
                assert(under(p@, self.wrootv()[k as int]));
                return true;
            }
            k += 1;
        }
        false
    }

    /// The path `rel` names beneath directory `fd`: `rel` resolved from the
    /// directory as if it were the root (`policy::normalize`), so never
    /// above it. `Err(true)`: `fd` is not a directory; `Err(false)`: no such
    /// descriptor.
    pub fn beneath(&self, fd: u64, rel: &[u8]) -> (r: Result<Vec<u8>, bool>)
        requires
            self.wf(),
        ensures
            r == Err::<Vec<u8>, bool>(false) <==> (fd >= self.slots().len() || self.slots()[fd as int] is None),
            r == Err::<Vec<u8>, bool>(true) <==> (fd < self.slots().len() && self.slots()[fd as int] is Some && !(self.slots()[fd as int]->Some_0 is Dir)),
    {
        let base: &Vec<u8> = match self.get(fd) {
            Some(Fd::Dir { path, .. }) => path,
            Some(_) => return Err(true),
            None => return Err(false),
        };
        let mut q: Vec<u8> = Vec::new();
        q.push(47u8);
        let mut i: usize = 0;
        while i < rel.len()
            invariant
                i <= rel@.len(),
            decreases rel@.len() - i,
        {
            q.push(rel[i]);
            i += 1;
        }
        let rn = crate::policy::normalize(q.as_slice());
        if rn.len() == 1 {
            return Ok(copy_bytes(base.as_slice()));
        }
        if base.len() == 1 {
            return Ok(rn);
        }
        let mut out = copy_bytes(base.as_slice());
        let mut j: usize = 0;
        while j < rn.len()
            invariant
                j <= rn@.len(),
            decreases rn@.len() - j,
        {
            out.push(rn[j]);
            j += 1;
        }
        Ok(out)
    }

    /// Open `path` (from `beneath`) as a directory or a file, as the
    /// lowest free descriptor: with the write right if `write` (and, for a
    /// file, `append`). `Err(true)`: not a path this table takes
    /// (`admits`), or, with `write`, not one it may write
    /// (`admits_write`); `Err(false)`: the table is full.
    pub fn open(&mut self, path: Vec<u8>, dir: bool, write: bool, append: bool) -> (r: Result<usize, bool>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).rootv() == old(self).rootv(),
            final(self).wrootv() == old(self).wrootv(),
            r is Ok ==> admitted(path@, old(self).rootv()),
            r is Ok && write ==> inside(path@, old(self).wrootv()),
            r is Ok ==> {
                let s = final(self).slots();
                let i = r->Ok_0 as int;
                &&& 0 <= i < s.len()
                &&& s[i] is Some
                &&& (dir ==> same(s[i]->Some_0, Fd::Dir { path, name: None, write }))
                &&& (!dir ==> same(s[i]->Some_0, Fd::File { path, pos: 0, write, append: write && append }))
                &&& forall|j: int| 0 <= j < old(self).slots().len() && j != i ==> s[j] == old(self).slots()[j]
                &&& (i < old(self).slots().len() ==> old(self).slots()[i] is None)
            },
            r is Err ==> final(self).slots() == old(self).slots(),
    {
        if !self.admits(path.as_slice()) {
            return Err(true);
        }
        if write && !self.admits_write(path.as_slice()) {
            return Err(true);
        }
        let ghost pv = path@;
        let x = if dir { Fd::Dir { path, name: None, write } } else { Fd::File { path, pos: 0, write, append: write && append } };
        match self.add(x) {
            Some(i) => Ok(i),
            None => Err(false),
        }
    }

    /// Close descriptor `fd`: what it was, or `None` if nothing.
    pub fn close(&mut self, fd: u64) -> (r: Option<Fd>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).rootv() == old(self).rootv(),
            final(self).wrootv() == old(self).wrootv(),
            final(self).slots().len() == old(self).slots().len(),
            r is Some <==> (fd < old(self).slots().len() && old(self).slots()[fd as int] is Some),
            r is Some ==> old(self).slots()[fd as int] == r && final(self).slots()[fd as int] is None,
            forall|j: int| 0 <= j < old(self).slots().len() && j != fd ==> final(self).slots()[j] == old(self).slots()[j],
    {
        if fd >= MAX_FDS as u64 {
            return None;
        }
        let ghost s0 = self.fds.seq();
        let r = self.fds.remove(fd as usize);
        let ghost s1 = self.fds.seq();
        assert forall|j: int| #![trigger s1[j]] 0 <= j < s1.len() && s1[j] is Some implies fd_ok(s1[j]->Some_0, self.rootv()) by {
            assert(s1[j] == s0[j]);
        }
        assert forall|j: int| #![trigger s1[j]] 0 <= j < s1.len() && s1[j] is Some implies wfd_ok(s1[j]->Some_0, self.wrootv()) by {
            assert(s1[j] == s0[j]);
        }
        r
    }

    /// The listeners it holds, slot by slot (for the caller to name each
    /// one's copy for `for_clone`).
    pub fn listener_ids(&self) -> (v: Vec<usize>)
        requires
            self.wf(),
    {
        let n = self.fds.len();
        let mut v: Vec<usize> = Vec::new();
        let mut i: usize = 0;
        while i < n
            invariant
                n == self.fds.seq().len(),
                i <= n,
                self.fds.wf(),
            decreases n - i,
        {
            if let Some(Fd::Listener { li, .. }) = self.fds.get(i) {
                v.push(*li);
            }
            i += 1;
        }
        v
    }

    fn copy_wroots(&self) -> (r: Vec<Vec<u8>>)
        ensures
            r@.map_values(|x: Vec<u8>| x@) == self.wrootv(),
    {
        let n = self.wroots.len();
        let mut out: Vec<Vec<u8>> = Vec::new();
        let mut k: usize = 0;
        while k < n
            invariant
                n == self.wroots@.len(),
                k <= n,
                out@.len() == k,
                forall|j: int| 0 <= j < k ==> out@[j]@ == self.wroots@[j]@,
            decreases n - k,
        {
            out.push(copy_bytes(self.wroots[k].as_slice()));
            k += 1;
        }
        assert(out@.map_values(|x: Vec<u8>| x@) =~= self.wrootv());
        out
    }

    fn copy_roots(&self) -> (r: Vec<Vec<u8>>)
        ensures
            r@.map_values(|x: Vec<u8>| x@) == self.rootv(),
    {
        let n = self.roots.len();
        let mut out: Vec<Vec<u8>> = Vec::new();
        let mut k: usize = 0;
        while k < n
            invariant
                n == self.roots@.len(),
                k <= n,
                out@.len() == k,
                forall|j: int| 0 <= j < k ==> out@[j]@ == self.roots@[j]@,
            decreases n - k,
        {
            out.push(copy_bytes(self.roots[k].as_slice()));
            k += 1;
        }
        assert(out@.map_values(|x: Vec<u8>| x@) =~= self.rootv());
        out
    }

    /// A clone's table (from its template's, as it froze): the same
    /// numbers, every link end dropped, each listener as the copy `copies`
    /// names for it (its first `(template's, copy)` pair) or dropped, and
    /// everything else copied.
    pub fn for_clone(&self, copies: &[(usize, usize)], own: bool) -> (c: Caps)
        requires
            self.wf(),
        ensures
            c.wf(),
            c.owns() == own,
            c.rootv() == self.rootv(),
            c.wrootv() == self.wrootv(),
            c.slots().len() == self.slots().len(),
            forall|i: int| #![trigger c.slots()[i]] 0 <= i < c.slots().len() ==> match self.slots()[i] {
                None => c.slots()[i] is None,
                Some(Fd::Link { .. }) | Some(Fd::Conn { .. }) | Some(Fd::Net) => c.slots()[i] is None,
                Some(Fd::Listener { li, nonblock }) => match c.slots()[i] {
                    Some(f) => exists|k: int| 0 <= k < copies@.len() && copies@[k].0 == li && f == Fd::Listener { li: #[trigger] copies@[k].1, nonblock },
                    None => forall|k: int| 0 <= k < copies@.len() ==> #[trigger] copies@[k].0 != li,
                },
                Some(f) => c.slots()[i] is Some && same(f, c.slots()[i]->Some_0),
            },
    {
        let n = self.fds.len();
        let ghost s = self.fds.seq();
        let mut v: Vec<Option<Fd>> = Vec::new();
        let mut i: usize = 0;
        while i < n
            invariant
                n == s.len(),
                s == self.fds.seq(),
                self.wf(),
                i <= n,
                v@.len() == i,
                forall|j: int| #![trigger v@[j]] 0 <= j < i ==> match s[j] {
                    None => v@[j] is None,
                    Some(Fd::Link { .. }) | Some(Fd::Conn { .. }) | Some(Fd::Net) => v@[j] is None,
                    Some(Fd::Listener { li, nonblock }) => match v@[j] {
                        Some(f) => exists|k: int| 0 <= k < copies@.len() && copies@[k].0 == li && f == Fd::Listener { li: #[trigger] copies@[k].1, nonblock },
                        None => forall|k: int| 0 <= k < copies@.len() ==> #[trigger] copies@[k].0 != li,
                    },
                    Some(f) => v@[j] is Some && same(f, v@[j]->Some_0),
                },
                confined(v@, self.rootv()),
                wconfined(v@, self.wrootv()),
            decreases n - i,
        {
            let x: Option<Fd> = match self.fds.get(i) {
                None => None,
                Some(Fd::Stdin) => Some(Fd::Stdin),
                Some(Fd::Stdout) => Some(Fd::Stdout),
                Some(Fd::Stderr) => Some(Fd::Stderr),
                Some(Fd::Link { .. }) | Some(Fd::Conn { .. }) | Some(Fd::Net) => None,
                Some(Fd::Listener { li, nonblock }) => {
                    let mut found: Option<usize> = None;
                    let mut k: usize = 0;
                    while k < copies.len() && found.is_none()
                        invariant
                            k <= copies@.len(),
                            found is None ==> forall|m: int| 0 <= m < k ==> #[trigger] copies@[m].0 != *li,
                            found is Some ==> exists|m: int| 0 <= m < copies@.len() && copies@[m].0 == *li && found->Some_0 == #[trigger] copies@[m].1,
                        decreases copies@.len() - k,
                    {
                        if copies[k].0 == *li {
                            found = Some(copies[k].1);
                        }
                        k += 1;
                    }
                    match found {
                        Some(c) => Some(Fd::Listener { li: c, nonblock: *nonblock }),
                        None => None,
                    }
                },
                Some(Fd::Dir { path, name, write }) => {
                    let nm = match name {
                        Some(n) => Some(copy_bytes(n.as_slice())),
                        None => None,
                    };
                    Some(Fd::Dir { path: copy_bytes(path.as_slice()), name: nm, write: *write })
                },
                Some(Fd::File { path, pos, write, append }) => Some(Fd::File { path: copy_bytes(path.as_slice()), pos: *pos, write: *write, append: *append }),
            };
            let ghost v0 = v@;
            v.push(x);
            assert(v@ =~= v0.push(x));
            assert(v@[i as int] == x);
            assert(fd_ok(s[i as int]->Some_0, self.rootv()) || s[i as int] is None);
            assert(wfd_ok(s[i as int]->Some_0, self.wrootv()) || s[i as int] is None);
            proof {
                match s[i as int] {
                    Some(Fd::Dir { path, name, .. }) => {
                        assert(x is Some);
                        assert(x->Some_0 is Dir);
                        assert(same(s[i as int]->Some_0, x->Some_0));
                    },
                    Some(Fd::File { .. }) => {
                        assert(same(s[i as int]->Some_0, x->Some_0));
                    },
                    Some(Fd::Listener { li, nonblock }) => {
                        if x is Some {
                            assert(exists|k: int| 0 <= k < copies@.len() && copies@[k].0 == li && x->Some_0 == Fd::Listener { li: #[trigger] copies@[k].1, nonblock });
                        } else {
                            assert(forall|k: int| 0 <= k < copies@.len() ==> #[trigger] copies@[k].0 != li);
                        }
                    },
                    Some(Fd::Stdin) => {
                        assert(x == Some(Fd::Stdin));
                    },
                    _ => {},
                }
            }
            assert(match s[i as int] {
                None => x is None,
                Some(Fd::Link { .. }) | Some(Fd::Conn { .. }) | Some(Fd::Net) => x is None,
                Some(Fd::Listener { li, nonblock }) => match x {
                    Some(f) => exists|k: int| 0 <= k < copies@.len() && copies@[k].0 == li && f == Fd::Listener { li: #[trigger] copies@[k].1, nonblock },
                    None => forall|k: int| 0 <= k < copies@.len() ==> #[trigger] copies@[k].0 != li,
                },
                Some(f) => x is Some && same(f, x->Some_0),
            });
            assert(forall|j: int| 0 <= j < i ==> v@[j] == v0[j]);
            i += 1;
        }
        let roots = self.copy_roots();
        let wroots = self.copy_wroots();
        match Slots::from_vec(v, MAX_FDS) {
            Ok(fds) => Caps { fds, roots, wroots, own },
            Err(_) => {
                assert(false);
                Caps { fds: Slots::new(MAX_FDS), roots, wroots, own }
            },
        }
    }

    /// A table from a saved layer's bytes (`cap.rs`'s `saved`), with this
    /// table's roots (the task's own grants, made before): its listeners
    /// `listeners` (the layer's own). `None` if the bytes are not a table,
    /// or name a listener not among `listeners`, or a path this table
    /// would not take (`admits`), or go on past it.
    pub fn restore(&self, b: &[u8], listeners: &[usize]) -> (r: Option<Caps>)
        requires
            self.wf(),
        ensures
            r is Some ==> {
                let c = r->Some_0;
                &&& c.wf()
                &&& c.owns() == self.owns()
                &&& c.rootv() == self.rootv()
                &&& c.wrootv() == self.wrootv()
                &&& forall|i: int| #![trigger c.slots()[i]] 0 <= i < c.slots().len() && c.slots()[i] is Some ==> match c.slots()[i]->Some_0 {
                    Fd::Link { .. } | Fd::Conn { .. } | Fd::Net => false,
                    Fd::Listener { li, .. } => listeners@.contains(li),
                    _ => true,
                }
            },
    {
        let (n, mut at) = rd_u16(b, 0)?;
        let n = n as usize;
        if n > MAX_FDS {
            return None;
        }
        let mut v: Vec<Option<Fd>> = Vec::new();
        let mut i: usize = 0;
        while i < n
            invariant
                self.wf(),
                n <= MAX_FDS,
                i <= n,
                at <= b@.len(),
                v@.len() == i,
                confined(v@, self.rootv()),
                wconfined(v@, self.wrootv()),
                forall|j: int| #![trigger v@[j]] 0 <= j < i && v@[j] is Some ==> match v@[j]->Some_0 {
                    Fd::Link { .. } | Fd::Conn { .. } | Fd::Net => false,
                    Fd::Listener { li, .. } => listeners@.contains(li),
                    _ => true,
                },
            decreases n - i,
        {
            let (tag, a1) = rd_u8(b, at)?;
            at = a1;
            let x: Option<Fd> = if tag == 0 {
                None
            } else if tag == 1 {
                Some(Fd::Stdin)
            } else if tag == 2 {
                Some(Fd::Stdout)
            } else if tag == 3 {
                Some(Fd::Stderr)
            } else if tag == 4 {
                let (ord, a2) = rd_u8(b, at)?;
                let (nb, a3) = rd_u8(b, a2)?;
                at = a3;
                let ord = ord as usize;
                if ord >= listeners.len() {
                    return None;
                }
                let li = listeners[ord];
                assert(listeners@.contains(li));
                Some(Fd::Listener { li, nonblock: nb != 0 })
            } else if tag == 5 || tag == 7 {
                let (path, a2) = rd_text(b, at)?;
                let (has, a3) = rd_u8(b, a2)?;
                at = a3;
                let name = if has != 0 {
                    let (nm, a4) = rd_text(b, at)?;
                    at = a4;
                    Some(nm)
                } else {
                    None
                };
                if !self.admits(path.as_slice()) {
                    return None;
                }
                // Tag 7: a directory with the write right (`grant_tmp`'s,
                // or one opened beneath it).
                let write = tag == 7;
                if write && !self.admits_write(path.as_slice()) {
                    return None;
                }
                Some(Fd::Dir { path, name, write })
            } else if tag == 6 {
                let (path, a2) = rd_text(b, at)?;
                let (pos, a3) = rd_u64(b, a2)?;
                at = a3;
                if !self.admits(path.as_slice()) {
                    return None;
                }
                Some(Fd::File { path, pos, write: false, append: false })
            } else {
                return None;
            };
            let ghost v0 = v@;
            v.push(x);
            assert(v@ =~= v0.push(x));
            i += 1;
        }
        if at != b.len() {
            return None;
        }
        let roots = self.copy_roots();
        let wroots = self.copy_wroots();
        match Slots::from_vec(v, MAX_FDS) {
            Ok(fds) => Some(Caps { fds, roots, wroots, own: self.own }),
            Err(_) => None,
        }
    }
}

} // verus!
