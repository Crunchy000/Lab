//! The messages between nodes, each sent as a 4-byte length, a 1-byte kind
//! and its fields, little-endian.
//!
//! The primary connects to each replica and sends on that connection; the
//! replica answers on it. TCP keeps everything in order.

pub const MAX_MSG: usize = 512 << 20;

/// One commit on the primary: its position in the log, the term of the
/// primary that made it (bumped by each promotion), and its WAL frames
/// (24-byte header and page each).
#[derive(Clone)]
pub struct Batch {
    pub lsn: u64,
    pub term: u64,
    pub frames: Vec<u8>,
}

pub enum Msg {
    /// From the primary: the batches after (`prev_lsn`, `prev_term`), which
    /// the replica takes only if its log ends exactly there. No batches: a
    /// heartbeat, and a check of where the replica's log ends.
    /// `prev_chain` is the primary's chain hash at `prev_lsn` (all zeros:
    /// not known). `commit`: the last position a read may show (durable
    /// mode: what the archive holds; write-all: what every node of the
    /// set holds), 0 otherwise. `lease` (write-all): the `seq` of this
    /// replica's latest `Ack` the primary has, as a grant of a read lease
    /// timed from that `Ack`; 0: none (the replica is not in the set).
    /// `out` (write-all): the nodes the primary has removed from the set
    /// and not yet taken back, one bit per node id, which each replica
    /// keeps on its disk for when it is primary itself.
    Append { term: u64, leader: u8, seq: u64, prev_lsn: u64, prev_term: u64, prev_chain: [u8; 32], commit: u64, lease: u64, out: u64, batches: Vec<Batch> },
    /// The replica's log ends at `lsn`, durably, and matches the primary's;
    /// `chain` is its running hash of every batch up to `lsn`. `settled`
    /// (write-all): it has followed this term long enough that every lease
    /// an older primary granted has run out, so the primary may count it.
    Ack { term: u64, from: u8, seq: u64, lsn: u64, chain: [u8; 32], settled: bool },
    /// The replica's log does not end at the `prev` asked; it ends at
    /// (`last_lsn`, `last_term`). Also the answer to a stale term: an old
    /// primary that hears a newer term stops being the primary.
    /// `diverged`: it does end there, but its chain hash differs from the
    /// one the primary sent, so only a snapshot can repair it.
    Nack { term: u64, from: u8, seq: u64, last_lsn: u64, last_term: u64, diverged: bool },
    /// The whole database at (`lsn`, `lsn_term`): for a replica whose log
    /// the primary can no longer extend (too far behind, or it holds
    /// commits the primary does not).
    Snapshot { term: u64, leader: u8, seq: u64, lsn: u64, lsn_term: u64, chain: [u8; 32], data: Vec<u8> },
}

struct W<'a>(&'a mut Vec<u8>);
impl W<'_> {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn bytes(&mut self, b: &[u8]) {
        self.u64(b.len() as u64);
        self.0.extend_from_slice(b);
    }
    fn raw(&mut self, b: &[u8; 32]) {
        self.0.extend_from_slice(b);
    }
}

/// Append `m`, framed, to `out`.
pub fn encode(m: &Msg, out: &mut Vec<u8>) {
    let at = out.len();
    out.extend_from_slice(&[0; 4]);
    let mut w = W(out);
    match m {
        Msg::Append { term, leader, seq, prev_lsn, prev_term, prev_chain, commit, lease, out, batches } => {
            w.u8(1);
            w.u64(*term);
            w.u8(*leader);
            w.u64(*seq);
            w.u64(*prev_lsn);
            w.u64(*prev_term);
            w.raw(prev_chain);
            w.u64(*commit);
            w.u64(*lease);
            w.u64(*out);
            w.u64(batches.len() as u64);
            for b in batches {
                w.u64(b.lsn);
                w.u64(b.term);
                w.bytes(&b.frames);
            }
        }
        Msg::Ack { term, from, seq, lsn, chain, settled } => {
            w.u8(2);
            w.u64(*term);
            w.u8(*from);
            w.u64(*seq);
            w.u64(*lsn);
            w.raw(chain);
            w.u8(*settled as u8);
        }
        Msg::Nack { term, from, seq, last_lsn, last_term, diverged } => {
            w.u8(3);
            w.u64(*term);
            w.u8(*from);
            w.u64(*seq);
            w.u64(*last_lsn);
            w.u64(*last_term);
            w.u8(*diverged as u8);
        }
        Msg::Snapshot { term, leader, seq, lsn, lsn_term, chain, data } => {
            w.u8(6);
            w.u64(*term);
            w.u8(*leader);
            w.u64(*seq);
            w.u64(*lsn);
            w.u64(*lsn_term);
            w.raw(chain);
            w.bytes(data);
        }
    }
    let n = (out.len() - at - 4) as u32;
    out[at..at + 4].copy_from_slice(&n.to_le_bytes());
}

/// Append an `Append` built from borrowed batches (the primary's ring),
/// without copying them into a `Msg` first.
#[allow(clippy::too_many_arguments)]
pub fn encode_append(term: u64, leader: u8, seq: u64, prev: (u64, u64), prev_chain: &[u8; 32], commit: u64, lease: u64, set_out: u64, batches: &[&Batch], out: &mut Vec<u8>) {
    let at = out.len();
    out.extend_from_slice(&[0; 4]);
    let mut w = W(out);
    w.u8(1);
    w.u64(term);
    w.u8(leader);
    w.u64(seq);
    w.u64(prev.0);
    w.u64(prev.1);
    w.raw(prev_chain);
    w.u64(commit);
    w.u64(lease);
    w.u64(set_out);
    w.u64(batches.len() as u64);
    for b in batches {
        w.u64(b.lsn);
        w.u64(b.term);
        w.bytes(&b.frames);
    }
    let n = (out.len() - at - 4) as u32;
    out[at..at + 4].copy_from_slice(&n.to_le_bytes());
}

struct R<'a> {
    b: &'a [u8],
    at: usize,
}
impl R<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], String> {
        if self.b.len() - self.at < n {
            return Err("message cut short".into());
        }
        let s = &self.b[self.at..self.at + n];
        self.at += n;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn raw(&mut self) -> Result<[u8; 32], String> {
        Ok(self.take(32)?.try_into().unwrap())
    }
    fn bytes(&mut self) -> Result<Vec<u8>, String> {
        let n = self.u64()?;
        if n > MAX_MSG as u64 {
            return Err("field too long".into());
        }
        Ok(self.take(n as usize)?.to_vec())
    }
}

/// Take one whole message off the front of `buf`, if there is one.
pub fn decode(buf: &mut Vec<u8>, at: &mut usize) -> Result<Option<Msg>, String> {
    let avail = &buf[*at..];
    if avail.len() < 4 {
        return Ok(None);
    }
    let n = u32::from_le_bytes(avail[..4].try_into().unwrap()) as usize;
    if n > MAX_MSG {
        return Err(format!("message of {n} bytes"));
    }
    if avail.len() < 4 + n {
        return Ok(None);
    }
    let mut r = R { b: &avail[4..4 + n], at: 0 };
    let m = match r.u8()? {
        1 => {
            let (term, leader, seq, prev_lsn, prev_term, prev_chain, commit, lease, out) = (r.u64()?, r.u8()?, r.u64()?, r.u64()?, r.u64()?, r.raw()?, r.u64()?, r.u64()?, r.u64()?);
            let k = r.u64()?;
            let mut batches = Vec::new();
            for _ in 0..k {
                batches.push(Batch { lsn: r.u64()?, term: r.u64()?, frames: r.bytes()? });
            }
            Msg::Append { term, leader, seq, prev_lsn, prev_term, prev_chain, commit, lease, out, batches }
        }
        2 => Msg::Ack { term: r.u64()?, from: r.u8()?, seq: r.u64()?, lsn: r.u64()?, chain: r.raw()?, settled: r.u8()? != 0 },
        3 => Msg::Nack { term: r.u64()?, from: r.u8()?, seq: r.u64()?, last_lsn: r.u64()?, last_term: r.u64()?, diverged: r.u8()? != 0 },
        6 => Msg::Snapshot { term: r.u64()?, leader: r.u8()?, seq: r.u64()?, lsn: r.u64()?, lsn_term: r.u64()?, chain: r.raw()?, data: r.bytes()? },
        k => return Err(format!("unknown message kind {k}")),
    };
    *at += 4 + n;
    // Drop what has been read once it is most of the buffer.
    if *at > 1 << 16 && *at * 2 > buf.len() {
        buf.drain(..*at);
        *at = 0;
    }
    Ok(Some(m))
}
