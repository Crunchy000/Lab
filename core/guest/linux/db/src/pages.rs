//! One group of commits, as stored in a log record's payload: the
//! database file's size after it, and each 4 KiB piece it changed, as the
//! piece is after it. Applying the groups in order to the snapshot they
//! follow gives the database byte for byte. Nothing here knows SQLite's
//! format: the pieces are whatever the VFS was asked to write, after the
//! group's transactions committed (or rolled back: a piece a rollback
//! restored is carried as it is, which is what it was).
//!
//! ```text
//! "LABPG1" SIZE(u64) COUNT(u32) { INDEX(u32) BYTES(min(4096, SIZE - INDEX*4096)) }*
//! ```

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::vfs::{File, PIECE};

const MAGIC: &[u8; 6] = b"LABPG1";

/// What changed in `file` since the last `take`, or `None` if nothing did.
pub fn take(file: &File) -> Option<Vec<u8>> {
    file.with(|d| {
        if d.dirty.is_empty() && !d.resized {
            return None;
        }
        let size = d.bytes.len();
        let pieces: Vec<u32> = d.dirty.iter().copied().filter(|&p| (p as usize) * PIECE < size).collect();
        let mut out = Vec::with_capacity(18 + pieces.len() * (4 + PIECE));
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&(size as u64).to_le_bytes());
        out.extend_from_slice(&(pieces.len() as u32).to_le_bytes());
        for p in pieces {
            let at = p as usize * PIECE;
            out.extend_from_slice(&p.to_le_bytes());
            out.extend_from_slice(&d.bytes[at..(at + PIECE).min(size)]);
        }
        d.dirty.clear();
        d.resized = false;
        Some(out)
    })
}

/// Apply one group to `bytes`. Refuses anything malformed rather than
/// guessing: a payload passed its log record's SHA-256, so it is what the
/// owner stored.
pub fn apply(bytes: &mut Vec<u8>, g: &[u8]) -> Result<(), String> {
    let bad = |w: &str| Err(format!("a group of pages: {w}"));
    if g.len() < 18 || &g[..6] != MAGIC {
        return bad("not one");
    }
    let size = u64::from_le_bytes(g[6..14].try_into().unwrap());
    let n = u32::from_le_bytes(g[14..18].try_into().unwrap()) as usize;
    let Ok(size) = usize::try_from(size) else { return bad("too big") };
    bytes.resize(size, 0);
    let mut at = 18;
    let mut last: Option<u32> = None;
    for _ in 0..n {
        let Some(ix) = g.get(at..at + 4) else { return bad("cut short") };
        let p = u32::from_le_bytes(ix.try_into().unwrap());
        if last.is_some_and(|l| l >= p) {
            return bad("pieces out of order");
        }
        last = Some(p);
        let from = p as usize * PIECE;
        if from >= size {
            return bad("a piece past the end");
        }
        let len = PIECE.min(size - from);
        let Some(b) = g.get(at + 4..at + 4 + len) else { return bad("cut short") };
        bytes[from..from + len].copy_from_slice(b);
        at += 4 + len;
    }
    if at != g.len() {
        return bad("bytes after the last piece");
    }
    Ok(())
}
