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

use dbshard::table::{Image, Miss};

use crate::vfs::{File, PIECE};

const MAGIC: &[u8; 6] = b"LABPG1";

/// What changed in `file` since the last `take`, or `None` if nothing did.
/// A written piece is always in memory; `Err` (a fault, the changes kept
/// for the next try) only if one is not.
pub fn take(file: &File) -> Result<Option<Vec<u8>>, Miss> {
    file.with(|d| {
        if d.dirty.is_empty() && !d.resized {
            return Ok(None);
        }
        let size = d.img.size() as usize;
        let pieces: Vec<u32> = d.dirty.iter().copied().filter(|&p| (p as usize) * PIECE < size).collect();
        let mut out = Vec::with_capacity(18 + pieces.len() * (4 + PIECE));
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&(size as u64).to_le_bytes());
        out.extend_from_slice(&(pieces.len() as u32).to_le_bytes());
        for p in pieces {
            let at = p as usize * PIECE;
            let len = PIECE.min(size - at);
            out.extend_from_slice(&p.to_le_bytes());
            let n = out.len();
            out.resize(n + len, 0);
            d.img.read(at as u64, &mut out[n..])?;
        }
        d.dirty.clear();
        d.resized = false;
        Ok(Some(out))
    })
}

/// A group's size and pieces, checked.
fn parse(g: &[u8]) -> Result<(u64, Vec<(u32, &[u8])>), String> {
    let bad = |w: &str| Err(format!("a group of pages: {w}"));
    if g.len() < 18 || &g[..6] != MAGIC {
        return bad("not one");
    }
    let size = u64::from_le_bytes(g[6..14].try_into().unwrap());
    let n = u32::from_le_bytes(g[14..18].try_into().unwrap()) as usize;
    let mut at = 18;
    let mut last: Option<u32> = None;
    let mut out = Vec::with_capacity(n.min(g.len() / 4));
    for _ in 0..n {
        let Some(ix) = g.get(at..at + 4) else { return bad("cut short") };
        let p = u32::from_le_bytes(ix.try_into().unwrap());
        if last.is_some_and(|l| l >= p) {
            return bad("pieces out of order");
        }
        last = Some(p);
        let from = p as u64 * PIECE as u64;
        if from >= size {
            return bad("a piece past the end");
        }
        let len = (PIECE as u64).min(size - from) as usize;
        let Some(b) = g.get(at + 4..at + 4 + len) else { return bad("cut short") };
        out.push((p, b));
        at += 4 + len;
    }
    if at != g.len() {
        return bad("bytes after the last piece");
    }
    Ok((size, out))
}

/// Apply one group to `img`: its pieces into the overlay, never a fault.
pub fn apply_image(img: &mut Image, g: &[u8]) -> Result<(), String> {
    let (size, pieces) = parse(g)?;
    img.set_size(size).map_err(|_| format!("a group of pages: {size} bytes, past the largest database"))?;
    for (p, b) in pieces {
        img.put_page(p as u64, b).map_err(|_| String::from("a group of pages: past the largest database"))?;
    }
    Ok(())
}

/// Apply one group to `bytes`. Refuses anything malformed rather than
/// guessing: a payload passed its log record's SHA-256, so it is what the
/// owner stored.
pub fn apply(bytes: &mut Vec<u8>, g: &[u8]) -> Result<(), String> {
    let (size, pieces) = parse(g)?;
    let Ok(size) = usize::try_from(size) else { return Err("a group of pages: too big".into()) };
    bytes.resize(size, 0);
    for (p, b) in pieces {
        let from = p as usize * PIECE;
        bytes[from..from + b.len()].copy_from_slice(b);
    }
    Ok(())
}

/// A whole database's bytes (a snapshot from before page tables, or a
/// test's) as an image with no table: every page in its overlay.
pub fn image_of(bytes: &[u8], cache_bytes: usize, max_size: u64) -> Result<Image, String> {
    let mut img = Image::new(dbshard::table::Table::empty(), cache_bytes, max_size);
    img.set_size(bytes.len() as u64).map_err(|_| format!("{} bytes: past the largest database", bytes.len()))?;
    for (p, b) in bytes.chunks(PIECE).enumerate() {
        if b.iter().any(|&x| x != 0) {
            img.put_page(p as u64, b).map_err(|_| String::from("past the largest database"))?;
        }
    }
    Ok(img)
}
