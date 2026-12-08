//! What the core reads from the flattened device tree firmware leaves at
//! the start of its RAM (QEMU's `-M virt`, or a Raspberry Pi 5's firmware,
//! which `guest/asm/pi5.S` moves there): the RAM around the core, the memory
//! firmware keeps for itself, and where firmware put the initrd.
//!
//! Unverified, but every read is bounds-checked: for any bytes, nothing here
//! reads outside `fdt` or panics (no indexing, no unchecked arithmetic). A
//! malformed tree gives `None` or stops the walk early; the caller decides
//! what that means. Tested on QEMU's and the Pi 5's own trees, and on random
//! bytes (`unit/src/tests/fdt.rs`).
//!
//! Addresses are read with two cells for the address and two for the size,
//! as the root of both trees and their `/reserved-memory` say
//! (`#address-cells = <2>`, `#size-cells = <2>`); other cell counts are
//! not translated.

/// The most nested a node may be for `walk` to name its ancestors.
pub const DEPTH: usize = 4;

fn be32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(o..o.checked_add(4)?)?.try_into().ok()?))
}

fn be64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(o..o.checked_add(8)?)?.try_into().ok()?))
}

/// A NUL-terminated string at `o` (without its NUL; to the end if it has none).
fn cstr(b: &[u8], o: usize) -> &[u8] {
    let t = b.get(o..).unwrap_or(&[]);
    t.get(..t.iter().position(|&c| c == 0).unwrap_or(t.len())).unwrap_or(&[])
}

/// Call `f(path, property, value)` for each property, in order. `path` is
/// the names of the nodes from the root's child down to the property's node
/// (the root's own properties have an empty path); deeper than `DEPTH`,
/// only the first `DEPTH` names. `None` if the tree is malformed before its
/// end (what was walked until then was still reported).
pub fn walk(fdt: &[u8], mut f: impl FnMut(&[&[u8]], &[u8], &[u8])) -> Option<()> {
    if be32(fdt, 0)? != 0xd00d_feed {
        return None;
    }
    let total = be32(fdt, 4)? as usize;
    let fdt = fdt.get(..total)?;
    let (st, strs) = (be32(fdt, 8)? as usize, be32(fdt, 12)? as usize);
    let mut names: [&[u8]; DEPTH] = [&[]; DEPTH];
    // `depth` counts the open nodes, the root included.
    let (mut o, mut depth) = (st, 0usize);
    loop {
        match be32(fdt, o)? {
            1 => {
                // FDT_BEGIN_NODE: its name, NUL-terminated, padded to 4 bytes.
                let name = cstr(fdt, o.checked_add(4)?);
                if depth >= 1 {
                    if let Some(n) = names.get_mut(depth.wrapping_sub(1)) {
                        *n = name;
                    }
                }
                depth = depth.checked_add(1)?;
                o = o.checked_add(4)?.checked_add(name.len().checked_add(4)? / 4 * 4)?;
            }
            2 => {
                depth = depth.checked_sub(1)?;
                o = o.checked_add(4)?;
            }
            3 => {
                // FDT_PROP: length, name offset, value (padded to 4 bytes).
                let len = be32(fdt, o.checked_add(4)?)? as usize;
                let nameoff = be32(fdt, o.checked_add(8)?)? as usize;
                let at = o.checked_add(12)?;
                let val = fdt.get(at..at.checked_add(len)?)?;
                let path = names.get(..depth.saturating_sub(1).min(DEPTH)).unwrap_or(&[]);
                f(path, cstr(fdt, strs.checked_add(nameoff)?), val);
                o = at.checked_add(len.checked_add(3)? / 4 * 4)?;
            }
            4 => o = o.checked_add(4)?,
            9 => return Some(()),
            _ => return None,
        }
    }
}

/// Is `name` the node `base` or `base@...`?
fn is_node(name: &[u8], base: &[u8]) -> bool {
    name == base || (name.starts_with(base) && name.get(base.len()) == Some(&b'@'))
}

/// Each (address, size) of a `reg` of two-cell addresses and sizes.
fn regs(val: &[u8], mut f: impl FnMut(u64, u64)) {
    let mut o = 0usize;
    while let (Some(a), Some(s)) = (be64(val, o), o.checked_add(8).and_then(|p| be64(val, p))) {
        f(a, s);
        match o.checked_add(16) {
            Some(n) => o = n,
            None => return,
        }
    }
}

/// Each RAM range `/memory` names (every `memory` or `memory@...` node
/// under the root, every (address, size) of its `reg`), in tree order.
/// A Pi 5 of 8 GB has three: 0..0x3fc0_0000, 0x4000_0000..4 GiB and
/// 4..8 GiB. `None` if the tree is malformed.
pub fn memory(fdt: &[u8], mut f: impl FnMut(u64, u64)) -> Option<()> {
    walk(fdt, |path, prop, val| {
        if path.len() == 1 && path.first().is_some_and(|n| is_node(n, b"memory")) && prop == b"reg" {
            regs(val, |a, s| f(a, s));
        }
    })
}

/// The end of the RAM range, among `/memory`'s, that holds `at`: the core's
/// own memory and its processes' units must lie in one range from there.
/// `None` if no range holds it, or there is no tree.
pub fn ram_end(fdt: &[u8], at: u64) -> Option<u64> {
    let mut end = None;
    walk(fdt, |path, prop, val| {
        if path.len() == 1 && path.first().is_some_and(|n| is_node(n, b"memory")) && prop == b"reg" {
            regs(val, |a, s| {
                if let Some(e) = a.checked_add(s) {
                    if a <= at && at < e && end.is_none() {
                        end = Some(e);
                    }
                }
            });
        }
    })?;
    end
}

/// Each range firmware keeps for itself: the tree's memory reservation
/// block, and the `reg` of each child of `/reserved-memory` (a child with
/// only a `size` has no fixed place, and is not reported). Ranges of size
/// 0 are left out. `None` if the tree is malformed.
pub fn reserved(fdt: &[u8], mut f: impl FnMut(u64, u64)) -> Option<()> {
    if be32(fdt, 0)? != 0xd00d_feed {
        return None;
    }
    let total = be32(fdt, 4)? as usize;
    let mut o = be32(fdt, 16)? as usize;
    // At most as many entries as fit in the tree.
    for _ in 0..total / 16 {
        let (a, s) = (be64(fdt, o)?, be64(fdt, o.checked_add(8)?)?);
        if a == 0 && s == 0 {
            break;
        }
        if s != 0 {
            f(a, s);
        }
        o = o.checked_add(16)?;
    }
    walk(fdt, |path, prop, val| {
        if path.len() == 2 && path.first() == Some(&&b"reserved-memory"[..]) && prop == b"reg" {
            regs(val, |a, s| {
                if s != 0 {
                    f(a, s)
                }
            });
        }
    })
}

/// A `/chosen` address: one or two cells.
fn cells(val: &[u8]) -> Option<u64> {
    match val.len() {
        4 => be32(val, 0).map(u64::from),
        8 => be64(val, 0),
        _ => None,
    }
}

/// Where firmware put the initrd (`/chosen`'s `linux,initrd-start` and
/// `linux,initrd-end`), if it says.
pub fn initrd(fdt: &[u8]) -> Option<(u64, u64)> {
    let (mut start, mut end) = (None, None);
    walk(fdt, |path, prop, val| {
        if path.len() == 1 && path.first() == Some(&&b"chosen"[..]) {
            match prop {
                b"linux,initrd-start" => start = cells(val),
                b"linux,initrd-end" => end = cells(val),
                _ => {}
            }
        }
    })?;
    Some((start?, end?))
}

/// Is the node at `path` (names from the root's child down, at most
/// `DEPTH`) in the tree and enabled: no `status`, or "okay" ("ok")?
/// False if there is no such node or the tree is malformed.
pub fn enabled(fdt: &[u8], path: &[&[u8]]) -> bool {
    let (mut seen, mut on) = (false, true);
    let ok = walk(fdt, |p, prop, val| {
        if p == path {
            seen = true;
            if prop == b"status" {
                on = val.starts_with(b"okay") || val.starts_with(b"ok\0");
            }
        }
    });
    ok.is_some() && seen && on
}

/// How many cores the tree lists: the `cpu` and `cpu@...` nodes under
/// `/cpus` (each has a `device_type` of "cpu"). 0 if none, or the tree
/// is malformed.
pub fn cpus(fdt: &[u8]) -> usize {
    let mut n = 0usize;
    let ok = walk(fdt, |path, prop, val| {
        if path.len() == 2 && path.first() == Some(&&b"cpus"[..]) && path.get(1).is_some_and(|c| is_node(c, b"cpu")) && prop == b"device_type" && val.starts_with(b"cpu") {
            n = n.saturating_add(1);
        }
    });
    if ok.is_some() { n } else { 0 }
}

/// Does the root say this is one of `model`'s (its `compatible` list
/// names it)?
pub fn root_compatible(fdt: &[u8], model: &[u8]) -> bool {
    let mut yes = false;
    let _ = walk(fdt, |path, prop, val| {
        if path.is_empty() && prop == b"compatible" {
            yes |= val.split(|&c| c == 0).any(|s| s == model);
        }
    });
    yes
}
