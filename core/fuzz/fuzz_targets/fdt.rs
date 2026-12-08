//! The device-tree reader (`fdt.rs`) against a reader written here from the
//! devicetree specification (v0.4, chapter 5), on any bytes and on trees
//! built from the input: `walk` reports the same properties, with the same
//! node path, in the same order, and fails exactly when the reference does;
//! `ram_end`, `reserved`, `initrd` and `root_compatible` agree with the
//! answers read off the reference's properties. Nothing panics or reads
//! outside the bytes (the build has overflow and debug checks on).
#![no_main]

use core_fuzz::fdt;
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;

const MAGIC: u32 = 0xd00d_feed;

fn rd32(b: &[u8], o: u64) -> Option<u32> {
    let o = usize::try_from(o).ok()?;
    let e = o.checked_add(4)?;
    if e > b.len() {
        return None;
    }
    Some(u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]))
}

fn rd64(b: &[u8], o: u64) -> Option<u64> {
    Some((rd32(b, o)? as u64) << 32 | rd32(b, o + 4)? as u64)
}

/// The bytes at `o` up to the first NUL (or the end); nothing past the end.
fn string(b: &[u8], o: u64) -> Vec<u8> {
    let mut s = Vec::new();
    let mut k = o;
    while k < b.len() as u64 && b[k as usize] != 0 {
        s.push(b[k as usize]);
        k += 1;
    }
    s
}

struct Prop {
    path: Vec<Vec<u8>>,
    name: Vec<u8>,
    val: Vec<u8>,
}

/// Every property of the structure block in order, with the names of the
/// nodes it is in below the root (at most `fdt::DEPTH` of them, outermost
/// first), and whether the block ended with FDT_END before anything
/// malformed.
fn reference(b: &[u8]) -> (Vec<Prop>, bool) {
    let mut out = Vec::new();
    if rd32(b, 0) != Some(MAGIC) {
        return (out, false);
    }
    let Some(total) = rd32(b, 4) else { return (out, false) };
    if total as usize > b.len() {
        return (out, false);
    }
    let t = &b[..total as usize];
    let (Some(st), Some(strs)) = (rd32(t, 8), rd32(t, 12)) else { return (out, false) };
    // The names of the open nodes, the root's first.
    let mut open: Vec<Vec<u8>> = Vec::new();
    let mut o = st as u64;
    loop {
        let Some(tok) = rd32(t, o) else { return (out, false) };
        match tok {
            1 => {
                let name = string(t, o + 4);
                o += 4 + (name.len() as u64 / 4 + 1) * 4;
                open.push(name);
            }
            2 => {
                if open.pop().is_none() {
                    return (out, false);
                }
                o += 4;
            }
            3 => {
                let (Some(len), Some(off)) = (rd32(t, o + 4), rd32(t, o + 8)) else { return (out, false) };
                let at = o + 12;
                if at + len as u64 > t.len() as u64 {
                    return (out, false);
                }
                let val = t[at as usize..(at + len as u64) as usize].to_vec();
                let path = open.iter().skip(1).take(fdt::DEPTH).cloned().collect();
                out.push(Prop { path, name: string(t, strs as u64 + off as u64), val });
                o = at + (len as u64 + 3) / 4 * 4;
            }
            4 => o += 4,
            9 => return (out, true),
            _ => return (out, false),
        }
    }
}

fn node_is(name: &[u8], base: &[u8]) -> bool {
    name == base || (name.len() > base.len() && &name[..base.len()] == base && name[base.len()] == b'@')
}

/// The (address, size) pairs of a two-cell `reg`; a partial pair at the end is ignored.
fn pairs(v: &[u8]) -> Vec<(u64, u64)> {
    (0..v.len() / 16).map(|k| (rd64(v, 16 * k as u64).unwrap(), rd64(v, 16 * k as u64 + 8).unwrap())).collect()
}

/// The memory reservation block: entries until the all-zero one, read from
/// the whole input (the block is not cut at `totalsize`), at most
/// `totalsize / 16` of them; `None` at the first entry that does not fit.
fn rsvmap(b: &[u8]) -> (Vec<(u64, u64)>, bool) {
    let mut v = Vec::new();
    let (Some(MAGIC), Some(total), Some(at)) = (rd32(b, 0), rd32(b, 4), rd32(b, 16)) else { return (v, false) };
    for k in 0..total as u64 / 16 {
        let o = at as u64 + 16 * k;
        let (Some(a), Some(s)) = (rd64(b, o), rd64(b, o + 8)) else { return (v, false) };
        if a == 0 && s == 0 {
            break;
        }
        if s != 0 {
            v.push((a, s));
        }
    }
    (v, true)
}

fn cells(v: &[u8]) -> Option<u64> {
    match v.len() {
        4 => rd32(v, 0).map(u64::from),
        8 => rd64(v, 0),
        _ => None,
    }
}

const ADDRS: [u64; 8] = [0, 0x4000_0000, 0x4800_0000, 0x8000_0000, 0x1_0000_0000, u64::MAX, u64::MAX - 0xfff, 0x10_4000_0000];

fn addr(i: &mut Input) -> u64 {
    match i.below(10) {
        k @ 0..=7 => ADDRS[k],
        8 => i.u16() as u64 * 0x10_0000,
        _ => i.u64(),
    }
}

const NAMES: [&[u8]; 12] = [
    b"", b"memory@40000000", b"memory", b"memoryx", b"memory@", b"reserved-memory",
    b"reserved-memory@0", b"chosen", b"linux,bl31@0", b"a", b"chosen@1", b"x123",
];
const PROPS: [&[u8]; 7] = [b"reg", b"compatible", b"linux,initrd-start", b"linux,initrd-end", b"size", b"model", b""];
const MODELS: [&[u8]; 4] = [b"brcm,bcm2712", b"linux,dummy-virt", b"", b"brcm"];

/// A tree built from the input: a header, a reservation block, a structure
/// block of nodes and properties the core looks for, and a strings block;
/// then perhaps one thing broken.
fn build(i: &mut Input) -> Vec<u8> {
    let mut rsv = Vec::new();
    for _ in 0..i.below(4) {
        rsv.extend(addr(i).to_be_bytes());
        rsv.extend(addr(i).to_be_bytes());
    }
    if i.below(8) != 0 {
        rsv.extend([0; 16]);
    }
    let mut st: Vec<u8> = Vec::new();
    let mut strs: Vec<u8> = Vec::new();
    let tok = |st: &mut Vec<u8>, t: u32| st.extend(t.to_be_bytes());
    tok(&mut st, 1);
    st.extend([0; 4]); // the root, named ""
    let mut depth = 1;
    let mut steps = 0;
    while !i.done() && steps < 48 {
        steps += 1;
        match i.u8() % 10 {
            0 | 1 => {
                let n = NAMES[i.below(NAMES.len())];
                tok(&mut st, 1);
                st.extend(n);
                st.push(0);
                while st.len() % 4 != 0 {
                    st.push(0);
                }
                depth += 1;
            }
            2 => {
                tok(&mut st, 2);
                depth -= 1;
            }
            3..=6 => {
                let name = PROPS[i.below(PROPS.len())];
                let val: Vec<u8> = match i.below(6) {
                    0 | 1 => {
                        let mut v = Vec::new();
                        for _ in 0..i.below(4) {
                            v.extend(addr(i).to_be_bytes());
                            v.extend(addr(i).to_be_bytes());
                        }
                        let n = i.below(3) * 5 % 16;
                        v.extend(i.bytes(n));
                        v
                    }
                    2 => (addr(i) as u32).to_be_bytes().to_vec(),
                    3 => addr(i).to_be_bytes().to_vec(),
                    4 => {
                        let mut v = Vec::new();
                        for _ in 0..i.below(4) {
                            v.extend(MODELS[i.below(MODELS.len())]);
                            v.push(0);
                        }
                        v
                    }
                    _ => {
                        let n = i.below(24);
                        i.bytes(n).to_vec()
                    }
                };
                let off = match i.below(8) {
                    0 => i.u16() as u32,
                    1 => u32::MAX,
                    _ => {
                        let o = strs.len() as u32;
                        strs.extend(name);
                        if i.below(16) != 0 {
                            strs.push(0);
                        }
                        o
                    }
                };
                tok(&mut st, 3);
                st.extend((val.len() as u32).to_be_bytes());
                st.extend(off.to_be_bytes());
                st.extend(&val);
                while st.len() % 4 != 0 {
                    st.push(0);
                }
            }
            7 => tok(&mut st, 4),
            8 => tok(&mut st, [9, 0, 5, 0xffff_ffff][i.below(4)]),
            _ => {}
        }
    }
    if i.below(4) != 0 {
        for _ in 0..depth.max(0) {
            tok(&mut st, 2);
        }
        tok(&mut st, 9);
    }
    let h = 40u32;
    let (r, s) = (h, h + rsv.len() as u32);
    let g = s + st.len() as u32;
    let total = g + strs.len() as u32;
    let mut b = Vec::new();
    for w in [MAGIC, total, s, g, r, 17, 16, 0, strs.len() as u32, st.len() as u32] {
        b.extend(w.to_be_bytes());
    }
    b.extend(rsv);
    b.extend(st);
    b.extend(strs);
    // Perhaps break one thing.
    match i.below(10) {
        0 if !b.is_empty() => {
            let k = i.below(b.len());
            b[k] ^= i.u8() | 1;
        }
        1 => {
            let k = i.below(b.len() + 1);
            b.truncate(k);
        }
        2 => b[4..8].copy_from_slice(&(i.u16() as u32 * [1, 4, 0x10000][i.below(3)]).to_be_bytes()),
        3 => b[8 * i.below(2) + 8..][..4].copy_from_slice(&[0xff, 0xff, 0xff, 0xf0 | i.u8()]),
        4 => b[16..20].copy_from_slice(&(i.u16() as u32).to_be_bytes()),
        5 => {
            let n = i.below(64);
            b.extend(i.bytes(n))
        }
        _ => {}
    }
    b
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let raw = i.u8() & 1 == 0;
    let model = MODELS[i.below(MODELS.len())];
    let at_k = i.u8();
    let b = if raw { i.rest().to_vec() } else { build(&mut i) };

    let (props, ok) = reference(&b);
    let mut got: Vec<Prop> = Vec::new();
    let r = fdt::walk(&b, |path, name, val| {
        got.push(Prop { path: path.iter().map(|n| n.to_vec()).collect(), name: name.to_vec(), val: val.to_vec() })
    });
    assert_eq!(r.is_some(), ok, "walk's result");
    assert_eq!(got.len(), props.len(), "walk reported a different number of properties");
    for (g, p) in got.iter().zip(&props) {
        assert_eq!(g.path, p.path);
        assert_eq!(g.name, p.name);
        assert_eq!(g.val, p.val);
    }

    // ram_end, at an address of a /memory range when there is one.
    let mem: Vec<(u64, u64)> = props
        .iter()
        .filter(|p| p.path.len() == 1 && node_is(&p.path[0], b"memory") && p.name == b"reg")
        .flat_map(|p| pairs(&p.val))
        .collect();
    let at = match (at_k % 4, mem.get(at_k as usize / 4 % mem.len().max(1))) {
        (0, _) => 0x4000_0000,
        (1, Some(&(a, s))) => a.wrapping_add(s / 2),
        (2, Some(&(a, s))) => a.wrapping_add(s).wrapping_sub(at_k as u64 / 128),
        _ => ADDRS[at_k as usize / 4 % ADDRS.len()],
    };
    let want = mem.iter().find(|&&(a, s)| a.checked_add(s).is_some_and(|e| a <= at && at < e)).map(|&(a, s)| a + s);
    assert_eq!(fdt::ram_end(&b, at), if ok { want } else { None }, "ram_end at {at:#x}");

    // reserved: the reservation block, then /reserved-memory's children.
    let (mut want, rsv_ok) = rsvmap(&b);
    if rsv_ok {
        want.extend(
            props
                .iter()
                .filter(|p| p.path.len() == 2 && p.path[0] == b"reserved-memory" && p.name == b"reg")
                .flat_map(|p| pairs(&p.val))
                .filter(|&(_, s)| s != 0),
        );
    }
    let mut seen = Vec::new();
    let r = fdt::reserved(&b, |a, s| seen.push((a, s)));
    assert_eq!(r.is_some(), rsv_ok && ok, "reserved's result");
    assert_eq!(seen, want, "reserved's ranges");

    // initrd: the last of each /chosen property, both there, and a whole tree.
    let (mut s, mut e) = (None, None);
    for p in props.iter().filter(|p| p.path.len() == 1 && p.path[0] == b"chosen") {
        match &p.name[..] {
            b"linux,initrd-start" => s = cells(&p.val),
            b"linux,initrd-end" => e = cells(&p.val),
            _ => {}
        }
    }
    let want = if ok { s.zip(e) } else { None };
    assert_eq!(fdt::initrd(&b), want, "initrd");

    // root_compatible: any root `compatible` seen before the walk stopped.
    let want = props.iter().any(|p| p.path.is_empty() && p.name == b"compatible" && p.val.split(|&c| c == 0).any(|w| w == model));
    assert_eq!(fdt::root_compatible(&b, model), want, "root_compatible");
});
