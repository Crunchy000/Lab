//! Every function of `policy.rs` against a plain model: the port table
//! (claims, allow-lists, ephemeral ports from the IANA range, releases, a
//! full table), the outbound destination allow-list, the budgets (including
//! ones handed a state they could never reach, as their specs allow), the
//! descriptor index and first-free scans, and which tenant may see which
//! path under `/secrets/`. `normalize` has its own target (`paths`).
#![no_main]

use core_fuzz::policy::{self, Budget, Grant, PortTable, EPHEMERAL, MAX_PORTS};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;

/// Ports where things happen: well-known ones, both ends of the range, and
/// both ends of the ephemeral range.
fn port(i: &mut Input) -> u16 {
    match i.u8() % 4 {
        0 => [80, 8080, 9000, 1, 0][i.below(5)],
        1 => EPHEMERAL + i.below(4) as u16,
        2 => 65535 - i.below(4) as u16,
        _ => i.u16(),
    }
}

fn grant(g: Grant) -> &'static str {
    match g {
        Grant::Granted => "Granted",
        Grant::InUse => "InUse",
        Grant::NotAllowed => "NotAllowed",
        Grant::Full => "Full",
    }
}

/// The reference for `visible`, from its description: everything outside
/// `/secrets/`, and under it only `/secrets/<own>` and what is inside it.
fn sees(p: &[u8], own: &[u8]) -> bool {
    let Some(rest) = p.strip_prefix(b"/secrets/") else { return true };
    match rest.strip_prefix(own) {
        Some(tail) => tail.is_empty() || tail[0] == b'/',
        None => false,
    }
}

fn name(i: &mut Input) -> Vec<u8> {
    let n = 1 + i.below(4);
    (0..n).map(|_| [b'a', b'b', b'/', b'.', b'x'][i.below(5)]).collect()
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let mut ports = PortTable::new();
    let mut pm: BTreeMap<u16, u8> = BTreeMap::new();
    let allow: [&[u16]; 4] = [&[80, 8080], &[9000, 65535], &[], &[0, 1, 80, EPHEMERAL]];
    let mut step = 0;
    while !i.done() && step < 400 {
        step += 1;
        match i.u8() % 10 {
            0 | 1 => {
                let (p, o, restricted) = (port(&mut i), i.below(4) as u8, i.bool());
                let al = allow[o as usize];
                let want = if restricted && !al.contains(&p) {
                    Grant::NotAllowed
                } else if pm.contains_key(&p) {
                    Grant::InUse
                } else if pm.len() >= MAX_PORTS {
                    Grant::Full
                } else {
                    Grant::Granted
                };
                let g = ports.claim(p, o, restricted, al);
                assert!(g == want, "claim({p}, {o}, {restricted}): {} not {}", grant(g), grant(want));
                if g == Grant::Granted {
                    pm.insert(p, o);
                }
            }
            2 => {
                // A run of claims, enough to fill the table.
                let (base, n, o) = (port(&mut i), i.below(MAX_PORTS + 8), i.below(4) as u8);
                for k in 0..n {
                    let p = base.wrapping_add(k as u16);
                    let g = ports.claim(p, o, false, &[]);
                    let want = if pm.contains_key(&p) { Grant::InUse } else if pm.len() >= MAX_PORTS { Grant::Full } else { Grant::Granted };
                    assert!(g == want, "claim({p}, {o}): {} not {}", grant(g), grant(want));
                    if g == Grant::Granted {
                        pm.insert(p, o);
                    }
                }
            }
            3 => {
                // The first port not taken from `start` (at least EPHEMERAL)
                // up, wrapping from 65535 to EPHEMERAL; none if the table is full.
                let (o, start) = (i.below(4) as u8, port(&mut i));
                let mut p = start.max(EPHEMERAL);
                let want = if pm.len() >= MAX_PORTS {
                    None
                } else {
                    while pm.contains_key(&p) {
                        p = if p == 65535 { EPHEMERAL } else { p + 1 };
                    }
                    Some(p)
                };
                assert_eq!(ports.claim_ephemeral(o, start), want, "claim_ephemeral({o}, {start})");
                if let Some(p) = want {
                    pm.insert(p, o);
                }
            }
            4 => {
                let (p, o) = (port(&mut i), i.below(4) as u8);
                ports.release(p, o);
                if pm.get(&p) == Some(&o) {
                    pm.remove(&p);
                }
            }
            5 => {
                let o = i.below(4) as u8;
                ports.release_owner(o);
                pm.retain(|_, w| *w != o);
            }
            6 => {
                // Budgets, from any state, reachable or not.
                let cap = [0, 1, 4096, u64::MAX, i.u64()][i.below(5)];
                let used = [0, cap, cap.wrapping_add(1), cap / 2, i.u64()][i.below(5)];
                let mut b = Budget::new(cap);
                assert!(b.cap == cap && b.used == 0);
                b.used = used;
                for _ in 0..4 {
                    let (n, n2) = ([0, 1, cap, used, u64::MAX, i.u64()][i.below(6)], [0, 1, cap, u64::MAX, i.u64()][i.below(5)]);
                    let before = b.used;
                    match i.below(3) {
                        0 => {
                            let ok = before <= cap && n <= cap - before;
                            assert_eq!(b.take(n), ok, "take({n}) at {before}/{cap}");
                            assert_eq!(b.used, if ok { before + n } else { before });
                        }
                        1 => {
                            b.give(n);
                            assert_eq!(b.used, before.saturating_sub(n), "give({n}) at {before}");
                        }
                        _ => {
                            let ok = n <= before && before - n <= cap && n2 <= cap - (before - n);
                            assert_eq!(b.resize(n, n2), ok, "resize({n}, {n2}) at {before}/{cap}");
                            assert_eq!(b.used, if ok { before - n + n2 } else { before });
                        }
                    }
                    assert_eq!(b.cap, cap);
                    if before <= cap {
                        assert!(b.used <= cap, "a budget within its cap left it");
                    }
                }
            }
            7 => {
                let fd = [0, 1, -1, i64::MIN, i64::MAX, i.u64() as i64, i.below(40) as i64 - 4][i.below(7)];
                let len = [0, 1, 3, 32, usize::MAX][i.below(5)];
                let want = if fd >= 0 && (fd as u128) < len as u128 { Some(fd as usize) } else { None };
                assert_eq!(policy::fd_index(fd, len), want, "fd_index({fd}, {len})");
                let used: Vec<bool> = (0..i.below(12)).map(|_| i.u8() % 4 != 0).collect();
                assert_eq!(policy::first_free(&used), used.iter().position(|u| !u), "first_free({used:?})");
            }
            8 => {
                let allowed: Vec<u64> = (0..i.below(6))
                    .map(|_| match i.below(3) {
                        0 => (0x0a00_0001u64 << 16) | 443,
                        1 => i.u64(),
                        _ => ((i.u64() as u32 as u64) << 16) | i.u16() as u64,
                    })
                    .collect();
                let (ip, p) = if i.bool() { (0x0a00_0001, 443) } else { (i.u64() as u32, i.u16()) };
                let want = allowed.contains(&((ip as u64) << 16 | p as u64));
                assert_eq!(policy::dest_allowed(&allowed, ip, p), want, "dest_allowed({allowed:x?}, {ip:#x}, {p})");
            }
            _ => {
                // A path, near `/secrets/`, and two tenants' names.
                let mut p: Vec<u8> = match i.below(4) {
                    0 => b"/secrets/".to_vec(),
                    1 => b"/secrets".to_vec(),
                    2 => b"/secrets/a".to_vec(),
                    _ => Vec::new(),
                };
                if i.bool() {
                    let k = i.below(p.len() + 1);
                    p.truncate(k);
                }
                p.extend((0..i.below(6)).map(|_| [b'a', b'b', b'/', b'.', b's'][i.below(5)]));
                let (a, b) = (name(&mut i), name(&mut i));
                assert_eq!(policy::visible(&p, &a), sees(&p, &a), "visible({:?}, {:?})", String::from_utf8_lossy(&p), String::from_utf8_lossy(&a));
                // Two tenants (names without '/') never both see a path inside `/secrets/`.
                if a != b && !a.contains(&b'/') && !b.contains(&b'/') && p.starts_with(b"/secrets/") {
                    assert!(!(policy::visible(&p, &a) && policy::visible(&p, &b)), "both {a:?} and {b:?} see {p:?}");
                }
            }
        }
        for p in [80u16, 8080, 9000, 1, 0, 65535, EPHEMERAL, EPHEMERAL + 1] {
            assert_eq!(ports.owner_of(p), pm.get(&p).copied(), "owner of port {p}");
        }
        let held = ports.e.iter().flatten().count();
        assert_eq!(held, pm.len(), "claims held");
        for c in ports.e.iter().flatten() {
            assert_eq!(pm.get(&c.port), Some(&c.owner), "port {} held by {}", c.port, c.owner);
        }
    }
});
