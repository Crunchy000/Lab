//! `policy.rs`: the arithmetic behind every cap, the machine's port table,
//! descriptor numbers, paths, and whose secrets are whose.
//!
//! Proven (ASSURANCE.md): a budget never exceeds its cap and no size
//! overflows; one owner per port; a port outside an allow-list is never
//! granted; a process releases only its own ports; `normalize` returns a
//! canonical path; `visible` is exact.
//!
//! Added here: the same promises against plain models, so a specification
//! weaker than its claim would show; that `normalize` names the place POSIX
//! says the path names (the proof says only that the result is canonical);
//! the order in which a port is refused; and `normalize` and `visible`
//! composed the way the filesystem composes them.

use std::collections::BTreeMap;

use crate::policy::*;
use crate::support::{cases, Rng};

// --------------------------------------------------------------- budgets --

#[test]
fn a_budget_grants_exactly_what_fits() {
    let mut b = Budget::new(10);
    assert!(b.take(4));
    assert!(!b.take(7), "7 more would make 11");
    assert_eq!(b.used, 4, "a refusal changes nothing");
    assert!(b.take(6), "exactly the rest fits");
    assert!(!b.take(1), "a full budget has nothing left");
    assert!(b.take(0), "and nothing is always free");
    assert_eq!((b.used, b.cap), (10, 10));
}

#[test]
fn a_budget_gives_back_what_was_taken_and_never_more() {
    let mut b = Budget::new(10);
    assert!(b.take(8));
    b.give(3);
    assert_eq!(b.used, 5);
    b.give(u64::MAX);
    assert_eq!(b.used, 0, "giving back more than is in use leaves it empty, not negative");
    assert!(b.take(10));
}

#[test]
fn a_reservation_changes_size_in_place() {
    let mut b = Budget::new(10);
    assert!(b.take(4) && b.take(4));
    assert!(b.resize(4, 6), "8 in use, one file grows from 4 to 6: 10");
    assert_eq!(b.used, 10);
    assert!(!b.resize(6, 7), "one more byte would be 11");
    assert_eq!(b.used, 10, "a refusal changes nothing");
    assert!(b.resize(6, 0));
    assert_eq!(b.used, 4);
    assert!(!b.resize(5, 0), "nobody holds 5: only 4 are in use");
    assert_eq!(b.used, 4);
}

/// The socket and connection caps ask "may there be one more?" of a count
/// they have just made (`Budget { cap, used }.take(1)`). When a cap is
/// below what is already in use, the answer has to be no.
#[test]
fn a_count_already_over_its_cap_is_refused() {
    assert!(Budget { cap: 3, used: 2 }.take(1));
    assert!(!Budget { cap: 3, used: 3 }.take(1));
    assert!(!Budget { cap: 3, used: 5 }.take(1));
    assert!(!Budget { cap: 3, used: 5 }.take(0));
    assert!(!Budget { cap: 0, used: 0 }.take(1));
    assert!(!Budget { cap: 3, used: 5 }.resize(1, 0), "nor can it be rearranged while over");
}

/// Every operation, with every awkward size, against arithmetic too wide
/// to overflow.
#[test]
fn a_budget_never_goes_over_its_cap_whatever_is_asked() {
    cases(3000, |r: &mut Rng| {
        let cap = r.near(&[0, 1, 1000, u64::MAX]);
        let mut b = Budget::new(cap);
        let mut used: u128 = 0;
        for _ in 0..40 {
            let n = r.near(&[0, 1, cap / 2, cap, u64::MAX]);
            match r.below(3) {
                0 => {
                    let fits = used + n as u128 <= cap as u128;
                    assert_eq!(b.take(n), fits, "take({n}) with {used} of {cap} in use");
                    if fits {
                        used += n as u128;
                    }
                }
                1 => {
                    b.give(n);
                    used = used.saturating_sub(n as u128);
                }
                _ => {
                    let m = r.near(&[0, 1, cap / 2, cap, u64::MAX]);
                    let fits = n as u128 <= used && used - n as u128 + m as u128 <= cap as u128;
                    assert_eq!(b.resize(n, m), fits, "resize({n}, {m}) with {used} of {cap} in use");
                    if fits {
                        used = used - n as u128 + m as u128;
                    }
                }
            }
            assert_eq!(b.used as u128, used);
            assert!(b.used <= b.cap);
            assert_eq!(b.cap, cap, "nothing moves the cap");
        }
    });
}

// ----------------------------------------------------- descriptor numbers --

/// A program passes any 64-bit number as a descriptor.
#[test]
fn a_descriptor_number_names_a_slot_or_nothing() {
    for len in [0usize, 1, 3, 1024] {
        for fd in [i64::MIN, -(len as i64) - 1, -1, 0, 1, len as i64 - 1, len as i64, len as i64 + 1, 1 << 32, i64::MAX] {
            let want = (fd >= 0 && (fd as u64) < len as u64).then_some(fd as usize);
            assert_eq!(fd_index(fd, len), want, "fd {fd} in a table of {len}");
        }
    }
    // A number that would name a slot if it were cut to 32 bits names nothing.
    assert_eq!(fd_index((1 << 32) + 2, 1024), None);
}

#[test]
fn descriptors_are_handed_out_lowest_first() {
    assert_eq!(first_free(&[]), None);
    assert_eq!(first_free(&[true, true, true]), None, "a full table has no free slot");
    assert_eq!(first_free(&[false, false]), Some(0));
    assert_eq!(first_free(&[true, false, true, false]), Some(1), "the lowest, as POSIX says");
    assert_eq!(first_free(&[true, true, false]), Some(2));
}

// ------------------------------------------------------------------ ports --

const NOBODY_LISTED: &[u16] = &[];

#[test]
fn a_port_has_one_owner_on_the_whole_machine() {
    let mut t = PortTable::new();
    assert_eq!(t.owner_of(80), None);
    assert!(matches!(t.claim(80, 1, false, NOBODY_LISTED), Grant::Granted));
    assert_eq!(t.owner_of(80), Some(1));
    assert!(matches!(t.claim(80, 2, false, NOBODY_LISTED), Grant::InUse), "another process cannot take it");
    assert!(matches!(t.claim(80, 1, false, NOBODY_LISTED), Grant::InUse), "nor can its owner take it twice");
    assert_eq!(t.owner_of(80), Some(1), "a refused claim leaves the owner as it was");
    assert_eq!(t.owner_of(81), None);
}

#[test]
fn a_process_with_an_allow_list_gets_only_the_ports_on_it() {
    let mut t = PortTable::new();
    assert!(matches!(t.claim(8080, 1, true, &[80, 8080]), Grant::Granted));
    assert!(matches!(t.claim(22, 1, true, &[80, 8080]), Grant::NotAllowed));
    assert_eq!(t.owner_of(22), None, "a refused port stays free");
    assert!(matches!(t.claim(22, 1, true, NOBODY_LISTED), Grant::NotAllowed), "an empty list allows nothing");
    // Without a list, the list argument means nothing.
    assert!(matches!(t.claim(22, 2, false, &[80]), Grant::Granted));
}

/// The list is checked before anything else, so a process learns nothing
/// about who holds a port it may not have.
#[test]
fn a_port_off_the_list_is_refused_the_same_whether_or_not_it_is_taken() {
    let mut t = PortTable::new();
    assert!(matches!(t.claim(22, 2, false, NOBODY_LISTED), Grant::Granted));
    assert!(matches!(t.claim(22, 1, true, &[80]), Grant::NotAllowed), "taken, and not on the list");
    assert!(matches!(t.claim(23, 1, true, &[80]), Grant::NotAllowed), "free, and not on the list");
    for port in 0..MAX_PORTS as u16 {
        let _ = t.claim(1000 + port, 2, false, NOBODY_LISTED);
    }
    assert!(matches!(t.claim(23, 1, true, &[80]), Grant::NotAllowed), "the table full, and not on the list");
}

#[test]
fn the_port_table_holds_max_ports_claims_and_no_more() {
    let mut t = PortTable::new();
    for i in 0..MAX_PORTS {
        assert!(matches!(t.claim(1000 + i as u16, (i % 16) as u8, false, NOBODY_LISTED), Grant::Granted), "claim {i}");
    }
    assert!(matches!(t.claim(5000, 1, false, NOBODY_LISTED), Grant::Full));
    assert_eq!(t.owner_of(5000), None);
    assert!(matches!(t.claim(1000, 1, false, NOBODY_LISTED), Grant::InUse), "a taken port is still in use, not full");
    // One release makes room for exactly one claim.
    t.release(1003, 3);
    assert!(matches!(t.claim(5000, 1, false, NOBODY_LISTED), Grant::Granted));
    assert!(matches!(t.claim(5001, 1, false, NOBODY_LISTED), Grant::Full));
    // Nothing that was held changed hands on the way.
    for i in (0..MAX_PORTS).filter(|&i| i != 3) {
        assert_eq!(t.owner_of(1000 + i as u16), Some((i % 16) as u8));
    }
}

#[test]
fn a_process_releases_only_its_own_ports() {
    let mut t = PortTable::new();
    assert!(matches!(t.claim(80, 1, false, NOBODY_LISTED), Grant::Granted));
    t.release(80, 2);
    assert_eq!(t.owner_of(80), Some(1), "process 2 cannot free process 1's port");
    t.release(81, 1);
    assert_eq!(t.owner_of(80), Some(1), "releasing a port it does not hold changes nothing");
    t.release(80, 1);
    assert_eq!(t.owner_of(80), None);
    assert!(matches!(t.claim(80, 2, false, NOBODY_LISTED), Grant::Granted), "and then anyone may have it");
}

/// What a restart relies on: the process that ended holds nothing, and
/// every other process holds exactly what it held.
#[test]
fn a_process_that_ends_gives_up_every_port_and_nobody_elses() {
    let mut t = PortTable::new();
    for port in 0..90u16 {
        assert!(matches!(t.claim(100 + port, (port % 3) as u8, false, NOBODY_LISTED), Grant::Granted));
    }
    t.release_owner(1);
    for port in 0..90u16 {
        let want = (port % 3 != 1).then_some((port % 3) as u8);
        assert_eq!(t.owner_of(100 + port), want, "port {}", 100 + port);
    }
    t.release_owner(7);
    assert_eq!(t.owner_of(100), Some(0), "ending a process that holds nothing changes nothing");
}

#[test]
fn an_outgoing_connection_gets_a_free_port_from_the_ephemeral_range() {
    let mut t = PortTable::new();
    assert_eq!(t.claim_ephemeral(1, 0), Some(EPHEMERAL), "a start below the range begins at its first port");
    assert_eq!(t.claim_ephemeral(1, 0), Some(EPHEMERAL + 1), "a port in use is passed over");
    assert_eq!(t.claim_ephemeral(2, 60000), Some(60000));
    assert_eq!(t.owner_of(60000), Some(2));
    // From the last port the search wraps to the first of the range, never to port 0.
    assert_eq!(t.claim_ephemeral(1, 65535), Some(65535));
    assert_eq!(t.claim_ephemeral(1, 65535), Some(EPHEMERAL + 2));
    assert_eq!(t.owner_of(EPHEMERAL), Some(1), "nobody's claim was touched");
}

#[test]
fn an_outgoing_connection_gets_no_port_from_a_full_table() {
    let mut t = PortTable::new();
    for i in 0..MAX_PORTS {
        assert!(matches!(t.claim(1000 + i as u16, 1, false, NOBODY_LISTED), Grant::Granted));
    }
    assert_eq!(t.claim_ephemeral(2, 0), None);
    t.release(1000, 1);
    assert_eq!(t.claim_ephemeral(2, 0), Some(EPHEMERAL));
}

/// Any mix of calls, against a map from port to owner.
#[test]
fn the_port_table_agrees_with_a_plain_map() {
    cases(150, |r: &mut Rng| {
        let mut t = PortTable::new();
        let mut model: BTreeMap<u16, u8> = BTreeMap::new();
        // Few enough ports and owners that claims collide and the table fills.
        let ports: Vec<u16> = (0..200).map(|i| if i < 100 { 1 + i } else { EPHEMERAL + i - 100 }).collect();
        let allowed: Vec<u16> = ports.iter().copied().filter(|p| p % 3 != 0).collect();
        for step in 0..600 {
            let port = r.pick(&ports);
            let owner = r.below(4) as u8;
            match r.below(10) {
                0..=4 => {
                    let restricted = r.chance(1, 3);
                    let want = if restricted && !allowed.contains(&port) {
                        Grant::NotAllowed
                    } else if model.contains_key(&port) {
                        Grant::InUse
                    } else if model.len() == MAX_PORTS {
                        Grant::Full
                    } else {
                        model.insert(port, owner);
                        Grant::Granted
                    };
                    assert!(t.claim(port, owner, restricted, &allowed) == want, "claim({port}, {owner}, {restricted})");
                }
                5 => {
                    let start = r.pick(&[0, EPHEMERAL, EPHEMERAL + 50, 65535]);
                    let got = t.claim_ephemeral(owner, start);
                    let mut want = None;
                    if model.len() < MAX_PORTS {
                        let mut p = start.max(EPHEMERAL);
                        while model.contains_key(&p) {
                            p = if p == 65535 { EPHEMERAL } else { p + 1 };
                        }
                        model.insert(p, owner);
                        want = Some(p);
                    }
                    assert_eq!(got, want, "claim_ephemeral({owner}, {start})");
                }
                6..=8 => {
                    t.release(port, owner);
                    if model.get(&port) == Some(&owner) {
                        model.remove(&port);
                    }
                }
                _ => {
                    t.release_owner(owner);
                    model.retain(|_, o| *o != owner);
                }
            }
            // The port just used after every step, every port every few steps.
            assert_eq!(t.owner_of(port), model.get(&port).copied(), "owner of port {port}");
            if step % 16 == 15 {
                for &p in &ports {
                    assert_eq!(t.owner_of(p), model.get(&p).copied(), "owner of port {p}");
                }
            }
        }
    });
}

// ----------------------------------------------------------- destinations --

#[test]
fn an_outgoing_connection_is_allowed_only_to_a_listed_address_and_port() {
    let ip = |a: u8, b: u8, c: u8, d: u8| u32::from_be_bytes([a, b, c, d]);
    let dest = |ip: u32, port: u16| ip as u64 * 65536 + port as u64;
    let list = [dest(ip(10, 0, 2, 2), 443), dest(ip(10, 0, 2, 3), 53)];
    assert!(dest_allowed(&list, ip(10, 0, 2, 2), 443));
    assert!(dest_allowed(&list, ip(10, 0, 2, 3), 53));
    assert!(!dest_allowed(&list, ip(10, 0, 2, 2), 53), "the address of one entry with the port of another");
    assert!(!dest_allowed(&list, ip(10, 0, 2, 3), 443));
    assert!(!dest_allowed(&list, ip(10, 0, 2, 2), 444));
    assert!(!dest_allowed(&list, ip(10, 0, 2, 1), 443));
    assert!(!dest_allowed(&[], ip(10, 0, 2, 2), 443), "an empty list allows nothing");
}

/// An address and a port make one number, and no two make the same one:
/// the low bits of an address are never read as a port or the other way.
#[test]
fn no_two_destinations_are_confused() {
    cases(2000, |r: &mut Rng| {
        let (ip, port) = (r.near(&[0, 1, 0xffff, 0x1_0000, u32::MAX as u64]) as u32, r.near(&[0, 1, 0xffff]) as u16);
        let (ip2, port2) = (r.near(&[0, 1, 0xffff, 0x1_0000, ip as u64]) as u32, r.near(&[0, 1, port as u64]) as u16);
        let list = [ip as u64 * 65536 + port as u64];
        assert_eq!(dest_allowed(&list, ip2, port2), (ip2, port2) == (ip, port), "{ip:#x}:{port} listed, {ip2:#x}:{port2} asked");
    });
}

/// `subnet:PORT`: another address on the node's own subnet at that port,
/// and nothing past it: not the node itself, not another port, not a
/// neighbouring subnet, and not for a subnet wider than /8 or a /31 or /32.
#[test]
fn a_subnet_entry_allows_only_other_addresses_on_the_nodes_subnet_at_its_port() {
    let ip = |a: u8, b: u8, c: u8, d: u8| u32::from_be_bytes([a, b, c, d]);
    let dest = |ip: u32, port: u16| ip as u64 * 65536 + port as u64;
    let own = ip(10, 0, 3, 7);
    let list = [dest(ip(10, 0, 2, 2), 443), dest(SUBNET, 8091)];
    assert!(out_allowed(&list, ip(10, 0, 2, 2), 443, own, 24), "a listed address, wherever it is");
    assert!(out_allowed(&list, ip(10, 0, 3, 8), 8091, own, 24));
    assert!(out_allowed(&list, ip(10, 0, 3, 255), 8091, own, 24));
    assert!(out_allowed(&list, ip(10, 0, 3, 1), 8091, own, 24));
    assert!(!out_allowed(&list, own, 8091, own, 24), "not the node itself");
    assert!(!out_allowed(&list, ip(10, 0, 3, 8), 8092, own, 24), "only the listed port");
    assert!(!out_allowed(&list, ip(10, 0, 4, 8), 8091, own, 24), "not the next subnet");
    assert!(out_allowed(&list, ip(10, 0, 4, 8), 8091, own, 16), "which a /16 holds");
    assert!(!out_allowed(&list, ip(11, 0, 3, 8), 8091, own, 8));
    assert!(!out_allowed(&list, ip(10, 9, 9, 9), 8091, own, 7), "a subnet wider than /8 allows no one");
    assert!(!out_allowed(&list, ip(10, 0, 3, 6), 8091, own, 31), "nor a /31");
    assert!(!out_allowed(&list, ip(10, 0, 3, 8), 8091, own, 32));
    assert!(!out_allowed(&[dest(ip(10, 0, 2, 2), 443)], ip(10, 0, 3, 8), 8091, own, 24), "no subnet entry: no subnet");
    // Against the plain reading, at random.
    cases(4000, |r: &mut Rng| {
        let prefix = r.near(&[0, 7, 8, 16, 24, 30, 31, 32]) as u8;
        let own = r.near(&[0, 0x0a00_0307, u32::MAX as u64]) as u32;
        let ip2 = r.near(&[0, own as u64, own as u64 ^ 1, own as u64 ^ 0x100, own as u64 ^ 0x0100_0000]) as u32;
        let port = r.near(&[0, 8091, 8092]) as u16;
        let list = [dest(SUBNET, 8091)];
        let same = prefix >= 8 && prefix <= 30 && ip2 != own && (ip2 >> (32 - prefix as u32)) == (own >> (32 - prefix as u32));
        let listed = ip2 == SUBNET && port == 8091;
        assert_eq!(out_allowed(&list, ip2, port, own, prefix), listed || (same && port == 8091), "{ip2:#x}:{port} from {own:#x}/{prefix}");
    });
}

// ------------------------------------------------------------------ paths --

fn norm(p: &str) -> String {
    String::from_utf8(normalize(p.as_bytes())).expect("ASCII in, ASCII out")
}

/// What POSIX path resolution does with `.`, `..` and repeated slashes, on
/// a tree with no symbolic links: the reference `normalize` must agree with.
fn resolve(p: &[u8]) -> Vec<u8> {
    let mut parts: Vec<&[u8]> = Vec::new();
    for c in p.split(|&b| b == b'/') {
        match c {
            b"" | b"." => {}
            b".." => {
                parts.pop();
            }
            name => parts.push(name),
        }
    }
    let mut out = Vec::new();
    for c in &parts {
        out.push(b'/');
        out.extend_from_slice(c);
    }
    if out.is_empty() {
        out.push(b'/');
    }
    out
}

#[test]
fn a_path_resolves_against_the_root() {
    for (given, want) in [
        ("", "/"),
        ("/", "/"),
        ("a", "/a"),
        ("a/b", "/a/b"),
        ("/a/b/", "/a/b"),
        ("//a///b//", "/a/b"),
        ("/a/./b/.", "/a/b"),
        ("/a/b/..", "/a"),
        ("/a/b/../c", "/a/c"),
        ("/a/../../b", "/b"),
        (".", "/"),
        ("..", "/"),
        // A name that only looks like `.` or `..` is an ordinary name.
        ("/...", "/..."),
        ("/.a/a./..a/a..", "/.a/a./..a/a.."),
        ("/a/ /b", "/a/ /b"),
    ] {
        assert_eq!(norm(given), want, "normalize({given:?})");
    }
}

/// Nothing a program writes names anything above the root it was given.
#[test]
fn no_path_climbs_above_the_root() {
    assert_eq!(norm("/.."), "/");
    assert_eq!(norm("/../../../etc/passwd"), "/etc/passwd");
    assert_eq!(norm("../../etc/passwd"), "/etc/passwd");
    assert_eq!(norm("/a/../../../b/../.."), "/");
    assert_eq!(norm("/secrets/1/../2/key"), "/secrets/2/key", "resolved before anyone decides who may see it");
}

/// Every path of up to ten characters over an alphabet that makes every
/// kind of component: the result is canonical, it is where POSIX says the
/// path leads, and resolving it again changes nothing.
#[test]
fn every_short_path_is_resolved_as_posix_says() {
    let alphabet = b"/.a";
    let mut p = Vec::new();
    for len in 0..=10u32 {
        for mut n in 0..3u32.pow(len) {
            p.clear();
            for _ in 0..len {
                p.push(alphabet[(n % 3) as usize]);
                n /= 3;
            }
            let got = normalize(&p);
            assert_eq!(got, resolve(&p), "normalize({:?})", String::from_utf8_lossy(&p));
            assert_canonical(&got);
            assert_eq!(normalize(&got), got, "normalizing twice is normalizing once");
        }
    }
}

fn assert_canonical(p: &[u8]) {
    let shown = String::from_utf8_lossy(p).into_owned();
    assert_eq!(p.first(), Some(&b'/'), "{shown:?} is absolute");
    if p == b"/" {
        return;
    }
    for c in p[1..].split(|&b| b == b'/') {
        assert!(!c.is_empty() && c != b"." && c != b"..", "{shown:?} has no empty, `.` or `..` component");
    }
}

/// Long paths, deep paths and bytes that are not text: only `/`, `.` and
/// `..` mean anything, and every other byte comes through as it went in.
#[test]
fn any_bytes_resolve_to_a_canonical_path() {
    cases(3000, |r: &mut Rng| {
        let mut p = Vec::new();
        for _ in 0..r.below(40) {
            match r.below(8) {
                0 => p.extend_from_slice(b".."),
                1 => p.push(b'.'),
                2 | 3 => p.push(b'/'),
                4 => p.extend_from_slice(&[0, 0xff, 0x80]),
                _ => {
                    let n = 1 + r.below(3) as usize;
                    p.extend_from_slice(&r.bytes(n));
                }
            }
        }
        let got = normalize(&p);
        assert_eq!(got, resolve(&p), "normalize({p:?})");
        assert_canonical(&got);
    });
}

// ---------------------------------------------------------------- secrets --

fn sees(path: &str, tenant: &str) -> bool {
    visible(path.as_bytes(), tenant.as_bytes())
}

#[test]
fn a_tenant_sees_its_own_secrets_and_no_other_tenants() {
    assert!(sees("/secrets/1", "1"));
    assert!(sees("/secrets/1/key", "1"));
    assert!(sees("/secrets/1/tls/cert.pem", "1"));
    assert!(!sees("/secrets/2", "1"));
    assert!(!sees("/secrets/2/key", "1"));
    assert!(sees("/secrets/2/key", "2"));
}

/// One tenant's name at the start of another's does not open the other's
/// directory: tenant 1 is not tenant 10, and tenant 10 is not tenant 1.
#[test]
fn a_tenant_name_that_starts_another_is_a_different_tenant() {
    assert!(!sees("/secrets/10", "1"));
    assert!(!sees("/secrets/10/key", "1"));
    assert!(!sees("/secrets/1", "10"));
    assert!(!sees("/secrets/1/key", "10"));
    assert!(!sees("/secrets/1x", "1"));
    assert!(!sees("/secrets/", "1"), "a name is never empty");
}

#[test]
fn everything_outside_the_secrets_directory_is_visible_to_all() {
    for path in ["/", "/etc/passwd", "/secrets", "/secret/2/key", "/secretsx/2/key", "/data/secrets/2/key", "/s"] {
        assert!(sees(path, "1"), "{path}");
    }
}

/// Every pair of tenant numbers (the names the filesystem uses): a secret
/// is visible to its own tenant and to no other.
#[test]
fn every_tenant_is_apart_from_every_other() {
    let names: Vec<String> = (0..=255u32).map(|t| t.to_string()).collect();
    for (a, own) in names.iter().enumerate() {
        for (b, other) in names.iter().enumerate() {
            let dir = format!("/secrets/{other}");
            let file = format!("/secrets/{other}/key");
            assert_eq!(sees(&dir, own), a == b, "tenant {own} and {dir}");
            assert_eq!(sees(&file, own), a == b, "tenant {own} and {file}");
        }
    }
}

/// `visible` reads the path as it is written, so the filesystem asks it
/// about the normalized path, never the raw one. Composed that way, no
/// spelling of a path reaches another tenant's secret.
#[test]
fn no_spelling_of_a_path_reaches_another_tenants_secret() {
    let parts: &[&str] = &["secrets", "secrets", "1", "2", "10", "key", "..", ".", "", "a"];
    cases(20000, |r: &mut Rng| {
        let mut raw = String::new();
        for _ in 0..r.below(8) {
            raw.push('/');
            raw.push_str(r.pick(parts));
        }
        let own = r.pick(&["1", "2", "10"]);
        let path = normalize(raw.as_bytes());
        // Where the path leads, by the reference above.
        let resolved = resolve(raw.as_bytes());
        let comps: Vec<&[u8]> = resolved[1..].split(|&b| b == b'/').filter(|c| !c.is_empty()).collect();
        let want = !(comps.len() >= 2 && comps[0] == b"secrets" && comps[1] != own.as_bytes());
        assert_eq!(visible(&path, own.as_bytes()), want, "tenant {own}, path {raw:?}");
    });
}
