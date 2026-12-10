//! `netown.rs`: whose socket a handle names, which socket a datagram goes
//! to, which TCP server runs whose sockets and what it may put on the wire.
//!
//! Proven (ASSURANCE.md): a lookup on behalf of a process finds only that
//! process's sockets; a process binds, changes and closes only its own; a
//! datagram is delivered only to a socket of the process holding its port;
//! a socket changes hands only inside a tenant; a `netd` sends only its own
//! ARP or TCP from a port held by a process it serves; the raw device calls
//! work only on a machine with one process.
//!
//! Added here: the same against plain models and real frames, including the
//! trusted `get_mut`s; which refusal each failed bind gives; and what a
//! restart of a `netd` may and may not change.

use crate::netown::*;
use crate::policy::{claim_listen, Grant, PortBlocks, PortTable, BLOCK_BASE, BLOCK_PORTS, BLOCKS, MAX_PORTS};
use crate::support::{cases, Rng};

fn tag(owner: u8, link: u8, key: u32) -> Tag {
    Tag { owner, link, key }
}

/// A slot's tag as plain numbers: (owner, netd, key).
fn tag_at<T>(s: &Owned<T>, h: usize) -> Option<(u8, u8, u32)> {
    s.tag(h).map(|t| (t.owner, t.link, t.key))
}

// ------------------------------------------------------------- raw device --

/// The raw device carries every process's traffic, so the calls that hand
/// it over work only when there is nobody else's traffic on it.
#[test]
fn the_raw_device_is_for_a_machine_with_one_process() {
    assert!(device_call_allowed(1));
    for n in [0usize, 2, 3, 16, usize::MAX] {
        assert!(!device_call_allowed(n), "{n} processes");
    }
}

// ---------------------------------------------------------------- tenants --

#[test]
fn two_processes_share_a_tenant_only_if_both_are_known_and_it_is_the_same_one() {
    let t = Tenants::new(vec![5, 5, 6, 5]);
    assert_eq!((t.tenant_of(0), t.tenant_of(2), t.tenant_of(4)), (Some(5), Some(6), None));
    assert!(t.same_tenant(0, 1) && t.same_tenant(1, 3) && t.same_tenant(2, 2));
    assert!(!t.same_tenant(0, 2) && !t.same_tenant(2, 3));
    assert!(!t.same_tenant(0, 4), "a process that does not exist shares nothing");
    assert!(!t.same_tenant(4, 4) && !t.same_tenant(255, 255), "not even with itself");
}

// ------------------------------------------------------------ owned slots --

#[test]
fn a_process_reaches_only_its_own_sockets() {
    let mut s: Owned<&str> = Owned::new(8);
    let a = s.insert(tag(1, 0, 0), "one's").expect("room");
    let b = s.insert(tag(2, 0, 0), "two's").expect("room");
    assert_eq!(s.get(a, 1), Some(&"one's"));
    assert_eq!(s.get(a, 2), None, "process 2 names process 1's handle");
    assert!(s.get_mut(a, 2).is_none());
    assert!(!s.set_key(a, 2, 99));
    assert_eq!(s.remove_own(a, 2), None);
    assert_eq!(s.get(a, 1), Some(&"one's"), "and nothing happened to it");
    assert_eq!(tag_at(&s, a), Some((1, 0, 0)));
    assert_eq!(s.get(b, 2), Some(&"two's"));
    // Its own it may change, re-key and close.
    *s.get_mut(a, 1).expect("its own") = "changed";
    assert!(s.set_key(a, 1, 7));
    assert_eq!(tag_at(&s, a), Some((1, 0, 7)), "a new key, the same owner and netd");
    assert_eq!(s.remove_own(a, 1), Some("changed"));
    assert_eq!(s.get(a, 1), None);
}

#[test]
fn a_handle_from_outside_names_a_live_socket_or_nothing() {
    let mut s: Owned<u8> = Owned::new(4);
    let a = s.insert(tag(1, 0, 0), 10).expect("room");
    let b = s.insert(tag(1, 0, 0), 11).expect("room");
    assert_eq!(s.remove(a), Some(10));
    for h in [a, b + 1, 4, 1 << 20, usize::MAX] {
        assert_eq!(tag_at(&s, h), None, "handle {h}");
        assert_eq!(s.get(h, 1), None);
        assert!(s.get_mut(h, 1).is_none());
        assert_eq!(s.get_any(h), None);
        assert!(s.get_any_mut(h).is_none());
        assert!(!s.set_key(h, 1, 5));
        assert_eq!(s.remove_own(h, 1), None);
        assert_eq!(s.remove(h), None);
    }
    assert_eq!(s.get(b, 1), Some(&11));
}

#[test]
fn a_full_socket_table_refuses_and_gives_the_socket_back() {
    let mut s: Owned<&str> = Owned::new(2);
    assert_eq!(s.insert(tag(1, 0, 0), "a"), Ok(0));
    assert_eq!(s.insert(tag(2, 0, 0), "b"), Ok(1));
    assert_eq!(s.insert(tag(3, 0, 0), "c"), Err("c"));
    assert_eq!((s.len(), s.get(0, 1), s.get(1, 2)), (2, Some(&"a"), Some(&"b")));
    assert_eq!(s.remove(0), Some("a"));
    assert_eq!(s.insert(tag(3, 0, 0), "c"), Ok(0), "the lowest empty slot");
    assert_eq!(s.get(0, 1), None, "the slot's old owner has no claim on its new socket");
    assert_eq!(s.get(0, 3), Some(&"c"));
}

/// A lambda pool hands a connection from one copy to another. That is the
/// only way a socket changes owner, and it never leaves the tenant.
#[test]
fn a_socket_changes_hands_only_from_its_owner_and_only_inside_its_tenant() {
    let tenants = Tenants::new(vec![1, 1, 2]);
    let mut s: Owned<&str> = Owned::new(4);
    let h = s.insert(tag(0, 9, 77), "conn").expect("room");
    assert!(!s.pass_within(h, 0, 2, &tenants), "to another tenant");
    assert!(!s.pass_within(h, 1, 0, &tenants), "by a process that does not own it");
    assert!(!s.pass_within(h, 1, 1, &tenants));
    assert!(!s.pass_within(h, 0, 7, &tenants), "to a process that does not exist");
    assert!(!s.pass_within(h + 1, 0, 1, &tenants), "a handle that names nothing");
    assert_eq!(tag_at(&s, h), Some((0, 9, 77)), "every refusal left it where it was");

    assert!(s.pass_within(h, 0, 1, &tenants));
    assert_eq!(tag_at(&s, h), Some((1, 9, 77)), "a new owner, the same netd and id");
    assert_eq!((s.get(h, 0), s.get(h, 1)), (None, Some(&"conn")), "the old owner has let go of it");
    assert!(!s.pass_within(h, 0, 1, &tenants), "and cannot pass it again");
}

#[test]
fn a_socket_is_found_by_its_owner_and_key_or_by_its_netd_and_id() {
    let mut s: Owned<u8> = Owned::new(8);
    let a = s.insert(tag(1, 4, 100), 0).expect("room");
    let b = s.insert(tag(2, 4, 101), 0).expect("room");
    let c = s.insert(tag(1, 5, 100), 0).expect("room");
    assert_eq!(s.find_owner_key(1, 100), Some(a), "the first of the two");
    assert_eq!(s.find_owner_key(2, 101), Some(b));
    assert_eq!(s.find_owner_key(2, 100), None, "another process's key");
    assert_eq!(s.find_link_key(4, 100), Some(a));
    assert_eq!(s.find_link_key(5, 100), Some(c), "the same id under another netd is another socket");
    assert_eq!(s.find_link_key(5, 101), None, "a netd cannot name a socket another netd runs");
    assert_eq!(s.remove(a), Some(0));
    assert_eq!(s.find_owner_key(1, 100), Some(c));
    assert_eq!(s.find_link_key(4, 100), None);
}

#[test]
fn a_process_that_ends_loses_every_socket_and_nobody_elses() {
    let mut s: Owned<u32> = Owned::new(16);
    for i in 0..12u32 {
        assert!(s.insert(tag((i % 3) as u8, 0, i), i).is_ok());
    }
    let mut gone = s.release_owner(1);
    gone.sort();
    assert_eq!(gone, [1, 4, 7, 10], "exactly its sockets are handed back");
    for h in 0..12usize {
        let owner = (h % 3) as u8;
        assert_eq!(s.get(h, owner).is_some(), owner != 1, "socket {h}");
    }
    assert_eq!(s.release_owner(1), [], "and it holds nothing afterwards");
}

/// Any mix of calls against a plain list of (tag, value).
#[test]
fn the_socket_table_agrees_with_a_plain_model() {
    cases(300, |r: &mut Rng| {
        let cap = r.below(7) as usize;
        let tenants = Tenants::new(vec![0, 0, 1, 1]);
        let mut s: Owned<u64> = Owned::new(cap);
        let mut model: Vec<Option<(Tag, u64)>> = Vec::new();
        for step in 0..200u64 {
            let h = r.below(cap as u64 + 2) as usize;
            let who = r.below(5) as u8;
            let key = r.below(3) as u32;
            let live = |m: &Vec<Option<(Tag, u64)>>| m.get(h).copied().flatten();
            match r.below(9) {
                0..=2 => {
                    let tg = tag(who, r.below(2) as u8, key);
                    let want = match model.iter().position(Option::is_none) {
                        Some(k) => {
                            model[k] = Some((tg, step));
                            Ok(k)
                        }
                        None if model.len() < cap => {
                            model.push(Some((tg, step)));
                            Ok(model.len() - 1)
                        }
                        None => Err(step),
                    };
                    assert_eq!(s.insert(tg, step), want);
                }
                3 => {
                    let want = live(&model).filter(|(t, _)| t.owner == who).map(|(_, x)| x);
                    assert_eq!(s.remove_own(h, who), want);
                    if want.is_some() {
                        model[h] = None;
                    }
                }
                4 => {
                    let want = live(&model).map(|(_, x)| x);
                    assert_eq!(s.remove(h), want);
                    if want.is_some() {
                        model[h] = None;
                    }
                }
                5 => {
                    let ok = live(&model).is_some_and(|(t, _)| t.owner == who);
                    assert_eq!(s.set_key(h, who, key), ok);
                    if ok {
                        model[h].as_mut().expect("live").0.key = key;
                    }
                }
                6 => {
                    let to = r.below(5) as u8;
                    let ok = who < 4 && to < 4 && who / 2 == to / 2 && live(&model).is_some_and(|(t, _)| t.owner == who);
                    assert_eq!(s.pass_within(h, who, to, &tenants), ok);
                    if ok {
                        model[h].as_mut().expect("live").0.owner = to;
                    }
                }
                7 => {
                    if let Some(x) = s.get_mut(h, who) {
                        *x += 1_000_000;
                    }
                    if let Some(Some((t, x))) = model.get_mut(h) {
                        if t.owner == who {
                            *x += 1_000_000;
                        }
                    }
                }
                _ => {
                    let want: Vec<u64> = model.iter().flatten().filter(|(t, _)| t.owner == who).map(|(_, x)| *x).collect();
                    assert_eq!(s.release_owner(who), want);
                    for e in model.iter_mut() {
                        if e.is_some_and(|(t, _)| t.owner == who) {
                            *e = None;
                        }
                    }
                }
            }
            assert!(s.len() <= cap);
            for k in 0..cap + 2 {
                let want = model.get(k).copied().flatten();
                assert_eq!(tag_at(&s, k), want.map(|(t, _)| (t.owner, t.link, t.key)), "slot {k}");
                assert_eq!(s.get_any(k), want.as_ref().map(|(_, x)| x));
                for p in 0..5u8 {
                    assert_eq!(s.get(k, p), want.as_ref().filter(|(t, _)| t.owner == p).map(|(_, x)| x));
                }
            }
            for p in 0..5u8 {
                for k in 0..3u32 {
                    let want = model.iter().position(|e| e.is_some_and(|(t, _)| t.owner == p && t.key == k));
                    assert_eq!(s.find_owner_key(p, k), want);
                }
            }
        }
    });
}

// -------------------------------------------------------------------- UDP --

const ANY_PORT: &[u16] = &[];

#[test]
fn a_datagram_goes_to_the_socket_bound_to_its_port() {
    let mut u: UdpTable<&str> = UdpTable::new(8);
    let a = u.open(1, "dns").expect("room");
    let b = u.open(2, "ntp").expect("room");
    assert_eq!(u.target(53), None, "nobody is bound yet");
    assert!(matches!(u.bind(a, 1, 53, false, ANY_PORT), Grant::Granted));
    assert!(matches!(u.bind(b, 2, 123, false, ANY_PORT), Grant::Granted));
    assert_eq!((u.target(53), u.target(123)), (Some(a), Some(b)));
    assert_eq!(u.target(54), None);
    assert_eq!(u.target(0), None, "port 0 is nobody's");
    assert_eq!(u.owner_of(53), Some(1));
    assert_eq!(u.deliver_mut(a).map(|x| *x), Some("dns"));
}

/// A process reaches a UDP socket's state (its queue of datagrams) only
/// through its own handle.
#[test]
fn a_udp_sockets_state_is_its_owners_alone() {
    let mut u: UdpTable<Vec<u8>> = UdpTable::new(8);
    let a = u.open(1, vec![1]).expect("room");
    let b = u.open(2, vec![2]).expect("room");
    assert_eq!(u.len(), 2);
    let tag = |u: &UdpTable<Vec<u8>>, h: usize| u.tag(h).map(|t| (t.owner, t.link, t.key));
    assert_eq!((tag(&u, a), tag(&u, b)), (Some((1, 0, 0)), Some((2, 0, 0))), "each is its opener's, unbound");
    assert_eq!(tag(&u, b + 1), None);

    u.get_mut(a, 1).expect("its own socket").push(9);
    assert_eq!(u.get(a, 1), Some(&vec![1, 9]));
    assert!(u.get_mut(a, 2).is_none() && u.get(a, 2).is_none(), "process 2 with process 1's handle");
    assert!(u.get_mut(b, 1).is_none() && u.get(b, 1).is_none());
    assert!(u.get_mut(b + 1, 1).is_none() && u.get_mut(usize::MAX, 1).is_none(), "handles that name nothing");
    assert_eq!(u.get(b, 2), Some(&vec![2]), "and nobody else's state changed");

    // Bound, the tag carries the port, and the state is still the owner's alone.
    assert!(matches!(u.bind(a, 1, 53, false, ANY_PORT), Grant::Granted));
    assert_eq!(tag(&u, a), Some((1, 0, 53)));
    assert!(u.get_mut(a, 2).is_none());
}

#[test]
fn a_udp_port_has_one_socket_on_the_whole_machine() {
    let mut u: UdpTable<()> = UdpTable::new(8);
    let a = u.open(1, ()).expect("room");
    let b = u.open(2, ()).expect("room");
    let c = u.open(1, ()).expect("room");
    assert!(matches!(u.bind(a, 1, 53, false, ANY_PORT), Grant::Granted));
    assert!(matches!(u.bind(b, 2, 53, false, ANY_PORT), Grant::InUse), "another process");
    assert!(matches!(u.bind(c, 1, 53, false, ANY_PORT), Grant::InUse), "nor a second socket of the same process");
    assert_eq!(u.target(53), Some(a));
    assert_eq!((u.port_of(b, 2), u.port_of(c, 1)), (0, 0), "a refused socket stays unbound");
}

#[test]
fn a_process_binds_only_its_own_unbound_socket() {
    let mut u: UdpTable<()> = UdpTable::new(8);
    let a = u.open(1, ()).expect("room");
    assert!(matches!(u.bind(a, 2, 53, false, ANY_PORT), Grant::InUse), "process 2 binds process 1's socket");
    assert_eq!((u.owner_of(53), u.port_of(a, 1)), (None, 0), "nothing was bound and no port was taken");
    assert!(matches!(u.bind(a + 1, 1, 53, false, ANY_PORT), Grant::NotAllowed), "a handle that names nothing");
    assert!(matches!(u.bind(a, 1, 53, false, ANY_PORT), Grant::Granted));
    assert!(matches!(u.bind(a, 1, 54, false, ANY_PORT), Grant::InUse), "a bound socket is not bound again");
    assert_eq!((u.port_of(a, 1), u.owner_of(54)), (53, None));
}

/// A process sends from the port its socket is bound to. Asked on behalf of
/// anyone else, the answer is no port at all.
#[test]
fn a_process_sends_only_from_a_port_it_holds() {
    let mut u: UdpTable<()> = UdpTable::new(8);
    let a = u.open(1, ()).expect("room");
    assert_eq!(u.port_of(a, 1), 0, "unbound");
    assert!(matches!(u.bind(a, 1, 5353, false, ANY_PORT), Grant::Granted));
    assert_eq!(u.port_of(a, 1), 5353);
    assert_eq!(u.port_of(a, 2), 0, "not process 2's to send from");
    assert_eq!(u.port_of(a + 1, 1), 0);
    assert_eq!(u.owner_of(u.port_of(a, 1)), Some(1), "and the port table agrees it is held");
}

#[test]
fn an_allow_list_limits_binds_by_number_but_not_ephemeral_ports() {
    let mut u: UdpTable<()> = UdpTable::new(8);
    let a = u.open(1, ()).expect("room");
    let b = u.open(1, ()).expect("room");
    assert!(matches!(u.bind(a, 1, 53, true, &[5353]), Grant::NotAllowed));
    assert_eq!((u.owner_of(53), u.port_of(a, 1)), (None, 0));
    assert!(matches!(u.bind(a, 1, 5353, true, &[5353]), Grant::Granted));
    // Port 0: the core picks. A listed client can still send (a DNS query, say).
    assert!(matches!(u.bind(b, 1, 0, true, &[5353]), Grant::Granted));
    let picked = u.port_of(b, 1);
    assert!(picked >= EPHEMERAL, "picked {picked}");
    assert_eq!(u.target(picked), Some(b));
}

#[test]
fn the_core_picks_a_free_ephemeral_port() {
    let mut u: UdpTable<()> = UdpTable::new(8);
    let fixed = u.open(2, ()).expect("room");
    assert!(matches!(u.bind(fixed, 2, EPHEMERAL, false, ANY_PORT), Grant::Granted), "someone took the first one by number");
    let mut picked = Vec::new();
    for _ in 0..3 {
        let h = u.open(1, ()).expect("room");
        assert!(matches!(u.bind(h, 1, 0, false, ANY_PORT), Grant::Granted));
        picked.push(u.port_of(h, 1));
    }
    assert!(picked.iter().all(|&p| p > EPHEMERAL), "never the taken one: {picked:?}");
    let mut distinct = picked.clone();
    distinct.sort();
    distinct.dedup();
    assert_eq!(distinct.len(), 3, "never the same one twice: {picked:?}");
    assert_eq!(u.target(EPHEMERAL), Some(fixed));
}

#[test]
fn closing_a_socket_frees_its_port_and_only_its_owner_can() {
    let mut u: UdpTable<&str> = UdpTable::new(8);
    let a = u.open(1, "a").expect("room");
    assert!(matches!(u.bind(a, 1, 53, false, ANY_PORT), Grant::Granted));
    assert_eq!(u.close(a, 2), None, "process 2 closes process 1's socket");
    assert_eq!((u.target(53), u.owner_of(53)), (Some(a), Some(1)), "nothing happened");
    assert_eq!(u.close(a, 1), Some("a"));
    assert_eq!((u.target(53), u.owner_of(53)), (None, None));
    // The port is free for anyone, and datagrams follow the new holder.
    let b = u.open(2, "b").expect("room");
    assert!(matches!(u.bind(b, 2, 53, false, ANY_PORT), Grant::Granted));
    assert_eq!(u.target(53), Some(b));
    assert_eq!(u.get(b, 1), None, "the slot's old owner has no claim on the new socket");
}

#[test]
fn a_process_that_ends_loses_its_udp_sockets_and_ports_and_nobody_elses() {
    let mut u: UdpTable<u8> = UdpTable::new(8);
    let mine: Vec<usize> = (0..3).map(|i| u.open(1, i).expect("room")).collect();
    let yours = u.open(2, 9).expect("room");
    assert!(matches!(u.bind(mine[0], 1, 1000, false, ANY_PORT), Grant::Granted));
    assert!(matches!(u.bind(mine[1], 1, 1001, false, ANY_PORT), Grant::Granted));
    assert!(matches!(u.bind(yours, 2, 2000, false, ANY_PORT), Grant::Granted));
    let mut gone = u.release_owner(1);
    gone.sort();
    assert_eq!(gone, [0, 1, 2]);
    assert_eq!((u.target(1000), u.target(1001), u.owner_of(1000)), (None, None, None));
    assert_eq!((u.target(2000), u.owner_of(2000), u.get(yours, 2)), (Some(yours), Some(2), Some(&9)));
}

#[test]
fn the_udp_tables_are_capped() {
    let mut u: UdpTable<usize> = UdpTable::new(MAX_PORTS + 2);
    let socks: Vec<usize> = (0..MAX_PORTS + 2).map(|i| u.open(1, i).expect("room")).collect();
    assert_eq!(u.open(1, 0), None, "one socket too many");
    for (i, &h) in socks.iter().take(MAX_PORTS).enumerate() {
        assert!(matches!(u.bind(h, 1, 1000 + i as u16, false, ANY_PORT), Grant::Granted));
    }
    assert!(matches!(u.bind(socks[MAX_PORTS], 1, 9000, false, ANY_PORT), Grant::Full), "one port too many");
    assert!(matches!(u.bind(socks[MAX_PORTS + 1], 1, 0, false, ANY_PORT), Grant::Full), "and no ephemeral port either");
    assert_eq!(u.port_of(socks[MAX_PORTS], 1), 0);
}

/// Any mix of calls. After each, for every port: the datagram target is a
/// socket bound to that port whose owner holds the port, and no two sockets
/// are bound to one port.
#[test]
fn every_datagram_target_belongs_to_the_holder_of_the_port() {
    cases(300, |r: &mut Rng| {
        let mut u: UdpTable<u8> = UdpTable::new(6);
        let ports = [0u16, 53, 123, 5353, EPHEMERAL, EPHEMERAL + 1, 65535];
        // What each handle is, by the answers given so far.
        let mut socks: Vec<Option<(u8, u16)>> = vec![None; 8];
        for _ in 0..200 {
            let h = r.below(8) as usize;
            let who = r.below(3) as u8;
            match r.below(5) {
                0 | 1 => {
                    if let Some(h) = u.open(who, who) {
                        assert_eq!(socks[h], None, "a live slot was handed out again");
                        socks[h] = Some((who, 0));
                    }
                }
                2 => {
                    let port = r.pick(&ports);
                    let restricted = r.chance(1, 3);
                    let g = u.bind(h, who, port, restricted, &[53, 5353]);
                    if matches!(g, Grant::Granted) {
                        let (owner, bound) = socks[h].expect("only a live socket is bound");
                        assert_eq!((owner, bound), (who, 0), "only its owner binds it, and only once");
                        let got = u.port_of(h, who);
                        assert!(got != 0 && (port == 0 || got == port));
                        assert!(port == 0 || !restricted || [53, 5353].contains(&port), "a port off the list was granted");
                        socks[h] = Some((who, got));
                    }
                }
                3 => {
                    if u.close(h, who).is_some() {
                        assert_eq!(socks[h].map(|s| s.0), Some(who), "only its owner closes it");
                        socks[h] = None;
                    }
                }
                _ if r.chance(1, 4) => {
                    u.release_owner(who);
                    for s in socks.iter_mut() {
                        if s.is_some_and(|(o, _)| o == who) {
                            *s = None;
                        }
                    }
                }
                _ => {}
            }
            for port in ports.into_iter().chain(EPHEMERAL..EPHEMERAL + 8) {
                let bound: Vec<usize> = (0..8).filter(|&k| socks[k].is_some_and(|(_, p)| p == port && port != 0)).collect();
                assert!(bound.len() <= 1, "two sockets bound to port {port}");
                assert_eq!(u.target(port), bound.first().copied(), "target of port {port}");
                assert_eq!(u.owner_of(port), bound.first().map(|&k| socks[k].expect("bound").0), "holder of port {port}");
            }
            for (k, s) in socks.iter().enumerate() {
                for p in 0..3u8 {
                    assert_eq!(u.port_of(k, p), s.filter(|(o, _)| *o == p).map_or(0, |(_, port)| port));
                    assert_eq!(u.get(k, p).is_some(), s.is_some_and(|(o, _)| o == p));
                }
            }
        }
    });
}

// ------------------------------------------------------------------- netd --

#[test]
fn a_netd_serves_the_processes_it_names_or_everyone_nobody_names() {
    let mut m: NetdMap<&str> = NetdMap::new();
    let all = m.start(10, vec![], "the catch-all").expect("room");
    let ab = m.start(11, vec![1, 2], "for 1 and 2").expect("room");
    assert_eq!((m.link_of(10), m.link_of(11), m.link_of(12)), (Some(all), Some(ab), None));
    assert_eq!((m.serving(1), m.serving(2)), (Some(ab), Some(ab)));
    assert_eq!(m.serving(3), Some(all), "nobody names 3: the catch-all serves it");
    assert!(m.does_serve(ab, 1) && m.does_serve(ab, 2));
    assert!(!m.does_serve(ab, 3), "a netd that names its processes serves only those");
    assert!(m.does_serve(all, 3));
    assert!(!m.does_serve(all, 1), "the catch-all does not serve a process another netd names");
    assert!(!m.does_serve(2, 1), "a netd that does not exist serves nobody");
    assert_eq!((m.get(all), m.get(ab), m.get(2)), (Some(&"the catch-all"), Some(&"for 1 and 2"), None));
}

#[test]
fn without_a_catch_all_an_unnamed_process_has_no_netd() {
    let mut m: NetdMap<()> = NetdMap::new();
    assert_eq!(m.serving(1), None, "no netd at all");
    let n = m.start(10, vec![1], ()).expect("room");
    assert_eq!((m.serving(1), m.serving(2)), (Some(n), None));
}

/// A `netd` is an ordinary process and may be restarted. Whatever it says
/// when it comes back, it is the same `netd` serving the same processes.
#[test]
fn a_restarted_netd_keeps_its_place_and_whom_it_serves() {
    let mut m: NetdMap<&str> = NetdMap::new();
    let a = m.start(10, vec![1], "first run").expect("room");
    let b = m.start(11, vec![2], "other").expect("room");
    assert_eq!(m.start(10, vec![2, 3], "second run"), Some(a), "the same entry");
    assert_eq!(m.len(), 2);
    assert_eq!(m.get(a), Some(&"first run"), "with the state it had");
    assert!(m.does_serve(a, 1) && !m.does_serve(a, 2) && !m.does_serve(a, 3), "and it did not take over process 2 or 3");
    assert_eq!(m.serving(2), Some(b));
    *m.get_mut(a).expect("live") = "changed in place";
    assert_eq!((m.get(a), m.link_of(10)), (Some(&"changed in place"), Some(a)));
}

#[test]
fn there_are_at_most_max_netds_tcp_servers() {
    let mut m: NetdMap<u8> = NetdMap::new();
    for p in 0..MAX_NETDS as u8 {
        assert_eq!(m.start(100 + p, vec![p], p), Some(p as usize));
    }
    assert_eq!(m.start(200, vec![50], 0), None, "one too many");
    assert_eq!((m.len(), m.link_of(200), m.serving(50)), (MAX_NETDS, None, None));
    assert_eq!(m.start(100, vec![], 0), Some(0), "one that is already there may still restart");
}

/// Whoever `serving` picks for a process does serve it, and a frame is
/// routed by who holds its destination port.
#[test]
fn a_tcp_frame_goes_to_the_netd_serving_the_holder_of_its_port() {
    let mut ports = PortTable::new();
    let blocks = PortBlocks::new();
    let mut m: NetdMap<()> = NetdMap::new();
    let all = m.start(10, vec![], ()).expect("room");
    let one = m.start(11, vec![1], ()).expect("room");
    assert!(matches!(ports.claim(80, 1, false, &[]), Grant::Granted));
    assert!(matches!(ports.claim(8080, 2, false, &[]), Grant::Granted));
    assert_eq!(tcp_route(&ports, &blocks, &m, 80), Some(one));
    assert_eq!(tcp_route(&ports, &blocks, &m, 8080), Some(all));
    assert_eq!(tcp_route(&ports, &blocks, &m, 81), None, "a port nobody holds goes to no one");
    ports.release_owner(1);
    assert_eq!(tcp_route(&ports, &blocks, &m, 80), None, "and stops going there when its holder ends");
    for o in 0..8u8 {
        if let Some(i) = m.serving(o) {
            assert!(m.does_serve(i, o), "serving({o}) picked a netd that does not serve it");
        }
    }
}

/// A block of outgoing ports routes to its holder's server like a port
/// held one at a time, and goes when its holder ends.
#[test]
fn a_frame_to_a_port_in_a_block_goes_to_the_blocks_holder() {
    let mut ports = PortTable::new();
    let mut blocks = PortBlocks::new();
    let mut m: NetdMap<()> = NetdMap::new();
    let a = m.start(3, vec![3], ()).expect("room");
    let b = m.start(4, vec![4], ()).expect("room");
    let s3 = blocks.claim(3, &ports).expect("a free block");
    let s4 = blocks.claim(4, &ports).expect("another");
    assert_eq!((s3, s4), (BLOCK_BASE, BLOCK_BASE + BLOCK_PORTS));
    assert_eq!(tcp_route(&ports, &blocks, &m, s3), Some(a));
    assert_eq!(tcp_route(&ports, &blocks, &m, s3 + BLOCK_PORTS - 1), Some(a), "the last port of the block");
    assert_eq!(tcp_route(&ports, &blocks, &m, s4), Some(b), "the first port of the next");
    assert_eq!(tcp_route(&ports, &blocks, &m, s4 + BLOCK_PORTS), None, "a block nobody holds");
    assert_eq!(tcp_route(&ports, &blocks, &m, BLOCK_BASE - 1), None, "below the blocks");
    blocks.release_owner(3);
    assert_eq!(tcp_route(&ports, &blocks, &m, s3), None, "a dead process keeps no block");
    assert_eq!(tcp_route(&ports, &blocks, &m, s4), Some(b));
    // No one else may listen inside a held block; its holder may.
    assert!(matches!(claim_listen(&mut ports, &blocks, s4 + 5, 3, false, &[]), Grant::InUse));
    assert!(matches!(claim_listen(&mut ports, &blocks, s4 + 5, 4, false, &[]), Grant::Granted));
    // A block with a listened port in it is not handed out.
    assert!(matches!(ports.claim(BLOCK_BASE + 7, 9, false, &[]), Grant::Granted));
    assert_eq!(blocks.claim(5, &ports), Some(BLOCK_BASE + 2 * BLOCK_PORTS), "the freed block 0 has a listener");
    let mut n = 3;
    while blocks.claim(6, &ports).is_some() {
        n += 1;
    }
    assert_eq!(n, BLOCKS, "every block but the one with a listener");
}

// ------------------------------------------------------- what a netd sends --

const OUR_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
const OUR_IP: [u8; 4] = [10, 0, 2, 15];

/// A frame as a `netd` hands it to the core: a kind byte, then Ethernet.
struct Segment {
    src_mac: [u8; 6],
    src_ip: [u8; 4],
    sport: u16,
    /// IPv4 header length in 32-bit words (5: no options).
    ihl: u8,
    /// The flags and fragment offset field.
    frag: u16,
    proto: u8,
    ethertype: u16,
}

impl Segment {
    fn tcp(sport: u16) -> Segment {
        Segment { src_mac: OUR_MAC, src_ip: OUR_IP, sport, ihl: 5, frag: 0x4000, proto: 6, ethertype: 0x0800 }
    }

    fn message(&self) -> Vec<u8> {
        let mut m = vec![1u8];
        m.extend_from_slice(&[0xff; 6]);
        m.extend_from_slice(&self.src_mac);
        m.extend_from_slice(&self.ethertype.to_be_bytes());
        let ip_len = self.ihl as usize * 4;
        let mut ip = vec![0u8; ip_len.max(20)];
        ip[0] = 0x40 | self.ihl;
        ip[6..8].copy_from_slice(&self.frag.to_be_bytes());
        ip[8] = 64;
        ip[9] = self.proto;
        ip[12..16].copy_from_slice(&self.src_ip);
        ip[16..20].copy_from_slice(&[10, 0, 2, 2]);
        ip.truncate(ip_len.max(20));
        m.extend_from_slice(&ip);
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&self.sport.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        m.extend_from_slice(&tcp);
        m
    }
}

/// An ARP reply as a `netd` hands it to the core.
fn arp(sender_mac: [u8; 6], sender_ip: [u8; 4]) -> Vec<u8> {
    let mut m = vec![1u8];
    m.extend_from_slice(&[0xff; 6]);
    m.extend_from_slice(&OUR_MAC);
    m.extend_from_slice(&[0x08, 0x06]);
    m.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
    m.extend_from_slice(&sender_mac);
    m.extend_from_slice(&sender_ip);
    m.extend_from_slice(&[0; 6]);
    m.extend_from_slice(&[10, 0, 2, 2]);
    m
}

/// Process 1 holds port 80 and is served by netd 0 (`mine`); process 2
/// holds port 8080 and is served by netd 1 (`theirs`).
fn two_containers() -> (PortTable, NetdMap<()>, usize, usize) {
    let mut ports = PortTable::new();
    let mut netds: NetdMap<()> = NetdMap::new();
    let mine = netds.start(10, vec![1], ()).expect("room");
    let theirs = netds.start(11, vec![2], ()).expect("room");
    assert!(matches!(ports.claim(80, 1, false, &[]), Grant::Granted));
    assert!(matches!(ports.claim(8080, 2, false, &[]), Grant::Granted));
    (ports, netds, mine, theirs)
}

fn may_send(m: &[u8], ports: &PortTable, netds: &NetdMap<()>, link: usize) -> bool {
    netd_egress(m, OUR_IP, OUR_MAC, ports, netds, link)
}

#[test]
fn a_netd_sends_tcp_from_a_port_its_own_container_holds() {
    let (ports, netds, mine, theirs) = two_containers();
    assert!(may_send(&Segment::tcp(80).message(), &ports, &netds, mine));
    assert!(may_send(&Segment::tcp(8080).message(), &ports, &netds, theirs));
}

#[test]
fn one_containers_netd_cannot_send_as_another_container() {
    let (ports, netds, mine, theirs) = two_containers();
    assert!(!may_send(&Segment::tcp(8080).message(), &ports, &netds, mine), "from the other container's port");
    assert!(!may_send(&Segment::tcp(80).message(), &ports, &netds, theirs));
    assert!(!may_send(&Segment::tcp(81).message(), &ports, &netds, mine), "from a port nobody holds");
    assert!(!may_send(&Segment::tcp(80).message(), &ports, &netds, 2), "from a netd that does not exist");
}

/// The source port is read where the TCP header really starts: IPv4
/// options cannot be used to show the check one port and the wire another.
#[test]
fn ip_options_do_not_move_the_port_that_is_checked() {
    let (ports, netds, mine, _) = two_containers();
    for ihl in 5..=15u8 {
        let ok = Segment { ihl, ..Segment::tcp(80) }.message();
        assert!(may_send(&ok, &ports, &netds, mine), "ihl {ihl}");
        // The other container's port in the TCP header, our own port number
        // planted where a header without options would have it.
        let mut forged = Segment { ihl, ..Segment::tcp(8080) }.message();
        if ihl > 5 {
            forged[35..37].copy_from_slice(&80u16.to_be_bytes());
            assert!(!may_send(&forged, &ports, &netds, mine), "ihl {ihl}");
        }
    }
    assert!(!may_send(&Segment { ihl: 4, ..Segment::tcp(80) }.message(), &ports, &netds, mine), "a header shorter than IPv4 allows");
}

#[test]
fn a_netd_sends_only_whole_tcp_segments() {
    let (ports, netds, mine, _) = two_containers();
    let good = Segment::tcp(80);
    assert!(may_send(&Segment { frag: 0, ..Segment::tcp(80) }.message(), &ports, &netds, mine), "with or without don't-fragment");
    // A fragment: the port check would see one piece and the peer reassemble another.
    for frag in [0x2000u16, 0x0001, 0x00ff, 0x1fff, 0x2001, 0x6000] {
        assert!(!may_send(&Segment { frag, ..Segment::tcp(80) }.message(), &ports, &netds, mine), "flags and offset {frag:#06x}");
    }
    // Anything that is not TCP has no port to check.
    for proto in [1u8, 17, 47, 50, 0, 255] {
        assert!(!may_send(&Segment { proto, ..Segment::tcp(80) }.message(), &ports, &netds, mine), "protocol {proto}");
    }
    assert!(!may_send(&Segment { ethertype: 0x86dd, ..Segment::tcp(80) }.message(), &ports, &netds, mine), "IPv6");
    // A segment cut before the end of its TCP header.
    let m = good.message();
    for len in 0..m.len() {
        assert!(!may_send(&m[..len], &ports, &netds, mine), "cut to {len} bytes");
    }
    assert!(may_send(&m, &ports, &netds, mine));
}

#[test]
fn a_netd_cannot_send_as_another_machine() {
    let (ports, netds, mine, _) = two_containers();
    let other_mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x57];
    assert!(!may_send(&Segment { src_mac: other_mac, ..Segment::tcp(80) }.message(), &ports, &netds, mine), "another source MAC");
    assert!(!may_send(&Segment { src_ip: [10, 0, 2, 16], ..Segment::tcp(80) }.message(), &ports, &netds, mine), "another source address");
    // Its own ARP may go out; ARP that claims to be someone else may not.
    assert!(may_send(&arp(OUR_MAC, OUR_IP), &ports, &netds, mine));
    assert!(!may_send(&arp(other_mac, OUR_IP), &ports, &netds, mine), "our address at another MAC");
    assert!(!may_send(&arp(OUR_MAC, [10, 0, 2, 2]), &ports, &netds, mine), "the gateway's address at our MAC");
}

/// Only a frame goes on the wire: the messages a `netd` uses to report
/// socket state are never mistaken for one.
#[test]
fn only_a_frame_message_is_sent() {
    let (ports, netds, mine, _) = two_containers();
    let mut m = Segment::tcp(80).message();
    for kind in [0u8, 2, 3, 4, 5, 255] {
        m[0] = kind;
        assert!(!may_send(&m, &ports, &netds, mine), "message kind {kind}");
    }
    assert!(!may_send(&[], &ports, &netds, mine));
}

// ----------------------------------------- what an app with its own TCP sends --

/// `app_frame_kind` reads the source port, the destination address and
/// port, and whether a segment opens a connection (SYN without ACK), past
/// any IP options; anything a `netd` may not send it refuses.
#[test]
fn an_apps_frame_is_read_for_its_ports_destination_and_whether_it_opens() {
    let with = |ihl: u8, flags: u8| {
        let mut m = Segment { ihl, ..Segment::tcp(32800) }.message();
        let off = 15 + ihl as usize * 4;
        m[31..35].copy_from_slice(&[93, 184, 216, 34]);
        m[off + 13] = flags;
        m
    };
    for ihl in [5u8, 6, 15] {
        for (flags, opens) in [(0x02u8, true), (0x12, false), (0x10, false), (0x11, false), (0x03, true)] {
            match app_frame_kind(&with(ihl, flags), OUR_IP, OUR_MAC) {
                AppEgress::Tcp { sport, dst, dport, opens: o } => {
                    assert_eq!((sport, dst, dport, o), (32800, [93, 184, 216, 34], 443, opens), "ihl {ihl} flags {flags:#x}")
                }
                _ => panic!("ihl {ihl} flags {flags:#x}: not read as TCP"),
            }
        }
    }
    assert!(matches!(app_frame_kind(&arp(OUR_MAC, OUR_IP), OUR_IP, OUR_MAC), AppEgress::Arp));
    assert!(matches!(app_frame_kind(&arp(OUR_MAC, [10, 0, 2, 16]), OUR_IP, OUR_MAC), AppEgress::Refuse));
    let not_us = Segment { src_ip: [10, 0, 2, 16], ..Segment::tcp(32800) }.message();
    assert!(matches!(app_frame_kind(&not_us, OUR_IP, OUR_MAC), AppEgress::Refuse), "from someone else's address");
    let frag = Segment { frag: 0x2000, ..Segment::tcp(32800) }.message();
    assert!(matches!(app_frame_kind(&frag, OUR_IP, OUR_MAC), AppEgress::Refuse), "a fragment");
    let udp = Segment { proto: 17, ..Segment::tcp(32800) }.message();
    assert!(matches!(app_frame_kind(&udp, OUR_IP, OUR_MAC), AppEgress::Refuse), "not TCP");
}
