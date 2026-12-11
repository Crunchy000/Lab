//! `netown.rs` against plain models: the socket slots (`Owned`, with a
//! value per slot so a wrong slot shows), the UDP table (sockets plus the
//! port table, binds by number and ephemeral, closes, a dead process,
//! delivery), port groups (which copies share a lambda's port, and which
//! one a connection goes to), TCP routing, the device call, tenants, and
//! what an app may put on the wire, checked against a frame reader written
//! from the Ethernet, ARP (RFC 826), IPv4 (RFC 791) and TCP (RFC 9293)
//! layouts.
#![no_main]

use core_fuzz::netown::{self, AppEgress, Groups, Owned, Tag, Tenants, UdpTable, EPHEMERAL, GROUP_BASE, MAX_BIG, MAX_GROUPS};
use core_fuzz::policy::{self, Grant, PortBlocks, PortTable, BLOCKS, BLOCK_BASE, BLOCK_PORTS, MAX_PORTS};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;

const OUR_IP: [u8; 4] = [10, 0, 2, 15];
const OUR_MAC: [u8; 6] = [0x52, 0x54, 0, 0x12, 0x34, 0x56];

fn tag_str(t: Option<Tag>) -> String {
    match t {
        Some(t) => format!("Some(owner {} link {} key {})", t.owner, t.link, t.key),
        None => "None".into(),
    }
}

fn grant_str(g: Grant) -> &'static str {
    match g {
        Grant::Granted => "Granted",
        Grant::InUse => "InUse",
        Grant::NotAllowed => "NotAllowed",
        Grant::Full => "Full",
    }
}

/// The slots: each empty or a tag and a value.
struct Slots {
    s: Vec<Option<(Tag, u32)>>,
    cap: usize,
}

impl Slots {
    fn owns(&self, h: usize, who: u8) -> bool {
        matches!(self.s.get(h), Some(Some((t, _))) if t.owner == who)
    }
    fn live(&self, h: usize) -> bool {
        matches!(self.s.get(h), Some(Some(_)))
    }
    fn tag(&self, h: usize) -> Option<Tag> {
        self.s.get(h).copied().flatten().map(|(t, _)| t)
    }
    fn val(&self, h: usize) -> Option<u32> {
        self.s.get(h).copied().flatten().map(|(_, v)| v)
    }
    fn insert(&mut self, t: Tag, x: u32) -> Result<usize, u32> {
        if let Some(h) = self.s.iter().position(|e| e.is_none()) {
            self.s[h] = Some((t, x));
            Ok(h)
        } else if self.s.len() < self.cap {
            self.s.push(Some((t, x)));
            Ok(self.s.len() - 1)
        } else {
            Err(x)
        }
    }
    fn remove(&mut self, h: usize) -> Option<u32> {
        let v = self.val(h);
        if v.is_some() {
            self.s[h] = None;
        }
        v
    }
    fn release_owner(&mut self, o: u8) -> Vec<u32> {
        let mut out = Vec::new();
        for e in self.s.iter_mut() {
            if matches!(e, Some((t, _)) if t.owner == o) {
                out.push(e.take().unwrap().1);
            }
        }
        out
    }
    fn find(&self, f: impl Fn(&Tag) -> bool) -> Option<usize> {
        self.s.iter().position(|e| matches!(e, Some((t, _)) if f(t)))
    }
    /// Same tags, slot by slot, as `got`.
    fn check(&self, n: usize, tag: impl Fn(usize) -> Option<Tag>, what: &str) {
        assert_eq!(n, self.s.len(), "{what}: length");
        for h in 0..n + 2 {
            let (a, b) = (tag(h), self.tag(h));
            assert!(a == b, "{what}: slot {h} is {} not {}", tag_str(a), tag_str(b));
        }
    }
}

/// The port table: who holds which port, at most `MAX_PORTS` of them.
fn claim(pm: &mut BTreeMap<u16, u8>, p: u16, o: u8, restricted: bool, allowed: &[u16]) -> Grant {
    if restricted && !allowed.contains(&p) {
        Grant::NotAllowed
    } else if pm.contains_key(&p) {
        Grant::InUse
    } else if pm.len() >= MAX_PORTS {
        Grant::Full
    } else {
        pm.insert(p, o);
        Grant::Granted
    }
}

/// Port groups: for each group `g`, its members in order. Group `g` has
/// members only if process `g` has a lambda port and is the first process
/// of its tenant with that port; its members are every process of that
/// tenant with that port.
struct Gm {
    m: Vec<Vec<u8>>,
}

impl Gm {
    fn new(of: &[u8], port: &[u16]) -> Gm {
        let n = of.len().min(port.len());
        let m = (0..MAX_GROUPS)
            .map(|g| {
                if g >= n || port[g] == 0 || (0..g).any(|j| port[j] == port[g] && of[j] == of[g]) {
                    return Vec::new();
                }
                (0..port.len()).filter(|&p| port[p] == port[g] && of.get(p) == Some(&of[g])).map(|p| p as u8).collect()
            })
            .collect();
        Gm { m }
    }
    fn member(&self, g: usize, p: u8) -> bool {
        self.m.get(g).is_some_and(|v| v.contains(&p))
    }
    /// The first member that is up, from `hash % n` on, round the members.
    fn pick(&self, g: usize, hash: u32, up: &[bool]) -> Option<u8> {
        let v = self.m.get(g)?;
        let n = v.len();
        (0..n).map(|i| v[(hash as usize % n.max(1) + i) % n]).find(|&p| up.get(p as usize) == Some(&true))
    }
    /// `p` may use a port held by `o`: its own, or its group's.
    fn may_use(&self, o: u8, p: u8) -> bool {
        (o == p && p < GROUP_BASE) || (o >= GROUP_BASE && self.member((o - GROUP_BASE) as usize, p))
    }
}

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

/// What app `who` may put on the wire, read field by field. A message is a
/// type byte (1: a frame) and an Ethernet frame (destination, source,
/// EtherType, payload), at most 1514 bytes. It goes out only if it is from
/// our MAC and is either ARP with our MAC and address as the sender (RFC
/// 826: sender hardware address at 8, sender protocol address at 14), or an
/// IPv4 datagram from our address (RFC 791: version and IHL at 0, flags and
/// fragment offset at 6, protocol at 9, source at 12) that is not a
/// fragment (MF clear, offset 0) and carries a whole TCP header (RFC 9293:
/// source port at 0, 20 bytes at least) whose source port is held by `who`
/// or by a group `who` is a member of.
fn may_send(m: &[u8], ports: &BTreeMap<u16, u8>, uports: &BTreeMap<u16, u8>, gm: &Gm, who: u8) -> bool {
    if m.first() != Some(&1) {
        return false;
    }
    let f = &m[1..];
    if f.len() < 14 || f[6..12] != OUR_MAC {
        return false;
    }
    let p = &f[14..];
    if m.len() > 1515 {
        // A whole UDP datagram for the core to fragment: one IPv4 packet of
        // ours, no options, exactly as long as its header says.
        return m.len() <= MAX_BIG
            && be16(f, 12) == 0x0800
            && p[0] == 0x45
            && be16(p, 6) & 0x3fff == 0
            && p[9] == 17
            && p[12..16] == OUR_IP
            && be16(p, 2) as usize == p.len()
            && uports.get(&be16(p, 20)) == Some(&who);
    }
    match be16(f, 12) {
        0x0806 => p.len() >= 28 && p[8..14] == OUR_MAC && p[14..18] == OUR_IP,
        0x0800 => {
            if p.len() < 20 || p[12..16] != OUR_IP {
                return false;
            }
            let (ver, ihl) = (p[0] >> 4, (p[0] & 15) as usize * 4);
            let frag = be16(p, 6);
            let more = frag & 0x2000 != 0;
            let off = frag & 0x1fff;
            if ver != 4 || ihl < 20 || more || off != 0 {
                return false;
            }
            match p[9] {
                6 if p.len() >= ihl + 20 => match ports.get(&be16(p, ihl)) {
                    Some(&o) => gm.may_use(o, who),
                    None => false,
                },
                17 if p.len() >= ihl + 8 => uports.get(&be16(p, ihl)) == Some(&who),
                _ => false,
            }
        }
        _ => false,
    }
}

/// A frame as an app hands it to the core: mostly close to one it may send, with
/// one thing off now and then.
fn message(i: &mut Input, held: &[u16]) -> Vec<u8> {
    let kind = i.u8();
    if kind % 8 == 7 {
        return i.some(64).to_vec();
    }
    let mut m = vec![if kind % 16 == 15 { 2 } else { 1 }];
    m.extend_from_slice(i.bytes(6));
    m.resize(7, 0xff);
    let mut mac = OUR_MAC;
    if i.u8() % 8 == 0 {
        mac[i.below(6)] ^= 1 << i.below(8);
    }
    m.extend_from_slice(&mac);
    let mut ip = OUR_IP;
    if i.u8() % 8 == 0 {
        ip[i.below(4)] ^= 1 << i.below(8);
    }
    match i.u8() % 4 {
        0 => {
            m.extend_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 1 + i.below(2) as u8]);
            m.extend_from_slice(&mac);
            m.extend_from_slice(&ip);
            m.extend_from_slice(&[0; 10]);
        }
        1 | 2 => {
            m.extend_from_slice(&[8, 0]);
            let vi = match i.u8() % 4 {
                0 => i.u8(),
                1 => 0x40 | i.below(16) as u8,
                _ => 0x45,
            };
            let flags: [u8; 2] = match i.u8() % 4 {
                0 => [i.u8(), i.u8()],
                1 => [0x40, 0],
                _ => [0, 0],
            };
            let proto = match i.u8() % 4 {
                0 => i.u8(),
                1 => 17,
                _ => 6,
            };
            m.extend_from_slice(&[vi, 0, 0, 40, 0, 0, flags[0], flags[1], 64, proto, 0, 0]);
            m.extend_from_slice(&ip);
            m.extend_from_slice(&[10, 0, 2, 2]);
            let ihl = (vi & 15) as usize * 4;
            m.extend(std::iter::repeat(0).take(ihl.saturating_sub(20)));
            let sport = match i.u8() % 4 {
                0 => i.u16(),
                _ if !held.is_empty() => held[i.below(held.len())],
                _ => 80,
            };
            m.extend_from_slice(&sport.to_be_bytes());
            m.extend_from_slice(&[0x1f, 0x90]);
            m.extend_from_slice(&[0; 16]);
        }
        _ if i.u8() % 2 == 0 => {
            // A whole UDP datagram, often larger than a frame.
            let n = 1400 + i.below(6900);
            m.extend_from_slice(&[8, 0, 0x45, 0]);
            m.extend_from_slice(&((n + 28) as u16).to_be_bytes());
            m.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0]);
            m.extend_from_slice(&ip);
            m.extend_from_slice(&[10, 0, 2, 2]);
            let sport = if !held.is_empty() && i.u8() % 4 != 0 { held[i.below(held.len())] } else { i.u16() };
            m.extend_from_slice(&sport.to_be_bytes());
            m.extend_from_slice(&[0, 53]);
            m.extend_from_slice(&((n + 8) as u16).to_be_bytes());
            m.extend_from_slice(&[0, 0]);
            m.resize(m.len() + n, 0x5a);
            if i.u8() % 4 == 0 {
                let at = i.below(m.len());
                m[at] ^= 1 << i.below(8);
            }
        }
        _ => {
            let t = i.u16();
            m.extend_from_slice(&t.to_be_bytes());
            m.extend_from_slice(i.some(64));
        }
    }
    match i.u8() % 8 {
        0 => {
            let n = i.below(m.len() + 1);
            m.truncate(n);
        }
        1 => m.extend_from_slice(i.some(64)),
        2 => m.resize(1515 + i.below(2), 0),
        _ => {}
    }
    m
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let n = i.below(8);
    assert_eq!(netown::device_call_allowed(n), n == 1);

    // Tenants, for processes 0..8 (some unknown).
    let of: Vec<u8> = (0..i.below(9)).map(|_| i.below(3) as u8).collect();
    let tenants = Tenants::new(of.clone());
    let ten = |p: u8| of.get(p as usize).copied();

    let cap = match i.u8() % 4 {
        0 => i.below(4),
        1 => MAX_PORTS + 1 + i.below(4),
        _ => i.below(32),
    };
    let mut tcp: Owned<u32> = Owned::new(cap);
    let mut tm = Slots { s: Vec::new(), cap };
    let mut udp: UdpTable<u32> = UdpTable::new(cap);
    let mut um = Slots { s: Vec::new(), cap };
    let mut upm: BTreeMap<u16, u8> = BTreeMap::new();
    let mut next = EPHEMERAL;
    let mut tports = PortTable::new();
    let mut tpm: BTreeMap<u16, u8> = BTreeMap::new();
    let mut blocks = PortBlocks::new();
    let mut bm: [Option<u8>; BLOCKS] = [None; BLOCKS];
    // Each process's lambda port (0: none), and which processes are up.
    let lport: Vec<u16> = (0..i.below(MAX_GROUPS + 2)).map(|_| [0u16, 0, 8090, 8091][i.below(4)]).collect();
    let groups = Groups::new(&tenants, &lport[..lport.len().min(MAX_GROUPS)]);
    let gm = Gm::new(&of, &lport[..lport.len().min(MAX_GROUPS)]);
    let mut up = [false; 20];
    let allow: [&[u16]; 4] = [&[53, 80], &[80, 443, 65535], &[], &[1, 53, EPHEMERAL]];

    let mut serial: u32 = 1;
    let mut step = 0;
    while !i.done() && step < 300 {
        step += 1;
        let who = i.below(9) as u8;
        let h = i.below(tm.s.len().max(um.s.len()) + 2);
        match i.u8() % 26 {
            // ---- the TCP sockets (`Owned`) ----
            0 | 1 => {
                let t = Tag { owner: who, link: i.below(4) as u8, key: i.below(6) as u32 };
                serial += 1;
                match (tcp.insert(t, serial), tm.insert(t, serial)) {
                    (Ok(a), Ok(b)) => assert_eq!(a, b, "insert"),
                    (Err(a), Err(b)) => assert_eq!(a, b, "insert gives the value back"),
                    (a, b) => panic!("insert: {:?} not {:?}", a.is_ok(), b.is_ok()),
                }
            }
            2 => {
                assert_eq!(tcp.get(h, who).copied(), if tm.owns(h, who) { tm.val(h) } else { None }, "get");
                assert_eq!(tcp.get_any(h).copied(), tm.val(h), "get_any");
                assert_eq!(tcp.len(), tm.s.len());
                assert!(tcp.tag(h) == tm.tag(h), "tag");
            }
            3 => {
                let d = i.u8() as u32;
                let any = i.bool();
                let r = if any { tcp.get_any_mut(h) } else { tcp.get_mut(h, who) };
                let want = if any { tm.live(h) } else { tm.owns(h, who) };
                assert_eq!(r.is_some(), want, "get_mut({h}, {who}, any {any})");
                if let Some(x) = r {
                    assert_eq!(Some(*x), tm.val(h));
                    *x += d;
                    tm.s[h].as_mut().unwrap().1 += d;
                }
            }
            4 => {
                let (r, w) = if i.bool() {
                    (tcp.remove(h), tm.remove(h))
                } else {
                    let w = if tm.owns(h, who) { tm.remove(h) } else { None };
                    (tcp.remove_own(h, who), w)
                };
                assert_eq!(r, w, "remove({h}, {who})");
            }
            5 => {
                let key = i.below(6) as u32;
                let want = tm.owns(h, who);
                assert_eq!(tcp.set_key(h, who, key), want, "set_key");
                if want {
                    tm.s[h].as_mut().unwrap().0.key = key;
                }
            }
            6 => {
                let to = i.below(9) as u8;
                let same = ten(who).is_some() && ten(who) == ten(to);
                assert_eq!(tenants.tenant_of(who), ten(who));
                assert_eq!(tenants.same_tenant(who, to), same);
                // A process goes up or down (claims or lets go of its group's port).
                up[who as usize] = i.bool();
            }
            7 => {
                let key = i.below(6) as u32;
                let link = i.below(4) as u8;
                assert_eq!(tcp.find_owner_key(who, key), tm.find(|t| t.owner == who && t.key == key));
                assert_eq!(tcp.find_link_key(link, key), tm.find(|t| t.link == link && t.key == key));
            }
            8 => assert_eq!(tcp.release_owner(who), tm.release_owner(who), "release_owner({who})"),

            // ---- the UDP table ----
            9 | 10 => {
                serial += 1;
                let r = udp.open(who, serial);
                let w = tm_open(&mut um, who, serial);
                assert_eq!(r, w, "open");
            }
            11 | 12 => {
                let port = match i.u8() % 4 {
                    0 => 0,
                    1 => [53, 80, 443, 1, 65535][i.below(5)],
                    2 => EPHEMERAL + i.below(4) as u16,
                    _ => i.u16(),
                };
                let restricted = i.bool();
                let al = allow[i.below(4)];
                let want = match um.tag(h) {
                    None => Grant::NotAllowed,
                    Some(t) if t.owner != who || t.key != 0 => Grant::InUse,
                    Some(_) if port != 0 => claim(&mut upm, port, who, restricted, al),
                    Some(_) => {
                        let (g, p) = claim_eph(&mut upm, &mut next, who);
                        if g == Grant::Granted {
                            um.s[h].as_mut().unwrap().0.key = p as u32;
                        }
                        g
                    }
                };
                if want == Grant::Granted && port != 0 {
                    um.s[h].as_mut().unwrap().0.key = port as u32;
                }
                let g = udp.bind(h, who, port, restricted, al);
                assert!(g == want, "bind({h}, {who}, {port}, {restricted}): {} not {}", grant_str(g), grant_str(want));
            }
            13 => {
                // Many sockets bound at once: enough to fill the port table.
                for _ in 0..i.below(MAX_PORTS + 8) {
                    serial += 1;
                    let (r, w) = (udp.open(who, serial), tm_open(&mut um, who, serial));
                    assert_eq!(r, w);
                    let Some(h) = r else { break };
                    let (want, p) = claim_eph(&mut upm, &mut next, who);
                    if want == Grant::Granted {
                        um.s[h].as_mut().unwrap().0.key = p as u32;
                    }
                    let g = udp.bind(h, who, 0, true, &[]);
                    assert!(g == want, "bind ephemeral: {} not {}", grant_str(g), grant_str(want));
                }
            }
            14 => {
                let w = if um.owns(h, who) {
                    let k = um.tag(h).unwrap().key;
                    if k != 0 {
                        upm.remove(&(k as u16));
                    }
                    um.remove(h)
                } else {
                    None
                };
                assert_eq!(udp.close(h, who), w, "close({h}, {who})");
            }
            15 => {
                upm.retain(|_, o| *o != who);
                assert_eq!(udp.release_owner(who), um.release_owner(who), "udp release_owner({who})");
            }
            16 => {
                let port = if i.bool() && !upm.is_empty() {
                    *upm.keys().nth(i.below(upm.len())).unwrap()
                } else {
                    i.u16() % 4
                };
                assert_eq!(udp.owner_of(port), upm.get(&port).copied(), "owner_of({port})");
                let want = match upm.get(&port) {
                    Some(&o) if port != 0 => um.find(|t| t.owner == o && t.key == port as u32),
                    _ => None,
                };
                let r = udp.target(port);
                assert_eq!(r, want, "target({port})");
                // The socket a datagram goes to is bound to the port, by its holder.
                if let Some(h) = r {
                    let t = udp.tag(h).unwrap();
                    assert!(t.key == port as u32 && udp.owner_of(port) == Some(t.owner));
                }
                let d = i.u8() as u32;
                match udp.deliver_mut(h) {
                    Some(x) => {
                        assert_eq!(Some(*x), um.val(h), "deliver_mut");
                        *x += d;
                        um.s[h].as_mut().unwrap().1 += d;
                    }
                    None => assert!(!um.live(h), "deliver_mut({h})"),
                }
            }
            17 => {
                let want = match um.tag(h) {
                    Some(t) if t.owner == who => t.key as u16,
                    _ => 0,
                };
                assert_eq!(udp.port_of(h, who), want, "port_of({h}, {who})");
                assert_eq!(udp.get(h, who).copied(), if um.owns(h, who) { um.val(h) } else { None });
                let d = i.u8() as u32;
                match udp.get_mut(h, who) {
                    Some(x) => {
                        assert_eq!(Some(*x), um.val(h));
                        *x += d;
                        um.s[h].as_mut().unwrap().1 += d;
                    }
                    None => assert!(!um.owns(h, who)),
                }
                assert_eq!(udp.len(), um.s.len());
            }

            // ---- port groups, TCP ports, routing and egress ----
            18 => {
                for g in 0..MAX_GROUPS + 2 {
                    for p in 0..20u8 {
                        assert_eq!(groups.is_member(g, p), gm.member(g, p), "is_member({g}, {p})");
                        if gm.member(g, p) {
                            assert_eq!(ten(g as u8), ten(p), "group {g} has two tenants");
                        }
                    }
                    assert_eq!(groups.leads(g as u8), gm.m.get(g).is_some_and(|v| !v.is_empty()), "leads({g})");
                }
            }
            19 => {
                let g = i.below(MAX_GROUPS + 2);
                let hash = i.u16() as u32 | (i.u16() as u32) << 16;
                assert_eq!(groups.pick(g, hash, &up), gm.pick(g, hash, &up), "pick({g}, {hash})");
                let o = if i.bool() { GROUP_BASE + i.below(MAX_GROUPS + 2) as u8 } else { i.u8() };
                assert_eq!(netown::may_use_port(&groups, o, who), gm.may_use(o, who), "may_use_port({o}, {who})");
            }
            20 => {
                let p = match i.u8() % 4 {
                    0 => [80, 443, 7001][i.below(3)],
                    1 => BLOCK_BASE + i.below(BLOCKS * BLOCK_PORTS as usize + 2) as u16,
                    _ => i.u16(),
                };
                let restricted = i.bool();
                let al = allow[i.below(4)];
                if i.bool() {
                    // A listen: refused in a block someone else holds.
                    let want = match block_owner(&bm, p) {
                        Some(o) if o != who => Grant::InUse,
                        _ => claim(&mut tpm, p, who, restricted, al),
                    };
                    let g = policy::claim_listen(&mut tports, &blocks, p, who, restricted, al);
                    assert!(g == want, "claim_listen({p}, {who}): {} not {}", grant_str(g), grant_str(want));
                } else {
                    // Now and then for a group, as `netstack::set_groups` does.
                    let o = if i.u8() % 4 == 0 { GROUP_BASE + i.below(MAX_GROUPS + 1) as u8 } else { who };
                    let want = claim(&mut tpm, p, o, restricted, al);
                    assert!(tports.claim(p, o, restricted, al) == want, "tcp claim");
                }
            }
            25 => {
                // A block: the first free one with no listened port in it.
                let want = (0..BLOCKS).find(|&k| {
                    let lo = BLOCK_BASE + (k as u16) * BLOCK_PORTS;
                    bm[k].is_none() && !tpm.range(lo..lo + BLOCK_PORTS).any(|_| true)
                });
                if let Some(k) = want {
                    bm[k] = Some(who);
                }
                let got = blocks.claim(who, &tports);
                assert_eq!(got, want.map(|k| BLOCK_BASE + (k as u16) * BLOCK_PORTS), "block claim({who})");
                let p = i.u16();
                assert_eq!(blocks.owner_of(p), block_owner(&bm, p), "block owner_of({p})");
            }
            21 => {
                if i.bool() {
                    tpm.retain(|_, o| *o != who);
                    tports.release_owner(who);
                    for b in bm.iter_mut() {
                        if *b == Some(who) {
                            *b = None;
                        }
                    }
                    blocks.release_owner(who);
                } else if let Some((&p, &o)) = tpm.iter().nth(i.below(tpm.len() + 1)) {
                    tpm.remove(&p);
                    tports.release(p, o);
                }
            }
            22 => {
                let dst = match i.u8() % 3 {
                    0 if !tpm.is_empty() => *tpm.keys().nth(i.below(tpm.len())).unwrap(),
                    1 => BLOCK_BASE + i.below(BLOCKS * BLOCK_PORTS as usize + 2) as u16,
                    _ => i.u16(),
                };
                let hash = i.u16() as u32 | (i.u16() as u32) << 16;
                let want = match tpm.get(&dst) {
                    Some(&o) if o < GROUP_BASE => Some(o),
                    Some(&o) => gm.pick((o - GROUP_BASE) as usize, hash, &up),
                    None => block_owner(&bm, dst).filter(|&o| o < GROUP_BASE),
                };
                let r = netown::tcp_target(&tports, &blocks, &groups, dst, hash, &up);
                assert_eq!(r, want, "tcp_target({dst}, {hash})");
            }
            _ => {
                let held: Vec<u16> = tpm.keys().chain(upm.keys()).copied().collect();
                let m = message(&mut i, &held);
                let want = may_send(&m, &tpm, &upm, &gm, who);
                let got = match netown::app_frame_kind(&m, OUR_IP, OUR_MAC) {
                    AppEgress::Arp => true,
                    AppEgress::Tcp { sport, .. } => tports.owner_of(sport).is_some_and(|o| netown::may_use_port(&groups, o, who)),
                    AppEgress::Udp { sport } | AppEgress::UdpBig { sport, .. } => udp.owner_of(sport) == Some(who),
                    AppEgress::Refuse => false,
                };
                assert_eq!(got, want, "app {who} sending {m:02x?}");
            }
        }
        tm.check(tcp.len(), |h| tcp.tag(h), "tcp");
        um.check(udp.len(), |h| udp.tag(h), "udp");
    }
});

/// Who holds `p` through a block in the model.
fn block_owner(bm: &[Option<u8>; BLOCKS], p: u16) -> Option<u8> {
    if p < BLOCK_BASE {
        return None;
    }
    bm.get(((p - BLOCK_BASE) / BLOCK_PORTS) as usize).copied().flatten()
}

/// A new, unbound UDP socket (`open`): a slot with key 0.
fn tm_open(um: &mut Slots, who: u8, x: u32) -> Option<usize> {
    um.insert(Tag { owner: who, link: 0, key: 0 }, x).ok()
}

/// What an ephemeral bind claims: the next free port from `next` on (the
/// allow-list does not apply), or nothing if the table is full.
fn claim_eph(pm: &mut BTreeMap<u16, u8>, next: &mut u16, who: u8) -> (Grant, u16) {
    loop {
        let p = *next;
        *next = if *next == 0xffff { EPHEMERAL } else { *next + 1 };
        match claim(pm, p, who, false, &[]) {
            Grant::InUse => {}
            g => return (g, p),
        }
    }
}
