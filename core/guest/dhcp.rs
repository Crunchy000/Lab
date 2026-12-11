//! The machine's IPv4 address from DHCP (RFC 2131), at boot, before the
//! network is handed to the netstack: DISCOVER, OFFER, REQUEST, ACK, on the
//! card directly. On AWS the VPC's DHCP server gives the instance its
//! private address, the subnet's prefix and its router; on QEMU user
//! networking the core keeps its fixed 10.0.2.15/24 unless asked.
//!
//! Trusted (not verified): it reads the replies with bounds-checked
//! accessors only, takes nothing from a reply but the offered address, its
//! mask and router, and the server's id, and gives up after `TRIES`.

use alloc::vec::Vec;

use crate::phy::VirtioNet;

/// The address, prefix length and gateway, and the server that gave them.
pub struct Lease {
    pub ip: [u8; 4],
    pub prefix: u8,
    pub gw: [u8; 4],
    pub server: [u8; 4],
}

const CLIENT: u16 = 68;
const SERVER: u16 = 67;
const MAGIC: [u8; 4] = [99, 130, 83, 99];
const DISCOVER: u8 = 1;
const OFFER: u8 = 2;
const REQUEST: u8 = 3;
const ACK: u8 = 5;
const NAK: u8 = 6;
/// Rounds of DISCOVER (each waits `WAIT_US` for an answer).
const TRIES: u32 = 8;
const WAIT_US: u64 = 1_000_000;

/// A BOOTP message from this client, with `opts` after the magic cookie.
fn message(xid: u32, mac: [u8; 6], opts: &[u8]) -> Vec<u8> {
    let mut m = alloc::vec![0u8; 240];
    m[0] = 1; // BOOTREQUEST
    m[1] = 1; // Ethernet
    m[2] = 6;
    m[4..8].copy_from_slice(&xid.to_be_bytes());
    m[10] = 0x80; // broadcast the reply: there is no address to send it to yet
    m[28..34].copy_from_slice(&mac);
    m[236..240].copy_from_slice(&MAGIC);
    m.extend_from_slice(opts);
    m.push(255);
    while m.len() < 300 {
        m.push(0);
    }
    m
}

/// An IPv4/UDP frame from 0.0.0.0:68 to 255.255.255.255:67.
fn frame(mac: [u8; 6], payload: &[u8]) -> Vec<u8> {
    crate::udp::build([0xff; 6], mac, [0; 4], [255; 4], CLIENT, SERVER, payload)
}

/// A server's reply to transaction `xid` for `mac`: its message type and
/// what it carries.
struct Reply {
    kind: u8,
    yiaddr: [u8; 4],
    mask: Option<[u8; 4]>,
    router: Option<[u8; 4]>,
    server: Option<[u8; 4]>,
}

fn ip4(b: &[u8], at: usize) -> Option<[u8; 4]> {
    b.get(at..at.checked_add(4)?)?.try_into().ok()
}

fn parse(f: &[u8], xid: u32, mac: [u8; 6]) -> Option<Reply> {
    // Ethernet, IPv4 (any header length), UDP to port 68.
    if f.get(12..14)? != [0x08, 0x00] {
        return None;
    }
    let ihl = ((*f.get(14)? & 0x0f) as usize).checked_mul(4)?;
    if *f.get(14)? >> 4 != 4 || ihl < 20 || *f.get(23)? != 17 {
        return None;
    }
    let u = 14usize.checked_add(ihl)?;
    let dport = u16::from_be_bytes([*f.get(u.checked_add(2)?)?, *f.get(u.checked_add(3)?)?]);
    let ulen = u16::from_be_bytes([*f.get(u.checked_add(4)?)?, *f.get(u.checked_add(5)?)?]) as usize;
    if dport != CLIENT || ulen < 8 {
        return None;
    }
    let b = f.get(u.checked_add(8)?..u.checked_add(ulen)?)?;
    if *b.first()? != 2 || ip4(b, 4)? != xid.to_be_bytes() || b.get(28..34)? != mac || b.get(236..240)? != MAGIC {
        return None;
    }
    let mut r = Reply { kind: 0, yiaddr: ip4(b, 16)?, mask: None, router: None, server: None };
    let mut o = 240usize;
    while let Some(&code) = b.get(o) {
        match code {
            0 => {
                o = o.checked_add(1)?;
                continue;
            }
            255 => break,
            _ => {}
        }
        let len = *b.get(o.checked_add(1)?)? as usize;
        let v = b.get(o.checked_add(2)?..o.checked_add(2)?.checked_add(len)?)?;
        match code {
            53 if len == 1 => r.kind = v[0],
            1 if len == 4 => r.mask = ip4(v, 0),
            3 if len >= 4 => r.router = ip4(v, 0),
            54 if len == 4 => r.server = ip4(v, 0),
            _ => {}
        }
        o = o.checked_add(2)?.checked_add(len)?;
    }
    Some(r)
}

/// The prefix length of a contiguous mask (`None` if it is not one).
fn prefix_of(mask: [u8; 4]) -> Option<u8> {
    let m = u32::from_be_bytes(mask);
    let n = m.leading_ones();
    (m.checked_shl(n).unwrap_or(0) == 0).then_some(n as u8)
}

/// Wait up to `WAIT_US` for a reply of one of `kinds`.
fn await_reply(dev: &mut VirtioNet, xid: u32, mac: [u8; 6], kinds: &[u8]) -> Option<Reply> {
    let t0 = crate::arch::now_us();
    while crate::arch::now_us().saturating_sub(t0) < WAIT_US {
        match dev.recv_frame() {
            Some(f) => {
                if let Some(r) = parse(&f, xid, mac) {
                    if kinds.contains(&r.kind) {
                        return Some(r);
                    }
                }
            }
            None => core::hint::spin_loop(),
        }
    }
    None
}

/// Ask the network for an address. `Err` says why there is none.
pub fn lease(dev: &mut VirtioNet) -> Result<Lease, &'static str> {
    let mac = dev.mac();
    // Parameters asked for: subnet mask, router.
    let ask = [55u8, 2, 1, 3];
    for round in 0..TRIES {
        let xid = u32::from_be_bytes([mac[2], mac[3], mac[4], mac[5]]) ^ (crate::arch::now_us() as u32) ^ round;
        let mut opts = alloc::vec![53, 1, DISCOVER];
        opts.extend_from_slice(&ask);
        if !dev.send_frame(&frame(mac, &message(xid, mac, &opts))) {
            continue;
        }
        let Some(offer) = await_reply(dev, xid, mac, &[OFFER]) else { continue };
        let Some(server) = offer.server else { continue };
        let mut opts = alloc::vec![53, 1, REQUEST, 50, 4];
        opts.extend_from_slice(&offer.yiaddr);
        opts.extend_from_slice(&[54, 4]);
        opts.extend_from_slice(&server);
        opts.extend_from_slice(&ask);
        if !dev.send_frame(&frame(mac, &message(xid, mac, &opts))) {
            continue;
        }
        let Some(ack) = await_reply(dev, xid, mac, &[ACK, NAK]) else { continue };
        if ack.kind == NAK {
            continue;
        }
        let prefix = ack.mask.or(offer.mask).and_then(prefix_of).ok_or("the DHCP server gave no usable subnet mask")?;
        let gw = ack.router.or(offer.router).ok_or("the DHCP server gave no router")?;
        if ack.yiaddr == [0; 4] {
            return Err("the DHCP server acknowledged no address");
        }
        return Ok(Lease { ip: ack.yiaddr, prefix, gw, server });
    }
    Err("no DHCP server answered")
}

/// `A.B.C.D` as an address.
pub fn parse_ip(s: &str) -> Option<[u8; 4]> {
    let mut a = [0u8; 4];
    let mut it = s.split('.');
    for x in a.iter_mut() {
        *x = it.next()?.parse().ok()?;
    }
    it.next().is_none().then_some(a)
}

/// `A.B.C.D/N` as an address and prefix length.
pub fn parse_cidr(s: &str) -> Option<([u8; 4], u8)> {
    let (ip, n) = s.split_once('/')?;
    let n: u8 = n.parse().ok()?;
    (n <= 32).then_some(())?;
    Some((parse_ip(ip)?, n))
}
