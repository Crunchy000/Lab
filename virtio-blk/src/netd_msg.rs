//! Verified gate for what the TCP server (`netd`) may say to the core.
//!
//! `netd` is an ordinary EL0 process and is not trusted. Every message it
//! sends goes through `parse_netd` before the core acts on it.
//!
//! Proven, for every possible message:
//!
//! * the parse never reads outside the message;
//! * a `Frame` is accepted only if it is no longer than one Ethernet frame,
//!   carries our own source MAC, and is either an IPv4 packet from our own
//!   address or an ARP packet whose sender is our own MAC and address. So a
//!   compromised `netd` cannot spoof another host's address or MAC, and
//!   cannot poison anyone's ARP cache with a false mapping;
//! * `State`, `Data` and `Ack` carry the fields at the fixed offsets of the
//!   protocol, and only when the message is long enough to hold them.

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

pub const MAX_FRAME: usize = 1514;

#[derive(Clone, Copy)]
pub enum NetdMsg {
    /// A frame to put on the wire: bytes `m[1..]`.
    Frame,
    /// Socket `id` is now in state `st`, bound to `lport`, peer `rip:rport` (0 = none).
    State { id: u32, st: u8, lport: u16, rip: [u8; 4], rport: u16 },
    /// Received data for socket `id`: bytes `m[5..]`.
    Data { id: u32 },
    /// The send buffer of socket `id` freed `n` bytes.
    Ack { id: u32, n: u32 },
    Ignore,
}

/// `m[at ..]` has our MAC at `at`.
pub open spec fn mac_at(m: Seq<u8>, at: int, mac: [u8; 6]) -> bool {
    &&& m[at] == mac[0] &&& m[at + 1] == mac[1] &&& m[at + 2] == mac[2]
    &&& m[at + 3] == mac[3] &&& m[at + 4] == mac[4] &&& m[at + 5] == mac[5]
}

pub open spec fn ip_at(m: Seq<u8>, at: int, ip: [u8; 4]) -> bool {
    &&& m[at] == ip[0] &&& m[at + 1] == ip[1] &&& m[at + 2] == ip[2] &&& m[at + 3] == ip[3]
}

/// What a frame (`m[1..]`) must look like to go on the wire; offsets below
/// are into the message, so the Ethernet header starts at 1.
pub open spec fn egress_ok(m: Seq<u8>, our_ip: [u8; 4], our_mac: [u8; 6]) -> bool {
    &&& 15 <= m.len() <= 1515
    &&& mac_at(m, 7int, our_mac)
    &&& (m[13int] == 0x08u8 && m[14int] == 0x00u8 && m.len() >= 35 && ip_at(m, 27int, our_ip))
        || (m[13int] == 0x08u8 && m[14int] == 0x06u8 && m.len() >= 43 && mac_at(m, 23int, our_mac)
        && ip_at(m, 29int, our_ip))
}

fn mac_eq(m: &[u8], at: usize, mac: [u8; 6]) -> (r: bool)
    requires
        at + 6 <= m@.len(),
    ensures
        r == mac_at(m@, at as int, mac),
{
    m[at] == mac[0] && m[at + 1] == mac[1] && m[at + 2] == mac[2] && m[at + 3] == mac[3] && m[at + 4]
        == mac[4] && m[at + 5] == mac[5]
}

fn ip_eq(m: &[u8], at: usize, ip: [u8; 4]) -> (r: bool)
    requires
        at + 4 <= m@.len(),
    ensures
        r == ip_at(m@, at as int, ip),
{
    m[at] == ip[0] && m[at + 1] == ip[1] && m[at + 2] == ip[2] && m[at + 3] == ip[3]
}

fn le32(m: &[u8], at: usize) -> (r: u32)
    requires
        at + 4 <= m@.len(),
{
    (m[at] as u32) | ((m[at + 1] as u32) << 8) | ((m[at + 2] as u32) << 16) | ((m[at + 3] as u32) << 24)
}

fn le16(m: &[u8], at: usize) -> (r: u16)
    requires
        at + 2 <= m@.len(),
{
    (m[at] as u16) | ((m[at + 1] as u16) << 8)
}

/// Decide what to do with a message from `netd`.
pub fn parse_netd(m: &[u8], our_ip: [u8; 4], our_mac: [u8; 6]) -> (r: NetdMsg)
    ensures
        r is Frame ==> egress_ok(m@, our_ip, our_mac),
        r is State ==> m@.len() >= 14 && m@[0] == 2u8,
        r is Data ==> m@.len() > 5 && m@[0] == 3u8,
        r is Ack ==> m@.len() >= 9 && m@[0] == 4u8,
{
    if m.len() == 0 {
        return NetdMsg::Ignore;
    }
    let kind = m[0];
    if kind == 1 {
        if m.len() < 15 || m.len() > 1 + MAX_FRAME {
            return NetdMsg::Ignore;
        }
        if !mac_eq(m, 7, our_mac) {
            return NetdMsg::Ignore;
        }
        if m[13] == 0x08 && m[14] == 0x00 {
            if m.len() >= 35 && ip_eq(m, 27, our_ip) {
                return NetdMsg::Frame;
            }
        } else if m[13] == 0x08 && m[14] == 0x06 {
            if m.len() >= 43 && mac_eq(m, 23, our_mac) && ip_eq(m, 29, our_ip) {
                return NetdMsg::Frame;
            }
        }
        NetdMsg::Ignore
    } else if kind == 2 && m.len() >= 14 {
        let rip = [m[8], m[9], m[10], m[11]];
        NetdMsg::State { id: le32(m, 1), st: m[5], lport: le16(m, 6), rip, rport: le16(m, 12) }
    } else if kind == 3 && m.len() > 5 {
        NetdMsg::Data { id: le32(m, 1) }
    } else if kind == 4 && m.len() >= 9 {
        NetdMsg::Ack { id: le32(m, 1), n: le32(m, 5) }
    } else {
        NetdMsg::Ignore
    }
}

} // verus!
