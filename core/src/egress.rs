//! Verified gate for a frame an app hands the core to send.
//!
//! An app that runs its own TCP (`tcp=own`) is an ordinary EL0 process and
//! is not trusted. Every frame it hands the core (`0x1005`: a kind byte, 1,
//! then the Ethernet frame) goes through `frame_ok` before anything else
//! looks at it; `netown::app_frame_kind` builds on it.
//!
//! Proven, for every possible message:
//!
//! * the check never reads outside the message;
//! * a frame is accepted only if it is no longer than one Ethernet frame,
//!   carries our own source MAC, and is either an IPv4 packet from our own
//!   address or an ARP packet whose sender is our own MAC and address. So a
//!   compromised app cannot spoof another host's address or MAC, and cannot
//!   poison anyone's ARP cache with a false mapping.

#![allow(unused_imports)]

use vstd::prelude::*;

verus! {

pub const MAX_FRAME: usize = 1514;

/// `m[at ..]` has our MAC at `at`.
pub open spec fn mac_at(m: Seq<u8>, at: int, mac: [u8; 6]) -> bool {
    &&& m[at] == mac[0] &&& m[at + 1] == mac[1] &&& m[at + 2] == mac[2]
    &&& m[at + 3] == mac[3] &&& m[at + 4] == mac[4] &&& m[at + 5] == mac[5]
}

pub open spec fn ip_at(m: Seq<u8>, at: int, ip: [u8; 4]) -> bool {
    &&& m[at] == ip[0] &&& m[at + 1] == ip[1] &&& m[at + 2] == ip[2] &&& m[at + 3] == ip[3]
}

/// What a message must look like for its frame (`m[1..]`) to go on the
/// wire: kind 1, then a frame of ours. Offsets below are into the message,
/// so the Ethernet header starts at 1.
pub open spec fn egress_ok(m: Seq<u8>, our_ip: [u8; 4], our_mac: [u8; 6]) -> bool {
    &&& 15 <= m.len() <= 1515
    &&& m[0] == 1u8
    &&& mac_at(m, 7int, our_mac)
    &&& (m[13int] == 0x08u8 && m[14int] == 0x00u8 && m.len() >= 35 && ip_at(m, 27int, our_ip))
        || (m[13int] == 0x08u8 && m[14int] == 0x06u8 && m.len() >= 43 && mac_at(m, 23int, our_mac)
        && ip_at(m, 29int, our_ip))
}

pub fn mac_eq(m: &[u8], at: usize, mac: [u8; 6]) -> (r: bool)
    requires
        at + 6 <= m@.len(),
    ensures
        r == mac_at(m@, at as int, mac),
{
    m[at] == mac[0] && m[at + 1] == mac[1] && m[at + 2] == mac[2] && m[at + 3] == mac[3] && m[at + 4]
        == mac[4] && m[at + 5] == mac[5]
}

pub fn ip_eq(m: &[u8], at: usize, ip: [u8; 4]) -> (r: bool)
    requires
        at + 4 <= m@.len(),
    ensures
        r == ip_at(m@, at as int, ip),
{
    m[at] == ip[0] && m[at + 1] == ip[1] && m[at + 2] == ip[2] && m[at + 3] == ip[3]
}

/// May this message go on the wire as a frame (`m[1..]`)? Exactly when it
/// is our own (`egress_ok`) and its kind byte says it is a frame.
pub fn frame_ok(m: &[u8], our_ip: [u8; 4], our_mac: [u8; 6]) -> (r: bool)
    ensures
        r ==> egress_ok(m@, our_ip, our_mac),
{
    if m.len() < 15 || m.len() > 1 + MAX_FRAME || m[0] != 1 {
        return false;
    }
    if !mac_eq(m, 7, our_mac) {
        return false;
    }
    if m[13] == 0x08 && m[14] == 0x00 {
        if m.len() >= 35 && ip_eq(m, 27, our_ip) {
            return true;
        }
    } else if m[13] == 0x08 && m[14] == 0x06 {
        if m.len() >= 43 && mac_eq(m, 23, our_mac) && ip_eq(m, 29, our_ip) {
            return true;
        }
    }
    false
}

} // verus!
