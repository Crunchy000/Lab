//! A small, verifiable port of the core of the Linux IPv4 UDP stack.
//!
//! Ported from Linux 7.3 (`net/ipv4/udp.c` and the helpers it uses). Each
//! function names the kernel function it is ported from. Kernel machinery
//! that is not part of the protocol logic (sk_buff, RCU and locking, hash
//! tables, SO_REUSEPORT, BPF socket lookup, GRO/GSO, XFRM) is replaced by
//! plain data or stubs. See README.md for the full list.
//!
//! Proofs live next to the code in `#[cfg(kani)]` modules and run with
//! `cargo kani`.
#![cfg_attr(not(test), no_std)]

pub mod csum;
pub mod hdr;
pub mod lookup;
pub mod rcv;
pub mod send;

/// IPPROTO_UDP from include/uapi/linux/in.h.
pub const IPPROTO_UDP: u8 = 17;

/// An IPv4 address, stored as the 32-bit big-endian value of its four bytes
/// (so 10.0.0.1 is 0x0a00_0001). INADDR_ANY is 0.
pub type Ipv4Addr = u32;

/// INADDR_ANY from include/uapi/linux/in.h.
pub const INADDR_ANY: Ipv4Addr = 0;
