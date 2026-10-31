//! Internet checksum helpers used by UDP.
//!
//! Ported from lib/checksum.c, include/net/checksum.h and
//! include/asm-generic/checksum.h. The kernel code has `__BIG_ENDIAN` and
//! `__LITTLE_ENDIAN` branches that produce the same checksum bytes on the wire.
//! This port follows the big-endian branches: a 16-bit word is the value of two
//! bytes read in network order, and an IPv4 address is the big-endian value of
//! its four bytes.

use crate::Ipv4Addr;

/// `__wsum`: a 32-bit unfolded one's-complement sum.
pub type Wsum = u32;

/// `csum_add()` from include/net/checksum.h: 32-bit add with end-around carry.
#[inline]
pub fn csum_add(csum: Wsum, addend: Wsum) -> Wsum {
    let res = csum.wrapping_add(addend);
    res.wrapping_add((res < addend) as u32)
}

/// `csum_from32to16()` from include/net/checksum.h.
#[inline]
#[allow(clippy::manual_rotate)] // kept as written in the kernel
pub fn csum_from32to16(sum: u32) -> u16 {
    let sum = sum.wrapping_add((sum >> 16) | (sum << 16));
    (sum >> 16) as u16
}

/// `do_csum()` from lib/checksum.c.
///
/// The kernel reads aligned 32-bit words and handles an odd start address for
/// speed. Those are throughput tricks that do not change the result, so this
/// port adds one 16-bit word at a time with `csum_add`, which cannot overflow
/// for any length. A trailing odd byte is the high byte of a word padded with
/// zero (the `__BIG_ENDIAN` branch). `proof_csum_partial_is_rfc1071` checks
/// the result against the RFC 1071 definition.
pub fn do_csum(buff: &[u8]) -> u32 {
    let len = buff.len();
    let mut result: u32 = 0;
    let mut i = 0;
    while i + 1 < len {
        let w = u16::from_be_bytes([buff[i], buff[i + 1]]) as u32;
        result = csum_add(result, w);
        i += 2;
    }
    if len & 1 == 1 {
        result = csum_add(result, (buff[len - 1] as u32) << 8);
    }
    csum_from32to16(result) as u32
}

/// `csum_partial()` from lib/checksum.c: checksum of `buff`, added to `wsum`.
pub fn csum_partial(buff: &[u8], wsum: Wsum) -> Wsum {
    let sum = wsum;
    let mut result = do_csum(buff);
    // add in old sum, and carry..
    result = result.wrapping_add(sum);
    if sum > result {
        result = result.wrapping_add(1);
    }
    result
}

/// `csum_fold()` from include/asm-generic/checksum.h: fold a 32-bit sum to 16
/// bits and complement it.
#[inline]
pub fn csum_fold(csum: Wsum) -> u16 {
    let sum = csum;
    ((!sum).wrapping_sub(sum.rotate_right(16)) >> 16) as u16
}

/// `from64to32()` from lib/checksum.c.
#[inline]
fn from64to32(x: u64) -> u32 {
    // add up 32-bit and 32-bit for 32+c bit
    let x = (x & 0xffff_ffff) + (x >> 32);
    // add up carry..
    let x = (x & 0xffff_ffff) + (x >> 32);
    x as u32
}

/// `csum_tcpudp_nofold()` from lib/checksum.c: add the TCP/UDP pseudo-header
/// (source and destination address, protocol, length) to `sum`.
pub fn csum_tcpudp_nofold(
    saddr: Ipv4Addr,
    daddr: Ipv4Addr,
    len: u32,
    proto: u8,
    sum: Wsum,
) -> Wsum {
    let mut s: u64 = sum as u64;
    s += saddr as u64;
    s += daddr as u64;
    // __BIG_ENDIAN branch
    s += proto as u64 + len as u64;
    from64to32(s)
}

/// `csum_tcpudp_magic()` from include/asm-generic/checksum.h.
#[inline]
pub fn csum_tcpudp_magic(saddr: Ipv4Addr, daddr: Ipv4Addr, len: u32, proto: u8, sum: Wsum) -> u16 {
    csum_fold(csum_tcpudp_nofold(saddr, daddr, len, proto, sum))
}

/// `CSUM_MANGLED_0` from include/net/checksum.h: a computed checksum of 0 is
/// sent as 0xffff, because 0 on the wire means "no checksum" for UDP.
pub const CSUM_MANGLED_0: u16 = 0xffff;

/// Reference definitions written straight from RFC 1071, used only by the
/// proofs and tests to check the kernel-style code above.
#[cfg(any(kani, test))]
pub mod spec {
    /// Add 16-bit big-endian words as plain integers, then fold the carries
    /// back in until the sum fits in 16 bits (RFC 1071, section 1).
    pub fn ones_complement_sum(data: &[u8]) -> u16 {
        let mut s: u64 = 0;
        let mut i = 0;
        while i < data.len() {
            let hi = data[i] as u64;
            let lo = if i + 1 < data.len() {
                data[i + 1] as u64
            } else {
                0
            };
            s += (hi << 8) | lo;
            i += 2;
        }
        fold64(s)
    }

    /// Fold the carries of a 64-bit sum back into 16 bits. Five folds are
    /// enough for any u64 (each one shrinks the value to at most 16 bits plus
    /// the old high part), and folding a 16-bit value again changes nothing.
    /// Written without a loop so the solver does not have to unroll one.
    pub fn fold64(s: u64) -> u16 {
        let s = (s & 0xffff) + (s >> 16);
        let s = (s & 0xffff) + (s >> 16);
        let s = (s & 0xffff) + (s >> 16);
        let s = (s & 0xffff) + (s >> 16);
        let s = (s & 0xffff) + (s >> 16);
        debug_assert!(s >> 16 == 0);
        s as u16
    }

    /// The Internet checksum: the complement of the one's-complement sum.
    pub fn checksum(data: &[u8]) -> u16 {
        !ones_complement_sum(data)
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// csum_fold() (the asm-generic rotate trick) equals "fold carries, then
    /// complement" for every 32-bit input.
    #[kani::proof]
    fn proof_csum_fold_is_rfc1071() {
        let x: u32 = kani::any();
        assert_eq!(csum_fold(x), !spec::fold64(x as u64));
    }

    /// csum_add() is one's-complement addition: it agrees with adding as
    /// integers and folding carries.
    #[kani::proof]
    fn proof_csum_add_is_ones_complement() {
        let a: u32 = kani::any();
        let b: u32 = kani::any();
        assert_eq!(
            spec::fold64(csum_add(a, b) as u64),
            spec::fold64(a as u64 + b as u64)
        );
    }

    const N: usize = 16;

    /// For every buffer of up to 16 bytes (odd lengths included),
    /// csum_fold(csum_partial(buf, 0)) is the RFC 1071 Internet checksum.
    #[kani::proof]
    #[kani::unwind(18)]
    fn proof_csum_partial_is_rfc1071() {
        let buf: [u8; N] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= N);
        let data = &buf[..len];
        assert_eq!(csum_fold(csum_partial(data, 0)), spec::checksum(data));
    }

    /// csum_partial() with a non-zero starting sum is one's-complement
    /// addition of that sum and the buffer's sum.
    #[kani::proof]
    #[kani::unwind(10)]
    fn proof_csum_partial_accumulates() {
        let buf: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 8);
        let start: u32 = kani::any();
        let data = &buf[..len];
        assert_eq!(
            spec::fold64(csum_partial(data, start) as u64),
            spec::fold64(start as u64 + spec::ones_complement_sum(data) as u64)
        );
    }

    /// csum_tcpudp_nofold() (BE branch) adds exactly the 12-byte RFC 768
    /// pseudo-header: saddr, daddr, zero, protocol, UDP length.
    #[kani::proof]
    #[kani::unwind(8)]
    fn proof_pseudo_header_is_rfc768() {
        let saddr: u32 = kani::any();
        let daddr: u32 = kani::any();
        let len: u16 = kani::any();
        let s = saddr.to_be_bytes();
        let d = daddr.to_be_bytes();
        let l = len.to_be_bytes();
        let pseudo = [
            s[0],
            s[1],
            s[2],
            s[3],
            d[0],
            d[1],
            d[2],
            d[3],
            0,
            crate::IPPROTO_UDP,
            l[0],
            l[1],
        ];
        assert_eq!(
            csum_tcpudp_magic(saddr, daddr, len as u32, crate::IPPROTO_UDP, 0),
            spec::checksum(&pseudo)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1071_example() {
        // RFC 1071 section 3 example: 00 01 f2 03 f4 f5 f6 f7 sums to 0xddf2.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(spec::ones_complement_sum(&data), 0xddf2);
        assert_eq!(csum_fold(csum_partial(&data, 0)), !0xddf2u16);
    }
}
