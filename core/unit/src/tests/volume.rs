//! `volume.rs`: where each process's persistent volume lies on the disk,
//! and which saved copy of it is believed. The disk outlives every
//! process, and what is on it may have been written by a crash halfway
//! through, by another version of the core, or by anyone with the image.
//!
//! Proven (ASSURANCE.md, "Persistent volumes"): regions lie on the disk and
//! share no sector; the two halves of a region lie inside it and apart,
//! each with room for its header and more; a header from the disk is
//! believed only with the magic, its self-check, and a payload length that
//! fits its half, so what the glue then reads is inside the half.
//!
//! Not proven: that the self-check is the one `encode` writes (it is an
//! uninterpreted function in the proof), that a header `encode` wrote is
//! believed, that the fields come back as they went in, and that a layout
//! that fits is accepted at all.
//!
//! Added here: a header worked out by hand, its self-check by a SHA-256
//! other than the core's (Python's `hashlib`, written into the test); every
//! single wrong bit refused; each limit met and passed by one; layouts and
//! halves against arithmetic too wide to wrap.
//!
//! Not pinned down: what lies after the header's 64 bytes in its sector
//! (`encode` writes zeros; `decode` does not look), and which sector of a
//! region with an odd number of them belongs to neither half.

use crate::support::{cases, Rng};
use crate::volume::*;

/// A layout as plain numbers: each region's (first sector, sectors).
fn regions(sizes: &[u64], capacity: u64) -> Option<Vec<(u64, u64)>> {
    let l = Layout::new(sizes, capacity)?;
    let all: Vec<(u64, u64)> = (0..sizes.len()).map(|k| l.region(k).expect("a region for every size")).collect();
    assert_eq!(l.region(sizes.len()), None, "no region past the last");
    assert_eq!(l.region(usize::MAX), None);
    Some(all)
}

/// Regions are laid out one after another from sector 0, each as large as
/// asked; they fit the disk exactly or the layout is refused.
#[test]
fn regions_lie_one_after_another_from_sector_zero() {
    assert_eq!(regions(&[100, 50, 7], 1000), Some(vec![(0, 100), (100, 50), (150, 7)]));
    assert_eq!(regions(&[], 0), Some(vec![]), "no volumes");
    assert_eq!(regions(&[0, 5, 0], 5), Some(vec![(0, 0), (0, 5), (5, 0)]), "an empty region takes no sector");
    assert_eq!(regions(&[600, 400], 1000), Some(vec![(0, 600), (600, 400)]), "the disk filled exactly");
    assert_eq!(regions(&[600, 401], 1000), None, "one sector more than the disk");
    assert_eq!(regions(&[1001], 1000), None);
    assert_eq!(regions(&[1], 0), None, "no disk");
    // Sizes that would wrap a 64-bit sum are refused, not wrapped.
    assert_eq!(regions(&[u64::MAX, 2], u64::MAX), None);
    assert_eq!(regions(&[2, u64::MAX], u64::MAX), None);
    assert_eq!(regions(&[u64::MAX], u64::MAX), Some(vec![(0, u64::MAX)]));
    // Sixteen volumes at most.
    assert_eq!(regions(&[1; MAX_VOLS], MAX_VOLS as u64).map(|r| r.len()), Some(MAX_VOLS));
    assert_eq!(regions(&[1; MAX_VOLS + 1], 1000), None, "a volume more than the most there can be");
    assert_eq!(regions(&[0; MAX_VOLS + 1], 1000), None, "even empty ones");
}

/// For any sizes and any disk, a layout is given exactly when the regions
/// fit, and then no two of them share a sector.
#[test]
fn any_layout_that_fits_is_given_and_no_two_regions_meet() {
    let mut given = 0;
    cases(2000, |r: &mut Rng| {
        let count = r.near(&[0, 1, 2, 15, 16, 17]).min(20) as usize;
        let capacity = r.near(&[0, 1 << 20, MAX_SECTORS, u64::MAX]);
        let sizes: Vec<u64> = (0..count)
            .map(|_| match r.below(4) {
                0 => r.near(&[0, 1, capacity / count.max(1) as u64, capacity]),
                _ => r.below((capacity / count.max(1) as u64).saturating_add(2)),
            })
            .collect();
        let fits = count <= MAX_VOLS && sizes.iter().map(|&s| s as u128).sum::<u128>() <= capacity as u128;
        match regions(&sizes, capacity) {
            None => assert!(!fits, "{sizes:?} fit a disk of {capacity} sectors"),
            Some(got) => {
                assert!(fits, "{sizes:?} on a disk of {capacity} sectors");
                let mut next = 0u128;
                for (k, &(start, len)) in got.iter().enumerate() {
                    assert_eq!(len, sizes[k], "region {k} is the size asked for");
                    assert_eq!(start as u128, next, "region {k} starts where the one before ends");
                    next = start as u128 + len as u128;
                    assert!(next <= capacity as u128, "region {k} runs past the disk");
                }
                given += 1;
            }
        }
    });
    assert!(given > 500, "only {given} layouts were given");
}

/// A region's two halves lie inside it and apart, the same size, each its
/// header and at least one sector more. A region too small for that has no
/// halves; there is no third.
#[test]
fn a_region_has_two_halves_inside_it_and_apart() {
    assert_eq!((half(100, 40, 0), half(100, 40, 1)), (Some((100, 20)), Some((120, 20))));
    assert_eq!(half(100, 40, 2), None);
    assert_eq!(half(100, 40, 255), None);
    // The smallest region with halves: each its header and one sector more.
    assert_eq!(2 * (HDR_SECTORS + 1), 18);
    assert_eq!((half(0, 18, 0), half(0, 18, 1)), (Some((0, 9)), Some((9, 9))));
    assert_eq!((half(0, 17, 0), half(0, 17, 1)), (None, None), "halves of eight sectors hold only their header");
    assert_eq!(half(0, 0, 0), None);
    assert_eq!(room(9), 512, "the smallest half holds one sector of payload");

    cases(1, |r: &mut Rng| {
        for _ in 0..100_000 {
            let len = r.near(&[0, 17, 18, 19, 1 << 20, MAX_SECTORS, u64::MAX]);
            let start = r.near(&[0, 1, u64::MAX - len]).min(u64::MAX - len);
            let (a, b) = (half(start, len, 0), half(start, len, 1));
            assert_eq!(a.is_some(), len / 2 > HDR_SECTORS, "a region of {len} sectors");
            assert_eq!(a.is_some(), b.is_some());
            let (Some((s0, n0)), Some((s1, n1))) = (a, b) else { continue };
            let (start, len) = (start as u128, len as u128);
            let (s0, n0, s1, n1) = (s0 as u128, n0 as u128, s1 as u128, n1 as u128);
            assert!(start <= s0 && s0 + n0 <= start + len && start <= s1 && s1 + n1 <= start + len, "inside the region");
            assert!(s0 + n0 <= s1 || s1 + n1 <= s0, "apart");
            assert!(n0 == n1 && n0 > HDR_SECTORS as u128, "the same size, with room after the header");
            assert!(2 * n0 + 1 >= len, "and together all of the region but at most a sector");
            assert_eq!(s0, start, "the first half where the region starts");
        }
    });
}

/// What a half holds after its header, in bytes, up to the largest disk
/// there can be.
#[test]
fn room_is_what_a_half_holds_after_its_header() {
    assert_eq!(SECTOR, 512);
    for (n, bytes) in [(0, 0), (7, 0), (8, 0), (9, 512), (16, 4096), (MAX_SECTORS, (MAX_SECTORS - 8) * 512)] {
        assert_eq!(room(n), bytes, "a half of {n} sectors");
    }
}

// --------------------------------------------------------------- headers --

/// The header `encode` writes for sequence number 0x0102030405060708, a
/// payload of 4096 bytes and the SHA-256 of "hello", byte for byte. The
/// self-check (the first 8 bytes of the SHA-256 of the 56 bytes before it)
/// was worked out with Python's `hashlib`, not with the core's SHA-256.
#[test]
fn a_header_is_written_as_this_sector() {
    let hello: [u8; 32] = [
        0x2c, 0xf2, 0x4d, 0xba, 0x5f, 0xb0, 0xa3, 0x0e, 0x26, 0xe8, 0x3b, 0x2a, 0xc5, 0xb9, 0xe2, 0x9e, 0x1b, 0x16, 0x1e,
        0x5c, 0x1f, 0xa7, 0x42, 0x5e, 0x73, 0x04, 0x33, 0x62, 0x93, 0x8b, 0x98, 0x24,
    ];
    let mut want = Vec::new();
    want.extend(b"LABVOL01");
    want.extend([0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]); // the sequence number, little-endian
    want.extend([0x00, 0x10, 0, 0, 0, 0, 0, 0]); // 4096
    want.extend(hello);
    want.extend([0x20, 0xc9, 0xd7, 0xde, 0x5f, 0x2c, 0xea, 0x04]);
    let got = encode(0x0102_0304_0506_0708, 4096, &hello);
    assert_eq!(got.len(), 512, "one sector");
    assert_eq!(got[..64], want[..]);
    assert_eq!(decode(&want, 16), Some((0x0102_0304_0506_0708, 4096, hello)), "the header as worked out by hand is believed");
}

/// A header `encode` wrote is believed, with the fields it was given, by a
/// half that can hold its payload, and not by one a byte too small.
#[test]
fn a_header_is_believed_with_its_fields_when_its_payload_fits() {
    cases(200, |r: &mut Rng| {
        let (seq, digest): (u64, [u8; 32]) = (r.near(&[0, 1, u64::MAX]), r.bytes(32).try_into().unwrap());
        let n = r.near(&[HDR_SECTORS, HDR_SECTORS + 1, 1 << 20, MAX_SECTORS]).clamp(HDR_SECTORS, MAX_SECTORS);
        let plen = match r.below(3) {
            0 => room(n),
            1 => r.below(room(n) + 1),
            _ => room(n) + 1 + r.below(3),
        };
        let h = encode(seq, plen, &digest);
        let fits = plen <= room(n);
        assert_eq!(decode(&h, n), fits.then_some((seq, plen, digest)), "{plen} bytes of payload in a half of {n} sectors");
        // The 64 bytes are all `decode` needs.
        assert_eq!(decode(&h[..64], n), decode(&h, n));
    });
    // A payload length that no half could hold, whatever its size.
    assert_eq!(decode(&encode(1, u64::MAX, &[0; 32]), MAX_SECTORS), None);
    assert_eq!(decode(&encode(1, 1, &[0; 32]), HDR_SECTORS), None, "a half that is all header holds no payload");
    assert_eq!(decode(&encode(1, 0, &[0; 32]), HDR_SECTORS), Some((1, 0, [0; 32])), "but an empty payload fits");
}

/// Any one bit of a header changed, and it is not believed: the magic and
/// the self-check cover all 64 bytes. Fewer than 64 bytes is no header.
#[test]
fn a_header_with_any_bit_wrong_is_not_believed() {
    let h = encode(41, 8192, &[0xab; 32]);
    assert!(decode(&h, 1 << 20).is_some());
    for bit in 0..64 * 8 {
        let mut b = h.clone();
        b[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(decode(&b, 1 << 20), None, "byte {} bit {} wrong", bit / 8, bit % 8);
    }
    for len in 0..64 {
        assert_eq!(decode(&h[..len], 1 << 20), None, "{len} bytes");
    }
    // What a fresh or wiped disk holds.
    assert_eq!(decode(&[0; 512], 1 << 20), None);
    assert_eq!(decode(&[0xff; 512], 1 << 20), None);
}

/// `at`: sectors `rel .. rel + count` of a region, only when every one of
/// them is inside it. (A planted bug that dropped the check of the end
/// survived every test until December 2026: the layer store's own tests,
/// `vol.rs`, never ask for sectors past it.)
#[test]
fn sectors_are_given_only_when_all_of_them_lie_in_the_region() {
    cases(20000, |r| {
        let start = r.near(&[0, 1, 1 << 20, u64::MAX / 2]);
        let n = r.near(&[0, 1, 8, 4096]).min(u64::MAX - start);
        let rel = r.near(&[0, 1, n, n.wrapping_sub(1), n.wrapping_add(1)]);
        let count = r.near(&[0, 1, 8, n.wrapping_sub(rel), n.wrapping_sub(rel).wrapping_add(1)]);
        let inside = (rel as u128 + count as u128) <= n as u128;
        assert_eq!(at(start, n, rel, count), inside.then(|| start + rel), "start {start} n {n} rel {rel} count {count}");
    });
}
