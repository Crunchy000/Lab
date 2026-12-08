//! `hw.rs`: the trusted boundary between the drivers and the machine. The
//! proofs take every function here at its word (its spec), so these tests
//! and the runs under QEMU (`../verify.sh --host`, the guests) are all that
//! check it. They run it against `device.rs`: guest RAM and virtio-pci
//! devices written from the virtio 1.2 specification, which remember every
//! access and fault the driver for anything the specification forbids.
//!
//! Proven: nothing; it is trusted. What the proofs assume of it is what is
//! tested here: each operation does to memory and to the registers what its
//! spec says (the layouts of §2.7 and the structures of §4.1.4, little-end
//! first) and nothing else; the DMA allocator hands out aligned buffers,
//! inside its window, that never overlap; a DMA buffer's accessors do
//! nothing outside the buffer even when a caller breaks their precondition,
//! as the file promises.
//!
//! Added here: that the allocator gives a buffer whenever one fits; the
//! ordering the specification asks for (a write barrier before `avail.idx`
//! is stored, a read barrier before a used element is read); which device
//! is found (§4.1.2); reset waiting for the device; the numbers (status
//! bits, feature bits, device types) against the specification's.
//!
//! Not pinned down: where in its window the allocator puts a buffer (only
//! that it is aligned, after the last one and inside); where a queue's
//! areas go; in what order independent registers are written; how a
//! refused allocation leaves the allocator, beyond still giving what fits.

use crate::device::{self, Access, When, DMA};
use crate::hw::*;
use crate::support::{cases, Rng};

fn machine() -> Bus {
    device::fresh();
    Bus::model()
}

/// A transport for the device of type `id`, brought as far as setting up
/// queues (virtio 1.2 §3.1.1, steps 1 to 6), accepting what the drivers do.
fn negotiated(bus: &mut Bus, id: u32) -> Transport {
    let mut t = Transport::find(bus, id).expect("the device is there");
    t.reset(bus);
    t.add_status(bus, ACKNOWLEDGE);
    t.add_status(bus, DRIVER);
    let offered = t.device_features(bus);
    t.set_features(bus, offered & (F_VERSION_1 | if id == NET_DEVICE { 0x20 } else { 0 }));
    t.add_status(bus, FEATURES_OK);
    assert!(t.confirm_features(bus));
    t
}

/// Smallest multiple of `align` at or after `at`, worked in 128 bits.
fn round_up(at: u64, align: u64) -> u128 {
    (at as u128).div_ceil(align as u128) * align as u128
}

/// The status bits, feature bits and device types are the specification's.
#[test]
fn the_numbers_are_the_specifications() {
    assert_eq!(
        (ACKNOWLEDGE, DRIVER, DRIVER_OK, FEATURES_OK, FAILED),
        (device::ACKNOWLEDGE, device::DRIVER, device::DRIVER_OK, device::FEATURES_OK, device::FAILED),
        "§2.1"
    );
    assert_eq!(F_VERSION_1, device::VERSION_1, "§6");
    assert_eq!((NET_DEVICE, BLK_DEVICE, RNG_DEVICE), (device::NET, device::BLK, device::RNG), "§5");
}

/// Every buffer is aligned as asked, lies inside the DMA window after the
/// end of the last one (so no two overlap), and is given whenever one fits
/// there: for any length and any alignment, even one so large that rounding
/// up would pass 2^64.
#[test]
fn a_buffer_is_aligned_inside_the_window_after_the_last_and_given_whenever_one_fits() {
    let mut given = 0;
    cases(300, |r: &mut Rng| {
        let _bus = machine();
        let mut a = DmaAlloc::guest_ram();
        let mut end = DMA.start;
        for _ in 0..1 + r.below(40) {
            let align = match r.below(6) {
                0 => 1,
                1 => 1 << r.below(13),
                2 => 1 + r.below(5000),
                3 => 1 << r.below(64),
                4 => u64::MAX - r.below(4),
                _ => r.u64().max(1),
            };
            let len = match r.below(4) {
                0 => 0,
                1 => r.below(100) as u32,
                2 => r.below(1 << 21) as u32,
                _ => r.u64() as u32,
            };
            let at = round_up(end, align);
            let fits = at + len as u128 <= DMA.end as u128;
            match a.alloc(len, align) {
                Some(b) => {
                    let (addr, n) = (b.get_addr(), b.get_len());
                    assert!(fits, "{len} bytes aligned to {align:#x} given at {addr:#x}, but none fit after {end:#x}");
                    assert_eq!(n, len);
                    assert!(addr % align == 0 && addr >= end && addr as u128 + n as u128 <= DMA.end as u128, "{len} bytes aligned to {align:#x} at {addr:#x}, after {end:#x}");
                    end = addr + n as u64;
                    given += 1;
                }
                None => assert!(!fits, "{len} bytes aligned to {align:#x} refused, though they fit at {at:#x}"),
            }
        }
    });
    assert!(given > 2000, "{given} buffers given");
}

/// A buffer the size of the whole window is given, and then nothing more.
#[test]
fn the_window_can_be_had_whole_and_no_more() {
    let _bus = machine();
    let mut a = DmaAlloc::guest_ram();
    let whole = (DMA.end - DMA.start) as u32;
    let b = a.alloc(whole, 4096).expect("the whole window");
    assert_eq!((b.get_addr(), b.get_len()), (DMA.start, whole));
    assert!(a.alloc(1, 1).is_none());
    assert!(a.alloc(0, 1).is_some_and(|b| b.get_addr() == DMA.end), "nothing at all still fits, at the end");
    let mut a = DmaAlloc::guest_ram();
    assert!(a.alloc(whole + 1, 1).is_none(), "a byte more than the window");
    assert!(a.alloc(whole, 1).is_some(), "and the window is still there");
}

/// A buffer's accessors write and read its own bytes, little-end first,
/// and nothing else, whatever the memory around it holds.
#[test]
fn a_buffer_reads_and_writes_its_own_bytes_and_nothing_else() {
    cases(200, |r: &mut Rng| {
        let mut bus = machine();
        let mut a = DmaAlloc::guest_ram();
        let _skew = a.alloc(64 + r.below(100) as u32, 1).unwrap();
        let len = r.pick(&[1u32, 4, 7, 8, 9, 16, 100, 512, 4096]);
        let mut b = a.alloc(len, 1 << r.below(7)).unwrap();
        let (base, n) = (b.get_addr(), len as usize);
        let around = r.bytes(n + 128);
        device::poke(base - 64, &around);
        let mut want = around.clone();
        device::watch();
        for _ in 0..30 {
            let off = r.below(n as u64 + 1) as usize;
            let expect = match r.below(6) {
                0 if off + 4 <= n => {
                    let v = r.u64() as u32;
                    b.write_le32(&mut bus, off as u32, v);
                    want[64 + off..64 + off + 4].copy_from_slice(&v.to_le_bytes());
                    vec![Access::Write { addr: base + off as u64, len: 4 }]
                }
                1 if off + 8 <= n => {
                    let v = r.u64();
                    b.write_le64(&mut bus, off as u32, v);
                    want[64 + off..64 + off + 8].copy_from_slice(&v.to_le_bytes());
                    vec![Access::Write { addr: base + off as u64, len: 8 }]
                }
                2 => {
                    let src = r.bytes(n);
                    b.fill(&mut bus, &src);
                    want[64..64 + n].copy_from_slice(&src);
                    vec![Access::Write { addr: base, len: n }]
                }
                3 => {
                    let k = r.below((n - off) as u64 + 1) as usize;
                    let src = r.bytes(k);
                    b.write_at(&mut bus, off as u32, &src);
                    want[64 + off..64 + off + src.len()].copy_from_slice(&src);
                    [Access::Write { addr: base + off as u64, len: src.len() }].into_iter().filter(|_| !src.is_empty()).collect()
                }
                4 => {
                    let k = r.below((n - off) as u64 + 1) as usize;
                    assert_eq!(b.read_range(&mut bus, off as u32, k as u32), want[64 + off..64 + off + k]);
                    [Access::Read { addr: base + off as u64, len: k }].into_iter().filter(|_| k > 0).collect()
                }
                _ => {
                    assert_eq!(b.read_all(&mut bus), want[64..64 + n]);
                    vec![Access::Read { addr: base, len: n }]
                }
            };
            let got = device::log();
            assert!(got.iter().all(|a| expect.contains(a)) && expect.iter().all(|a| got.contains(a)), "{got:?}, wanted {expect:?}");
        }
        assert_eq!(device::peek(base - 64, n + 128), want);
        device::clean();
    });
}

/// Asked for bytes that run past its end, a buffer does nothing: no access
/// at all, memory as it was, and an empty read. (The file promises this
/// for callers that break a precondition, which the glue is free to do.)
#[test]
fn a_buffer_asked_for_bytes_past_its_end_touches_nothing() {
    for len in [0u32, 1, 3, 4, 5, 7, 8, 9, 512] {
        let mut bus = machine();
        let mut a = DmaAlloc::guest_ram();
        let mut b = a.alloc(len, 8).unwrap();
        let before = device::ram();
        device::watch();
        for off in [len.saturating_sub(7), len.saturating_sub(3), len, len + 1, u32::MAX - 7, u32::MAX] {
            if off as u64 + 4 > len as u64 {
                b.write_le32(&mut bus, off, 0xdead_beef);
            }
            if off as u64 + 8 > len as u64 {
                b.write_le64(&mut bus, off, u64::MAX);
            }
            for k in [1usize, 2, 8, 600] {
                if off as u64 + k as u64 > len as u64 {
                    b.write_at(&mut bus, off, &vec![0xee; k]);
                    assert!(b.read_range(&mut bus, off, k as u32).is_empty(), "{k} bytes at {off} of {len}");
                }
            }
        }
        b.fill(&mut bus, &vec![0xee; len as usize + 1]);
        if len > 0 {
            b.fill(&mut bus, &vec![0xee; len as usize - 1]);
        }
        assert_eq!(device::log(), [], "a buffer of {len} bytes");
        assert!(device::ram() == before);
        device::clean();
    }
}

/// A queue's memory is three areas of the sizes and alignments of §2.7,
/// zeroed but for `avail.flags`, which asks for no interrupts (this driver
/// polls); the device learns them from the registers `setup_queue` writes,
/// and the queue is live.
#[test]
fn a_queue_is_three_zeroed_areas_laid_out_as_section_2_7_says() {
    for size in [1u16, 2, 8, 16, 64, 256, 4096, 32768] {
        let mut bus = machine();
        let mut blk = device::blk(8);
        blk.queue_max = vec![32768];
        device::plug(0, blk);
        let mut a = DmaAlloc::guest_ram();
        let _skew = a.alloc(3, 1).unwrap();
        device::poke(DMA.start, &vec![0xff; 1 << 20]);
        let mut t = negotiated(&mut bus, BLK_DEVICE);
        assert_eq!(t.read_queue_max(&mut bus, 0), 32768);
        let mem = VqMem::new(&mut bus, &mut a, size).expect("room for the queue");
        t.setup_queue(&mut bus, 0, &mem);
        let (num, desc, avail, used) = device::with(0, |d| d.queue(0));
        assert!(device::with(0, |d| d.live(0)));
        assert_eq!((num, used), (size as u32, mem.used_addr()));
        let n = size as u64;
        for (at, len, align) in [(desc, 16 * n, 16), (avail, 6 + 2 * n, 2), (used, 6 + 8 * n, 4)] {
            assert!(at % align == 0 && at >= DMA.start && at + len <= DMA.end, "size {size}: {len} bytes at {at:#x}");
            let mut want = vec![0; len as usize];
            if at == avail {
                want[0] = 1; // VIRTQ_AVAIL_F_NO_INTERRUPT
            }
            assert!(device::peek(at, len as usize) == want, "size {size}: the area at {at:#x}");
        }
        device::clean();
    }
}

/// Without room for its three areas, a queue is not made.
#[test]
fn a_queue_without_room_is_not_made() {
    let mut bus = machine();
    let mut a = DmaAlloc::guest_ram();
    let _all_but = a.alloc((DMA.end - DMA.start) as u32 - 1000, 1).unwrap();
    assert!(VqMem::new(&mut bus, &mut a, 64).is_none(), "64 entries need 1024 + 134 + 518 bytes");
    assert!(VqMem::new(&mut bus, &mut a, 16).is_some(), "16 need 256 + 38 + 134");
    device::clean();
}

/// A descriptor is the 16 bytes of §2.7.5 (address, length, flags with
/// NEXT = 1 and WRITE = 2, next), at its place in the table; nothing else
/// changes.
#[test]
fn a_descriptor_is_written_as_the_sixteen_bytes_of_section_2_7_5() {
    let mut bus = machine();
    device::plug(0, device::rng());
    let mut a = DmaAlloc::guest_ram();
    let mut t = negotiated(&mut bus, RNG_DEVICE);
    t.read_queue_max(&mut bus, 0);
    let mut mem = VqMem::new(&mut bus, &mut a, 64).unwrap();
    t.setup_queue(&mut bus, 0, &mem);
    let (_, desc, ..) = device::with(0, |d| d.queue(0));
    cases(500, |r: &mut Rng| {
        let i = r.below(64) as u16;
        let d = Desc { addr: r.u64(), len: r.u64() as u32, write: r.chance(1, 2), has_next: r.chance(1, 2), next: r.u64() as u16 };
        let mut want = device::ram();
        let mut b = d.addr.to_le_bytes().to_vec();
        b.extend(d.len.to_le_bytes());
        let flags = if d.has_next { device::F_NEXT } else { 0 } | if d.write { device::F_WRITE } else { 0 };
        b.extend(flags.to_le_bytes());
        b.extend(d.next.to_le_bytes());
        want.write(desc + 16 * i as u64, &b);
        mem.write_desc(&mut bus, i, d);
        assert!(device::ram() == want, "descriptor {i}");
    });
    device::clean();
}

/// A chain is handed over by writing its head into the next slot of the
/// available ring and moving `avail.idx` on by one, after a write barrier
/// (§2.7.13.2, §2.7.13.3); from then on the device holds it.
#[test]
fn publishing_writes_the_slot_then_moves_avail_idx_on_by_one_after_a_barrier() {
    for size in [1u16, 8, 256] {
        let mut bus = machine();
        let mut d = device::rng();
        d.when = When::Asked;
        device::plug(0, d);
        let mut a = DmaAlloc::guest_ram();
        let mut t = negotiated(&mut bus, RNG_DEVICE);
        t.read_queue_max(&mut bus, 0);
        let mut mem = VqMem::new(&mut bus, &mut a, size).unwrap();
        t.setup_queue(&mut bus, 0, &mem);
        t.add_status(&mut bus, DRIVER_OK);
        let (_, _, avail, _) = device::with(0, |d| d.queue(0));
        for k in 0..size {
            let buf = a.alloc(64, 8).unwrap();
            mem.write_desc(&mut bus, k, Desc { addr: buf.get_addr(), len: 64, write: true, has_next: false, next: 0 });
            let mut want = device::ram();
            want.write(avail + 4 + 2 * k as u64, &k.to_le_bytes());
            mem.write_avail_slot(&mut bus, k, k);
            assert!(device::ram() == want, "slot {k} of {size}");
            device::watch();
            mem.publish(&mut bus);
            want.write(avail + 2, &(k + 1).to_le_bytes());
            assert!(device::ram() == want, "avail.idx moved on by one, to {}", k + 1);
            let log = device::log();
            let store = log.iter().position(|a| *a == Access::Write { addr: avail + 2, len: 2 }).expect("avail.idx stored");
            assert!(log[..store].contains(&Access::Wmb), "a write barrier before the store: {log:?}");
            assert_eq!(device::with(0, |d| d.holds(0).len()), k as usize + 1);
        }
        device::clean();
    }
}

/// `used.idx` and each used element are read where §2.7.8 puts them,
/// little-end first, and an element only after a read barrier.
#[test]
fn the_used_ring_is_read_where_section_2_7_8_puts_it() {
    cases(100, |r: &mut Rng| {
        let mut bus = machine();
        let mut a = DmaAlloc::guest_ram();
        let size = r.pick(&[1u16, 2, 16, 64, 1024]);
        let mut mem = VqMem::new(&mut bus, &mut a, size).unwrap();
        let used = mem.used_addr();
        let ring = r.bytes(4 + 8 * size as usize);
        device::poke(used, &ring);
        device::watch();
        assert_eq!(mem.used_idx(&mut bus), u16::from_le_bytes([ring[2], ring[3]]));
        let slot = r.below(size as u64) as u16;
        let e = &ring[4 + 8 * slot as usize..12 + 8 * slot as usize];
        assert_eq!(mem.used_elem(&mut bus, slot), (u32::from_le_bytes(e[..4].try_into().unwrap()), u32::from_le_bytes(e[4..].try_into().unwrap())));
        let log = device::log();
        let read = log.iter().position(|a| *a == Access::Read { addr: used + 4 + 8 * slot as u64, len: 8 }).expect("the element read");
        let idx = log.iter().position(|a| *a == Access::Read { addr: used + 2, len: 2 }).unwrap();
        assert!(log[idx..read].contains(&Access::Rmb), "a read barrier between used.idx and the element: {log:?}");
        device::clean();
    });
}

/// A device is found at the lowest device number on the PCI bus holding a
/// virtio device of the type asked for (§4.1.2); the others of its type are
/// left alone.
#[test]
fn a_device_is_found_at_the_first_device_number_of_its_type() {
    let mut bus = machine();
    device::plug(5, device::net([2, 0, 0, 0, 0, 5]));
    device::plug(7, device::blk(7));
    device::plug(9, device::blk(9));
    device::plug(31, device::rng());
    let mut t = Transport::find_blk(&mut bus).expect("a block device");
    assert_eq!((t.get_device_id(), t.blk_capacity(&mut bus)), (BLK_DEVICE, 7), "the one at 7");
    assert_eq!((t.describe(), t.pci_slot()), ("virtio-pci (MSI-X)", Some(7)));
    assert!(!device::pci_bars(9).2, "the second disk was not switched on");
    let mut t = Transport::find_net(&mut bus).expect("a network device");
    assert_eq!(t.net_mac(&mut bus), [2, 0, 0, 0, 0, 5]);
    assert!(Transport::find_rng(&mut bus).is_some(), "the last device number");
    assert!(Transport::find(&mut bus, 9).is_none(), "no console");
    device::clean();
    device::fresh();
    assert!(Transport::find(&mut bus, BLK_DEVICE).is_none(), "an empty machine");
    device::clean();
}

/// Reset is a write of 0 to Status, and the driver waits until Status
/// reads 0 before it touches the device again (§4.2.2, §3.1.1).
#[test]
fn reset_waits_until_the_device_reads_zero() {
    for takes in [0u32, 1, 5, 100] {
        let mut bus = machine();
        let mut d = device::rng();
        d.reset_takes = takes;
        device::plug(0, d);
        let mut t = negotiated(&mut bus, RNG_DEVICE);
        t.add_status(&mut bus, FAILED);
        assert_ne!(device::with(0, |d| d.status()), 0);
        t.reset(&mut bus);
        assert_eq!(device::with(0, |d| d.status()), 0);
        t.add_status(&mut bus, ACKNOWLEDGE);
        assert_eq!(device::with(0, |d| d.status()), ACKNOWLEDGE);
        device::clean();
    }
}

/// A device whose reset never finishes (Status never reads 0 again) is
/// not waited for forever: after `RESET_POLLS` reads of Status the driver
/// gets no features from it and stops, touching nothing else of it. Found
/// by the `pci` fuzz target, where a device's lying capabilities can put
/// the common configuration where Status never reads 0.
#[test]
fn a_device_whose_reset_never_finishes_is_given_up_on() {
    for id in [RNG_DEVICE, BLK_DEVICE, NET_DEVICE] {
        let mut bus = machine();
        let d = match id {
            RNG_DEVICE => device::rng(),
            BLK_DEVICE => device::blk(8),
            _ => device::net([2, 0, 0, 0, 0, 1]),
        };
        device::plug(0, d);
        // Left running (as a driver before a reboot would leave it), and
        // from now on slow to reset without end.
        let mut t = negotiated(&mut bus, id);
        t.add_status(&mut bus, FAILED);
        device::with(0, |d| d.reset_takes = u32::MAX);
        let t = Transport::find(&mut bus, id).unwrap();
        let mut alloc = DmaAlloc::guest_ram();
        device::watch();
        let stopped = match id {
            RNG_DEVICE => matches!(crate::rng::RngDev::init(&mut bus, t, &mut alloc), Err(crate::rng::InitErr::MissingFeatures)),
            BLK_DEVICE => matches!(crate::blk::BlkDev::init(&mut bus, t, &mut alloc), Err(crate::blk::InitErr::NoVersion1)),
            _ => matches!(crate::net::NetDev::init(&mut bus, t, &mut alloc), Err(crate::net::InitErr::MissingFeatures)),
        };
        assert!(stopped, "device {id}: the driver stops for want of features");
        let log = device::log();
        let writes: Vec<_> = log.iter().filter(|a| matches!(a, Access::Write { .. })).collect();
        assert_eq!(writes.len(), 1, "device {id}: the reset is the one write: {writes:?}");
        let reads = log.iter().filter(|a| matches!(a, Access::Read { .. })).count();
        assert_eq!(reads, RESET_POLLS as usize, "device {id}: Status read RESET_POLLS times, and nothing else");
        device::clean();
    }
}

/// Initialisation sets the status bits of §3.1.1 one at a time, keeping
/// the ones before; the device's FEATURES_OK is what `confirm_features`
/// reports.
#[test]
fn the_status_bits_go_on_one_at_a_time_and_features_ok_is_the_devices_to_keep() {
    for refuse in [false, true] {
        let mut bus = machine();
        let mut d = device::blk(8);
        d.refuse_features = refuse;
        device::plug(0, d);
        let mut t = Transport::find(&mut bus, BLK_DEVICE).unwrap();
        t.reset(&mut bus);
        let mut want = 0;
        for bit in [ACKNOWLEDGE, DRIVER] {
            t.add_status(&mut bus, bit);
            want |= bit;
            assert_eq!(device::with(0, |d| d.status()), want);
        }
        t.device_features(&mut bus);
        t.set_features(&mut bus, F_VERSION_1);
        t.add_status(&mut bus, FEATURES_OK);
        assert_eq!(t.confirm_features(&mut bus), !refuse);
        assert_eq!(device::with(0, |d| d.status() & FEATURES_OK != 0), !refuse);
        if refuse {
            t.add_status(&mut bus, FAILED);
            assert_ne!(device::with(0, |d| d.status()) & FAILED, 0);
        }
        device::clean();
    }
}

/// Features are read and written as two 32-bit halves through the
/// selector registers (§4.2.2): what the device offers is read whole, and
/// what the driver accepts arrives whole.
#[test]
fn features_go_both_ways_in_two_halves() {
    cases(200, |r: &mut Rng| {
        let mut bus = machine();
        let mut d = device::blk(8);
        d.offered = r.u64() | F_VERSION_1;
        let offered = d.offered;
        device::plug(0, d);
        let mut t = Transport::find(&mut bus, BLK_DEVICE).unwrap();
        t.reset(&mut bus);
        t.add_status(&mut bus, ACKNOWLEDGE);
        t.add_status(&mut bus, DRIVER);
        assert_eq!(t.device_features(&mut bus), offered);
        let take = offered & r.u64() | F_VERSION_1;
        t.set_features(&mut bus, take);
        assert_eq!(device::with(0, |d| d.accepted()), take);
        device::clean();
    });
}

/// The MAC address is the first six bytes of the network device's
/// configuration, read a byte at a time; the capacity is the block
/// device's first eight, read as two aligned 32-bit halves (§4.2.2.2,
/// §5.1.4, §5.2.4).
#[test]
fn the_mac_address_and_the_capacity_come_from_configuration_space() {
    cases(200, |r: &mut Rng| {
        let mut bus = machine();
        let mac: [u8; 6] = r.bytes(6).try_into().unwrap();
        let any = r.u64();
        let cap = r.pick(&[0, 1, 0xffff_ffff, 0x1_0000_0000, u64::MAX, any]);
        device::plug(0, device::net(mac));
        device::plug(1, device::blk(cap));
        assert_eq!(Transport::find(&mut bus, NET_DEVICE).unwrap().net_mac(&mut bus), mac);
        assert_eq!(Transport::find(&mut bus, BLK_DEVICE).unwrap().blk_capacity(&mut bus), cap);
        device::clean();
    });
}

/// `setup_queue` gives the device the queue's size and areas and makes it
/// live; `notify` names the queue; neither touches another queue.
#[test]
fn a_queue_is_set_up_and_notified_by_its_own_number() {
    let mut bus = machine();
    device::plug(0, device::net([2, 0, 0, 0, 0, 1]));
    let mut a = DmaAlloc::guest_ram();
    let mut t = negotiated(&mut bus, NET_DEVICE);
    let mut mems = Vec::new();
    for (q, size) in [(1u16, 64u16), (0, 16)] {
        assert_eq!(t.read_queue_max(&mut bus, q), 256);
        let mem = VqMem::new(&mut bus, &mut a, size).unwrap();
        t.setup_queue(&mut bus, q, &mem);
        assert!(device::with(0, |d| d.live(q as usize) && d.queue(q as usize).0 == size as u32 && d.queue(q as usize).3 == mem.used_addr()));
        mems.push(mem);
    }
    assert!(!device::with(0, |d| d.live(2)), "the control queue was left alone");
    t.add_status(&mut bus, DRIVER_OK);
    t.notify(&mut bus, 1);
    assert!(device::with(0, |d| d.kicked(1) && !d.kicked(0)));
    t.notify(&mut bus, 0);
    assert!(device::with(0, |d| d.kicked(0)));
    device::clean();
}

/// The model of the machine catches what it is there to catch: a test of
/// the tests. A driver that broke these rules would fail every test above.
#[test]
fn the_machine_faults_a_driver_that_breaks_the_specification() {
    let found = |f: &dyn Fn(&mut Bus)| -> Vec<String> {
        let mut bus = machine();
        device::plug(0, device::rng());
        f(&mut bus);
        device::faults()
    };
    let up = |bus: &mut Bus| -> (Transport, VqMem) {
        let mut a = DmaAlloc::guest_ram();
        let mut t = negotiated(bus, RNG_DEVICE);
        t.read_queue_max(bus, 0);
        let m = VqMem::new(bus, &mut a, 8).unwrap();
        t.setup_queue(bus, 0, &m);
        t.add_status(bus, DRIVER_OK);
        (t, m)
    };
    let buf = DMA.start + 0x10_0000;
    let chain = Desc { addr: buf, len: 64, write: true, has_next: false, next: 0 };
    let bad: Vec<(&str, Vec<String>)> = vec![
        ("ACKNOWLEDGE with no reset", found(&|b| Transport::find(b, RNG_DEVICE).unwrap().add_status(b, ACKNOWLEDGE))),
        ("a status bit cleared", found(&|b| {
            let mut t = negotiated(b, RNG_DEVICE);
            t.reset(b);
            b.w8(device::common(0) + 0x14, ACKNOWLEDGE as u8);
            b.w8(device::common(0) + 0x14, DRIVER as u8);
        })),
        ("a feature not offered", found(&|b| {
            let mut t = Transport::find(b, RNG_DEVICE).unwrap();
            t.reset(b);
            t.add_status(b, ACKNOWLEDGE);
            t.add_status(b, DRIVER);
            t.set_features(b, F_VERSION_1 | 1);
            t.add_status(b, FEATURES_OK);
        })),
        ("a 16-bit read of the 8-bit device status", found(&|b| {
            Transport::find(b, RNG_DEVICE).unwrap();
            b.r16(device::common(0) + 0x14);
        })),
        ("memory outside the window", found(&|b| b.write(DMA.end, &[1]))),
        ("a notification before DRIVER_OK", found(&|b| {
            let mut a = DmaAlloc::guest_ram();
            let mut t = negotiated(b, RNG_DEVICE);
            t.read_queue_max(b, 0);
            let m = VqMem::new(b, &mut a, 8).unwrap();
            t.setup_queue(b, 0, &m);
            t.notify(b, 0);
        })),
        ("a queue size not a power of two", found(&|b| {
            let mut a = DmaAlloc::guest_ram();
            let mut t = negotiated(b, RNG_DEVICE);
            t.read_queue_max(b, 0);
            let m = VqMem::new(b, &mut a, 6).unwrap();
            t.setup_queue(b, 0, &m);
        })),
        ("avail.idx with no barrier", found(&|b| {
            let (_, mut m) = up(b);
            m.write_desc(b, 0, chain);
            m.write_avail_slot(b, 0, 0);
            let avail = device::with(0, |d| d.queue(0).2);
            b.w16(avail + 2, 1);
        })),
        ("a descriptor the device holds", found(&|b| {
            let (_, mut m) = up(b);
            m.write_desc(b, 0, chain);
            m.write_avail_slot(b, 0, 0);
            m.publish(b);
            m.write_desc(b, 0, chain);
        })),
        ("a buffer the device holds", found(&|b| {
            let (_, mut m) = up(b);
            m.write_desc(b, 0, chain);
            m.write_avail_slot(b, 0, 0);
            m.publish(b);
            b.write(buf + 8, &[1]);
        })),
        ("the used ring", found(&|b| {
            let (_, m) = up(b);
            b.write(m.used_addr() + 4, &[1]);
        })),
        ("a used element with no barrier", found(&|b| {
            let (_, m) = up(b);
            b.r16(m.used_addr() + 2);
            b.read(m.used_addr() + 4, 8);
        })),
        ("a chain that loops", found(&|b| {
            let (_, mut m) = up(b);
            m.write_desc(b, 0, Desc { has_next: true, next: 1, ..chain });
            m.write_desc(b, 1, Desc { addr: buf + 64, has_next: true, next: 0, ..chain });
            m.write_avail_slot(b, 0, 0);
            m.publish(b);
        })),
        ("a readable buffer after a writable one", found(&|b| {
            let (_, mut m) = up(b);
            m.write_desc(b, 0, Desc { has_next: true, next: 1, ..chain });
            m.write_desc(b, 1, Desc { addr: buf + 64, write: false, ..chain });
            m.write_avail_slot(b, 0, 0);
            m.publish(b);
        })),
        ("a writable buffer over the rings", found(&|b| {
            let (_, mut m) = up(b);
            m.write_desc(b, 0, Desc { addr: m.used_addr(), ..chain });
            m.write_avail_slot(b, 0, 0);
            m.publish(b);
        })),
    ];
    for (what, faults) in bad {
        assert!(!faults.is_empty(), "{what}: not faulted");
    }
}

// ------------------------------------------------- RAM as runs of units --

/// Firmware's RAM ranges, however split, become sorted runs; touching and
/// overlapping ranges are one run, empty ones none.
#[test]
fn ram_ranges_merge_into_runs() {
    assert_eq!(merge_runs(&[]), vec![]);
    assert_eq!(merge_runs(&[(5, 5), (7, 3)]), vec![], "empty and backwards ranges are nothing");
    // The 8 GB Pi 5: 0x4000_0000..4 GiB and 4..8 GiB are one run.
    assert_eq!(
        merge_runs(&[(0, 0x3fc0_0000), (0x4000_0000, 0x1_0000_0000), (0x1_0000_0000, 0x2_0000_0000)]),
        vec![(0, 0x3fc0_0000), (0x4000_0000, 0x2_0000_0000)]
    );
    assert_eq!(merge_runs(&[(30, 40), (0, 10), (5, 20), (20, 25)]), vec![(0, 25), (30, 40)], "out of order, overlapping, touching");
}

const U: u64 = 0x0400_0000;
const P0: u64 = 0x4800_0000;

/// The units of a machine are its whole 64 MiB pieces of RAM from the end
/// of the core's memory, above 4 GiB as below, skipping what firmware keeps.
#[test]
fn units_are_whole_pieces_of_ram_the_firmware_does_not_keep() {
    // QEMU -m 8G: one run 0x4000_0000..0x2_4000_0000, all 126 units.
    assert_eq!(unit_runs(&[(0x4000_0000, 0x2_4000_0000)], &[], P0, U, 16366), vec![(0, 126)]);
    // The 8 GB Pi 5, BL31 at 0 kept: 0x4800_0000..8 GiB, 110 units.
    let pi = [(0, 0x3fc0_0000), (0x4000_0000, 0x1_0000_0000), (0x1_0000_0000, 0x2_0000_0000)];
    assert_eq!(unit_runs(&pi, &[(0, 0x8_0000)], P0, U, 16366), vec![(0, 110)]);
    // Graviton-like: RAM 1..2 GiB and 4..6 GiB, the PCI window between.
    assert_eq!(unit_runs(&[(0x4000_0000, 0x8000_0000), (0x1_0000_0000, 0x1_8000_0000)], &[], P0, U, 16366), vec![(0, 14), (46, 78)]);
    // A partial unit at either end of a run is not a unit.
    assert_eq!(unit_runs(&[(P0 + 1, P0 + 3 * U - 1)], &[], P0, U, 16366), vec![(1, 2)]);
    // Firmware keeps a page in unit 5 and a range from the last byte of unit 8
    // to the first of unit 11: those units go.
    assert_eq!(unit_runs(&[(P0, P0 + 20 * U)], &[(P0 + 5 * U + 4096, P0 + 5 * U + 8192), (P0 + 9 * U - 1, P0 + 11 * U + 1)], P0, U, 16366), vec![(0, 5), (6, 8), (12, 20)]);
    // Never past `total`; nothing below phys0.
    assert_eq!(unit_runs(&[(0, P0 + 100 * U)], &[], P0, U, 46), vec![(0, 46)]);
    assert_eq!(unit_runs(&[(0, P0)], &[], P0, U, 46), vec![]);
    assert_eq!(unit_runs(&[(0, u64::MAX)], &[], P0, U, 16366), vec![(0, 16366)]);
}

/// Against a plain model on random maps: a unit is in a run exactly when
/// it is whole inside merged RAM and touches nothing kept.
#[test]
fn units_match_a_plain_model() {
    cases(2000, |r: &mut Rng| {
        let span = |r: &mut Rng| {
            let a = P0 - 4 * U + r.below(48) * (U / 4);
            (a, a + r.below(24) * (U / 4))
        };
        let ram: Vec<(u64, u64)> = (0..r.below(5)).map(|_| span(r)).collect();
        let kept: Vec<(u64, u64)> = (0..r.below(4)).map(|_| { let (a, e) = span(r); (a, a + (e - a) / 8 + 1) }).collect();
        let total = r.below(20);
        let runs = unit_runs(&ram, &kept, P0, U, total);
        let model = |u: u64| {
            let (s, e) = (P0 + u * U, P0 + (u + 1) * U);
            u < total && merge_runs(&ram).iter().any(|&(a, b)| a <= s && e <= b) && !kept.iter().any(|&(a, b)| a < e && b > s)
        };
        for u in 0..24 {
            let got = runs.iter().any(|&(lo, hi)| lo <= u && u < hi);
            assert_eq!(got, model(u), "unit {u} of {ram:x?} keeping {kept:x?}, total {total}: {runs:?}");
        }
        assert!(runs.iter().all(|&(lo, hi)| lo < hi), "no empty run: {runs:?}");
        assert!(runs.windows(2).all(|w| w[0].1 < w[1].0 || w[0].1 <= w[1].0), "sorted and apart: {runs:?}");
    });
}
