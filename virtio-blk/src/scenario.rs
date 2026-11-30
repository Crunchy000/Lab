//! Device-level test scenario, shared by the host harness (`test.rs`, over
//! qtest) and the VM guest (`guest/main.rs`, direct MMIO). Unverified: it only
//! exercises the verified driver. Drives QEMU's virtio-blk device, checks every
//! byte against an independent model of the disk, then plays a misbehaving
//! device by scribbling on the used ring.

use crate::blk::*;
use crate::hw::*;
use crate::virtq::Bug;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

pub const DISK_SECTORS: u64 = 4096; // 2 MiB
const CHUNK: u32 = 8 * SECTOR; // 4 KiB per request
const POOL: usize = 5; // 5 requests x 3 descriptors fit in a 16-entry queue

pub fn pattern(seed: u8, off: u64) -> u8 {
    (off.wrapping_mul(31) ^ (off >> 9) ^ seed as u64) as u8
}

fn new_req(alloc: &mut DmaAlloc) -> Req {
    Req {
        hdr: alloc.alloc(16, 16).unwrap(),
        data: alloc.alloc(CHUNK, 4096).unwrap(),
        status: alloc.alloc(1, 1).unwrap(),
    }
}

fn wait(dev: &mut BlkDev, bus: &mut Bus) -> (u16, Ticket, Status) {
    for _ in 0..100_000_000u64 {
        match dev.poll(bus) {
            Completion::Empty => bus.step(),
            Completion::Done { head, ticket, status } => return (head, ticket, status),
            Completion::DeviceBug(_) => panic!("unexpected device bug"),
            Completion::Broken => panic!("queue broken"),
        }
    }
    panic!("device never completed");
}

/// Stream the whole disk through the queue with up to POOL requests in
/// flight. `seed = Some(s)` writes `pattern(s, ..)`, `None` reads and returns
/// the disk contents.
fn stream(dev: &mut BlkDev, bus: &mut Bus, pool: &mut Vec<Req>, seed: Option<u8>) -> Vec<u8> {
    let mut out = vec![0u8; (DISK_SECTORS * 512) as usize];
    let per = (CHUNK / SECTOR) as u64;
    let mut next = 0u64;
    let mut in_flight = 0;
    let mut max_in_flight = 0;
    while next < DISK_SECTORS || in_flight > 0 {
        while next < DISK_SECTORS && !pool.is_empty() {
            let mut req = pool.pop().unwrap();
            let kind = match seed {
                Some(s) => {
                    let buf: Vec<u8> = (0..CHUNK as u64).map(|i| pattern(s, next * 512 + i)).collect();
                    req.data.fill(bus, &buf);
                    Kind::Write
                }
                None => Kind::Read,
            };
            match dev.submit(bus, kind, next, req) {
                Ok(_) => {
                    next += per;
                    in_flight += 1;
                    max_in_flight = max_in_flight.max(in_flight);
                }
                Err(r) => {
                    pool.push(r);
                    break;
                }
            }
        }
        let (_, mut t, st) = wait(dev, bus);
        assert!(matches!(st, Status::Ok), "request failed");
        if seed.is_none() {
            let off = (t.sector * 512) as usize;
            out[off..off + CHUNK as usize].copy_from_slice(&t.req.data.read_all(bus));
        }
        pool.push(t.req);
        in_flight -= 1;
    }
    assert!(max_in_flight == POOL, "expected {POOL} requests in flight, saw {max_in_flight}");
    out
}

fn expect_bug(dev: &mut BlkDev, bus: &mut Bus, alloc: &mut DmaAlloc, want: Bug, what: &str, log: &mut dyn FnMut(&str)) {
    match dev.poll(bus) {
        Completion::DeviceBug(b) if core::mem::discriminant(&b) == core::mem::discriminant(&want) => {}
        _ => panic!("misbehaving device not detected: {what}"),
    }
    assert!(matches!(dev.poll(bus), Completion::Broken));
    let r = new_req(alloc);
    assert!(dev.submit(bus, Kind::Read, 0, r).is_err(), "broken queue accepted work");
    log(&format!("ok    misbehaving device detected, queue fenced off: {what}"));
}

fn fresh(bus: &mut Bus, alloc: &mut DmaAlloc) -> BlkDev {
    let transport = Transport::find_blk(bus).expect("no virtio-blk device found");
    match BlkDev::init(bus, transport, alloc) {
        Ok(d) => d,
        Err(_) => panic!("device init failed"),
    }
}

/// The disk must hold `pattern(0xA5, ..)` on entry; it holds `pattern(0x3C, ..)`
/// on exit, which the caller can check from outside the VM.
pub fn run(bus: &mut Bus, alloc: &mut DmaAlloc, log: &mut dyn FnMut(&str)) {
    let initial: Vec<u8> = (0..DISK_SECTORS * 512).map(|o| pattern(0xA5, o)).collect();
    let name = Transport::find_blk(bus).expect("no virtio-blk device found").describe();
    let mut dev = fresh(bus, alloc);
    assert_eq!(dev.capacity(), DISK_SECTORS, "capacity");
    log(&format!("ok    device up: {name} block device, {} sectors, queue size {QSIZE}", dev.capacity()));

    // Malformed requests are refused before the device sees them.
    let r = new_req(alloc);
    let r = dev.submit(bus, Kind::Read, DISK_SECTORS - 1, r).err().expect("read past end accepted");
    let _ = dev.submit(bus, Kind::Write, u64::MAX, r).err().expect("overflowing sector accepted");
    log("ok    out-of-range requests refused");

    let mut pool: Vec<Req> = (0..POOL).map(|_| new_req(alloc)).collect();
    let got = stream(&mut dev, bus, &mut pool, None);
    assert!(got == initial, "read data differs from disk image");
    log(&format!("ok    read all {DISK_SECTORS} sectors, {POOL} requests in flight, matches image"));

    stream(&mut dev, bus, &mut pool, Some(0x3C));
    let want: Vec<u8> = (0..DISK_SECTORS * 512).map(|o| pattern(0x3C, o)).collect();
    let got = stream(&mut dev, bus, &mut pool, None);
    assert!(got == want, "read-back differs from what was written");
    log("ok    wrote all sectors and read them back");

    // A misbehaving device: write bogus used-ring entries.
    let used = dev.queue_mem().used_addr();
    let idx = bus.r16(used + 2);
    bus.write(used + 4 + 8 * (idx % QSIZE) as u64, &[0xe7, 3, 0, 0, 0, 0, 0, 0]);
    bus.w16(used + 2, idx.wrapping_add(1));
    expect_bug(&mut dev, bus, alloc, Bug::IdOutOfRange, "used id 999 in a 16-entry queue", log);

    let mut dev = fresh(bus, alloc);
    let r = pool.pop().unwrap();
    let h = dev.submit(bus, Kind::Read, 0, r).ok().unwrap();
    let (_, t, _) = wait(&mut dev, bus);
    pool.push(t.req);
    let used = dev.queue_mem().used_addr();
    let idx = bus.r16(used + 2);
    let mut e = [0u8; 8];
    e[0..4].copy_from_slice(&(h as u32).to_le_bytes());
    bus.write(used + 4 + 8 * (idx % QSIZE) as u64, &e);
    bus.w16(used + 2, idx.wrapping_add(1));
    expect_bug(&mut dev, bus, alloc, Bug::NotInFlight, "same request completed twice", log);

    let mut dev = fresh(bus, alloc);
    let used = dev.queue_mem().used_addr();
    bus.w16(used + 2, 1000);
    expect_bug(&mut dev, bus, alloc, Bug::UsedIdxJump, "used.idx jumps by 1000", log);

    // A clean re-init still works after all that.
    let mut dev = fresh(bus, alloc);
    let r = pool.pop().unwrap();
    dev.submit(bus, Kind::Read, 8, r).ok().unwrap();
    let (_, mut t, st) = wait(&mut dev, bus);
    assert!(matches!(st, Status::Ok));
    assert!(t.req.data.read_all(bus) == want[8 * 512..8 * 512 + CHUNK as usize]);
    log("ok    device reset and reused after the faults");
}
