//! Unverified test harness. Drives the verified driver against QEMU's real
//! virtio-blk device, checks every byte against an independent model of the
//! disk, then plays a misbehaving device by scribbling on the used ring.
//! Nothing here is trusted by the proofs.

use crate::blk::*;
use crate::hw::*;
use crate::virtq::Bug;
use std::time::Instant;

const DISK_SECTORS: u64 = 4096; // 2 MiB
const CHUNK: u32 = 8 * SECTOR; // 4 KiB per request
const POOL: usize = 5; // 5 requests x 3 descriptors fit in a 16-entry queue

fn pattern(seed: u8, off: u64) -> u8 {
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
    for _ in 0..1_000_000 {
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

fn expect_bug(dev: &mut BlkDev, bus: &mut Bus, alloc: &mut DmaAlloc, want: Bug, what: &str) {
    match dev.poll(bus) {
        Completion::DeviceBug(b) if std::mem::discriminant(&b) == std::mem::discriminant(&want) => {}
        _ => panic!("misbehaving device not detected: {what}"),
    }
    assert!(matches!(dev.poll(bus), Completion::Broken));
    let r = new_req(alloc);
    assert!(dev.submit(bus, Kind::Read, 0, r).is_err(), "broken queue accepted work");
    println!("ok    misbehaving device detected, queue fenced off: {what}");
}

fn fresh(bus: &mut Bus, alloc: &mut DmaAlloc) -> BlkDev {
    let mmio = Mmio::find_blk(bus).expect("no virtio-blk device found");
    match BlkDev::init(bus, mmio, alloc) {
        Ok(d) => d,
        Err(_) => panic!("device init failed"),
    }
}

pub fn run() {
    let qemu = std::env::var("QEMU").unwrap_or_else(|_| "qemu-system-aarch64".into());
    let dir = std::env::temp_dir().join(format!("virtio-blk-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let disk = dir.join("disk.img");
    let initial: Vec<u8> = (0..DISK_SECTORS * 512).map(|o| pattern(0xA5, o)).collect();
    std::fs::write(&disk, &initial).unwrap();

    let mut bus = Bus::launch(&qemu, disk.to_str().unwrap(), dir.join("qtest.sock").to_str().unwrap());
    let mut alloc = DmaAlloc::guest_ram();
    let mut dev = fresh(&mut bus, &mut alloc);
    assert_eq!(dev.capacity(), DISK_SECTORS, "capacity");
    println!("ok    device up: virtio-mmio v2 block device, {} sectors, queue size {QSIZE}", dev.capacity());

    // Malformed requests are refused before the device sees them.
    let r = new_req(&mut alloc);
    let r = dev.submit(&mut bus, Kind::Read, DISK_SECTORS - 1, r).err().expect("read past end accepted");
    let _ = dev.submit(&mut bus, Kind::Write, u64::MAX, r).err().expect("overflowing sector accepted");
    println!("ok    out-of-range requests refused");

    let mut pool: Vec<Req> = (0..POOL).map(|_| new_req(&mut alloc)).collect();
    let t0 = Instant::now();
    let got = stream(&mut dev, &mut bus, &mut pool, None);
    assert!(got == initial, "read data differs from disk image");
    println!("ok    read all {DISK_SECTORS} sectors, {POOL} requests in flight, matches image ({:.1?})", t0.elapsed());

    let t0 = Instant::now();
    stream(&mut dev, &mut bus, &mut pool, Some(0x3C));
    let want: Vec<u8> = (0..DISK_SECTORS * 512).map(|o| pattern(0x3C, o)).collect();
    let got = stream(&mut dev, &mut bus, &mut pool, None);
    assert!(got == want, "read-back differs from what was written");
    println!("ok    wrote all sectors and read them back ({:.1?})", t0.elapsed());

    let on_disk = std::fs::read(&disk).unwrap();
    assert!(on_disk == want, "host disk image differs from what the driver wrote");
    println!("ok    host-side disk image matches");

    // A misbehaving device: write bogus used-ring entries over qtest.
    let used = dev.queue_mem().used_addr();
    let idx = bus.r16(used + 2);
    bus.write(used + 4 + 8 * (idx % QSIZE) as u64, &[0xe7, 3, 0, 0, 0, 0, 0, 0]);
    bus.w16(used + 2, idx.wrapping_add(1));
    expect_bug(&mut dev, &mut bus, &mut alloc, Bug::IdOutOfRange, "used id 999 in a 16-entry queue");

    let mut dev = fresh(&mut bus, &mut alloc);
    let r = pool.pop().unwrap();
    let h = dev.submit(&mut bus, Kind::Read, 0, r).ok().unwrap();
    let (_, t, _) = wait(&mut dev, &mut bus);
    pool.push(t.req);
    let used = dev.queue_mem().used_addr();
    let idx = bus.r16(used + 2);
    let mut e = [0u8; 8];
    e[0..4].copy_from_slice(&(h as u32).to_le_bytes());
    bus.write(used + 4 + 8 * (idx % QSIZE) as u64, &e);
    bus.w16(used + 2, idx.wrapping_add(1));
    expect_bug(&mut dev, &mut bus, &mut alloc, Bug::NotInFlight, "same request completed twice");

    let mut dev = fresh(&mut bus, &mut alloc);
    let used = dev.queue_mem().used_addr();
    bus.w16(used + 2, 1000);
    expect_bug(&mut dev, &mut bus, &mut alloc, Bug::UsedIdxJump, "used.idx jumps by 1000");

    // And a clean re-init still works after all that.
    let mut dev = fresh(&mut bus, &mut alloc);
    let r = pool.pop().unwrap();
    dev.submit(&mut bus, Kind::Read, 8, r).ok().unwrap();
    let (_, mut t, st) = wait(&mut dev, &mut bus);
    assert!(matches!(st, Status::Ok));
    assert!(t.req.data.read_all(&mut bus) == want[8 * 512..8 * 512 + CHUNK as usize]);
    println!("ok    device reset and reused after the faults");

    bus.quit();
    let _ = std::fs::remove_dir_all(&dir);
    println!("all QEMU tests passed");
}
