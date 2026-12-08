//! `virtq.rs`, the split virtqueue (virtio 1.2 §2.7), against the unit
//! tests' echo device (`unit/src/device.rs`), which walks each chain as a
//! device does, checks every access the driver makes (no descriptor or
//! buffer it holds written, no index stored without its barrier), and here
//! takes its time, finishes in any order, reports any length or writes any
//! used ring at all. Each completion names a request in flight and gives
//! back its token, with what the device did to that request's own buffers;
//! the free count is the queue less what is in flight; a chain is taken
//! exactly when it has buffers and enough descriptors are free, and a
//! refusal touches nothing; a used ring no honest device writes is named
//! (`DeviceBug`, of the right kind), and then the queue does no more work.
#![no_main]

use core_fuzz::device::{self, Finish, When};
use core_fuzz::hw::*;
use core_fuzz::virtq::*;
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;

/// Bytes of DMA memory for each descriptor's buffer.
const PIECE: u64 = 64;

struct Req {
    bufs: Vec<Buf>,
    pieces: Vec<u64>,
    data: Vec<u8>,
}

fn shown(p: &Poll<u64>) -> String {
    match p {
        Poll::Empty => "Empty".into(),
        Poll::Done { head, token, len } => format!("Done {{ head: {head}, token: {token}, len: {len} }}"),
        Poll::DeviceBug(Bug::UsedIdxJump) => "DeviceBug(UsedIdxJump)".into(),
        Poll::DeviceBug(Bug::IdOutOfRange) => "DeviceBug(IdOutOfRange)".into(),
        Poll::DeviceBug(Bug::NotInFlight) => "DeviceBug(NotInFlight)".into(),
        Poll::Broken => "Broken".into(),
    }
}

fn le16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let size = [1u16, 2, 4, 8, 16, 64, 256][i.below(7)];
    let when = [When::Notified, When::Published, When::Asked][i.below(3)];
    let finish = match i.u8() % 4 {
        0 => Finish::InOrder,
        1 => Finish::Reversed,
        2 => Finish::Mixed(i.u64()),
        _ => Finish::Held,
    };
    let lie_len = if i.u8() % 8 == 0 { Some([0, 1, 63, 64, 65, u32::MAX][i.below(6)]) } else { None };

    device::fresh();
    let mut d = device::echo();
    d.when = when;
    d.finish = finish;
    d.used_len = lie_len;
    device::plug(0, d);
    let mut bus = Bus::model();
    let mut t = Transport::find(&mut bus, device::ECHO).expect("the device is there");
    t.reset(&mut bus);
    t.add_status(&mut bus, ACKNOWLEDGE);
    t.add_status(&mut bus, DRIVER);
    let offered = t.device_features(&mut bus);
    t.set_features(&mut bus, offered & F_VERSION_1);
    t.add_status(&mut bus, FEATURES_OK);
    assert!(t.confirm_features(&mut bus));
    let mut alloc = DmaAlloc::guest_ram();
    let mem = VqMem::new(&mut bus, &mut alloc, size).expect("room for the queue");
    t.setup_queue(&mut bus, 0, &mem);
    t.add_status(&mut bus, DRIVER_OK);
    let room = alloc.alloc((PIECE * size as u64) as u32, PIECE).expect("room for the buffers");
    let (_, _, _, used) = device::with(0, |d| d.queue(0));
    device::clean();
    let mut q: VirtQueue<u64> = VirtQueue::new(mem, size);
    assert_eq!(q.mem().used_addr(), used);

    let mut spare: Vec<u64> = (0..size as u64).map(|k| room.get_addr() + k * PIECE).collect();
    let mut out: BTreeMap<u64, (u16, Req)> = BTreeMap::new();
    let mut in_flight = 0usize;
    let mut token = 0u64;
    let mut last_used: u16 = 0;

    // A completion: of a request in flight, at its head, with what the
    // device did to its own buffers.
    let done = |p: Poll<u64>, out: &mut BTreeMap<u64, (u16, Req)>, spare: &mut Vec<u64>, in_flight: &mut usize, last_used: &mut u16| -> bool {
        match p {
            Poll::Empty => false,
            Poll::Done { head, token, len } => {
                let (h, req) = out.remove(&token).expect("a token in flight, given back once");
                assert_eq!(head, h, "the head it was submitted at");
                let room: u32 = req.bufs.iter().filter(|b| b.write).map(|b| b.len).sum();
                assert_eq!(len, lie_len.unwrap_or(room), "the length is what the device reported");
                let read = device::with(0, |d| {
                    let read = &mut d.echo().read;
                    let k = read.iter().rposition(|(hh, _)| *hh == head).expect("the device took the chain it gave back");
                    read.remove(k).1
                });
                assert_eq!(read, req.data, "the device read the request's own bytes, in order");
                let fill = device::with(0, |d| d.echo().fill);
                for b in req.bufs.iter().filter(|b| b.write) {
                    assert!(device::peek(b.addr, b.len as usize).iter().all(|&x| x == fill));
                }
                *in_flight -= req.bufs.len();
                spare.extend(req.pieces);
                *last_used = last_used.wrapping_add(1);
                true
            }
            p => panic!("an honest device: {}", shown(&p)),
        }
    };

    let mut steps = 0;
    while !i.done() && steps < 400 {
        steps += 1;
        assert_eq!(q.num_free(), size as usize - in_flight);
        match i.u8() % 12 {
            0..=2 => {
                let free = spare.len();
                let n = match i.u8() % 8 {
                    0 => 0,
                    1 => free + 1 + i.below(2),
                    _ if free == 0 => 1,
                    _ => 1 + i.below(free.min(8)),
                };
                if n == 0 || n > free {
                    let bufs: Vec<Buf> = (0..n).map(|k| Buf { addr: room.get_addr() + (k as u64 % size as u64) * PIECE, len: 1, write: false }).collect();
                    device::watch();
                    assert_eq!(q.submit(&mut bus, &bufs, u64::MAX), Err(u64::MAX), "{n} buffers, {free} free");
                    assert!(device::log().is_empty(), "a refused chain touches nothing");
                    continue;
                }
                let pieces = spare.split_off(free - n);
                let readable = i.below(n + 1);
                let mut bufs = Vec::new();
                let mut data = Vec::new();
                for (k, &p) in pieces.iter().enumerate() {
                    let off = i.below(PIECE as usize) as u64;
                    let len = 1 + i.below((PIECE - off) as usize) as u64;
                    let write = k >= readable;
                    let bytes = if write { vec![0; len as usize] } else { i.bytes(len as usize).to_vec() };
                    let mut bytes = bytes;
                    bytes.resize(len as usize, 0);
                    bus.write(p + off, &bytes);
                    if !write {
                        data.extend(&bytes);
                    }
                    bufs.push(Buf { addr: p + off, len: len as u32, write });
                }
                let h = q.submit(&mut bus, &bufs, token).expect("free descriptors");
                assert!(h < size && out.values().all(|(o, _)| *o != h), "head {h} is in the table and not in flight");
                in_flight += n;
                out.insert(token, (h, Req { bufs, pieces, data }));
                token += 1;
                if when == When::Notified && i.bool() {
                    t.notify(&mut bus, 0);
                }
            }
            3 => bus.step(),
            4 => match when {
                When::Asked => device::serve(0, 0),
                _ => {
                    t.notify(&mut bus, 0);
                    bus.step();
                }
            },
            5 => {
                let taken = device::with(0, |d| d.taken(0).len());
                if finish == Finish::Held && taken > 0 {
                    device::finish(0, 0, i.below(taken));
                }
            }
            6 => q.set_interrupts(&mut bus, i.bool()),
            7 => {
                // The device writes a used ring no honest device writes, or
                // one an honest device could (an element naming a request
                // in flight); either way the run ends here.
                let pending = le16(&device::peek(used + 2, 2)).wrapping_sub(last_used);
                let (idx, want) = match i.u8() % 2 {
                    0 => {
                        let jump = size as u32 + 1 + i.below(65536 - size as usize - 1) as u32;
                        (last_used.wrapping_add(jump as u16), Some("DeviceBug(UsedIdxJump)".to_string()))
                    }
                    _ => {
                        let heads: Vec<(u64, u16)> = out.iter().map(|(t, (h, _))| (*t, *h)).collect();
                        let id: u32 = match i.u8() % 4 {
                            0 => size as u32 + i.below(4) as u32,
                            1 => u32::MAX - i.below(2) as u32,
                            2 if !heads.is_empty() => heads[i.below(heads.len())].1 as u32,
                            _ => i.below(size as usize) as u32,
                        };
                        let len = i.u16() as u32;
                        // A slot the device already gave back is overwritten.
                        let at = used + 4 + 8 * (last_used % size) as u64;
                        device::poke(at, &[id.to_le_bytes(), len.to_le_bytes()].concat());
                        let want = if id >= size as u32 {
                            Some("DeviceBug(IdOutOfRange)".to_string())
                        } else if let Some(&(tk, _)) = heads.iter().find(|(_, h)| *h as u32 == id) {
                            Some(format!("Done {{ head: {id}, token: {tk}, len: {len} }}"))
                        } else {
                            Some("DeviceBug(NotInFlight)".to_string())
                        };
                        (if pending == 0 { last_used.wrapping_add(1) } else { last_used.wrapping_add(pending) }, want)
                    }
                };
                device::poke(used + 2, &idx.to_le_bytes());
                let free = q.num_free();
                device::watch();
                let p = q.poll(&mut bus);
                let wrote = device::log().iter().any(|a| matches!(a, device::Access::Write { .. }));
                assert!(!wrote, "poll writes nothing");
                let got = shown(&p);
                assert_eq!(Some(got.clone()), want, "poll after the device wrote idx {idx}");
                if got.starts_with("DeviceBug") {
                    assert_eq!(q.num_free(), free, "nothing is freed");
                    for _ in 0..2 {
                        assert_eq!(shown(&q.poll(&mut bus)), "Broken");
                    }
                    let bufs = vec![Buf { addr: room.get_addr(), len: 8, write: true }];
                    device::watch();
                    assert_eq!(q.submit(&mut bus, &bufs, 99), Err(99), "a broken queue takes nothing");
                    assert!(device::log().is_empty(), "and touches nothing");
                }
                return;
            }
            _ => {
                let p = q.poll(&mut bus);
                done(p, &mut out, &mut spare, &mut in_flight, &mut last_used);
            }
        }
    }
    // Let the device finish everything: every request comes back once.
    device::with(0, |d| {
        d.when = When::Asked;
        d.finish = Finish::InOrder;
    });
    let held = device::with(0, |d| d.taken(0).len());
    for _ in 0..held {
        device::finish(0, 0, 0);
    }
    device::serve(0, 0);
    loop {
        let p = q.poll(&mut bus);
        if !done(p, &mut out, &mut spare, &mut in_flight, &mut last_used) {
            break;
        }
    }
    assert!(out.is_empty(), "every request came back");
    assert_eq!(q.num_free(), size as usize);
    device::clean();
});
