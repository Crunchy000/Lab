//! The UDP rings shared with a process (`uring.rs`), against the ring
//! protocol as `uring.rs` describes it, with the process playing honest
//! (consuming and submitting in order) or writing any indices at all:
//! `Ring::new` accepts exactly a power-of-two size up to 256 at an aligned
//! base whose area fits; a submission is taken only when the process's tail
//! says one is waiting and no more than the ring holds, from the slot of
//! the core's own head; a completion slot is given only when there is room
//! by the process's head, and is never a slot still holding a completion the
//! process has not consumed. Every address is inside the area, in the right
//! half. `parse_sqe` and `build_cqe` against the entry layouts.
#![no_main]

use core_fuzz::uring::{self, Ring, CQE, CQ_HEAD, CQ_TAIL, ENTRIES, HDR, MAX_LEN, OP_RECV, OP_SEND, SQE, SQ_HEAD, SQ_TAIL};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;
use std::collections::VecDeque;

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    // Entries: the layouts.
    let mut b = [0u8; 32];
    b.copy_from_slice(&{
        let mut v = i.bytes(32).to_vec();
        v.resize(32, 0);
        v
    });
    match i.below(4) {
        0 => b[0] = OP_SEND,
        1 => b[0] = OP_RECV,
        _ => {}
    }
    if i.bool() {
        let l = [0, MAX_LEN, MAX_LEN + 1, u32::MAX][i.below(4)];
        b[4..8].copy_from_slice(&l.to_le_bytes());
    }
    let want = ((b[0] == OP_SEND || b[0] == OP_RECV) && le32(&b, 4) <= MAX_LEN).then_some((b[0], le32(&b, 4), le64(&b, 8), le64(&b, 16), [b[24], b[25], b[26], b[27]], u16::from_le_bytes([b[28], b[29]])));
    assert_eq!(uring::parse_sqe(&b).map(|s| (s.op, s.len, s.buf, s.user_data, s.ip, s.port)), want);
    let (ud, res, flags, ip, port) = (i.u64(), [0, -1, i32::MIN, i32::MAX, i.u64() as i32][i.below(5)], i.u64() as u32, [i.u8(), i.u8(), i.u8(), i.u8()], i.u16());
    let c = uring::build_cqe(ud, res, flags, ip, port);
    assert_eq!(le64(&c, 0), ud);
    assert_eq!(le32(&c, 8), res as u32);
    assert_eq!(le32(&c, 12), flags);
    assert_eq!(c[16..20], ip);
    assert_eq!(c[20..22], port.to_le_bytes());
    assert!(c[22..].iter().all(|&x| x == 0));

    // A ring.
    let entries = match i.below(6) {
        0 => 1 << i.below(9),
        1 => 0,
        2 => 3,
        3 => 512,
        4 => i.u64() as u32,
        _ => 1 << i.below(9),
    };
    let base = match i.below(5) {
        0 => 0x4800_0000,
        1 => u64::MAX - (HDR + 256 * (SQE + CQE)) + 1 - 8 * i.below(2) as u64,
        2 => 0x4800_0000 + 1 + i.below(7) as u64,
        3 => i.u64() & !7,
        _ => 0x4800_0000 + 8 * i.u16() as u64,
    };
    let size = HDR as u128 + entries as u128 * (SQE + CQE) as u128;
    let ok = entries.is_power_of_two() && entries <= 256 && base % 8 == 0 && base as u128 + size <= u64::MAX as u128;
    let Some(mut r) = Ring::new(base, entries) else {
        assert!(!ok, "Ring::new refused {entries} at {base:#x}");
        return;
    };
    assert!(ok, "Ring::new took {entries} at {base:#x}");
    assert_eq!((r.base, r.entries, r.sq_head, r.cq_tail, r.size_bytes() as u128), (base, entries, 0, 0, size));
    for (f, off) in [(SQ_TAIL, 0), (SQ_HEAD, 4), (CQ_TAIL, 8), (CQ_HEAD, 12), (ENTRIES, 16)] {
        assert_eq!(r.field(f), base + off);
    }
    let e = entries;
    let sq0 = base + HDR;
    let cq0 = sq0 + e as u64 * SQE;
    // The process's view: its own tail and head, and the completions posted
    // and not yet consumed (their slots).
    let start = [0, u32::MAX - 2, i.u64() as u32][i.below(3)];
    r.sq_head = start;
    r.cq_tail = start;
    let (mut sq_tail, mut cq_head) = (start, start);
    let mut pending: VecDeque<u32> = VecDeque::new();
    let mut steps = 0;
    while !i.done() && steps < 200 {
        steps += 1;
        match i.u8() % 6 {
            0 => {
                // The process submits some.
                let room = e - sq_tail.wrapping_sub(r.sq_head).min(e);
                sq_tail = sq_tail.wrapping_add(i.below(room as usize + 1) as u32);
            }
            1 => {
                // The process consumes some completions.
                let k = i.below(pending.len() + 1);
                for _ in 0..k {
                    pending.pop_front();
                }
                cq_head = cq_head.wrapping_add(k as u32);
            }
            2 => {
                // The core takes a submission, by whatever tail it reads.
                let tail = if i.below(6) == 0 { i.u64() as u32 } else { sq_tail };
                let n = tail.wrapping_sub(r.sq_head);
                let h = r.sq_head;
                let want = (n >= 1 && n <= e).then(|| sq0 + (h % e) as u64 * SQE);
                assert_eq!(r.sq_ready(tail), (n <= e).then_some(n));
                let got = r.next_sqe(tail);
                assert_eq!(got, want);
                assert_eq!(r.sq_head, if got.is_some() { h.wrapping_add(1) } else { h });
                if let Some(a) = got {
                    assert!(a >= sq0 && a + SQE <= cq0);
                }
            }
            3 | 4 => {
                // The core posts a completion, by whatever head it reads.
                let lie = i.below(6) == 0;
                let head = if lie { i.u64() as u32 } else { cq_head };
                let used = r.cq_tail.wrapping_sub(head);
                let room = if used > e { 0 } else { e - used };
                assert_eq!(r.cq_room(head), room);
                let t = r.cq_tail;
                let got = r.post(head);
                assert_eq!(got, (room > 0).then(|| cq0 + (t % e) as u64 * CQE));
                assert_eq!(r.cq_tail, if got.is_some() { t.wrapping_add(1) } else { t });
                if let Some(a) = got {
                    assert!(a >= cq0 && a + CQE <= base + size as u64);
                    if !lie {
                        assert!(!pending.contains(&(t % e)), "slot {} still holds an unread completion", t % e);
                        pending.push_back(t % e);
                    } else {
                        // The process lied: what it has consumed is now unknown.
                        pending.clear();
                        cq_head = r.cq_tail;
                    }
                }
            }
            _ => {
                // The process writes any indices at all.
                sq_tail = i.u64() as u32;
                if i.bool() {
                    cq_head = i.u64() as u32;
                    pending.clear();
                    let used = r.cq_tail.wrapping_sub(cq_head);
                    if used > e {
                        cq_head = r.cq_tail;
                    } else {
                        pending.extend((0..used).map(|k| cq_head.wrapping_add(k) % e));
                    }
                }
            }
        }
    }
});
