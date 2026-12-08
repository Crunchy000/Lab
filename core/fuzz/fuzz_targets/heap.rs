//! Each container's reserve of core heap (`heap.rs`) against a plain
//! model: per segment, a bump pointer and a count of live blocks. `alloc`
//! returns the bump rounded up to the alignment when the block fits in the
//! segment's 1 MiB and nothing otherwise; `free` drops one block and
//! resets the segment when its last block goes; segments never affect one
//! another. `seg_addr` and `seg_of` against plain arithmetic.
#![no_main]

use core_fuzz::heap::{seg_addr, seg_of, Reserve, SEG, SEGS};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let mut r = Reserve::new();
    let mut bump = [0usize; SEGS];
    let mut live = [0usize; SEGS];
    let mut steps = 0;
    while !i.done() && steps < 200 {
        steps += 1;
        let s = i.below(SEGS);
        match i.u8() % 4 {
            0 | 1 => {
                let size = match i.below(5) {
                    0 => 1 + i.below(64),
                    1 => (SEG - bump[s] + i.below(3)).saturating_sub(1),
                    2 => SEG,
                    3 => 1 + i.u64() as usize % SEG,
                    _ => 1 + i.u16() as usize,
                }
                .max(1);
                let align = match i.below(4) {
                    0 => 1 << i.below(21),
                    1 => SEG,
                    2 => 1 + i.below(4096),
                    _ => 1 + i.u64() as usize % SEG,
                };
                let off = bump[s].div_ceil(align) * align;
                let want = if off + size <= SEG { Some(off) } else { None };
                assert_eq!(r.alloc(s, size, align), want, "alloc {size} align {align} in {s} at {}", bump[s]);
                if want.is_some() {
                    bump[s] = off + size;
                    live[s] += 1;
                }
            }
            2 => {
                r.free(s);
                if live[s] > 0 {
                    live[s] -= 1;
                    if live[s] == 0 {
                        bump[s] = 0;
                    }
                }
            }
            _ => {
                let base = [0usize, 0x4000_0000, usize::MAX - SEGS * SEG, i.u64() as usize % (usize::MAX - SEGS * SEG)][i.below(4)];
                let a = match i.below(5) {
                    0 => base.wrapping_sub(1 + i.below(2)),
                    1 => base + SEGS * SEG - i.below(2),
                    2 => base + i.below(SEGS) * SEG + i.below(SEG),
                    3 => i.u64() as usize,
                    _ => base,
                };
                let want = if a >= base && a - base < SEGS * SEG { Some((a - base) / SEG) } else { None };
                assert_eq!(seg_of(base, a), want);
                let off = i.below(SEG + 1);
                let size = i.below(SEG - off + 1);
                assert_eq!(seg_addr(base, s, off, size), base + s * SEG + off);
            }
        }
        for t in 0..SEGS {
            assert_eq!(r.is_empty(t), live[t] == 0);
        }
    }
});
