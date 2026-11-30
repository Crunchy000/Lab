//! Read-only shared memory: a lookup table built once, proven correct, then
//! shared by every core through an `Arc` with no synchronisation at all.
//!
//! Rust's type system guarantees nobody can write through a shared `&`/`Arc`
//! (no interior mutability here), so the Verus invariant `wf()` established at
//! construction keeps holding on every core for the table's whole lifetime.

use vstd::prelude::*;

verus! {

/// Number of set bits in `x`.
pub open spec fn popcount(x: nat) -> nat
    decreases x,
{
    if x == 0 { 0 } else { (x % 2) + popcount(x / 2) }
}

pub open spec fn pow2(k: nat) -> nat
    decreases k,
{
    if k == 0 { 1 } else { 2 * pow2((k - 1) as nat) }
}

pub proof fn lemma_popcount_le(x: nat, k: nat)
    requires
        x < pow2(k),
    ensures
        popcount(x) <= k,
    decreases k,
{
    if x > 0 {
        assert(k > 0);
        lemma_popcount_le(x / 2, (k - 1) as nat);
    }
}

pub proof fn lemma_popcount_byte(x: nat)
    requires
        x < 256,
    ensures
        popcount(x) <= 8,
{
    assert(pow2(8) == 256) by (compute_only);
    lemma_popcount_le(x, 8);
}

/// 256-entry popcount table: `t[i] == popcount(i)`.
pub struct PopTable {
    t: Vec<u8>,
}

impl PopTable {
    pub closed spec fn wf(&self) -> bool {
        &&& self.t@.len() == 256
        &&& forall|i: int| 0 <= i < 256 ==> #[trigger] self.t@[i] as nat == popcount(i as nat)
    }

    /// Build the table by dynamic programming: `t[i] = t[i / 2] + i % 2`.
    pub fn new() -> (r: Self)
        ensures
            r.wf(),
    {
        let mut t: Vec<u8> = Vec::with_capacity(256);
        t.push(0);
        while t.len() < 256
            invariant
                1 <= t@.len() <= 256,
                forall|j: int| 0 <= j < t@.len() ==> #[trigger] t@[j] as nat == popcount(j as nat),
                forall|j: int| 0 <= j < t@.len() ==> #[trigger] t@[j] as nat <= j,
            decreases 256 - t.len(),
        {
            let i = t.len();
            let half = t[i / 2];
            assert(half as nat == popcount((i / 2) as nat));
            let v = half + (i % 2) as u8;
            t.push(v);
            assert(t@[i as int] as nat == popcount(i as nat));
        }
        PopTable { t }
    }

    /// One read from shared memory; no atomics, no locks.
    #[inline(always)]
    pub fn get(&self, b: u8) -> (r: u8)
        requires
            self.wf(),
        ensures
            r as nat == popcount(b as nat),
            r <= 8,
    {
        proof {
            lemma_popcount_byte(b as nat);
        }
        self.t[b as usize]
    }
}

} // verus!
