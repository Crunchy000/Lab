//! What the tests share: reproducible random numbers.

/// A small deterministic generator (SplitMix64). The randomized tests run
/// the same cases every time, and name the seed of a case that fails.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0xd1b5_4a32_d192_ed03)
    }

    pub fn u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number in `0..n` (0 when `n` is 0).
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.u64() % n
        }
    }

    /// True `num` times in `den`.
    pub fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }

    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.u64() as u8).collect()
    }

    pub fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len() as u64) as usize]
    }

    /// A number that is likely to sit on an edge: one of `edges`, a
    /// neighbour of one, or (one time in four) anything at all.
    pub fn near(&mut self, edges: &[u64]) -> u64 {
        if self.chance(1, 4) {
            return self.u64();
        }
        let e = self.pick(edges);
        match self.below(5) {
            0 => e.wrapping_sub(2),
            1 => e.wrapping_sub(1),
            2 => e,
            3 => e.wrapping_add(1),
            _ => e.wrapping_add(2),
        }
    }
}

/// Run `case` once for each seed below `n`. A failure names its seed.
pub fn cases(n: u64, mut case: impl FnMut(&mut Rng)) {
    struct Seed(u64);
    impl Drop for Seed {
        fn drop(&mut self) {
            if std::thread::panicking() {
                eprintln!("the failing case has seed {}", self.0);
            }
        }
    }
    for seed in 0..n {
        let _name_it = Seed(seed);
        case(&mut Rng::new(seed));
    }
}
