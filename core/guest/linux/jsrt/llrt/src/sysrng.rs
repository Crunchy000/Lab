//! Random bytes from the entropy device (wasi-libc's getentropy, WASI's
//! random_get), as a rand RNG. Added for jsrt in place of rand's
//! thread_rng, which needs std. The core waits for entropy rather than
//! give weaker bytes; if it ever refuses, the task stops.

use core::convert::Infallible;
use rand_core::{TryCryptoRng, TryRng};

extern "C" {
    fn getentropy(buf: *mut core::ffi::c_void, n: usize) -> core::ffi::c_int;
    fn abort() -> !;
}

pub fn fill(dst: &mut [u8]) {
    for c in dst.chunks_mut(256) {
        if unsafe { getentropy(c.as_mut_ptr() as *mut core::ffi::c_void, c.len()) } != 0 {
            unsafe { abort() }
        }
    }
}

#[derive(Clone, Copy, Default)]
pub struct SysRng;

impl TryRng for SysRng {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        fill(&mut b);
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        fill(&mut b);
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        fill(dst);
        Ok(())
    }
}

impl TryCryptoRng for SysRng {}

/// rand::rng(), for the vendored code.
pub fn rng() -> SysRng {
    SysRng
}

/// rand::random(), for the vendored code.
pub fn random<T>() -> T
where
    rand::distr::StandardUniform: rand::distr::Distribution<T>,
{
    use rand::RngExt;
    SysRng.random()
}
