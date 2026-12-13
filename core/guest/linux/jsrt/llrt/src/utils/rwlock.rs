//! std's `RwLock`, for the vendored code, over a `RefCell`: jsrt has one
//! thread. Added for jsrt. A borrow that conflicts is an error, as a
//! poisoned lock is in std.

use core::cell::{Ref, RefCell, RefMut};
use core::fmt;

pub struct RwLock<T>(RefCell<T>);

#[derive(Debug)]
pub struct Busy;

impl fmt::Display for Busy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the event list is in use")
    }
}

impl<T> RwLock<T> {
    pub const fn new(v: T) -> Self {
        Self(RefCell::new(v))
    }
    pub fn read(&self) -> Result<Ref<'_, T>, Busy> {
        self.0.try_borrow().map_err(|_| Busy)
    }
    pub fn write(&self) -> Result<RefMut<'_, T>, Busy> {
        self.0.try_borrow_mut().map_err(|_| Busy)
    }
    /// For the garbage collector's trace, which must see every value even
    /// if it runs while a borrow is out (an allocation in a write can
    /// start a collection). The trace only reads.
    pub fn trace_view(&self) -> &T {
        // SAFETY: one thread; the trace reads the list between the
        // mutations of a borrow, never during one (a Vec is consistent at
        // every allocation point).
        unsafe { &*self.0.as_ptr() }
    }
}
