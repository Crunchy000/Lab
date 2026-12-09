//! Per-core state with no lock, and boot-time state every core reads: the
//! isolation core's replacements for a lock shared between cores
//! (`PERCORE.md`). Unverified; the `unsafe` lines here are trusted.

use core::cell::UnsafeCell;
use core::sync::atomic::Ordering;

use crate::arch;


/// A value for each core, reached only by its own core: no lock, because no
/// other core ever touches it. `mine` hands out the calling core's value
/// (the core number comes from the hardware register the core set at boot,
/// `arch::core_id`, never from an argument), and only one guard at a time on
/// that core: a second `mine` while a guard lives is `None`, so no two
/// `&mut` to one core's value exist. No interrupt handler runs Rust code in
/// the core, so nothing interrupts a guard on its core. What stays trusted:
/// that `core_id` is unique per core, and the two `unsafe` lines below.
pub struct PerCore<T> {
    slots: [Slot<T>; arch::MAX_CORES],
}

/// Each core's slot on cache lines of its own (`Padded`): a core taking its
/// guard writes `busy`, which must not evict another core's slot.
#[repr(align(128))]
struct Slot<T> {
    /// A guard for this core's value exists. Read and written only by this
    /// core.
    busy: core::sync::atomic::AtomicBool,
    value: UnsafeCell<Option<T>>,
}

// SAFETY: each slot's value is reached only by its own core (`mine`), or by
// core 0 at boot before any other core runs (`boot`).
unsafe impl<T: Send> Sync for PerCore<T> {}

impl<T> PerCore<T> {
    pub const fn new() -> PerCore<T> {
        PerCore { slots: [const { Slot { busy: core::sync::atomic::AtomicBool::new(false), value: UnsafeCell::new(None) } }; arch::MAX_CORES] }
    }

    /// Core `c`'s value, from core 0 at boot.
    ///
    /// # Safety
    /// Only before any other core is released, and with no guard alive.
    pub unsafe fn boot(&self, c: usize) -> Option<&mut Option<T>> {
        let slot = self.slots.get(c)?;
        // SAFETY: no other core runs yet, and the caller holds no guard.
        Some(unsafe { &mut *slot.value.get() })
    }

    /// The calling core's value. `None` if it was never set, or if this core
    /// already holds a guard for it.
    pub fn mine(&self) -> Option<LocalGuard<'_, T>> {
        let slot = self.slots.get(arch::core_id())?;
        if slot.busy.swap(true, Ordering::Acquire) {
            return None;
        }
        // SAFETY: only this core reaches `slot`, and it holds no other guard.
        match unsafe { (*slot.value.get()).as_mut() } {
            Some(v) => Some(LocalGuard { busy: &slot.busy, v: v as *mut T, _l: core::marker::PhantomData }),
            None => {
                slot.busy.store(false, Ordering::Release);
                None
            }
        }
    }
}

pub struct LocalGuard<'a, T> {
    busy: &'a core::sync::atomic::AtomicBool,
    v: *mut T,
    _l: core::marker::PhantomData<&'a mut T>,
}

impl<T> core::ops::Deref for LocalGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: `v` is this core's value, set and never unset while a
        // guard exists; `busy` keeps any other guard from being made.
        unsafe { &*self.v }
    }
}

impl<T> core::ops::DerefMut for LocalGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as in `deref`, and `&mut self` is unique.
        unsafe { &mut *self.v }
    }
}

impl<T> Drop for LocalGuard<'_, T> {
    fn drop(&mut self) {
        self.busy.store(false, Ordering::Release);
    }
}

/// A value for each process, reached only by the core the process is pinned
/// to (its home, fixed at boot): no lock, for the same reason as `PerCore`.
/// `mine(k, home)` hands out process `k`'s value only on core `home`, and
/// one guard at a time. The caller passes `k`'s home as boot fixed it
/// (`proc_home` in core.rs, from `BootOnce`); what stays trusted is that
/// every caller does, and the `unsafe` lines below.
pub struct PerProc<T, const N: usize> {
    slots: [Slot<T>; N],
}

// SAFETY: each slot's value is reached only by its process's home core
// (`mine`), or by core 0 at boot before any other core runs (`boot`).
unsafe impl<T: Send, const N: usize> Sync for PerProc<T, N> {}

impl<T, const N: usize> PerProc<T, N> {
    pub const fn new() -> PerProc<T, N> {
        PerProc { slots: [const { Slot { busy: core::sync::atomic::AtomicBool::new(false), value: UnsafeCell::new(None) } }; N] }
    }

    /// Process `k`'s value, from core 0 at boot.
    ///
    /// # Safety
    /// Only before any other core is released, and with no guard alive.
    pub unsafe fn boot(&self, k: usize) -> Option<&mut Option<T>> {
        let slot = self.slots.get(k)?;
        // SAFETY: no other core runs yet, and the caller holds no guard.
        Some(unsafe { &mut *slot.value.get() })
    }

    /// Process `k`'s value, on its home core `home`. `None` on any other
    /// core, if it was never set, or if a guard for it is alive.
    pub fn mine(&self, k: usize, home: usize) -> Option<LocalGuard<'_, T>> {
        if home != arch::core_id() {
            return None;
        }
        let slot = self.slots.get(k)?;
        if slot.busy.swap(true, Ordering::Acquire) {
            return None;
        }
        // SAFETY: only `k`'s home core reaches `slot`, and it holds no other guard.
        match unsafe { (*slot.value.get()).as_mut() } {
            Some(v) => Some(LocalGuard { busy: &slot.busy, v: v as *mut T, _l: core::marker::PhantomData }),
            None => {
                slot.busy.store(false, Ordering::Release);
                None
            }
        }
    }
}

/// A value written once by core 0 at boot, then only read, by any core,
/// with no lock.
pub struct BootOnce<T> {
    set: core::sync::atomic::AtomicBool,
    value: UnsafeCell<Option<T>>,
}

// SAFETY: written once, before `set` is released; read only after `set` is
// seen (acquire), and never written again.
unsafe impl<T: Send + Sync> Sync for BootOnce<T> {}

impl<T> BootOnce<T> {
    pub const fn new() -> BootOnce<T> {
        BootOnce { set: core::sync::atomic::AtomicBool::new(false), value: UnsafeCell::new(None) }
    }

    /// Set it (a second call changes nothing).
    pub fn set(&self, v: T) {
        if self.set.load(Ordering::Acquire) {
            return;
        }
        // SAFETY: only core 0, at boot, before any reader can see `set`.
        unsafe { *self.value.get() = Some(v) };
        self.set.store(true, Ordering::Release);
    }

    pub fn get(&self) -> Option<&T> {
        if !self.set.load(Ordering::Acquire) {
            return None;
        }
        // SAFETY: set, and never written again.
        unsafe { (*self.value.get()).as_ref() }
    }
}


/// A value on cache lines of its own: 128 bytes, two lines where lines are
/// 64 bytes (the Pi 5's Cortex-A76, Graviton's Neoverse cores; the
/// adjacent-line prefetcher pairs them), one where they are 128. For what
/// one core writes often and the others seldom read: per-core flags,
/// per-process counters. Without it, cores writing their own entries of
/// one array would bounce a shared line between them (false sharing).
#[repr(align(128))]
pub struct Padded<T>(pub T);

impl<T> core::ops::Deref for Padded<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}
