//! Verified gate between a task and the core's system-call layers.
//!
//! The ABI numbers are three: the Linux ABI (`svc #0`), the core's own five
//! native calls (`svc #1`, the picoserve app's), and the capability ABI (`svc #2`, `guest/cap.rs`,
//! `CAPABI.md`): handles granted by the operator, no ambient paths, no
//! sockets. A task whose command line says `abi=cap` may use only the
//! last. `gate` decides, for every call a thread makes, which layer
//! answers it, from the task's setting and the call's ABI number alone:
//!
//! * **A capability task never reaches the Linux or the native layer.**
//!   Its `svc #2` calls go to the capability layer; any other call stops
//!   it before a single argument is read (`Stop`).
//! * **Every other task is answered as before.** `svc #0` is Linux and any
//!   other number the native calls (the core's behaviour before this
//!   gate). Since December 2026 the core asks only with `cap_only` true:
//!   it has no Linux or native layer left, so every task is a capability
//!   task.
//!
//! On x86-64 the ABI number comes from rax's top bits instead of the `svc`
//! immediate (`guest/arch/x86_64_user.rs`); the gate is the same.

#![allow(unused_imports)]

use vstd::prelude::*;

verus! {

/// The capability ABI's number (`svc #2`).
pub const CAP_SVC: u16 = 2;

/// Which layer answers a call.
pub enum Layer {
    /// The Linux system calls (`svc #0`).
    Linux,
    /// The core's own native calls (`svc #1`, the picoserve app's).
    Native,
    /// The capability ABI (`svc #2`).
    Cap,
    /// None: the task is stopped, the call not made.
    Stop,
}

/// The layer for a call with ABI number `svc` by a task that is
/// (`cap_only`) or is not limited to the capability ABI.
pub fn gate(cap_only: bool, svc: u16) -> (r: Layer)
    ensures
        // A capability task: svc #2 is the capability layer, and nothing
        // else is answered at all.
        cap_only ==> (r is Cap <==> svc == CAP_SVC),
        cap_only ==> (r is Cap || r is Stop),
        // Any other task: as before the gate.
        !cap_only ==> (r is Linux <==> svc == 0),
        !cap_only ==> (r is Native <==> svc != 0),
{
    if cap_only {
        if svc == CAP_SVC {
            Layer::Cap
        } else {
            Layer::Stop
        }
    } else if svc == 0 {
        Layer::Linux
    } else {
        Layer::Native
    }
}

} // verus!
