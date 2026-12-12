//! TCP inside the app, for the isolation core's apps that run their own
//! TCP (`tcp=own` on their command line). smoltcp runs in the process,
//! behind the libc socket calls (`api.rs`): an ordinary program (Rust std
//! and tokio, CPython, QuickJS) linked with this library makes its usual
//! calls, and its TCP never leaves its core. The core hands the process the
//! frames for its ports and checks every frame it sends (verified:
//! `netown::app_frame_kind`, the port table, the `out=` list).
//!
//! Rust: depend on this crate and `use apptcp as _;`. C: link
//! `libapptcp.a` before libc. A process the core did not start with
//! `tcp=own` gets the core's own sockets, unchanged.

mod api;
mod stack;
mod sys;

/// This process's own IPv4 address, as the core holds it (from DHCP, an
/// `ip=` word, or QEMU's default); `None` where the core does not run the
/// process's TCP (plain Linux: the call is not there).
pub fn own_ipv4() -> Option<[u8; 4]> {
    sys::info().map(|i| i.0)
}
