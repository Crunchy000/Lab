//! The picoserve web app as an unprivileged EL0 program, run by `core.rs`.
//! It is the same `server.rs` as `httpd.rs`, but its device is a pair of
//! syscalls and its memory is only the app region: a panic, a stray
//! pointer or an endless loop here is the core's to contain.

#![no_std]
#![no_main]
#![allow(unused_imports, unused_variables, dead_code)]

extern crate alloc;

#[path = "user/arch.rs"]
mod arch;
#[macro_use]
mod rt;
#[path = "user/phy.rs"]
mod phy;
mod server;

#[no_mangle]
extern "C" fn app_main() -> ! {
    println!("app: picoserve at EL0, started");
    let dev = phy::Phy::new();
    server::serve(dev)
}
