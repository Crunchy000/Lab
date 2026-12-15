//! The runtime of a capability task written in Rust (Cargo.toml).
//!
//! A program is `#![no_std] #![no_main]`, names its `main` with
//! [`entry!`], and uses what is here: [`rt`] (heap, console, clocks,
//! arguments, environment), [`exec`] (tasks woken by what they wait on),
//! [`net`] (its own TCP: `tcp=own`, `net_open`), [`link`] (a link to a
//! listener: `link=NAME`). Every system call it makes is one of the
//! capability ABI's (`capabi`).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[macro_use]
pub mod rt;
pub mod exec;
pub mod link;
pub mod net;

/// The program's start and its panic: `caprt::entry!("name", main);`
/// (`capabi::entry!`, kept with the crate's other `unsafe`-shaped pieces).
pub use capabi::entry;
