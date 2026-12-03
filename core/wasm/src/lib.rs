//! The isolation core in the browser.
//!
//! The verified sources (`mmu.rs`, `sys.rs`, `files.rs`, `pages.rs`) are
//! compiled for wasm32 exactly as for the aarch64 guest. The containers are
//! WebAssembly programs (`box/`, rbox, built for `wasm32-wasip1`): the browser
//! runs each natively as its own instance, and this module is their WASI
//! host (`wasi.rs`). Every pointer a container passes is checked by the
//! verified `sys.rs` against a page map covering exactly its memory before
//! the core copies; the disk is the verified `files::Store`, saved by JS to
//! IndexedDB.
//!
//! Isolation of a container from the core comes from the wasm engine (each
//! instance has its own linear memory). There is no CPU interpreter.
//!
//! Unverified glue: `machine.rs` (the disk and the clock), `wasi.rs` (the
//! WASI 0.1 host) and `p3.rs` (the WASI 0.3 host: the component model's
//! canonical ABI, streams, futures, waitables, and wasi:cli, clocks, random,
//! filesystem).

#![allow(dead_code, unused_imports, unused_variables)]
// The unverified glue (`machine.rs`, `wasi.rs`) must not be able to panic: no
// unwrap, no indexing that can fail, no overflowing arithmetic. The verified
// modules below are proven instead (Verus), so the lints are off for them.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::string_slice,
    clippy::fallible_impl_from
)]

extern crate alloc;

#[path = "../../src/files.rs"]
#[allow(clippy::all, clippy::pedantic, clippy::restriction)]
pub mod files;
#[path = "../../src/mmu.rs"]
#[allow(clippy::all, clippy::pedantic, clippy::restriction)]
pub mod mmu;
#[path = "../../src/pages.rs"]
#[allow(clippy::all, clippy::pedantic, clippy::restriction)]
pub mod pages;
#[path = "../../src/sys.rs"]
#[allow(clippy::all, clippy::pedantic, clippy::restriction)]
pub mod sys;

pub mod machine;
pub mod net;
pub mod p3;
pub mod wasi;
