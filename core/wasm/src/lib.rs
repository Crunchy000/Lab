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
//! Unverified glue: `machine.rs` (the disk and the clock) and `wasi.rs`.

#![allow(dead_code, unused_imports, unused_variables)]

extern crate alloc;

#[path = "../../src/files.rs"]
pub mod files;
#[path = "../../src/mmu.rs"]
pub mod mmu;
#[path = "../../src/pages.rs"]
pub mod pages;
#[path = "../../src/sys.rs"]
pub mod sys;

pub mod machine;
pub mod wasi;
