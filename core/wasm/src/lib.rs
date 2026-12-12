//! The isolation core in the browser, as host of WASI 0.3 tasks.
//!
//! A **task** is one call into a component: one run of a program's
//! `wasi:cli/run` export, from `p3_begin` to `p3_end`. It has its own
//! WebAssembly instances and one linear memory (capped by `p3/plan`), its own
//! handle table, streams and futures, output and time limit. A task may start
//! cooperative **threads** (component-model `thread.*`), which share its
//! memory; the calls it makes into the host that finish later are its
//! **subtasks**. The browser runs each task natively; isolation of a task's
//! memory comes from the wasm engine.
//!
//! The verified sources (`mmu.rs`, `sys.rs`, `files.rs`, `pages.rs`,
//! `policy.rs`, `slots.rs`, `tasks.rs`) are
//! compiled for wasm32 exactly as for the aarch64 core. Every pointer a task
//! passes is checked by the verified `sys.rs` against a page map covering
//! exactly its memory before the core copies (`guest.rs`); the disk is the
//! verified `files::Store`, saved by JS to IndexedDB.
//!
//! Unverified glue: `machine.rs` (the disk and the clock), `guest.rs` (the
//! copies), `fs.rs` (paths) and `p3.rs` (the WASI 0.3 host: the component
//! model's canonical ABI, streams, futures, waitables, threads, and wasi:cli,
//! clocks, random, filesystem; and `p2.rs` inside it, the same for WASI 0.2,
//! which WASI 0.1 programs reach through the adapter `p3/plan` wraps them in).

#![allow(dead_code, unused_imports, unused_variables)]
// The unverified glue (`machine.rs`, `guest.rs`, `fs.rs`, `p3.rs`, `p2.rs`) must not be able to panic: no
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
#[path = "../../src/policy.rs"]
#[allow(clippy::all, clippy::pedantic, clippy::restriction)]
pub mod policy;
#[path = "../../src/slots.rs"]
#[allow(clippy::all, clippy::pedantic, clippy::restriction)]
pub mod slots;
#[path = "../../src/nospec.rs"]
#[allow(clippy::all, clippy::pedantic, clippy::restriction)]
pub mod nospec;
#[path = "../../src/tasks.rs"]
#[allow(clippy::all, clippy::pedantic, clippy::restriction)]
pub mod tasks;
#[path = "../../src/sys.rs"]
#[allow(clippy::all, clippy::pedantic, clippy::restriction)]
pub mod sys;

pub mod fs;
pub mod guest;
pub mod machine;
pub mod p3;
