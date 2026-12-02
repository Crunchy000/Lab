//! The isolation core in the browser: a proof of concept.
//!
//! The verified sources (`mmu.rs`, `sys.rs`, `files.rs`, `pages.rs`) are
//! compiled for wasm32 exactly as for the aarch64 guest. What changes is
//! everything below them:
//!
//! | aarch64 guest                  | here                                      |
//! |--------------------------------|-------------------------------------------|
//! | the CPU at EL0                 | `a64.rs`, an A64 interpreter (trusted)     |
//! | the MMU walking the L3 tables  | `Walker`, walking the same L3 descriptors  |
//! | `svc` -> EL1 exception vector  | `Exit::Syscall` returned from `Cpu::run`   |
//! | timer IRQ / watchdog           | the instruction budget per `run` call      |
//! | PL011 UART                     | `out` buffer read by JS, `key` from JS     |
//! | CNTVCT_EL0                     | `now_ms` imported from JS                  |
//! | virtio-blk overlay             | files kept in the verified `files::Store`, |
//! |                                | saved by JS to IndexedDB                   |
//!
//! One process, one CPU. The app is a static aarch64 ELF (`app/`, `wsh`).
//!
//! Unverified glue: this file and `a64.rs`.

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

pub mod a64;
pub mod machine;
pub mod wasi;
