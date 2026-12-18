//! The db task's database side (`core/SQLSHARD.md`): SQLite on an
//! in-memory VFS that records what each group of commits changed
//! ([`vfs`], [`pages`]), a batch of statements as one transaction
//! ([`sql`]), group commit over the shard's log in object storage
//! ([`shelf`], on `dbshard`), what a run sends and gets ([`wire`]), and
//! what one node's db task sends another's for a shard it holds ([`peer`]).
//! No I/O of its own: the task (`main.rs`) gives it a store and a clock.

#![no_std]
#![allow(async_fn_in_trait)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod disk;
pub mod ffi;
#[cfg(target_os = "none")]
mod libc;
pub mod pages;
pub mod peer;
pub mod shelf;
pub mod sql;
pub mod vfs;
pub mod wire;

#[cfg(test)]
mod tests;
