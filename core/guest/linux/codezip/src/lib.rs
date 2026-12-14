//! A tenant's function code, deployed as a zip (`../../../../CAPABI.md`,
//! "Tenant code from object storage").
//!
//! * [`msg`]: the deploy request a tenant signs with its own HSS/LMS key,
//!   and the manifest that names a tenant's current code.
//! * [`zip`]: the check every zip passes before it is stored (the deploy
//!   service) and again before it is unpacked (the loader): its central
//!   directory read without trusting any of it.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod msg;
pub mod zip;
