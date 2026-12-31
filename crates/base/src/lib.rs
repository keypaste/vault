//! Internal primitives shared by the independent snapshot and scoped engines.
//! Higher-level vault types, file format policy and host workflows live in their callers.

pub mod buffer;
mod contract;
pub mod crypto;
pub mod data;
pub mod json;
pub mod platform;
pub mod staging;
#[cfg(vault_lab_zstd)]
pub mod zstd;

pub use contract::{COMMIT_UNCERTAIN, INVALID, IO, LIMIT, Result, STALE, UNSUPPORTED};
