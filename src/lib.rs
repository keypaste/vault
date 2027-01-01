//! An encrypted vault in one file. The engine has no network, clock or log.
//!
//! Each module uses only the modules before it.

pub mod contract;
pub mod crypto;
pub mod item;
mod platform;
pub mod record;
pub mod store;
pub mod tree;

pub mod wire;

#[cfg(test)]
mod testing;
