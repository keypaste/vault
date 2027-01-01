//! An encrypted vault in one file. The engine has no network, clock or log.
//!
//! Each module uses only the modules before it in this order: contract, crypto, platform, wire,
//! record, tree, item, store, verify, vault. An app needs only vault and the types that it uses.

pub mod contract;
pub mod crypto;
pub mod item;
mod platform;
pub mod record;
pub mod store;
pub mod tree;
pub mod vault;
pub mod verify;
pub mod wire;

#[cfg(test)]
mod testing;
