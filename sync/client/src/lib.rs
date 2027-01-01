//! Optional host adapter for independently pinned encrypted Vault groups.
//! The engine itself never handles network requests or account sessions.
#![forbid(unsafe_code)]
mod journal;
pub use journal::{Journal, Receipt};
pub use vault_base::{COMMIT_UNCERTAIN, STALE};
pub const DENIED: &str = "denied";

mod batch;
mod http;
pub mod identity;
mod lineage;
pub use http::Traffic;
mod client;
pub use client::Client;
