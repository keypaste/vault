//! Use synthetic data pending production review. Enable the `scoped` feature
//! for separately locked groups and signed versions.
//!
//! A trusted host owns an unlocked v1 vault.
//!
//! Opening authenticates and validates the entire snapshot. Edits are in memory until
//! [`Vault::save_as`] publishes a fresh file or [`recovery::LocalVault::commit`] saves
//! local changes and keeps the previous file as a backup. Passwords are borrowed for
//! each operation. A host is responsible for its copies of passwords and revealed data.

#![doc = include_str!("../docs/catalog.md")]

pub use vault_base::{INVALID, IO, Result, UNSUPPORTED};
#[cfg(feature = "scoped")]
pub use vault_scoped::scoped;
pub use vault_v1::{
    AttachmentBytes, BindingKey, BindingTarget, Edit, FILE_TOO_LARGE, FieldKind, FieldValue,
    Inspection, Lookup, Review, Target, Vault, recovery,
};

#[doc = include_str!("../docs/batch.md")]
pub mod batch {
    pub use vault_v1::batch::*;
}

#[doc = include_str!("../docs/history.md")]
pub mod history {
    pub use vault_v1::history::*;
}

#[doc = include_str!("../docs/index.md")]
pub mod index {
    pub use vault_v1::index::*;
}
