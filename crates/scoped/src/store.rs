//! Immutable ciphertext objects and one independently published head per group.
//! The caller authenticates the contents and decides which versions to trust.

mod backup;
mod common;
mod directory;
mod package;

pub use backup::Backup;
pub use directory::DirectoryStore;
pub use package::{FileStore, PackageUsage};
