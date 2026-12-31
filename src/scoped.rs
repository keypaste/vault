//! Scoped version 3 and draft version 4 storage for trusted hosts. Use synthetic data pending security review.
//!
//! The host controls permission to open or delegate data. One version of a
//! record contains all its fields. A version key opens that entire version.
mod archive;
#[cfg(test)]
pub(crate) mod crash;
mod device;
mod envelope;
#[cfg(feature = "keepass-exchange")]
pub mod exchange;
mod files;
mod history;
mod index;
mod local;
mod merge;
mod metadata;
mod owned;
mod publication;
mod record;
mod reuse;
mod rotation;
mod search;
mod session;
mod sign;
mod version;

pub use crate::store::{Backup, DirectoryStore, FileStore, Store};
pub use archive::Archive;
pub use device::DeviceKey;
pub use envelope::{GroupKey, Id, Scope};
pub use history::{Inspection, Issue};
pub use index::{Checkpoint, Group, Writers, paged::Capacity};
pub use local::{Factors, Hardware, PersonalKey};
pub use merge::{CONFLICT, Conflict, Link, MergeReport, ReferenceIssue};
pub use metadata::{FieldInfo, FieldType, ItemKind, Metadata, Origin, Reference, Trash};
pub use owned::{OwnedMerge, OwnedVault};
pub use publication::Prepared;
pub use record::Record;
pub use reuse::{PasswordLocation, reused_passwords};
pub use rotation::{Disclosure, Rotation, SelectedRevision, UnchangedGrant};
pub use search::Search;
pub use session::{Handle, LOCKED, LocalGrant, Locked, Session};
pub use sign::SigningKey;
pub use version::{ObjectKind, Ticket, VersionKey};

#[cfg(test)]
mod index_tests;
#[cfg(test)]
mod lazy_tests;
#[cfg(test)]
mod model_tests;
#[cfg(test)]
mod session_tests;
#[cfg(test)]
mod testing;
