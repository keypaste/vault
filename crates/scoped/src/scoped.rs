//! Scoped version 3, paged drafts and the compact CBOR candidate for trusted hosts.
//! Use synthetic data pending independent security review.
//!
//! The host controls permission to open or delegate data. One version of a
//! record contains all its fields. A version key opens that entire version.
mod archive;
mod attachment;
mod authority;
mod budget;
mod catalog;
#[cfg(test)]
mod crash;
mod device;
mod envelope;
#[cfg(feature = "keepass-exchange")]
pub mod exchange;
mod files;
mod format;
mod group;
mod history;
mod index;
mod indexed;
mod local;
mod merge;
mod metadata;
mod order;
mod owned;
mod paged;
mod publication;
mod record;
mod reuse;
mod rotation;
mod search;
mod session;
mod sign;
mod status;
mod version;
mod wire;

pub use crate::contract::Store;
pub use crate::store::{Backup, DirectoryStore, FileStore, LogBackup, LogStore, PackageUsage};
pub use archive::Archive;
pub use authority::{Checkpoint, Writers};
pub use device::DeviceKey;
pub use envelope::{GroupKey, Id, Scope};
pub use format::Format;
pub use group::{Capacity, Group};
pub use history::{Inspection, Issue};
pub use indexed::IndexedGroup;
pub use local::{Factors, Hardware, PersonalKey};
pub use merge::review::{Conflict, Link, MergeReport, ReferenceIssue};
pub use metadata::{FieldInfo, FieldType, ItemKind, Metadata, Origin, Reference, Trash};
pub use owned::{OwnedVault, merge::OwnedMerge};
pub use publication::Prepared;
pub use record::Record;
pub use reuse::{PasswordLocation, reused_passwords};
pub use rotation::{Disclosure, Renewal, Rotation, SelectedRevision, UnchangedGrant};
pub use search::Search;
pub use session::{Handle, LocalGrant, Locked, Session};
pub use sign::SigningKey;
pub use status::{CONFLICT, LOCKED};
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
