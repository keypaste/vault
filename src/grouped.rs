//! Independent, encrypted groups for a trusted host. Opt-in and synthetic data only.
//!
//! A [Keyring] holds just the groups granted to its holder. Each [Group] has its own
//! record history, backup-code state, external files and commit chain. A local
//! [DirectoryStore] implements the [Store] interface without a server.
//!
//! The provider must serialize head changes and preserve immutable objects. Keep
//! approved versions independently to detect rollback. Possession of a group key
//! permits both reading and writing that group's retained objects.

mod access;
#[cfg(test)]
mod code_tests;
pub mod codes;
mod editor;
#[cfg(test)]
mod file_tests;
mod files;
#[cfg(test)]
mod isolation_tests;
mod manifest;
mod objects;
mod reconcile;
mod recovery;
#[cfg(test)]
mod restart_tests;
mod store;

pub use access::Keyring;
pub use codes::CodeBook;
pub use editor::{CodeEditor, RecordEditor};
pub use files::ExternalFile;
pub use manifest::Commit;
pub use reconcile::{Conflict, Refresh, SavedMerge};
pub use recovery::RecoveryKey;
pub use store::{DirectoryStore, Store};

use crate::{Result, Vault};
use access::Grant;
use files::Files;
use manifest::Base;
use std::collections::HashSet;

/// One independently unlocked group. Discarding this object releases the draft.
/// The host controls any other copies of the keys, values or metadata.
pub struct Group {
    grant: Box<Grant>,
    vault: Vault,
    files: Files,
    codes: CodeBook,
    base: Option<Base>,
    pending: Option<Base>,
    // None means an exact authenticated base. Otherwise track every possibly changed record.
    edits: Option<HashSet<String>>,
    // A saved-branch merge must be adopted before another independent round.
    merging: bool,
}

impl Group {
    /// Start a new draft for an existing grant. The first commit requires an empty head.
    pub fn new(keys: &Keyring, group_id: &str) -> Result<Self> {
        let grant = Box::new(keys.grant(group_id)?.clone());
        let mut vault = Vault::new()?;
        vault.snapshot.vault.id.clone_from(&grant.group_id);
        Ok(Self {
            grant,
            vault,
            files: Files::default(),
            codes: CodeBook::default(),
            base: None,
            pending: None,
            edits: Some(HashSet::new()),
            merging: false,
        })
    }

    /// The stable group ID is also the ID used in the group's record targets.
    pub fn id(&self) -> &str {
        &self.grant.group_id
    }

    /// The last confirmed manifest ID. Pending edits leave it unchanged.
    pub fn version(&self) -> Option<&str> {
        self.base.as_ref().map(|base| base.head.as_str())
    }

    /// Access this group's record model. Saving it separately exports only those records.
    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    /// Read the website backup-code sets for this group.
    pub fn codes(&self) -> &CodeBook {
        &self.codes
    }

    /// Discard this unlocked draft, including pending edits.
    pub fn lock(self) {}
}

#[cfg(test)]
struct TestDir(std::path::PathBuf);

#[cfg(test)]
impl Drop for TestDir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

#[cfg(test)]
fn test_store() -> (TestDir, DirectoryStore) {
    crate::crypto::init().unwrap();
    let path = std::env::temp_dir().join(format!("vault-group-{}", crate::crypto::identifier()));
    crate::platform::create_test_dir(&path);
    let store = DirectoryStore::open(&path).unwrap();
    (TestDir(path), store)
}
