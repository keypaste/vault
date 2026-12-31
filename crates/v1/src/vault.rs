//! An unlocked v1 snapshot and the evidence used to restore a revision.

use std::path::Path;

use vault_base::{LIMIT, Result, UNSUPPORTED, crypto};

use crate::inspect::{self, Inspection};
use crate::model::{self, Target};
use crate::operations::{self, Edit, Lookup};
use crate::storage;

/// An unlocked snapshot. Hand this only to code trusted with the entire vault.
pub struct Vault {
    pub(crate) snapshot: storage::Snapshot,
    // A mutable editor borrow can move a draft, so its original version travels with it.
    pub(crate) local_version: Option<String>,
}

impl Vault {
    /// Create an empty in-memory snapshot with a fresh identity.
    pub fn new() -> Result<Self> {
        crypto::init()?;
        Ok(Self::from_document(model::Vault {
            id: crypto::identifier(),
            required: vec![],
            records: vec![],
            projects: vec![],
            blobs: vec![],
            extras: vec![],
        }))
    }

    pub(crate) fn from_document(document: model::Vault) -> Self {
        Self {
            snapshot: storage::Snapshot::new(document),
            local_version: None,
        }
    }

    /// Authenticate and validate a v1 file using the exact nonempty password bytes.
    pub fn open(path: &Path, password: &[u8]) -> Result<Self> {
        Self::open_identified(path, password, |_| Ok(())).map(|(vault, ())| vault)
    }

    pub(crate) fn open_identified<I>(
        path: &Path,
        password: &[u8],
        identify: impl FnOnce(&[u8]) -> Result<I>,
    ) -> Result<(Self, I)> {
        crypto::init()?;
        let (snapshot, identity) = storage::open(path, password, identify)?;
        Ok((
            Self {
                snapshot,
                local_version: None,
            },
            identity,
        ))
    }

    /// Encrypt under the supplied password and publish to a fresh local path.
    /// The original and all previously saved copies remain accessible under their old passwords.
    pub fn save_as(&self, path: &Path, password: &[u8]) -> Result<()> {
        self.save_identified(path, password, |_| Ok(()))
    }

    pub(crate) fn save_identified<I>(
        &self,
        path: &Path,
        password: &[u8],
        identify: impl FnOnce(&[u8]) -> Result<I>,
    ) -> Result<I> {
        self.snapshot.save(path, password, identify)
    }

    /// Authenticate the source and write a verified copy with a different password.
    /// Previous copies and separate review receipts are untouched.
    pub fn change_password(
        source: &Path,
        current: &[u8],
        destination: &Path,
        new: &[u8],
    ) -> Result<()> {
        let vault = Self::open(source, current)?;
        if current == new {
            return Err("password_unchanged");
        }
        vault.save_as(destination, new)
    }

    pub fn id(&self) -> &str {
        &self.snapshot.vault.id
    }

    /// Return serializable metadata, including record and revision IDs.
    pub fn inspect(&self) -> Inspection<'_> {
        inspect::describe(&self.snapshot.vault)
    }

    /// Resolve an exact binding to field metadata without revealing its value.
    pub fn lookup(&self, project: &str, stage: &str, variable: &str) -> Result<Lookup<'_>> {
        operations::lookup(&self.snapshot.vault, project, stage, variable)
    }

    /// Apply one change against the expected current revision and retain the displaced one.
    /// The complete encoded size, including history, is checked on save.
    pub fn edit(&mut self, target: &Target, id: &str, action: Edit<'_>) -> Result<()> {
        match action {
            Edit::Rename(s) | Edit::Rotate(s) | Edit::Replace(s) if s.len() > LIMIT => {
                return Err(UNSUPPORTED);
            }
            _ => {}
        }
        let index = operations::edit(&mut self.snapshot.vault, target, id, action)?;
        self.snapshot.revised(index);
        Ok(())
    }

    /// Capture the current and selected revisions, including the bytes of referenced blobs.
    pub fn review(&self, target: &Target, selected: &str) -> Result<Review> {
        operations::review(&self.snapshot.vault, target.clone(), selected).map(Review)
    }

    /// Recheck the evidence before creating a new revision from the historical selection.
    pub fn restore(&mut self, review: &Review) -> Result<()> {
        let index = operations::restore(&mut self.snapshot.vault, &review.0)?;
        self.snapshot.revised(index);
        Ok(())
    }

    /// Consume this unlocked snapshot. Copies made by the host remain its responsibility.
    pub fn lock(self) {
        drop(self);
    }
}

/// Evidence of a particular pair of revisions. This does not prove human approval.
pub struct Review(model::Receipt);

impl Review {
    /// Return the vault, owner and current revision recorded by this review.
    pub fn target(&self) -> &Target {
        &self.0.target
    }

    /// Return the historical revision ID selected for this review.
    pub fn selected(&self) -> &str {
        &self.0.selected
    }

    /// Reopen an encrypted receipt after a restart.
    /// Compare [Self::target] and [Self::selected] with the host's expected choice before restoring.
    pub fn open(path: &Path, password: &[u8]) -> Result<Self> {
        crypto::init()?;
        storage::read_receipt(path, password).map(Self)
    }

    /// Encrypt and verify this receipt at a fresh local path.
    pub fn save_as(&self, path: &Path, password: &[u8]) -> Result<()> {
        storage::save_receipt(path, &self.0, password)
    }
}
