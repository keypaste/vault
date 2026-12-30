//! Use synthetic data while this engine is experimental. Enable the
//! scoped-experiment feature for separately locked groups and signed versions.
//!
//! A trusted host owns an unlocked v1 vault.
//!
//! Opening authenticates and validates the entire snapshot. Edits are in memory until
//! [`Vault::save_as`] publishes a fresh file or [`recovery::LocalVault::commit`] saves
//! local changes and keeps the previous file as a backup. Passwords are borrowed for
//! each operation. A host is responsible for its copies of passwords and revealed data.

pub mod batch;
mod buffer;
mod catalog;
mod crypto;
pub mod history;
pub mod index;
mod inspect;
mod model;
mod operations;
mod platform;
pub mod recovery;
#[cfg(feature = "scoped-experiment")]
pub mod scoped;
#[cfg(test)]
mod shop;
mod storage;
#[cfg(feature = "scoped-experiment")]
mod store;

use std::path::Path;

pub use catalog::{AttachmentBytes, BindingKey, BindingTarget, FieldKind, FieldValue};
pub use inspect::Inspection;
pub use operations::{Edit, FILE_TOO_LARGE, Lookup, Target};

/// Failures contain a short code without supplied passwords, paths or data.
pub type Result<T> = std::result::Result<T, &'static str>;
pub const INVALID: &str = "invalid_data";
pub const UNSUPPORTED: &str = "unsupported_format_or_limit";
pub const IO: &str = "io_error";
const LIMIT: usize = 8 * 1024 * 1024;

/// An unlocked snapshot. Hand this only to code trusted with the entire vault.
pub struct Vault {
    pub(crate) snapshot: storage::Snapshot,
    // A mutable editor borrow can move a draft, so its original version travels with it.
    local_version: Option<String>,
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

    fn from_document(document: model::Vault) -> Self {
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
pub struct Review(operations::Receipt);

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn reopened_reviews_distinguish_the_expected_target_and_selection() -> Result<()> {
        let mut vault = Vault::new()?;
        let first = vault.create_record("Draft")?;
        vault.retitle(&first, "Revised")?;
        let middle = vault.target(&first.owner)?;
        vault.retitle(&middle, "Final")?;
        let current = vault.target(&first.owner)?;
        let other = vault.create_record("Separate")?;
        vault.retitle(&other, "Another revision")?;
        let separate = vault.target(&other.owner)?;

        let dir = std::env::temp_dir().join(format!("vault-test-{}", vault.id()));
        crate::platform::create_test_dir(&dir);
        let password = b"synthetic review";
        for (target, selected, expected) in [
            (&current, &first.current, true),
            (&current, &middle.current, false),
            (&separate, &other.current, false),
        ] {
            let path = dir.join(selected);
            vault.review(target, selected)?.save_as(&path, password)?;
            let receipt = Review::open(&path, password)?;
            fs::remove_file(path).unwrap();
            assert!(receipt.target() == target);
            assert_eq!(receipt.selected(), selected);
            assert_eq!(
                receipt.target() == &current && receipt.selected() == first.current,
                expected
            );
        }
        fs::remove_dir(dir).unwrap();
        Ok(())
    }

    #[test]
    fn password_change_preserves_the_authenticated_source_and_identity() -> Result<()> {
        let vault = Vault::new()?;
        let dir = std::env::temp_dir().join(format!("vault-test-{}", vault.id()));
        crate::platform::create_test_dir(&dir);
        let original = dir.join("original");
        let changed = dir.join("changed");
        let old = b"synthetic\x00\xff\n";
        let new = b" new synthetic ";
        assert_eq!(vault.save_as(&original, b""), Err("empty_password"));
        assert!(!original.exists());
        let digest = vault.save_identified(&original, old, crypto::fingerprint)?;
        let bytes = fs::read(&original).unwrap();
        assert_eq!(digest, crypto::fingerprint(&bytes)?);
        assert_eq!(
            Vault::change_password(&original, b"synthetic", &changed, new),
            Err("authentication_or_crypto_failed")
        );
        assert!(!changed.exists());
        Vault::change_password(&original, old, &changed, new)?;
        assert_eq!(fs::read(&original).unwrap(), bytes);
        let (reopened, read_digest) = Vault::open_identified(&changed, new, crypto::fingerprint)?;
        assert_eq!(
            read_digest,
            crypto::fingerprint(&fs::read(&changed).unwrap())?
        );
        assert_ne!(read_digest, digest);
        assert_eq!(reopened.id(), vault.id());
        assert!(reopened.snapshot.vault == vault.snapshot.vault);
        assert!(matches!(
            Vault::open(&changed, old),
            Err("authentication_or_crypto_failed")
        ));
        reopened.lock();
        fs::remove_file(changed).unwrap();
        fs::remove_file(original).unwrap();
        fs::remove_dir(dir).unwrap();
        Ok(())
    }
}
