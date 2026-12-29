//! Cooperative local saves and explicit recovery of a reviewed encrypted snapshot.
//!
//! Use a stable, trusted local directory. Every editor replacing a file must use
//! this protocol. The directory lock cannot coordinate sync clients or other writers.

use crate::platform::{local_path, lock_file, single_file};
use crate::storage::{Staged, check_destination};
use crate::{IO, Result, Vault, crypto, storage};
#[cfg(unix)]
use std::fs::File;
use std::path::{Path, PathBuf};

/// The authenticated file differs from the version opened or selected for recovery.
pub const STALE: &str = "stale_snapshot";
/// Replacement was attempted. Inspect the files and reopen before another commit.
pub const COMMIT_UNCERTAIN: &str = "commit_uncertain";
/// A new copy was published but its directory entry or single-link status is unconfirmed.
pub const COPY_UNCERTAIN: &str = "copy_uncertain";

/// An unlocked editor bound to an existing path and the exact encrypted bytes opened.
/// Dropping it releases the in-memory vault. Edits have no effect on disk until commit.
pub struct LocalVault {
    path: PathBuf,
    vault: Vault,
    version: String,
    uncertain: bool,
}

fn check_version(path: &Path, expected: &str) -> Result<()> {
    single_file(path)?;
    if crypto::fingerprint(&storage::read_ciphertext(path)?)? != expected {
        return Err(STALE);
    }
    Ok(())
}

// Capture the bytes from the authenticated read. No copy is published until validation succeeds.
fn authenticated(path: &Path, version: &str, password: &[u8]) -> Result<(Vault, Vec<u8>)> {
    single_file(path)?;
    Vault::open_identified(path, password, |bytes| {
        if crypto::fingerprint(bytes)? != version {
            return Err(STALE);
        }
        Ok(bytes.to_vec())
    })
}

fn copy(destination: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    let directory = File::open(destination.parent().ok_or(IO)?).map_err(|_| IO)?;
    storage::copy_ciphertext(destination, bytes)?;
    single_file(destination).map_err(|_| COPY_UNCERTAIN)?;
    #[cfg(unix)]
    directory.sync_all().map_err(|_| COPY_UNCERTAIN)?;
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Staged,
    BackedUp,
    Renamed,
}

impl LocalVault {
    /// Authenticate a single-link regular file. No lock is held while editing.
    pub fn open(path: &Path, password: &[u8]) -> Result<Self> {
        let path = local_path(path)?;
        single_file(&path)?;
        let (mut vault, version) = Vault::open_identified(&path, password, crypto::fingerprint)?;
        vault.local_version = Some(version.clone());
        Ok(Self {
            path,
            vault,
            version,
            uncertain: false,
        })
    }

    /// The last confirmed file's SHA-256 in lowercase hex. Unsaved edits leave it unchanged.
    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    /// Edit this draft in place. A draft from a different version cannot be committed here.
    pub fn vault_mut(&mut self) -> &mut Vault {
        &mut self.vault
    }

    /// Replace the original under its current password and refresh the confirmed version.
    /// Supply a fresh backup path in the same directory for every commit.
    /// On [COMMIT_UNCERTAIN], inspect the files and reopen. In-memory edits remain accessible.
    pub fn commit(&mut self, backup: &Path, password: &[u8]) -> Result<()> {
        self.commit_with(backup, password, |_| Ok(()))
    }

    fn commit_with(
        &mut self,
        backup: &Path,
        password: &[u8],
        checkpoint: impl Fn(Step) -> Result<()>,
    ) -> Result<()> {
        if self.uncertain {
            return Err(COMMIT_UNCERTAIN);
        }
        let backup = local_path(backup)?;
        if backup.parent() != self.path.parent() {
            return Err("different_backup_directory");
        }
        // Lock an object that survives replacement of the current file.
        let dir = lock_file(self.path.parent().ok_or(IO)?)?;
        dir.lock().map_err(|_| IO)?;
        let (original, bytes) = authenticated(&self.path, &self.version, password)?;
        if original.id() != self.vault.id() {
            return Err("wrong_vault");
        }
        if self.vault.local_version.as_deref() != Some(self.version()) {
            return Err(STALE);
        }
        drop(original);
        check_destination(&backup)?;

        let path = self
            .path
            .with_file_name(format!(".vault-{}.replacement", crypto::identifier()));
        let next = self
            .vault
            .save_identified(&path, password, crypto::fingerprint)?;
        let staged = Staged::new(path);
        checkpoint(Step::Staged)?;
        copy(&backup, &bytes)?;
        drop(bytes);
        checkpoint(Step::BackedUp)?;
        check_version(&backup, &self.version)?;
        check_version(&staged.path, &next)?;
        check_version(&self.path, &self.version)?;

        self.uncertain = true;
        staged.replace(&self.path).map_err(|_| COMMIT_UNCERTAIN)?;
        checkpoint(Step::Renamed).map_err(|_| COMMIT_UNCERTAIN)?;
        #[cfg(unix)]
        dir.sync_all().map_err(|_| COMMIT_UNCERTAIN)?;
        #[cfg(windows)]
        check_version(&self.path, &next).map_err(|_| COMMIT_UNCERTAIN)?;
        self.vault.local_version = Some(next.clone());
        self.version = next;
        self.uncertain = false;
        Ok(())
    }
}

/// Recover an exact copy at a fresh path, preserving the backup's password and ciphertext.
/// Pass the [LocalVault::version] saved when reviewing the unedited backup, even across restarts.
/// A version identifies bytes and cannot establish the reviewer's intent or the snapshot's age.
pub fn recover(
    backup: &Path,
    reviewed_version: &str,
    destination: &Path,
    password: &[u8],
) -> Result<()> {
    let backup = local_path(backup)?;
    let destination = local_path(destination)?;
    let (_, bytes) = authenticated(&backup, reviewed_version, password)?;
    check_destination(&destination)?;
    copy(&destination, &bytes)
}

#[cfg(test)]
mod tests;
