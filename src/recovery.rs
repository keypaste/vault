//! Cooperative local saves and explicit recovery of a reviewed encrypted snapshot.
//!
//! Use a stable, trusted local directory. Every editor replacing a file must use
//! this protocol. The directory lock cannot coordinate sync clients or other writers.

use crate::storage::check_destination;
use crate::{IO, Result, Vault, crypto, storage};
use std::fs::{self, File};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// The authenticated file differs from the version opened or selected for recovery.
pub const STALE: &str = "stale_snapshot";
/// Replacement was attempted. Inspect the files and reopen before another commit.
pub const COMMIT_UNCERTAIN: &str = "commit_uncertain";
/// A new copy was linked but its directory entry or single-link status is unconfirmed.
pub const COPY_UNCERTAIN: &str = "copy_uncertain";

/// An unlocked editor bound to an existing path and the exact encrypted bytes opened.
/// Dropping it releases the in-memory vault. Edits have no effect on disk until commit.
pub struct LocalVault {
    path: PathBuf,
    vault: Vault,
    version: String,
    uncertain: bool,
}

// Anchor relative paths without resolving the final component through a symbolic link.
fn local_path(path: &Path) -> Result<PathBuf> {
    let name = path.file_name().ok_or(IO)?;
    if !path
        .as_os_str()
        .as_encoded_bytes()
        .ends_with(name.as_encoded_bytes())
    {
        return Err(IO);
    }
    let parent = path.parent().ok_or(IO)?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    Ok(fs::canonicalize(parent).map_err(|_| IO)?.join(name))
}

fn directory(path: &Path) -> Result<File> {
    File::open(path.parent().ok_or(IO)?).map_err(|_| IO)
}

fn single_file(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path).map_err(|_| IO)?;
    if metadata.is_file() && metadata.nlink() == 1 {
        Ok(())
    } else {
        Err("unsafe_file")
    }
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

fn copy(directory: &File, destination: &Path, bytes: &[u8]) -> Result<()> {
    storage::copy_ciphertext(destination, bytes)?;
    single_file(destination).map_err(|_| COPY_UNCERTAIN)?;
    directory.sync_all().map_err(|_| COPY_UNCERTAIN)
}

struct Replacement {
    path: PathBuf,
    published: bool,
}

impl Drop for Replacement {
    fn drop(&mut self) {
        if !self.published && fs::remove_file(&self.path).is_err() {
            eprintln!("Could not remove staged encrypted replacement");
        }
    }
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
        // The directory stays locked across replacement even though the file's inode changes.
        let dir = directory(&self.path)?;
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
        let mut staged = Replacement {
            path,
            published: false,
        };
        checkpoint(Step::Staged)?;
        copy(&dir, &backup, &bytes)?;
        drop(bytes);
        checkpoint(Step::BackedUp)?;
        check_version(&backup, &self.version)?;
        check_version(&staged.path, &next)?;
        check_version(&self.path, &self.version)?;

        self.uncertain = true;
        fs::rename(&staged.path, &self.path).map_err(|_| COMMIT_UNCERTAIN)?;
        staged.published = true;
        checkpoint(Step::Renamed).map_err(|_| COMMIT_UNCERTAIN)?;
        dir.sync_all().map_err(|_| COMMIT_UNCERTAIN)?;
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
    copy(&directory(&destination)?, &destination, &bytes)
}

#[cfg(test)]
mod tests;
