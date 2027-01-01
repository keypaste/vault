//! Checks of a vault path that depend on the operating system.
//!
//! SQLite holds locks that a Unix process loses when it closes any handle of the same file.
//! So no check here opens a file that exists on Unix.
use crate::contract::{Error, Result};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[cfg_attr(unix, path = "platform/unix.rs")]
#[cfg_attr(windows, path = "platform/windows.rs")]
mod system;

pub use system::single_file;

const JOURNAL: &str = "-journal";

/// What may lie beside the file.
#[derive(Clone, Copy)]
pub enum Beside {
    Nothing,
    /// An interrupted save of this file leaves its rollback journal.
    Journal,
}

fn failure(error: &io::Error) -> Error {
    match error.kind() {
        io::ErrorKind::NotFound => Error::Missing,
        _ => Error::Storage,
    }
}

/// Resolves the folder but never a link in the last position.
pub fn local_path(path: &Path) -> Result<PathBuf> {
    let name = path.file_name().ok_or(Error::InvalidInput)?;
    let folder = match path.parent() {
        Some(folder) if !folder.as_os_str().is_empty() => folder,
        _ => Path::new("."),
    };
    let local = system::folder(folder)
        .map_err(|error| failure(&error))?
        .join(name);
    system::name(&local)?;
    Ok(local)
}

/// Makes an empty file that only this user can read. Refuses a file that has content.
///
/// With a journal beside it, the content can be a first save that stopped. SQLite decides then.
pub fn create_empty(path: &Path) -> Result<()> {
    match system::new_file().open(path) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let length = fs::symlink_metadata(path)
                .map_err(|error| failure(&error))?
                .len();
            let stopped = fs::symlink_metadata(beside(path, JOURNAL)).is_ok();
            if length == 0 || stopped {
                Ok(())
            } else {
                Err(Error::InvalidInput)
            }
        }
        Err(error) => Err(failure(&error)),
    }
}

fn beside(path: &Path, ending: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(ending);
    name.into()
}

pub fn has_side_file(path: &Path, allowed: Beside) -> bool {
    let refused = match allowed {
        Beside::Nothing => ["-wal", "-shm", JOURNAL].as_slice(),
        Beside::Journal => &["-wal", "-shm"],
    };
    refused
        .iter()
        .any(|ending| fs::symlink_metadata(beside(path, ending)).is_ok())
}

/// Refuses any file that is there, also an empty one.
pub fn require_new(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(failure(&error)),
        Ok(_) => Err(Error::InvalidInput),
    }
}

/// Removes a file that this process made, with the journal of a save that stopped.
pub fn remove_file(path: &Path) -> Result<()> {
    remove_journal(path)?;
    fs::remove_file(path).map_err(|error| failure(&error))
}

pub fn remove_journal(path: &Path) -> Result<()> {
    match fs::remove_file(beside(path, JOURNAL)) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(failure(&error)),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests;
