use super::failure;
use crate::contract::{Error, Result};
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// SQLite refuses a link in any position, so the folder has none left.
pub fn folder(path: &Path) -> io::Result<PathBuf> {
    fs::canonicalize(path)
}

pub fn name(_: &Path) -> Result<()> {
    Ok(())
}

pub fn new_file() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    options
}

/// Requires an ordinary file with one name. A save through a second name could miss the journal.
pub fn single_file(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path).map_err(|error| failure(&error))?;
    if metadata.is_file() && metadata.nlink() == 1 {
        Ok(())
    } else {
        Err(Error::InvalidInput)
    }
}
