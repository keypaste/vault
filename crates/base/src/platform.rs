//! Filesystem operations whose guarantees depend on the host operating system.

use crate::contract::{IO, Result};
use std::fs;
use std::path::{Path, PathBuf};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::{close, lock_file, regular, replace, single_file};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{close, lock_file, publish_new, regular, replace, single_file};

// Anchor relative paths without resolving the final component through a symbolic link.
pub fn local_path(path: &Path) -> Result<PathBuf> {
    #[cfg(windows)]
    windows::validate_path(path)?;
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
