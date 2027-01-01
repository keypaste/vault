//! Filesystem operations whose guarantees depend on the host operating system.

use crate::contract::{IO, Result};
use std::fs;
use std::path::{Path, PathBuf};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::{close, lock_file, regular, replace, single_file, writable_regular};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{close, lock_file, publish_new, regular, replace, single_file, writable_regular};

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
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_requires_a_single_existing_name() -> Result<()> {
        let mut id = [0_u8; 16];
        crate::crypto::init()?;
        crate::crypto::random(&mut id);
        let dir = std::env::temp_dir().join(format!("vault-handle-{}", crate::crypto::hex(&id)));
        fs::create_dir(&dir).map_err(|_| IO)?;
        let path = dir.join("data");
        let alias = dir.join("other");
        assert!(writable_regular(&path).is_err());
        assert!(!path.exists());
        fs::write(&path, b"abc").map_err(|_| IO)?;
        assert_eq!(writable_regular(&path)?.1, 3);
        fs::hard_link(&path, &alias).map_err(|_| IO)?;
        assert!(matches!(writable_regular(&path), Err("unsafe_file")));
        assert_eq!(fs::read(&alias).map_err(|_| IO)?, b"abc");
        fs::remove_dir_all(dir).map_err(|_| IO)
    }
}
