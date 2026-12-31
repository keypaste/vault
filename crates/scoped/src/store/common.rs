//! Both local layouts use the same directory permissions, lock and flush boundaries.
use std::{
    fs::{self, File},
    io::ErrorKind,
    path::{Path, PathBuf},
};
use vault_base::{INVALID, IO, LIMIT, Result, crypto, platform};

pub(super) struct PrivateDirectory {
    pub(super) path: PathBuf,
}

impl PrivateDirectory {
    pub(super) fn open(directory: &Path) -> Result<Self> {
        let directory = platform::local_path(directory)?;
        let metadata = fs::symlink_metadata(&directory).map_err(|_| IO)?;
        if !metadata.is_dir() {
            return Err("unsafe_file");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err("unsafe_file");
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err("unsafe_file");
            }
        }
        crypto::init()?;
        Ok(Self { path: directory })
    }

    pub(super) fn lock(&self) -> Result<File> {
        let lock = platform::lock_file(&self.path)?;
        lock.lock().map_err(|_| IO)?;
        Ok(lock)
    }
}

pub(super) const MAX_OBJECT: usize = LIMIT + 128;

pub(super) fn check_object(object: &str, bytes: &[u8]) -> Result<()> {
    if !(1..=MAX_OBJECT).contains(&bytes.len()) || crypto::fingerprint(bytes)? != object {
        return Err(INVALID);
    }
    Ok(())
}

pub(super) fn present(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(_) => Err(IO),
    }
}

#[cfg(windows)]
pub(super) fn sync_directory(_: &File) -> Result<()> {
    // Each move already requests write-through.
    Ok(())
}

#[cfg(unix)]
pub(super) fn sync_directory(lock: &File) -> Result<()> {
    lock.sync_all().map_err(|_| IO)?;
    #[cfg(test)]
    crate::interruption::hit("directory sync");
    Ok(())
}
