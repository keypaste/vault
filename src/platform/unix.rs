use crate::{IO, Result};
use std::fs::{self, File, OpenOptions};
use std::os::fd::IntoRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

pub(crate) use fs::rename as replace;

pub(crate) fn regular(path: &Path) -> Result<(File, u64)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| IO)?;
    let metadata = file.metadata().map_err(|_| IO)?;
    if !metadata.is_file() {
        return Err(IO);
    }
    Ok((file, metadata.len()))
}

pub(crate) fn single_file(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path).map_err(|_| IO)?;
    if metadata.is_file() && metadata.nlink() == 1 {
        Ok(())
    } else {
        Err("unsafe_file")
    }
}

pub(crate) fn lock_file(parent: &Path) -> Result<File> {
    File::open(parent).map_err(|_| IO)
}

pub(crate) fn close(file: File) -> Result<()> {
    // SAFETY: consuming File transfers its sole descriptor to this one close call.
    if unsafe { libc::close(file.into_raw_fd()) } == 0 {
        Ok(())
    } else {
        Err(IO)
    }
}
