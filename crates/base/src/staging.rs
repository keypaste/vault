//! Staging and publication of opaque bytes. A caller validates its own stored representation.
use crate::{
    contract::{IO, Result},
    crypto, platform,
};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub struct Staged {
    path: PathBuf,
    moved: bool,
}

impl Staged {
    /// Take ownership of a newly created temporary file. Drop removes it unless replaced.
    pub fn new(path: PathBuf) -> Self {
        Self { path, moved: false }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn replace(mut self, destination: &Path) -> io::Result<()> {
        platform::replace(&self.path, destination)?;
        self.moved = true;
        Ok(())
    }

    #[cfg(unix)]
    pub fn publish_new(self, destination: &Path) -> Result<()> {
        // The link fails if another writer took the destination during verification.
        fs::hard_link(&self.path, destination).map_err(publication_error)
    }

    #[cfg(windows)]
    pub fn publish_new(mut self, destination: &Path) -> Result<()> {
        platform::publish_new(&self.path, destination).map_err(publication_error)?;
        self.moved = true;
        Ok(())
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        if !self.moved && fs::remove_file(&self.path).is_err() {
            eprintln!("Could not remove staged encrypted output");
        }
    }
}

pub fn create_staged(path: &Path) -> Result<(File, Staged)> {
    let temp = path.with_file_name(format!(".vault-{}.pending", crypto::identifier()));
    if temp == path {
        return Err(IO);
    }
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    options.mode(0o600);
    let file = options
        .read(true)
        .write(true)
        .create_new(true)
        .open(&temp)
        .map_err(|_| IO)?;
    Ok((file, Staged::new(temp)))
}

pub fn stage(path: &Path, bytes: &[u8]) -> Result<Staged> {
    stage_with(path, bytes, |_| {})
}

/// The observer lets process-interruption tests stop on exact filesystem boundaries.
pub fn stage_with(
    path: &Path,
    bytes: &[u8],
    mut observe: impl FnMut(&'static str),
) -> Result<Staged> {
    let (mut file, pending) = create_staged(path)?;
    observe("create");
    file.write_all(bytes).map_err(|_| IO)?;
    observe("write");
    file.sync_all().map_err(|_| IO)?;
    observe("file sync");
    platform::close(file)?;
    Ok(pending)
}

fn publication_error(error: io::Error) -> &'static str {
    if error.kind() == io::ErrorKind::AlreadyExists {
        "output_exists"
    } else {
        IO
    }
}
