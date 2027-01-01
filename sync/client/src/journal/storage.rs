use super::State;
#[cfg(unix)]
use rustix::process::geteuid;
use std::fs::{self, File, Metadata, TryLockError};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use vault::{INVALID, IO, Result};
use vault_base::{COMMIT_UNCERTAIN, STALE, crypto, platform, staging};

pub(super) const NAME: &str = "checkpoint.json";
const MAX_BYTES: u64 = 2048;

pub(super) struct Storage {
    dir: PathBuf,
    lock: File,
    #[cfg(test)]
    pub(super) interrupt_before_sync: bool,
}

#[cfg(unix)]
fn private(metadata: &Metadata) -> bool {
    metadata.uid() == geteuid().as_raw() && metadata.mode() & 0o077 == 0
}

#[cfg(windows)]
fn private(metadata: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    // The host supplies the directory ACL. Reject reparse points in the managed directory.
    metadata.file_attributes() & 0x400 == 0
}

fn directory(path: &Path) -> Result<Metadata> {
    let metadata = fs::symlink_metadata(path).map_err(|_| IO)?;
    if !metadata.is_dir() || !private(&metadata) {
        return Err("unsafe_file");
    }
    Ok(metadata)
}

fn read(path: &Path) -> Result<Vec<u8>> {
    platform::single_file(path)?;
    let (file, length) = platform::regular(path)?;
    let metadata = file.metadata().map_err(|_| IO)?;
    if !private(&metadata) {
        return Err("unsafe_file");
    }
    #[cfg(unix)]
    if metadata.nlink() != 1 {
        return Err("unsafe_file");
    }
    if !(1..=MAX_BYTES).contains(&length) {
        return Err(INVALID);
    }
    let mut bytes = Vec::with_capacity(length as usize);
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| IO)?;
    if bytes.len() as u64 != length {
        return Err(INVALID);
    }
    Ok(bytes)
}

fn load(path: &Path) -> Result<State> {
    let state: State = serde_json::from_slice(&read(path)?).map_err(|_| INVALID)?;
    state.validate()?;
    Ok(state)
}

fn verify(path: &Path, expected: &[u8]) -> Result<()> {
    if read(path)? != expected {
        return Err(INVALID);
    }
    Ok(())
}

fn stage(path: &Path, state: &State) -> Result<(staging::Staged, Vec<u8>)> {
    let bytes = serde_json::to_vec(state).map_err(|_| INVALID)?;
    let staged = staging::stage(path, &bytes)?;
    verify(staged.path(), &bytes)?;
    Ok((staged, bytes))
}

impl Storage {
    pub(super) fn lock(dir: &Path) -> Result<Self> {
        let dir = platform::local_path(dir)?;
        directory(&dir)?;
        let lock = platform::lock_file(&dir)?;
        lock.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => "journal_busy",
            TryLockError::Error(_) => IO,
        })?;
        crypto::init()?;
        Ok(Self {
            dir,
            lock,
            #[cfg(test)]
            interrupt_before_sync: false,
        })
    }

    fn path(&self) -> Result<PathBuf> {
        #[cfg(windows)]
        directory(&self.dir)?;
        #[cfg(unix)]
        {
            let current = directory(&self.dir)?;
            let locked = self.lock.metadata().map_err(|_| IO)?;
            if (current.dev(), current.ino()) != (locked.dev(), locked.ino()) {
                return Err(STALE);
            }
        }
        Ok(self.dir.join(NAME))
    }

    pub(super) fn open(&self) -> Result<State> {
        let state = load(&self.path()?)?;
        // A prior process may have stopped between rename and directory sync.
        #[cfg(unix)]
        self.lock.sync_all().map_err(|_| COMMIT_UNCERTAIN)?;
        Ok(state)
    }

    pub(super) fn create(&self, state: &State) -> Result<()> {
        let path = self.path()?;
        let (staged, bytes) = stage(&path, state)?;
        staged.publish_new(&path)?;
        self.confirm(&bytes).map_err(|_| COMMIT_UNCERTAIN)
    }

    pub(super) fn replace(&self, current: &State, next: &State) -> Result<()> {
        let path = self.path()?;
        let (staged, bytes) = stage(&path, next)?;
        if load(&self.path()?)? != *current {
            return Err(STALE);
        }
        staged.replace(&path).map_err(|_| COMMIT_UNCERTAIN)?;
        self.confirm(&bytes).map_err(|_| COMMIT_UNCERTAIN)
    }

    fn confirm(&self, bytes: &[u8]) -> Result<()> {
        #[cfg(test)]
        if self.interrupt_before_sync {
            return Err(IO);
        }
        #[cfg(unix)]
        self.lock.sync_all().map_err(|_| IO)?;
        #[cfg(windows)]
        self.lock.metadata().map_err(|_| IO)?;
        verify(&self.path()?, bytes)
    }
}
