//! Publish each complete research snapshot at a fresh name. Keep the last trusted copy intact.
use super::{
    collection::{self, MAX_FILE, Snapshot},
    keys::Keys,
};
use std::{io::Read, path::Path};
use vault_base::{COMMIT_UNCERTAIN, INVALID, IO, Result, UNSUPPORTED, platform, staging};

pub(super) fn read(path: &Path) -> Result<Vec<u8>> {
    let (file, n) = platform::regular(path)?;
    if !(1..=MAX_FILE as u64).contains(&n) {
        return Err(UNSUPPORTED);
    }
    let mut bytes = Vec::with_capacity(n as usize);
    file.take(n + 1).read_to_end(&mut bytes).map_err(|_| IO)?;
    if bytes.len() != n as usize {
        return Err(IO);
    }
    Ok(bytes)
}

pub(super) fn publish(dest: &Path, snap: &Snapshot, keys: &Keys) -> Result<()> {
    let path = platform::local_path(dest)?;
    let staged = staging::stage(&path, &snap.bytes)?;
    let disk = read(staged.path())?;
    if disk != snap.bytes {
        return Err(INVALID);
    }
    collection::open(keys, &disk, snap.pin)?.check_all(keys)?;
    staged.publish_new(&path)?;
    #[cfg(unix)]
    std::fs::File::open(path.parent().ok_or(COMMIT_UNCERTAIN)?)
        .and_then(|dir| dir.sync_all())
        .map_err(|_| COMMIT_UNCERTAIN)?;
    platform::single_file(&path).map_err(|_| COMMIT_UNCERTAIN)?;
    if read(&path).map_err(|_| COMMIT_UNCERTAIN)? != snap.bytes {
        return Err(COMMIT_UNCERTAIN);
    }
    Ok(())
}
