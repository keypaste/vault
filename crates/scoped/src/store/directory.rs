//! Each group has a separate head and immutable object files.
use super::common::{MAX_OBJECT, PrivateDirectory, check_object, present, sync_directory};
use crate::contract::Store;
use std::{
    io::Read,
    path::{Path, PathBuf},
};
use vault_base::{COMMIT_UNCERTAIN, INVALID, IO, Result, STALE, platform, staging};

/// Local storage for cooperating writers in a stable, private directory.
/// Each `<group>.head` contains the exact ASCII ID of one `<id>.object`.
pub struct DirectoryStore {
    directory: PrivateDirectory,
}

fn check_id(value: &str, digits: usize) -> Result<()> {
    if value.len() != digits
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(INVALID);
    }
    Ok(())
}

fn read(path: &Path, limit: usize) -> Result<Vec<u8>> {
    platform::single_file(path)?;
    let (mut file, len) = platform::regular(path)?;
    if len == 0 || len > limit as u64 {
        return Err(INVALID);
    }
    let mut bytes = vec![0; len as usize];
    file.read_exact(&mut bytes).map_err(|_| IO)?;
    if file.read(&mut [0]).map_err(|_| IO)? != 0 {
        return Err(INVALID);
    }
    Ok(bytes)
}

fn verify(path: &Path, bytes: &[u8]) -> Result<()> {
    if read(path, bytes.len())? != bytes {
        return Err(INVALID);
    }
    Ok(())
}

fn publish(path: &Path, bytes: &[u8], uncertain: &'static str) -> Result<()> {
    #[cfg(not(test))]
    let staged = staging::stage(path, bytes)?;
    #[cfg(test)]
    let staged = staging::stage_with(path, bytes, crate::interruption::hit)?;
    verify(staged.path(), bytes)?;
    #[cfg(test)]
    crate::interruption::hit("read back");
    staged.replace(path).map_err(|_| uncertain)?;
    #[cfg(test)]
    crate::interruption::hit("replace");
    #[cfg(windows)]
    verify(path, bytes).map_err(|_| uncertain)?;
    #[cfg(all(test, windows))]
    crate::interruption::hit("destination read back");
    Ok(())
}

fn current(path: &Path) -> Result<Option<String>> {
    if !present(path)? {
        return Ok(None);
    }
    let id = String::from_utf8(read(path, 64)?).map_err(|_| INVALID)?;
    check_id(&id, 64)?;
    Ok(Some(id))
}

impl DirectoryStore {
    /// Open an existing directory without changing its contents. Keep its
    /// ancestors trusted. Unix mode bits must deny group and other access.
    /// On Windows, the caller must restrict the directory's access control list.
    pub fn open(directory: &Path) -> Result<Self> {
        Ok(Self {
            directory: PrivateDirectory::open(directory)?,
        })
    }

    pub(super) fn previous(&self, group: &str) -> Result<Option<String>> {
        let path = self.head_path(group)?.with_extension("backup");
        let Some(address) = current(&path)? else {
            return Ok(None);
        };
        self.get(&address)?;
        Ok(Some(address))
    }
    fn head_path(&self, group: &str) -> Result<PathBuf> {
        check_id(group, 32)?;
        Ok(self.directory.path.join(format!("{group}.head")))
    }
}

impl Store for DirectoryStore {
    fn get(&self, object: &str) -> Result<Vec<u8>> {
        check_id(object, 64)?;
        let bytes = read(
            &self.directory.path.join(format!("{object}.object")),
            MAX_OBJECT,
        )?;
        check_object(object, &bytes)?;
        Ok(bytes)
    }

    fn put(&self, object: &str, bytes: &[u8]) -> Result<()> {
        check_object(object, bytes)?;
        let path = self.directory.path.join(format!("{object}.object"));
        let lock = self.directory.lock()?;
        if present(&path)? {
            verify(&path, bytes)?;
        } else {
            publish(&path, bytes, IO)?;
        }
        sync_directory(&lock)
    }

    fn head(&self, group: &str) -> Result<Option<String>> {
        current(&self.head_path(group)?)
    }

    fn confirmed_head(&self, group: &str) -> Result<Option<String>> {
        let lock = self.directory.lock()?;
        let observed = self.head(group)?;
        if let Some(address) = &observed {
            self.get(address)?;
        }
        sync_directory(&lock).map_err(|_| COMMIT_UNCERTAIN)?;
        Ok(observed)
    }

    fn compare_exchange(&self, group: &str, expected: Option<&str>, next: &str) -> Result<()> {
        let path = self.head_path(group)?;
        if let Some(id) = expected {
            check_id(id, 64)?;
        }
        let lock = self.directory.lock()?;
        if current(&path)?.as_deref() != expected {
            return Err(STALE);
        }
        self.get(next)?;
        if let Some(previous) = expected {
            self.get(previous)?;
            // Flush the recoverable predecessor before the head can name its successor.
            publish(&path.with_extension("backup"), previous.as_bytes(), IO)?;
            sync_directory(&lock)?;
        }
        publish(&path, next.as_bytes(), COMMIT_UNCERTAIN)?;
        sync_directory(&lock).map_err(|_| COMMIT_UNCERTAIN)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::{self, File},
        sync::Barrier,
    };
    use vault_base::crypto;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Result<Self> {
            crypto::init()?;
            let dir = std::env::temp_dir().join(format!("vault-store-{}", crypto::identifier()));
            crate::test_dir::create_test_dir(&dir);
            Ok(Self(dir))
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn competing_writers_publish_one_successor_and_keep_all_objects() -> Result<()> {
        let dir = Fixture::new()?;
        let first = DirectoryStore::open(&dir.0)?;
        let second = DirectoryStore::open(&dir.0)?;
        let group = crypto::identifier();
        let old = crypto::fingerprint(b"a")?;
        let left = crypto::fingerprint(b"b")?;
        let right = crypto::fingerprint(b"c")?;
        first.put(&old, b"a")?;
        first.compare_exchange(&group, None, &old)?;
        first.put(&left, b"b")?;
        second.put(&right, b"c")?;
        let barrier = Barrier::new(2);
        let compete = |store: &DirectoryStore, next: &str| {
            barrier.wait();
            store.compare_exchange(&group, Some(&old), next)
        };
        let results = std::thread::scope(|scope| {
            let writer = scope.spawn(|| compete(&first, &left));
            let other = compete(&second, &right);
            (writer.join().unwrap(), other)
        });
        let winner = match results {
            (Ok(()), Err(STALE)) => left.as_str(),
            (Err(STALE), Ok(())) => right.as_str(),
            _ => panic!("unexpected publication results {results:?}"),
        };
        let reopened = DirectoryStore::open(&dir.0)?;
        assert_eq!(reopened.head(&group)?.as_deref(), Some(winner));
        assert_eq!(reopened.get(&old)?, b"a");
        assert_eq!(reopened.get(&left)?, b"b");
        assert_eq!(reopened.get(&right)?, b"c");
        Ok(())
    }

    #[test]
    fn missing_or_damaged_candidates_cannot_replace_a_head() -> Result<()> {
        let dir = Fixture::new()?;
        let store = DirectoryStore::open(&dir.0)?;
        let group = crypto::identifier();
        let old = crypto::fingerprint(b"old")?;
        let next = crypto::fingerprint(b"new")?;
        store.put(&old, b"old")?;
        store.put(&old, b"old")?;
        assert_eq!(store.head(&group)?, None);
        store.compare_exchange(&group, None, &old)?;
        assert!(store.compare_exchange(&group, Some(&old), &next).is_err());
        assert_eq!(store.put(&next, b"bad"), Err(INVALID));
        store.put(&next, b"new")?;
        let damaged = dir.0.join(format!("{next}.object"));
        fs::write(&damaged, b"bad").unwrap();
        assert_eq!(store.get(&next), Err(INVALID));
        assert_eq!(store.put(&next, b"new"), Err(INVALID));
        assert_eq!(fs::read(damaged).unwrap(), b"bad");
        assert_eq!(
            store.compare_exchange(&group, Some(&old), &next),
            Err(INVALID)
        );
        assert_eq!(store.head(&group)?, Some(old));
        Ok(())
    }

    #[test]
    fn malformed_names_and_damaged_heads_are_never_treated_as_absent() -> Result<()> {
        let dir = Fixture::new()?;
        let store = DirectoryStore::open(&dir.0)?;
        assert_eq!(store.head(&"../a".repeat(8)), Err(INVALID));
        assert_eq!(store.get(&"A".repeat(64)), Err(INVALID));
        let group = crypto::identifier();
        let path = store.head_path(&group)?;
        let id = crypto::fingerprint(b"existing")?;
        store.put(&id, b"existing")?;
        for malformed in ["A".repeat(64), id[..63].to_owned(), format!("{id}\n")] {
            fs::write(&path, &malformed).unwrap();
            assert_eq!(store.head(&group), Err(INVALID));
            assert_eq!(store.compare_exchange(&group, None, &id), Err(INVALID));
            assert_eq!(fs::read_to_string(&path).unwrap(), malformed);
        }
        #[cfg(unix)]
        {
            fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink("missing", &path).unwrap();
            assert!(store.head(&group).is_err());
            assert!(store.compare_exchange(&group, None, &id).is_err());
            assert!(path.is_symlink());
        }
        Ok(())
    }

    #[test]
    fn backups_are_read_only_pinned_views_and_must_be_durable_first() -> Result<()> {
        let dir = Fixture::new()?;
        let store = DirectoryStore::open(&dir.0)?;
        let group = crypto::identifier();
        let mut heads = vec![];
        for n in 0..3 {
            let id = crypto::fingerprint(&[n])?;
            store.put(&id, &[n])?;
            heads.push(id);
        }
        store.compare_exchange(&group, None, &heads[0])?;
        assert!(store.backup(&group)?.is_none());
        let path = store.head_path(&group)?.with_extension("backup");
        fs::create_dir(&path).unwrap();
        assert!(
            store
                .compare_exchange(&group, Some(&heads[0]), &heads[1])
                .is_err()
        );
        assert_eq!(store.head(&group)?.as_ref(), Some(&heads[0]));
        fs::remove_dir(&path).unwrap();
        store.compare_exchange(&group, Some(&heads[0]), &heads[1])?;
        let prior = store.backup(&group)?.ok_or(IO)?;
        store.compare_exchange(&group, Some(&heads[1]), &heads[2])?;
        assert_eq!(prior.head(&group)?.as_ref(), Some(&heads[0]));
        assert_eq!(
            store.backup(&group)?.ok_or(IO)?.head(&group)?.as_ref(),
            Some(&heads[1])
        );
        assert!(
            prior
                .compare_exchange(&group, Some(&heads[0]), &heads[1])
                .is_err()
        );
        assert!(prior.put(&heads[0], &[0]).is_err());
        assert!(prior.head(&crypto::identifier()).is_err());
        fs::write(path, b"invalid").unwrap();
        assert!(store.backup(&group).is_err());
        assert_eq!(store.head(&group)?.as_ref(), Some(&heads[2]));
        Ok(())
    }

    #[test]
    fn object_bounds_apply_to_downloads_and_uploads() -> Result<()> {
        let dir = Fixture::new()?;
        let store = DirectoryStore::open(&dir.0)?;
        let bytes = vec![0; MAX_OBJECT + 1];
        let largest = &bytes[..MAX_OBJECT];
        let id = crypto::fingerprint(largest)?;
        store.put(&id, largest)?;
        assert!(store.get(&id)? == largest);
        for outside in [&bytes[..0], &bytes[..]] {
            let id = crypto::fingerprint(outside)?;
            assert_eq!(store.put(&id, outside), Err(INVALID));
            File::create(dir.0.join(format!("{id}.object")))
                .unwrap()
                .set_len(outside.len() as u64)
                .unwrap();
            assert_eq!(store.get(&id), Err(INVALID));
        }
        Ok(())
    }
}
