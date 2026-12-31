//! Immutable ciphertext objects and one independently published head per group.
//! The caller authenticates the contents and decides which versions to trust.

use crate::recovery::{COMMIT_UNCERTAIN, STALE};
use crate::{INVALID, IO, LIMIT, Result, crypto, platform, storage};
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

mod package;
pub use package::FileStore;

pub(super) const MAX_OBJECT: usize = LIMIT + 128;

/// Group IDs are random values encoded as 32 lowercase hex digits. Object IDs
/// are lowercase SHA-256 hex digests of the exact ciphertext. Each object must
/// contain at least one byte and at most 8 MiB plus 128 bytes.
pub trait Store {
    /// Read and check the size and digest of an immutable object. Return [IO] if absent.
    fn get(&self, object: &str) -> Result<Vec<u8>>;

    /// Read an object without relying on uncommitted staging. Transactional
    /// stores and their adapters must override this for saved-copy merges.
    fn get_published(&self, object: &str) -> Result<Vec<u8>> {
        self.get(object)
    }

    /// Stage an immutable object. Repeating an identical upload succeeds.
    /// A transactional provider may keep unpublished objects private to this
    /// handle until compare_exchange makes the objects and head durable together.
    fn put(&self, object: &str, bytes: &[u8]) -> Result<()>;

    /// Return the published object ID. Only an absent head yields `None`.
    fn head(&self, group: &str) -> Result<Option<String>>;

    /// True for historical snapshots. A current-value operation must not rely
    /// on the head of a backup. Adapters around a store should forward this.
    fn historical(&self) -> bool {
        false
    }

    /// Confirm durable visibility after an interrupted save. Providers that can
    /// return a volatile head must override this and finish their flush first.
    fn confirmed_head(&self, group: &str) -> Result<Option<String>> {
        self.head(group)
    }

    /// Publish an existing object atomically if the head still matches.
    /// All uploads for the change must be durable before reporting success.
    /// A mismatch returns [STALE]. After [COMMIT_UNCERTAIN], use [Self::confirmed_head].
    fn compare_exchange(&self, group: &str, expected: Option<&str>, next: &str) -> Result<()>;
}

/// Local storage for cooperating writers in a stable, private directory.
/// Each `<group>.head` contains the exact ASCII ID of one `<id>.object`.
pub struct DirectoryStore {
    directory: PathBuf,
}

pub(super) fn check_id(value: &str, digits: usize) -> Result<()> {
    if value.len() != digits
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(INVALID);
    }
    Ok(())
}

fn check_object(object: &str, bytes: &[u8]) -> Result<()> {
    if !(1..=MAX_OBJECT).contains(&bytes.len()) || crypto::fingerprint(bytes)? != object {
        return Err(INVALID);
    }
    Ok(())
}

fn present(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(_) => Err(IO),
    }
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
    let staged = storage::stage(path, bytes)?;
    verify(&staged.path, bytes)?;
    #[cfg(all(test, feature = "scoped"))]
    crate::scoped::crash::hit("read back");
    staged.replace(path).map_err(|_| uncertain)?;
    #[cfg(all(test, feature = "scoped"))]
    crate::scoped::crash::hit("replace");
    #[cfg(windows)]
    verify(path, bytes).map_err(|_| uncertain)?;
    #[cfg(all(test, windows, feature = "scoped"))]
    crate::scoped::crash::hit("destination read back");
    Ok(())
}

#[cfg(windows)]
fn sync_directory(_: &File) -> Result<()> {
    // Each move already requests write-through.
    Ok(())
}

#[cfg(unix)]
fn sync_directory(lock: &File) -> Result<()> {
    lock.sync_all().map_err(|_| IO)?;
    #[cfg(all(test, feature = "scoped"))]
    crate::scoped::crash::hit("directory sync");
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

enum BackupSource<'a> {
    Directory(&'a DirectoryStore),
    Package(package::Published),
}

/// An immutable historical view. Use an independently trusted checkpoint and
/// inspect revisions explicitly. Shared objects remain in the underlying store.
pub struct Backup<'a> {
    source: BackupSource<'a>,
    namespace: String,
    address: String,
}

impl Store for Backup<'_> {
    fn historical(&self) -> bool {
        true
    }
    fn get(&self, object: &str) -> Result<Vec<u8>> {
        match &self.source {
            BackupSource::Directory(store) => store.get(object),
            BackupSource::Package(published) => published.get(object),
        }
    }

    fn head(&self, group: &str) -> Result<Option<String>> {
        if group != self.namespace {
            return Err(INVALID);
        }
        Ok(Some(self.address.clone()))
    }

    fn put(&self, _: &str, _: &[u8]) -> Result<()> {
        Err("read_only_backup")
    }

    fn compare_exchange(&self, _: &str, _: Option<&str>, _: &str) -> Result<()> {
        Err("read_only_backup")
    }
}

impl DirectoryStore {
    /// Capture the last backed-up head. An interrupted save can leave this
    /// pointing to the still-current version. A new directory has no predecessor.
    pub fn backup(&self, group: &str) -> Result<Option<Backup<'_>>> {
        let path = self.head_path(group)?.with_extension("backup");
        let Some(address) = current(&path)? else {
            return Ok(None);
        };
        self.get(&address)?;
        Ok(Some(Backup {
            source: BackupSource::Directory(self),
            namespace: group.to_owned(),
            address,
        }))
    }

    /// Open an existing directory without changing its contents. Keep its
    /// ancestors trusted. Unix mode bits must deny group and other access.
    /// On Windows, the caller must restrict the directory's access control list.
    pub fn open(directory: &Path) -> Result<Self> {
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
        Ok(Self { directory })
    }

    fn lock(&self) -> Result<File> {
        let lock = platform::lock_file(&self.directory)?;
        lock.lock().map_err(|_| IO)?;
        Ok(lock)
    }

    fn head_path(&self, group: &str) -> Result<PathBuf> {
        check_id(group, 32)?;
        Ok(self.directory.join(format!("{group}.head")))
    }
}

impl Store for DirectoryStore {
    fn get(&self, object: &str) -> Result<Vec<u8>> {
        check_id(object, 64)?;
        let bytes = read(&self.directory.join(format!("{object}.object")), MAX_OBJECT)?;
        check_object(object, &bytes)?;
        Ok(bytes)
    }

    fn put(&self, object: &str, bytes: &[u8]) -> Result<()> {
        check_object(object, bytes)?;
        let path = self.directory.join(format!("{object}.object"));
        let lock = self.lock()?;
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
        let lock = self.lock()?;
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
        let lock = self.lock()?;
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
    use std::sync::Barrier;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Result<Self> {
            crypto::init()?;
            let dir = std::env::temp_dir().join(format!("vault-store-{}", crypto::identifier()));
            platform::create_test_dir(&dir);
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
