//! One scoped namespace and its immutable objects, published as a single local file.

mod format;
#[cfg(test)]
mod tests;

use super::{Backup, BackupSource, DirectoryStore, Store, check_object, present, sync_directory};
use crate::recovery::{COMMIT_UNCERTAIN, STALE};
use crate::storage::Staged;
use crate::{INVALID, IO, Result, UNSUPPORTED, crypto, platform, storage};
use format::{Index, MAX_OBJECTS};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

type Address = [u8; 32];
type Namespace = [u8; 16];
type Objects = BTreeMap<Address, Span>;

fn namespace(text: &str) -> Result<Namespace> {
    let id = crypto::unhex(text)?;
    if id == [0; 16] {
        return Err(INVALID);
    }
    Ok(id)
}

struct Span {
    offset: u64,
    size: u32,
}

impl Span {
    fn read(&self, mut file: &File, id: &Address) -> Result<Vec<u8>> {
        let mut bytes = vec![0; self.size as usize];
        file.seek(SeekFrom::Start(self.offset)).map_err(|_| IO)?;
        file.read_exact(&mut bytes).map_err(|_| IO)?;
        if crypto::sha256(&bytes)? != *id {
            return Err(INVALID);
        }
        Ok(bytes)
    }
}

// Keep the index and its payload reads on the same open file across a concurrent rename.
struct Package {
    file: File,
    index: Arc<Index>,
}

impl Package {
    fn open(path: &Path, cached: Option<&Arc<Index>>) -> Result<Self> {
        platform::single_file(path)?;
        let (file, length) = platform::regular(path)?;
        let index = Index::read(&file, length, cached)?;
        Ok(Self { file, index })
    }

    fn head(&self, namespace: Namespace) -> Result<Address> {
        if self.index.namespace != namespace {
            return Err(STALE);
        }
        Ok(self.index.head)
    }

    fn get(&self, id: &Address) -> Result<Vec<u8>> {
        self.index.objects.get(id).ok_or(IO)?.read(&self.file, id)
    }

    fn backup(self, path: PathBuf, group: &str) -> Result<Option<Backup<'static>>> {
        self.head(namespace(group)?)?;
        let Some(previous) = self.index.previous else {
            return Ok(None);
        };
        self.get(&previous)?;
        Ok(Some(Backup {
            source: BackupSource::Package(Published {
                path,
                captured: Arc::clone(&self.index),
                cached: Mutex::new(self.index),
            }),
            namespace: group.to_owned(),
            address: crypto::hex(&previous),
        }))
    }

    fn verify(&self) -> Result<()> {
        for (id, span) in &self.index.objects {
            span.read(&self.file, id)?;
        }
        Ok(())
    }
}

// Keep the captured addresses without holding the file open across replacements.
pub(super) struct Published {
    path: PathBuf,
    captured: Arc<Index>,
    cached: Mutex<Arc<Index>>,
}

impl Published {
    pub(super) fn get(&self, object: &str) -> Result<Vec<u8>> {
        let id = crypto::unhex(object)?;
        if !self.captured.objects.contains_key(&id) {
            return Err(IO);
        }
        let mut cached = self.cached.lock().map_err(|_| IO)?;
        let package = Package::open(&self.path, Some(&cached))?;
        package.head(self.captured.namespace)?;
        *cached = Arc::clone(&package.index);
        package.get(&id)
    }
}

struct Pending {
    file: File,
    _staged: Staged,
    objects: Objects,
    unpublished: usize,
    end: u64,
}

impl Pending {
    fn new(path: &Path) -> Result<Self> {
        let (file, staged) = storage::create_staged(path)?;
        Ok(Self {
            file,
            _staged: staged,
            objects: Objects::new(),
            unpublished: 0,
            end: 0,
        })
    }

    fn append(&mut self, id: Address, bytes: &[u8]) -> Result<()> {
        let span = Span {
            offset: self.end,
            size: bytes.len() as u32,
        };
        self.file.seek(SeekFrom::Start(self.end)).map_err(|_| IO)?;
        self.file.write_all(bytes).map_err(|_| IO)?;
        #[cfg(test)]
        tests::hit("package object staged");
        self.end += u64::from(span.size);
        self.objects.insert(id, span);
        self.unpublished += 1;
        Ok(())
    }
}

enum Check {
    Header,
    Index,
}

#[derive(Default)]
struct State {
    cached: Option<Arc<Index>>,
    pending: Option<Pending>,
}

impl State {
    fn current(&mut self, path: &Path, check: Check) -> Result<Option<Package>> {
        if !present(path)? {
            if self.cached.is_some() {
                return Err(STALE);
            }
            return Ok(None);
        }
        let cached = match check {
            Check::Header => self.cached.as_ref(),
            Check::Index => None,
        };
        let package = Package::open(path, cached)?;
        if self
            .cached
            .as_ref()
            .is_some_and(|idx| idx.namespace != package.index.namespace)
        {
            return Err(STALE);
        }
        // A concurrent publication may include some of our pending objects.
        if let Some(pending) = &mut self.pending
            && self
                .cached
                .as_ref()
                .is_none_or(|old| !old.same_version(&package.index))
        {
            pending.unpublished = pending
                .objects
                .keys()
                .filter(|id| !package.index.objects.contains_key(*id))
                .count();
        }
        self.cached = Some(Arc::clone(&package.index));
        Ok(Some(package))
    }

    fn object_count(&self) -> usize {
        self.cached.as_ref().map_or(0, |index| index.objects.len())
            + self
                .pending
                .as_ref()
                .map_or(0, |pending| pending.unpublished)
    }

    fn find(&self, current: Option<&Package>, id: &Address) -> Result<Option<Vec<u8>>> {
        if let Some(package) = current
            && let Some(span) = package.index.objects.get(id)
        {
            return span.read(&package.file, id).map(Some);
        }
        if let Some(pending) = &self.pending
            && let Some(span) = pending.objects.get(id)
        {
            return span.read(&pending.file, id).map(Some);
        }
        Ok(None)
    }

    fn stage(
        &self,
        path: &Path,
        current: Option<&Package>,
        namespace: Namespace,
        next: Address,
    ) -> Result<(Staged, Arc<Index>)> {
        if self.object_count() > MAX_OBJECTS {
            return Err(UNSUPPORTED);
        }
        let mut sizes = BTreeMap::new();
        if let Some(package) = current {
            for (id, span) in &package.index.objects {
                sizes.insert(*id, span.size);
            }
        }
        if let Some(pending) = &self.pending {
            for (id, span) in &pending.objects {
                if sizes.insert(*id, span.size).is_some()
                    && current.ok_or(INVALID)?.get(id)? != span.read(&pending.file, id)?
                {
                    return Err(INVALID);
                }
            }
        }

        let previous = current.map(|package| package.index.head);
        let directory = format::encode(namespace, next, previous, &sizes)?;
        let (mut file, staged) = storage::create_staged(path)?;
        #[cfg(test)]
        tests::hit("package create");
        file.write_all(&directory).map_err(|_| IO)?;
        for id in sizes.keys() {
            let bytes = self.find(current, id)?.ok_or(IO)?;
            file.write_all(&bytes).map_err(|_| IO)?;
        }
        #[cfg(test)]
        tests::hit("package write");
        file.sync_all().map_err(|_| IO)?;
        #[cfg(test)]
        tests::hit("package file sync");
        platform::close(file)?;

        let candidate = Package::open(&staged.path, None)?;
        if !candidate.index.matches(&directory) {
            return Err(INVALID);
        }
        candidate.verify()?;
        #[cfg(test)]
        tests::hit("package read back");
        Ok((staged, candidate.index))
    }
}

/// A single directly editable scoped package in a trusted private directory.
///
/// One file has one group or private catalog head. Its objects, including older
/// generations, remain in the file. Keep it private and retain trusted pins separately.
/// All objects staged on this handle become durable together at the next successful
/// publication. Drop the handle to discard unpublished work.
pub struct FileStore {
    path: PathBuf,
    directory: DirectoryStore,
    state: Mutex<State>,
}

impl FileStore {
    fn location(path: &Path) -> Result<(PathBuf, DirectoryStore)> {
        let path = platform::local_path(path)?;
        let directory = DirectoryStore::open(path.parent().ok_or(IO)?)?;
        Ok((path, directory))
    }

    /// Open an existing package or prepare a fresh absent path without creating it.
    /// Verify the directory of objects and the head now. Other objects are verified
    /// individually on read and in full before publication.
    pub fn open(path: &Path) -> Result<Self> {
        let (path, directory) = Self::location(path)?;
        let mut state = State::default();
        if let Some(package) = state.current(&path, Check::Index)? {
            package.get(&package.index.head)?;
        }
        Ok(Self {
            path,
            directory,
            state: Mutex::new(state),
        })
    }

    fn state(&self) -> Result<MutexGuard<'_, State>> {
        self.state.lock().map_err(|_| IO)
    }

    /// Pin the previous published head for historical inspection. The first
    /// publication has no predecessor. Both heads share the package's objects.
    pub fn backup(&self, group: &str) -> Result<Option<Backup<'static>>> {
        let Some(package) = self.state()?.current(&self.path, Check::Index)? else {
            namespace(group)?;
            return Ok(None);
        };
        package.backup(self.path.clone(), group)
    }

    /// Check the index and predecessor packet even if the current head packet is damaged.
    /// Open the historical view against its independently retained checkpoint.
    /// This never replaces the current head.
    pub fn open_backup(path: &Path, group: &str) -> Result<Option<Backup<'static>>> {
        let (path, _) = Self::location(path)?;
        Package::open(&path, None)?.backup(path, group)
    }
}

impl Store for FileStore {
    fn get_published(&self, object: &str) -> Result<Vec<u8>> {
        let id = crypto::unhex(object)?;
        self.state()?
            .current(&self.path, Check::Header)?
            .ok_or(IO)?
            .get(&id)
    }

    fn get(&self, object: &str) -> Result<Vec<u8>> {
        let id = crypto::unhex(object)?;
        let mut state = self.state()?;
        let package = state.current(&self.path, Check::Header)?;
        state.find(package.as_ref(), &id)?.ok_or(IO)
    }

    fn put(&self, object: &str, bytes: &[u8]) -> Result<()> {
        check_object(object, bytes)?;
        let id = crypto::unhex(object)?;
        let mut state = self.state()?;
        let package = state.current(&self.path, Check::Header)?;
        if let Some(existing) = state.find(package.as_ref(), &id)? {
            return if existing == bytes {
                Ok(())
            } else {
                Err(INVALID)
            };
        }
        if state.object_count() >= MAX_OBJECTS {
            return Err(UNSUPPORTED);
        }
        if state.pending.is_none() {
            state.pending = Some(Pending::new(&self.path)?);
        }
        state.pending.as_mut().ok_or(IO)?.append(id, bytes)
    }

    fn head(&self, group: &str) -> Result<Option<String>> {
        let namespace = namespace(group)?;
        self.state()?
            .current(&self.path, Check::Header)?
            .map(|package| Ok(crypto::hex(&package.head(namespace)?)))
            .transpose()
    }

    fn confirmed_head(&self, group: &str) -> Result<Option<String>> {
        let namespace = namespace(group)?;
        let mut state = self.state()?;
        let lock = self.directory.lock()?;
        let current = state.current(&self.path, Check::Index)?;
        let observed = if let Some(package) = &current {
            let head = package.head(namespace)?;
            package.verify()?;
            Some(crypto::hex(&head))
        } else {
            None
        };
        sync_directory(&lock).map_err(|_| COMMIT_UNCERTAIN)?;
        // Confirmation may follow a successful replacement whose final flush failed.
        if state
            .pending
            .as_ref()
            .is_some_and(|pending| pending.unpublished == 0)
        {
            state.pending = None;
        }
        Ok(observed)
    }

    fn compare_exchange(&self, group: &str, expected: Option<&str>, next: &str) -> Result<()> {
        let namespace = namespace(group)?;
        let expected = expected.map(crypto::unhex).transpose()?;
        let next = crypto::unhex(next)?;
        let mut state = self.state()?;
        let lock = self.directory.lock()?;
        let current = state.current(&self.path, Check::Index)?;
        let observed = current
            .as_ref()
            .map(|package| package.head(namespace))
            .transpose()?;
        if observed != expected {
            return Err(STALE);
        }
        let (staged, index) = state.stage(&self.path, current.as_ref(), namespace, next)?;
        let before = current.map(|package| package.index);
        match (before, state.current(&self.path, Check::Index)?) {
            (None, None) => (),
            (Some(old), Some(live)) if old.same_version(&live.index) => (),
            _ => return Err(STALE),
        }

        staged.replace(&self.path).map_err(|_| COMMIT_UNCERTAIN)?;
        #[cfg(test)]
        tests::hit("package replace");
        #[cfg(windows)]
        {
            let live = Package::open(&self.path, None).map_err(|_| COMMIT_UNCERTAIN)?;
            if !live.index.same_version(&index) {
                return Err(COMMIT_UNCERTAIN);
            }
            live.verify().map_err(|_| COMMIT_UNCERTAIN)?;
            #[cfg(test)]
            tests::hit("package destination read back");
        }
        sync_directory(&lock).map_err(|_| COMMIT_UNCERTAIN)?;
        state.cached = Some(index);
        state.pending = None;
        Ok(())
    }
}
