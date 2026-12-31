//! One scoped namespace and its immutable objects, published as a single local file.

mod format;
mod sequence;
#[cfg(test)]
mod tests;

use super::common::{PrivateDirectory, check_object, present, sync_directory};
use crate::contract::Store;
use format::{Address, Index, MAX_OBJECTS, Namespace, Span};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use vault_base::staging::{self, Staged};
use vault_base::{COMMIT_UNCERTAIN, STALE};
use vault_base::{INVALID, IO, Result, UNSUPPORTED, crypto, platform};

fn namespace(text: &str) -> Result<Namespace> {
    let id = crypto::unhex(text)?;
    if id == [0; 16] {
        return Err(INVALID);
    }
    Ok(id)
}

// Together the two stream buffers cost at most one decoded directory.
fn stream_capacity(count: usize) -> usize {
    (count * size_of::<(Address, Span)>() / 2).min(8 * 1024)
}

fn read_packet<'a>(
    input: &mut impl Read,
    len: usize,
    scratch: &'a mut Vec<u8>,
) -> Result<(&'a [u8], Address)> {
    if scratch.len() < len {
        scratch.reserve_exact(len - scratch.len());
        scratch.resize(len, 0);
    }
    let bytes = &mut scratch[..len];
    input.read_exact(bytes).map_err(|_| IO)?;
    Ok((bytes, crypto::sha256(bytes)?))
}

impl Span {
    fn read(&self, mut file: &File, id: &Address) -> Result<Vec<u8>> {
        file.seek(SeekFrom::Start(self.offset)).map_err(|_| IO)?;
        let mut bytes = Vec::new();
        self.checked(&mut file, id, &mut bytes)?;
        Ok(bytes)
    }

    // Compare a staged duplicate to the verified packet without a second packet buffer.
    fn compare(&self, mut file: &File, checked: &[u8]) -> Result<()> {
        if self.size as usize != checked.len() {
            return Err(INVALID);
        }
        file.seek(SeekFrom::Start(self.offset)).map_err(|_| IO)?;
        let mut scratch = [0; 4096];
        for expected in checked.chunks(scratch.len()) {
            let actual = &mut scratch[..expected.len()];
            file.read_exact(actual).map_err(|_| IO)?;
            if actual != expected {
                return Err(INVALID);
            }
        }
        Ok(())
    }

    fn checked<'a>(
        &self,
        input: &mut impl Read,
        id: &Address,
        scratch: &'a mut Vec<u8>,
    ) -> Result<&'a [u8]> {
        let (bytes, actual) = read_packet(input, self.size as usize, scratch)?;
        if actual != *id {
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
        self.index.span(id).ok_or(IO)?.read(&self.file, id)
    }

    fn previous(self, path: PathBuf, group: &str) -> Result<Option<(Published, String)>> {
        self.head(namespace(group)?)?;
        let Some(previous) = self.index.previous else {
            return Ok(None);
        };
        self.get(&previous)?;
        Ok(Some((
            Published {
                path,
                captured: Arc::clone(&self.index),
                cached: Mutex::new(self.index),
            },
            crypto::hex(&previous),
        )))
    }

    fn payloads(&self) -> Result<BufReader<&File>> {
        let (_, first) = self.index.objects.first().ok_or(INVALID)?;
        let mut file = &self.file;
        file.seek(SeekFrom::Start(first.offset)).map_err(|_| IO)?;
        Ok(BufReader::with_capacity(
            stream_capacity(self.index.objects.len()),
            file,
        ))
    }

    fn verify(&self) -> Result<()> {
        let mut input = self.payloads()?;
        let mut scratch = Vec::new();
        for (id, span) in &self.index.objects {
            span.checked(&mut input, id, &mut scratch)?;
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
        if self.captured.span(&id).is_none() {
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
    objects: BTreeMap<Address, Span>,
    unpublished: usize,
    end: u64,
}

impl Pending {
    fn new(path: &Path) -> Result<Self> {
        let (file, staged) = staging::create_staged(path)?;
        Ok(Self {
            file,
            _staged: staged,
            objects: BTreeMap::new(),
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
        crate::interruption::hit("package object staged");
        self.end += u64::from(span.size);
        self.objects.insert(id, span);
        self.unpublished += 1;
        Ok(())
    }
}

enum Source<'a> {
    Published { duplicate: Option<&'a Span> },
    Pending,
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
                .filter(|id| package.index.span(id).is_none())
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
            && let Some(span) = package.index.span(id)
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

    // The package and the pending map both iterate in strict address order.
    fn packets<'a>(
        &'a self,
        current: Option<&'a Package>,
    ) -> impl Iterator<Item = (&'a Address, &'a Span, Source<'a>)> {
        let mut old = current
            .into_iter()
            .flat_map(|p| &p.index.objects)
            .peekable();
        let mut new = self.pending.iter().flat_map(|p| &p.objects).peekable();
        std::iter::from_fn(move || {
            if new
                .peek()
                .is_some_and(|(id, _)| old.peek().is_none_or(|(key, _)| *id < key))
            {
                return new.next().map(|(id, span)| (id, span, Source::Pending));
            }
            let (id, span) = old.next()?;
            let duplicate = new.next_if(|(key, _)| *key == id).map(|(_, span)| span);
            Some((id, span, Source::Published { duplicate }))
        })
    }

    fn copy_packets(&self, current: Option<&Package>, out: &mut impl Write) -> Result<()> {
        let mut committed = current.map(Package::payloads).transpose()?;
        let mut scratch = Vec::new();
        let staged = || {
            self.pending
                .as_ref()
                .map(|pending| &pending.file)
                .ok_or(INVALID)
        };
        for (id, span, source) in self.packets(current) {
            let bytes = match source {
                Source::Published { duplicate } => {
                    let bytes =
                        span.checked(committed.as_mut().ok_or(INVALID)?, id, &mut scratch)?;
                    if let Some(other) = duplicate {
                        other.compare(staged()?, bytes)?;
                    }
                    bytes
                }
                Source::Pending => {
                    let mut file = staged()?;
                    file.seek(SeekFrom::Start(span.offset)).map_err(|_| IO)?;
                    span.checked(&mut file, id, &mut scratch)?
                }
            };
            out.write_all(bytes).map_err(|_| IO)?;
        }
        Ok(())
    }

    fn stage(
        &self,
        path: &Path,
        current: Option<&Package>,
        namespace: Namespace,
        next: Address,
    ) -> Result<(Staged, Arc<Index>)> {
        let sizes = self.packets(current).map(|(id, span, _)| (id, span.size));
        let previous = current.map(|package| package.index.head);
        let directory = format::encode(namespace, next, previous, self.object_count(), sizes)?;
        let (file, staged) = staging::create_staged(path)?;
        #[cfg(test)]
        crate::interruption::hit("package create");
        let mut out = BufWriter::with_capacity(stream_capacity(self.object_count()), file);
        out.write_all(&directory).map_err(|_| IO)?;
        self.copy_packets(current, &mut out)?;
        let file = out.into_inner().map_err(|_| IO)?;
        #[cfg(test)]
        crate::interruption::hit("package write");
        file.sync_all().map_err(|_| IO)?;
        #[cfg(test)]
        crate::interruption::hit("package file sync");
        platform::close(file)?;

        let candidate = Package::open(staged.path(), None)?;
        if !candidate.index.matches(&directory) {
            return Err(INVALID);
        }
        candidate.verify()?;
        #[cfg(test)]
        crate::interruption::hit("package read back");
        Ok((staged, candidate.index))
    }
}

/// A point-in-time accounting of one package and this handle's staging file.
/// Sizes are logical file lengths. The filesystem may allocate more space.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PackageUsage {
    pub committed_bytes: u64,
    pub committed_objects: usize,
    pub staging_bytes: u64,
    /// Length of the replacement if all currently staged objects are published.
    pub projected_bytes: u64,
    pub projected_objects: usize,
}

/// A single directly editable scoped package in a trusted private directory.
///
/// One file has one group or private catalog head. Its objects, including older
/// generations, remain in the file. Keep it private and retain trusted pins separately.
/// All objects staged on this handle become durable together at the next successful
/// publication. Drop the handle to discard unpublished work.
pub struct FileStore {
    path: PathBuf,
    directory: PrivateDirectory,
    state: Mutex<State>,
}

impl FileStore {
    /// The common bound for committed and newly staged objects together.
    pub const OBJECT_LIMIT: usize = MAX_OBJECTS;

    fn location(path: &Path) -> Result<(PathBuf, PrivateDirectory)> {
        let path = platform::local_path(path)?;
        let directory = PrivateDirectory::open(path.parent().ok_or(IO)?)?;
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

    /// Count published and staged packets without reading their contents.
    /// Call inside a publication journal to include the proposed head.
    /// Other writers can invalidate a projection. Publication rechecks all packets.
    pub fn usage(&self) -> Result<PackageUsage> {
        let mut state = self.state()?;
        let current = state.current(&self.path, Check::Index)?;
        let committed_bytes = current.as_ref().map_or(0, |p| p.index.length);
        let committed_objects = current.as_ref().map_or(0, |p| p.index.objects.len());
        // An interrupted upload can leave an unindexed tail in the staging file.
        let staging_bytes = match &state.pending {
            Some(pending) => pending.file.metadata().map_err(|_| IO)?.len(),
            None => 0,
        };
        let projected_objects = state.object_count();
        if projected_objects > MAX_OBJECTS {
            return Err(UNSUPPORTED);
        }
        let projected_bytes = if projected_objects == 0 {
            0
        } else {
            let payload: u64 = state
                .packets(current.as_ref())
                .map(|(_, span, _)| u64::from(span.size))
                .sum();
            format::directory_size(projected_objects) as u64 + payload
        };
        Ok(PackageUsage {
            committed_bytes,
            committed_objects,
            staging_bytes,
            projected_bytes,
            projected_objects,
        })
    }

    pub(super) fn previous(&self, group: &str) -> Result<Option<(Published, String)>> {
        let Some(package) = self.state()?.current(&self.path, Check::Index)? else {
            namespace(group)?;
            return Ok(None);
        };
        package.previous(self.path.clone(), group)
    }

    pub(super) fn previous_at(path: &Path, group: &str) -> Result<Option<(Published, String)>> {
        let (path, _) = Self::location(path)?;
        Package::open(&path, None)?.previous(path, group)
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
        crate::interruption::hit("package replace");
        #[cfg(windows)]
        {
            let live = Package::open(&self.path, None).map_err(|_| COMMIT_UNCERTAIN)?;
            if !live.index.same_version(&index) {
                return Err(COMMIT_UNCERTAIN);
            }
            live.verify().map_err(|_| COMMIT_UNCERTAIN)?;
            #[cfg(test)]
            crate::interruption::hit("package destination read back");
        }
        sync_directory(&lock).map_err(|_| COMMIT_UNCERTAIN)?;
        state.cached = Some(index);
        state.pending = None;
        Ok(())
    }
}
