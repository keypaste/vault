//! A local, directly editable file with immutable object and index pages.

mod blocks;
mod bulk;
mod journal;
#[cfg(test)]
mod tests;
mod tree;

use super::common::{PrivateDirectory, check_object, present, sync_directory};
use crate::contract::Store;
use blocks::{Digest, FIRST_BYTE};
use bulk::{MAX_UPLOADS, StagedPackets};
use journal::{Commit, Namespace};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use vault_base::{COMMIT_UNCERTAIN, INVALID, IO, Result, STALE, crypto, platform, staging};

fn location(path: &Path) -> Result<(PathBuf, PrivateDirectory)> {
    let path = platform::local_path(path)?;
    let directory = PrivateDirectory::open(path.parent().ok_or(IO)?)?;
    Ok((path, directory))
}

fn open_log(path: &Path) -> Result<(File, u64)> {
    platform::single_file(path)?;
    platform::regular(path)
}

fn namespace(group: &str) -> Result<Namespace> {
    let id = crypto::unhex(group)?;
    if id == [0; 16] {
        return Err(INVALID);
    }
    Ok(id)
}

struct Snapshot {
    file: File,
    commit: Commit,
}

impl Snapshot {
    fn open(path: &Path) -> Result<Self> {
        let (file, length) = open_log(path)?;
        let commit = Commit::current(&file, length)?;
        Ok(Self { file, commit })
    }

    fn head(&self, group: Namespace) -> Result<Digest> {
        if group != self.commit.namespace {
            return Err(STALE);
        }
        Ok(self.commit.head)
    }

    fn backup(self, group: Namespace) -> Result<Option<LogBackup>> {
        self.head(group)?;
        let Some(previous) = self.commit.previous(&self.file)? else {
            return Ok(None);
        };
        previous.get(&self.file, &previous.head)?;
        Ok(Some(LogBackup {
            file: Mutex::new(self.file),
            commit: previous,
        }))
    }
}

#[derive(Default)]
struct State {
    observed: Option<Commit>,
    pending: Option<StagedPackets>,
    bulk_run: Option<usize>,
    uncertain: Option<Commit>,
}

impl State {
    fn current(&mut self, path: &Path) -> Result<Option<Snapshot>> {
        if !present(path)? {
            return if self.observed.is_some() {
                Err(STALE)
            } else {
                Ok(None)
            };
        }
        let snapshot = Snapshot::open(path)?;
        if let Some(known) = self.observed {
            snapshot.commit.follows(known)?;
        }
        self.observed = Some(snapshot.commit);
        Ok(Some(snapshot))
    }

    fn published(&mut self, commit: Commit) {
        self.observed = Some(commit);
        self.pending = None;
        self.bulk_run = None;
        self.uncertain = None;
    }
}

/// An incremental single-file store for one group or private catalog.
///
/// Keep the file in a stable private directory and retain trusted checkpoints
/// separately. Each publication appends the changed objects and index pages,
/// then switches one of two fixed commit slots. Earlier ciphertext remains.
/// Use only with synthetic data pending independent review.
pub struct LogStore {
    path: PathBuf,
    directory: PrivateDirectory,
    state: Mutex<State>,
}

impl LogStore {
    /// Maximum number of distinct packets staged on an ordinary handle between publications.
    pub const STAGING_LIMIT: usize = MAX_UPLOADS;

    /// Maximum distinct packets in the first publication through [Self::create_bulk].
    pub const BULK_LIMIT: usize = bulk::BULK_LIMIT;

    fn at(path: &Path) -> Result<Self> {
        let (path, directory) = location(path)?;
        Ok(Self {
            path,
            directory,
            state: Mutex::new(State::default()),
        })
    }

    /// Open a log or prepare an absent path. Check the current manifest and head.
    /// Other packets and paths through the tree are checked on demand.
    pub fn open(path: &Path) -> Result<Self> {
        let store = Self::at(path)?;
        if let Some(snapshot) = store.snapshot()? {
            snapshot.commit.get(&snapshot.file, &snapshot.commit.head)?;
        }
        Ok(store)
    }

    /// Prepare an absent destination for a large verified copy or key rotation.
    /// The first transaction can spill its address index to private temporary storage.
    /// After publication this handle uses the ordinary staging limit.
    pub fn create_bulk(path: &Path) -> Result<Self> {
        let store = Self::at(path)?;
        if present(&store.path)? {
            return Err(STALE);
        }
        store.state()?.bulk_run = Some(MAX_UPLOADS);
        Ok(store)
    }

    // Capture both mutable slots together. The selected tree is immutable after release.
    fn snapshot(&self) -> Result<Option<Snapshot>> {
        let mut state = self.state()?;
        if state.observed.is_none() && !present(&self.path)? {
            return Ok(None);
        }
        let _lock = self.directory.lock()?;
        state.current(&self.path)
    }

    fn published(&self, id: &Digest) -> Result<Vec<u8>> {
        let snapshot = self.snapshot()?.ok_or(IO)?;
        snapshot.commit.get(&snapshot.file, id)
    }

    fn state(&self) -> Result<MutexGuard<'_, State>> {
        self.state.lock().map_err(|_| IO)
    }

    /// Check every committed append and the entire current object index.
    /// Use the scoped engine separately to authenticate the content and its history.
    pub fn inspect(&self) -> Result<()> {
        let snapshot = self.snapshot()?.ok_or(IO)?;
        snapshot.commit.inspect(&snapshot.file)
    }

    /// Capture the preceding committed tree and head, excluding all later additions.
    pub fn backup(&self, group: &str) -> Result<Option<LogBackup>> {
        let group = namespace(group)?;
        let Some(snapshot) = self.snapshot()? else {
            return Ok(None);
        };
        snapshot.backup(group)
    }

    /// Inspect a predecessor even if the current head packet has been damaged.
    /// Always reopen against an independently retained predecessor checkpoint.
    pub fn open_backup(path: &Path, group: &str) -> Result<Option<LogBackup>> {
        Self::at(path)?
            .snapshot()?
            .ok_or(IO)?
            .backup(namespace(group)?)
    }

    /// Recover the older of two consecutive slots even if the latest manifest is damaged.
    /// Supply the group and lowercase head address from an independently saved checkpoint.
    /// Checks the entire older history and object tree without changing the log.
    /// Authenticate the historical view with the scoped engine before using its contents.
    pub fn recover_backup(path: &Path, group: &str, expected_head: &str) -> Result<LogBackup> {
        let group = namespace(group)?;
        let expected_head = crypto::unhex(expected_head)?;
        let (path, directory) = location(path)?;
        let (file, commit) = {
            let _lock = directory.lock()?;
            let (file, length) = open_log(&path)?;
            let commit = Commit::standby(&file, length)?;
            (file, commit)
        };
        if commit.namespace != group || commit.head != expected_head {
            return Err(STALE);
        }
        commit.inspect(&file)?;
        Ok(LogBackup {
            file: Mutex::new(file),
            commit,
        })
    }

    fn publish(
        &self,
        state: &mut State,
        current: Option<&Snapshot>,
        group: Namespace,
        next: Digest,
        lock: &File,
    ) -> Result<()> {
        let (file, length, staged) = if let Some(snapshot) = current {
            let (file, length) = platform::writable_regular(&self.path)?;
            if Commit::current(&file, length)? != snapshot.commit {
                return Err(STALE);
            }
            (file, length, None)
        } else {
            let (file, staged) = staging::create_staged(&self.path)?;
            file.set_len(FIRST_BYTE).map_err(|_| IO)?;
            (file, FIRST_BYTE, Some(staged))
        };
        let candidate = Commit::append(
            &file,
            length,
            current.map(|s| (&s.file, s.commit)),
            state.pending.as_mut(),
            group,
            next,
        )?;
        if state.current(&self.path)?.map(|s| s.commit) != current.map(|s| s.commit) {
            return Err(STALE);
        }
        if let Some(staged) = staged {
            candidate.publish(&file)?;
            platform::close(file)?;
            state.uncertain = Some(candidate);
            staged.replace(&self.path).map_err(|_| COMMIT_UNCERTAIN)?;
            #[cfg(test)]
            crate::interruption::hit("log first replace");
        } else {
            state.uncertain = Some(candidate);
            candidate.publish(&file).map_err(|_| COMMIT_UNCERTAIN)?;
            platform::close(file).map_err(|_| COMMIT_UNCERTAIN)?;
        }
        let live = Snapshot::open(&self.path).map_err(|_| COMMIT_UNCERTAIN)?;
        if live.commit != candidate {
            return Err(COMMIT_UNCERTAIN);
        }
        #[cfg(windows)]
        if current.is_none() {
            live.commit
                .verify_append(&live.file)
                .map_err(|_| COMMIT_UNCERTAIN)?;
        }
        sync_directory(lock).map_err(|_| COMMIT_UNCERTAIN)?;
        state.published(candidate);
        Ok(())
    }
}

impl Store for LogStore {
    fn get(&self, object: &str) -> Result<Vec<u8>> {
        let id = crypto::unhex(object)?;
        if let Some(draft) = &mut self.state()?.pending
            && let Some(bytes) = draft.get(&id)?
        {
            return Ok(bytes);
        }
        self.published(&id)
    }

    fn get_published(&self, object: &str) -> Result<Vec<u8>> {
        self.published(&crypto::unhex(object)?)
    }

    fn put(&self, object: &str, bytes: &[u8]) -> Result<()> {
        check_object(object, bytes)?;
        let id = crypto::unhex(object)?;
        let mut state = self.state()?;
        if state.pending.is_none() {
            state.pending = Some(StagedPackets::new(&self.path, state.bulk_run)?);
        }
        state.pending.as_mut().ok_or(IO)?.put(id, bytes)?;
        state.uncertain = None;
        Ok(())
    }

    fn head(&self, group: &str) -> Result<Option<String>> {
        let group = namespace(group)?;
        self.snapshot()?
            .map(|s| Ok(crypto::hex(&s.head(group)?)))
            .transpose()
    }

    fn confirmed_head(&self, group: &str) -> Result<Option<String>> {
        let group = namespace(group)?;
        let mut state = self.state()?;
        let lock = self.directory.lock()?;
        let current = state.current(&self.path)?;
        let observed = if let Some(snapshot) = current {
            let head = snapshot.head(group)?;
            let (file, length) = platform::writable_regular(&self.path)?;
            file.sync_all().map_err(|_| COMMIT_UNCERTAIN)?;
            let checked = Commit::current(&file, length)?;
            if checked != snapshot.commit {
                return Err(COMMIT_UNCERTAIN);
            }
            checked.verify_append(&file)?;
            platform::close(file).map_err(|_| COMMIT_UNCERTAIN)?;
            Some(crypto::hex(&head))
        } else {
            None
        };
        sync_directory(&lock).map_err(|_| COMMIT_UNCERTAIN)?;
        if let Some(commit) = state.uncertain.take()
            && state.observed == Some(commit)
        {
            state.published(commit);
        }
        Ok(observed)
    }

    fn compare_exchange(&self, group: &str, expected: Option<&str>, next: &str) -> Result<()> {
        let group = namespace(group)?;
        let expected = expected.map(crypto::unhex).transpose()?;
        let next = crypto::unhex(next)?;
        let mut state = self.state()?;
        let lock = self.directory.lock()?;
        let current = state.current(&self.path)?;
        if state.bulk_run.is_some() && current.is_some() {
            return Err(STALE);
        }
        if current.as_ref().map(|s| s.head(group)).transpose()? != expected {
            return Err(STALE);
        }
        if let Some(snapshot) = &current {
            snapshot.commit.get(&snapshot.file, &snapshot.commit.head)?;
        }
        let staged = state
            .pending
            .as_ref()
            .map(|p| p.span(&next))
            .transpose()?
            .flatten();
        if staged.is_none() {
            let snapshot = current.as_ref().ok_or(IO)?;
            snapshot.commit.get(&snapshot.file, &next)?;
        }
        self.publish(&mut state, current.as_ref(), group, next, &lock)
    }
}

/// Read-only predecessor pinned to the file and index captured at lookup.
pub struct LogBackup {
    file: Mutex<File>,
    commit: Commit,
}

impl Store for LogBackup {
    fn historical(&self) -> bool {
        true
    }

    fn get(&self, object: &str) -> Result<Vec<u8>> {
        let id = crypto::unhex(object)?;
        let file = self.file.lock().map_err(|_| IO)?;
        self.commit.get(&file, &id)
    }

    fn head(&self, group: &str) -> Result<Option<String>> {
        if namespace(group)? != self.commit.namespace {
            return Err(INVALID);
        }
        Ok(Some(crypto::hex(&self.commit.head)))
    }

    fn put(&self, _: &str, _: &[u8]) -> Result<()> {
        Err("read_only_backup")
    }

    fn compare_exchange(&self, _: &str, _: Option<&str>, _: &str) -> Result<()> {
        Err("read_only_backup")
    }
}
