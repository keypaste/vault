//! Read-only views pin a predecessor without duplicating its objects.
use super::{
    directory::DirectoryStore,
    package::{FileStore, Published},
};
use crate::contract::Store;
use std::path::Path;
use vault_base::{INVALID, Result};

enum BackupSource<'a> {
    Directory(&'a DirectoryStore),
    Package(Published),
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
        let Some(address) = self.previous(group)? else {
            return Ok(None);
        };
        Ok(Some(Backup {
            source: BackupSource::Directory(self),
            namespace: group.to_owned(),
            address,
        }))
    }
}

impl FileStore {
    /// Pin the previous published head for historical inspection. The first
    /// publication has no predecessor. Both heads share the package's objects.
    pub fn backup(&self, group: &str) -> Result<Option<Backup<'static>>> {
        Ok(Self::backup_view(group, self.previous(group)?))
    }

    /// Check the index and predecessor packet even if the current head packet is damaged.
    /// Open the historical view against its independently retained checkpoint.
    /// This never replaces the current head.
    pub fn open_backup(path: &Path, group: &str) -> Result<Option<Backup<'static>>> {
        Ok(Self::backup_view(group, Self::previous_at(path, group)?))
    }

    fn backup_view(group: &str, previous: Option<(Published, String)>) -> Option<Backup<'static>> {
        let (published, address) = previous?;
        Some(Backup {
            source: BackupSource::Package(published),
            namespace: group.to_owned(),
            address,
        })
    }
}
