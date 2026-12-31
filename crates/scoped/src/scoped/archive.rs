//! Prior generations remain readable only to holders of the old grant and trusted checkpoint.
use super::{
    authority::{Checkpoint, Writers},
    envelope::{GroupKey, Id},
    group::Group,
    merge::review::Conflict,
    record::Record,
    version::Ticket,
};
use crate::contract::Store;
use vault_base::{INVALID, Result};

pub(super) struct Pinned<'a> {
    pub store: &'a dyn Store,
    pub group: Id,
    pub pin: Checkpoint,
    pub allow_staged: bool,
}

impl Store for Pinned<'_> {
    fn historical(&self) -> bool {
        true
    }
    fn get(&self, object: &str) -> Result<Vec<u8>> {
        if self.allow_staged {
            self.store.get(object)
        } else {
            self.store.get_published(object)
        }
    }
    fn head(&self, group: &str) -> Result<Option<String>> {
        if group != self.group.hex() {
            return Err(INVALID);
        }
        Ok(Some(self.pin.address()))
    }
    fn put(&self, _: &str, _: &[u8]) -> Result<()> {
        Err("read_only_archive")
    }
    fn compare_exchange(&self, _: &str, _: Option<&str>, _: &str) -> Result<()> {
        Err("read_only_archive")
    }
}

/// Explicit, historical access. There is no current-value, update or publish operation.
pub struct Archive<'a> {
    view: Pinned<'a>,
    group: Group,
}

impl<'a> Archive<'a> {
    pub fn open(
        store: &'a dyn Store,
        key: GroupKey,
        writers: Writers,
        pin: Checkpoint,
    ) -> Result<Self> {
        let view = Pinned {
            allow_staged: false,
            store,
            group: key.scope().group,
            pin,
        };
        let group = Group::open(&view, key, writers, pin)?;
        Ok(Self { view, group })
    }
    pub fn records(&self, trash: bool) -> Result<Vec<Id>> {
        self.group.records(&self.view, trash)
    }
    pub fn conflicts(&self) -> Result<Vec<Conflict>> {
        self.group.conflicts(&self.view)
    }
    pub fn versions(&self, id: Id) -> Result<Vec<Id>> {
        let mut list = self.group.history(&self.view, id)?;
        list.extend(self.group.entry(id)?.tips().map(Ticket::version));
        Ok(list)
    }
    pub fn read(&self, id: Id, version: Id) -> Result<Record> {
        self.group.read_version(&self.view, id, version)
    }
    /// Check the original record signer against the archived generation's enrollment.
    pub fn author(&self, id: Id, version: Id) -> Result<[u8; 32]> {
        self.group.author(&self.view, id, version)
    }
    /// Check the original file signer for this precise archived revision.
    pub fn file_author(&self, id: Id, version: Id, file: Id) -> Result<[u8; 32]> {
        self.group
            .file_author(&self.view, &self.read(id, version)?, file)
    }
    pub fn file(&self, id: Id, version: Id, file: Id) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        self.group
            .read_file(&self.view, &self.read(id, version)?, file)
    }
}
