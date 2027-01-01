//! Indexed groups use the existing signed versions and a persistent radix tree.
//! A trusted host must retain each accepted checkpoint outside the store.
mod audit;
mod changes;
mod generation;
mod join;
mod replica;
mod tree;
mod wire;

use super::{
    archive::Pinned,
    authority::{Checkpoint, Writers},
    envelope::{GroupKey, Id, Scope},
    group::Group,
    index::Entry,
    metadata::Reference,
    record::Record,
};
use crate::contract::Store;
use tree::{Rows, Tree};
use vault_base::{COMMIT_UNCERTAIN, Result, STALE};
use wire::Root;
use zeroize::Zeroizing;

// A current read checks the live head but cannot use an unpublished packet to hide loss.
struct Published<'a>(&'a dyn Store);
impl Store for Published<'_> {
    fn get(&self, object: &str) -> Result<Vec<u8>> {
        self.0.get_published(object)
    }
    fn head(&self, group: &str) -> Result<Option<String>> {
        self.0.head(group)
    }
    fn historical(&self) -> bool {
        self.0.historical()
    }
    fn put(&self, _: &str, _: &[u8]) -> Result<()> {
        Err(STALE)
    }
    fn compare_exchange(&self, _: &str, _: Option<&str>, _: &str) -> Result<()> {
        Err(STALE)
    }
}

/// An independently pinned group with a lazily opened index. Record IDs are the lookup keys.
/// Current-value operations require the current store. A backup can be inspected explicitly.
pub struct IndexedGroup {
    key: GroupKey,
    writers: Writers,
    pin: Option<Checkpoint>,
    root: Root,
    changes: Rows,
    merge_parent: Option<Checkpoint>,
    repairing: bool,
    pending: Option<(Checkpoint, Root)>,
}

impl IndexedGroup {
    pub fn new(key: GroupKey, writers: Writers) -> Self {
        Self {
            key,
            writers,
            pin: None,
            root: Root::default(),
            changes: Rows::new(),
            merge_parent: None,
            repairing: false,
            pending: None,
        }
    }

    /// Verify the independent writer enrollment and signed root. Pages open on demand.
    pub fn open(
        store: &dyn Store,
        key: GroupKey,
        writers: Writers,
        expected: Checkpoint,
    ) -> Result<Self> {
        let mut group = Self::new(key, writers);
        group.pin = Some(expected);
        group.ensure_current(store)?;
        group.root = Root::load(store, &group.key, &group.writers, expected)?;
        group.ensure_current(store)?;
        Ok(group)
    }

    pub fn scope(&self) -> Scope {
        self.key.scope()
    }
    pub fn checkpoint(&self) -> Option<Checkpoint> {
        self.pin
    }
    pub fn pending(&self) -> Option<Checkpoint> {
        self.pending.map(|p| p.0)
    }
    /// Number of committed records, including Trash and unresolved records.
    pub fn committed_records(&self) -> u64 {
        self.root.tree.map_or(0, |p| p.rows)
    }
    pub fn is_dirty(&self) -> bool {
        !self.changes.is_empty() || self.merge_parent.is_some() || self.repairing
    }

    fn tree<'a>(&'a self, store: &'a dyn Store) -> Tree<'a> {
        Tree {
            store,
            key: &self.key,
        }
    }

    fn published<'a>(&self, store: &'a dyn Store, pin: Checkpoint) -> Pinned<'a> {
        Pinned {
            store,
            group: self.scope().group,
            pin,
            allow_staged: false,
        }
    }

    /// The immediately preceding signed checkpoint in this generation, if any.
    pub fn parent(&self) -> Option<Checkpoint> {
        self.root.parent
    }

    /// The exact source of a rotation. Only the first checkpoint after a rotation has one.
    /// Compare it against the independent receipt for the outgoing generation.
    pub fn renewed_from(&self) -> Option<Checkpoint> {
        self.root.renewed_from
    }

    /// Verify a record signature and report the independently enrolled writer.
    pub fn author(&self, store: &dyn Store, id: Id, revision: Id) -> Result<[u8; 32]> {
        self.access(store, id, |g, s| g.author(s, id, revision))
    }

    pub fn file_author(&self, store: &dyn Store, record: &Record, file: Id) -> Result<[u8; 32]> {
        self.access(store, record.id(), |g, s| g.file_author(s, record, file))
    }

    fn ensure_current(&self, store: &dyn Store) -> Result<()> {
        if self.pending.is_some() {
            return Err(COMMIT_UNCERTAIN);
        }
        if store.head(&self.scope().group.hex())? != self.pin.map(Checkpoint::address) {
            return Err(STALE);
        }
        Ok(())
    }

    fn ensure_saved(&self, store: &dyn Store) -> Result<()> {
        if self.is_dirty() || self.pin.is_none() {
            return Err(STALE);
        }
        self.ensure_current(store)
    }

    fn fragment(&self, rows: Vec<Entry>) -> Result<Group> {
        Group::fragment(self.key.clone(), self.writers.clone(), self.pin, rows)
    }

    fn record(&self, store: &dyn Store, id: Id) -> Result<Group> {
        self.ensure_current(store)?;
        let row = if let Some(row) = self.changes.get(&id) {
            Some(row.clone())
        } else {
            self.tree(store).find(self.root.tree, id)?
        };
        self.fragment(row.into_iter().collect())
    }

    fn access<T>(
        &self,
        store: &dyn Store,
        id: Id,
        read: impl FnOnce(&Group, &dyn Store) -> Result<T>,
    ) -> Result<T> {
        let group = self.record(store, id)?;
        if self.repairing || self.changes.contains_key(&id) {
            read(&group, store)
        } else {
            read(&group, &Published(store))
        }
    }

    pub fn current(&self, store: &dyn Store, id: Id) -> Result<Id> {
        self.access(store, id, |g, s| g.current(s, id))
    }
    pub fn read(&self, store: &dyn Store, id: Id) -> Result<Record> {
        self.access(store, id, |g, s| g.read(s, id))
    }
    pub fn read_version(&self, store: &dyn Store, id: Id, revision: Id) -> Result<Record> {
        self.access(store, id, |g, s| g.read_version(s, id, revision))
    }
    pub fn history(&self, store: &dyn Store, id: Id) -> Result<Vec<Id>> {
        self.access(store, id, |g, s| g.history(s, id))
    }
    pub fn read_file(
        &self,
        store: &dyn Store,
        record: &Record,
        file: Id,
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.access(store, record.id(), |g, s| g.read_file(s, record, file))
    }
    pub fn check_reference(&self, store: &dyn Store, target: Reference) -> Result<Id> {
        self.ensure_saved(store)?;
        self.access(store, target.record, |g, s| g.check_reference(s, target))
    }
    pub fn with_value<T>(
        &self,
        store: &dyn Store,
        id: Id,
        revision: Id,
        field: Id,
        use_value: impl FnOnce(&[u8]) -> T,
    ) -> Result<T> {
        self.ensure_saved(store)?;
        self.access(store, id, |g, s| {
            g.with_value(s, id, revision, field, use_value)
        })
    }
}

#[cfg(test)]
mod tests;
