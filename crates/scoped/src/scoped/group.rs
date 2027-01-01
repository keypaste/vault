//! The unlocked group's draft, publication state and current metadata.
mod edit;
mod join;
mod load;
mod publish;
mod read;

use super::{
    authority::{Checkpoint, Writers},
    budget::{byte_limit, check_rows, history_limit},
    envelope::{Bytes, GroupKey, Id, Scope},
    format::{Bodies, Format},
    index::{Entry, MAX_ROWS},
    paged,
    status::CONFLICT,
};
use crate::contract::Store;
use std::collections::HashSet;
use vault_base::{COMMIT_UNCERTAIN, STALE};
use vault_base::{INVALID, Result};

/// The unlocked group keeps search terms and encrypted references. Records load on demand.
pub struct Group {
    pub(super) key: GroupKey,
    pub(super) writers: Writers,
    pub(super) rows: Vec<Entry>,
    bytes: usize,
    pages: Option<paged::Layout>,
    staged: HashSet<Bytes<32>>,
    accepted: Option<Checkpoint>,
    pending: Option<Checkpoint>,
    merge_parent: Option<Checkpoint>,
    generation_start: bool,
    dirty: bool,
}

impl Group {
    /// A fresh draft. A pre-existing head will be refused even on the first save.
    pub fn new(key: GroupKey, writers: Writers) -> Self {
        Self::with_format(key, writers, Format::Scoped3)
    }

    /// Start a new group in the selected format. Existing groups select their own format on open.
    pub fn with_format(key: GroupKey, writers: Writers, format: Format) -> Self {
        Self {
            key,
            writers,
            rows: Vec::new(),
            bytes: 0,
            pages: format.pages().map(paged::Layout::new),
            accepted: None,
            staged: HashSet::new(),
            pending: None,
            merge_parent: None,
            generation_start: false,
            dirty: true,
        }
    }

    /// Start a Scoped 4 draft with paged CBOR metadata and deferred history.
    pub fn new_paged(key: GroupKey, writers: Writers) -> Self {
        Self::with_format(key, writers, Format::Scoped4)
    }

    /// Start an experimental paged group with CBOR record bodies.
    pub fn new_cbor(key: GroupKey, writers: Writers) -> Self {
        Self::with_format(key, writers, Format::CborRecords)
    }

    /// The exact format selected by the signed group header or the new draft.
    pub fn format(&self) -> Format {
        self.pages
            .as_ref()
            .map_or(Format::Scoped3, |p| p.profile.format())
    }

    /// Whether the signed update requires CBOR record bodies.
    pub fn has_cbor_records(&self) -> bool {
        matches!(self.format().bodies(), Bodies::Cbor(_))
    }

    pub fn is_paged(&self) -> bool {
        self.pages.is_some()
    }

    pub(super) fn history_limit(&self) -> usize {
        history_limit(self.is_paged())
    }

    pub(super) fn successor(&self, key: GroupKey, writers: Writers) -> Result<Self> {
        if self.is_dirty() || self.pending.is_some() {
            return Err(STALE);
        }
        let mut group = Self::with_format(key, writers, self.format());
        group.accepted = Some(self.accepted.ok_or(STALE)?);
        group.generation_start = true;
        Ok(group)
    }

    pub fn scope(&self) -> Scope {
        self.key.scope
    }
    pub fn checkpoint(&self) -> Option<Checkpoint> {
        self.accepted
    }
    pub fn pending(&self) -> Option<Checkpoint> {
        self.pending
    }
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }
    pub fn len(&self) -> usize {
        self.rows.len()
    }
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Reuse the record, history and attachment rules on a verified slice of an indexed group.
    pub(super) fn fragment(
        key: GroupKey,
        writers: Writers,
        head: Option<Checkpoint>,
        rows: Vec<Entry>,
    ) -> Result<Self> {
        let mut group = Self::with_format(key, writers, Format::CompactLogin);
        group.accepted = head;
        group.replace_rows(rows)?;
        group.dirty = false;
        Ok(group)
    }

    pub(super) fn install_generation(
        &mut self,
        rows: Vec<Entry>,
        staged: HashSet<Bytes<32>>,
    ) -> Result<()> {
        if !self.generation_start {
            return Err(INVALID);
        }
        self.replace_rows(rows)?;
        self.staged = staged;
        Ok(())
    }

    pub(super) fn replace_rows(&mut self, rows: Vec<Entry>) -> Result<()> {
        self.bytes = check_rows(&rows, self.is_paged())?;
        if let Some(layout) = &mut self.pages {
            layout.slots = rows.iter().map(Entry::slots).sum();
            layout.terms = rows.iter().map(Entry::terms).sum();
            layout.changed.extend(rows.iter().map(|e| e.current.id()));
        }
        self.rows = rows;
        Ok(())
    }

    pub(super) fn ensure_current(&self, store: &dyn Store) -> Result<()> {
        if self.pending.is_some() {
            return Err(COMMIT_UNCERTAIN);
        }
        if store.head(&self.scope().group.hex())? != self.accepted.map(Checkpoint::address) {
            return Err(STALE);
        }
        Ok(())
    }

    /// Return IDs for every exact match. Let the host disambiguate before reading.
    pub fn search(&self, store: &dyn Store, term: &str) -> Result<Vec<Id>> {
        self.ensure_current(store)?;
        Ok(self
            .rows
            .iter()
            .filter(|r| r.alternatives.is_empty() && !r.trashed && r.search.matches(term))
            .map(|r| r.current.id())
            .collect())
    }

    /// Include folders and project metadata. Pass true to enumerate only Trash.
    /// Conflicts have their own listing regardless of either version's Trash status.
    pub fn records(&self, store: &dyn Store, trashed: bool) -> Result<Vec<Id>> {
        self.ensure_current(store)?;
        Ok(self
            .rows
            .iter()
            .filter(|e| e.alternatives.is_empty() && e.trashed == trashed)
            .map(|e| e.current.id())
            .collect())
    }

    pub(super) fn entry(&self, id: Id) -> Result<&Entry> {
        self.rows
            .binary_search_by_key(&id, |e| e.current.id())
            .map(|i| &self.rows[i])
            .map_err(|_| "missing_record")
    }

    /// Return the current revision from the index without opening a record.
    pub fn current(&self, store: &dyn Store, id: Id) -> Result<Id> {
        self.ensure_current(store)?;
        Ok(self.entry(id)?.single()?.version())
    }

    pub(super) fn require_resolved(&self) -> Result<()> {
        if self.rows.iter().any(|row| !row.alternatives.is_empty()) {
            Err(CONFLICT)
        } else {
            Ok(())
        }
    }
}

/// Remaining structural space for a record and for its containing group.
/// Byte limits, conflict resolution and future branch sizes can constrain edits sooner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capacity {
    pub records_remaining: usize,
    pub record_versions_remaining: usize,
    pub group_versions_remaining: Option<usize>,
    pub index_bytes_remaining: usize,
    pub list_terms_remaining: Option<usize>,
}

impl Group {
    pub fn capacity(&self, store: &dyn Store, id: Id) -> Result<Capacity> {
        self.ensure_current(store)?;
        let row = self.entry(id)?;
        Ok(Capacity {
            records_remaining: MAX_ROWS - self.len(),
            record_versions_remaining: self.history_limit() + 1 - row.slots(),
            group_versions_remaining: self
                .pages
                .as_ref()
                .map(|layout| paged::VERSIONS - layout.slots),
            index_bytes_remaining: byte_limit(self.is_paged()) - self.bytes,
            list_terms_remaining: self
                .pages
                .as_ref()
                .map(|layout| paged::LIST_TERMS - layout.terms),
        })
    }
}

#[cfg(test)]
mod paged_tests;
#[cfg(test)]
mod tests;
