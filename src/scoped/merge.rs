//! Three-way merge of independently pinned, local ciphertext stores.
use super::{
    Checkpoint, Group, Id, SigningKey, Store, Ticket, envelope::Bytes, index::Entry, version,
};
use crate::{INVALID, IO, Result, UNSUPPORTED, crypto, recovery::STALE};
use std::{
    cell::{Cell, RefCell},
    collections::{HashSet, VecDeque},
};
use zeroize::Zeroizing;

pub(super) mod order;
mod review;
pub use review::{Link, MergeReport, ReferenceIssue};

pub const CONFLICT: &str = "unresolved_record_conflict";
const RESOLUTION_METADATA: usize = 64 * 1024 * 1024;
const ANCESTRY_BYTES: usize = 64 * 1024 * 1024;
const MAX_ANCESTORS: usize = 1024;
const MAX_OBJECTS: usize = 262_144;

/// All concurrent revisions are peers. The order is by identity, never preference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    pub record: Id,
    pub revisions: Vec<Id>,
}

impl Entry {
    fn conflict(&self) -> Option<Conflict> {
        (!self.alternatives.is_empty()).then(|| Conflict {
            record: self.current.id(),
            revisions: self.tips().map(Ticket::version).collect(),
        })
    }
}

// Read only from local replicas. A failed merge can leave unreferenced ciphertext.
struct Combined<'a> {
    local: &'a dyn Store,
    peer: &'a dyn Store,
    checked: RefCell<HashSet<Bytes<32>>>,
    copied: Cell<bool>,
}

impl Store for Combined<'_> {
    fn head(&self, id: &str) -> Result<Option<String>> {
        self.local.head(id)
    }
    fn get(&self, id: &str) -> Result<Vec<u8>> {
        let address = Bytes::parse(id)?;
        let mut checked = self.checked.borrow_mut();
        if checked.len() >= MAX_OBJECTS && !checked.contains(&address) {
            return Err(UNSUPPORTED);
        }
        if checked.contains(&address) {
            return self.local.get(id);
        }
        let bytes = match self.local.get_published(id) {
            Err(IO) => {
                let bytes = self.peer.get_published(id)?;
                if crypto::sha256(&bytes)? != address.0 {
                    return Err(INVALID);
                }
                version::stage(self.local, &bytes)?;
                self.copied.set(true);
                bytes
            }
            result => result?,
        };
        // An absent side of a merge is optional when the other path reaches the base.
        checked.insert(address);
        Ok(bytes)
    }
    fn put(&self, _: &str, _: &[u8]) -> Result<()> {
        Err(INVALID)
    }
    fn compare_exchange(&self, _: &str, _: Option<&str>, _: &str) -> Result<()> {
        Err(INVALID)
    }
}

impl Group {
    pub(super) fn require_resolved(&self) -> Result<()> {
        if self.rows.iter().any(|row| !row.alternatives.is_empty()) {
            Err(CONFLICT)
        } else {
            Ok(())
        }
    }

    /// List every unresolved item, including edits that compete with Trash.
    pub fn conflicts(&self, store: &dyn Store) -> Result<Vec<Conflict>> {
        self.ensure_current(store)?;
        Ok(self.rows.iter().filter_map(Entry::conflict).collect())
    }

    // Walk signed links within a generation. A compacted side branch can be missing.
    fn descends(&self, store: &dyn Store, tip: Checkpoint, base: Checkpoint) -> Result<()> {
        let mut queue = VecDeque::from([tip]);
        let mut seen = HashSet::new();
        let mut remaining = ANCESTRY_BYTES;
        while let Some(pin) = queue.pop_front() {
            if pin == base {
                return Ok(());
            }
            if !seen.insert(pin.address()) {
                continue;
            }
            if seen.len() > MAX_ANCESTORS {
                return Err(UNSUPPORTED);
            }
            let packet = match store.get(&pin.address()) {
                Err(IO) if pin != tip => continue,
                result => result?,
            };
            remaining = remaining.checked_sub(packet.len()).ok_or(UNSUPPORTED)?;
            queue.extend(self.parents(store, pin, &packet)?.into_iter().flatten());
        }
        Err("missing_common_ancestor")
    }

    /// Require the same continuity checks as a merge of two copies of the same tip.
    pub(super) fn verify_base(&self, store: &dyn Store, base: Checkpoint) -> Result<()> {
        self.ensure_current(store)?;
        let saved = self.checkpoint().ok_or(STALE)?;
        if saved != base {
            let ancestor = self.base_entries(store, base)?;
            self.descends(store, saved, base)?;
            let saved_rows = self.expanded_rows(store, &self.rows)?;
            order::join(&ancestor, &saved_rows, &saved_rows, self.history_limit())?;
        }
        self.ensure_current(store)
    }

    /// Stage a merge into this clean, saved group. Both stores must be local.
    /// The host supplies independently trusted group checkpoints for the common
    /// base and other copy. Publish the result through the usual save operation.
    pub fn merge_saved(
        &mut self,
        local: &dyn Store,
        base: Checkpoint,
        peer: &dyn Store,
        incoming: Checkpoint,
    ) -> Result<MergeReport> {
        if self.is_dirty() || local.historical() || peer.historical() {
            return Err(STALE);
        }
        self.ensure_current(local)?;
        let saved = self.checkpoint().ok_or(STALE)?;
        let remote = Self::open(peer, self.key.clone(), self.writers.clone(), incoming)?;
        if remote.is_paged() != self.is_paged() {
            return Err(INVALID);
        }
        let combined = Combined {
            local,
            peer,
            checked: RefCell::new(HashSet::new()),
            copied: Cell::new(false),
        };
        // A staged repair must be published even if every logical row is unchanged.
        let mut draft = Self::open(&combined, self.key.clone(), self.writers.clone(), saved)?;
        let ancestor = self.base_entries(&combined, base)?;
        self.descends(&combined, saved, base)?;
        let left = self.expanded_rows(&combined, &self.rows)?;
        if saved == incoming {
            // Matching tips can share an omission from an earlier base.
            if saved != base {
                order::join(&ancestor, &left, &left, self.history_limit())?;
            }
            self.verify_all(&combined)?;
            remote.ensure_current(peer)?;
            let report = self.review(local)?;
            if combined.copied.get() {
                self.prepare_repair(combined.checked.into_inner());
            }
            return Ok(report);
        }
        self.descends(&combined, incoming, base)?;
        let right = remote.expanded_rows(&combined, &remote.rows)?;
        let rows = order::join(&ancestor, &left, &right, self.history_limit())?;
        let changed = rows != *left;
        drop(ancestor);
        drop(right);
        // Verify every retained revision and file before changing the caller's draft.
        draft.install_merge(rows, incoming, &left)?;
        drop(left);
        draft.verify_all(&combined)?;
        draft.check_resolution_space(local)?;
        remote.ensure_current(peer)?;
        let report = draft.review(local)?;
        draft.finish_staging(combined.checked.into_inner());
        if changed || combined.copied.get() {
            *self = draft;
        }
        Ok(report)
    }

    /// Resolve exactly the competing revisions the person reviewed. A choice
    /// creates a new signed version and retains every competitor in history.
    pub fn resolve_conflict(
        &mut self,
        store: &dyn Store,
        signer: &SigningKey,
        reviewed: &Conflict,
        choice: Id,
    ) -> Result<Id> {
        self.resolve_retiring(store, signer, reviewed, choice, &[])
    }

    /// Retire exactly the ambiguous external field IDs across all reviewed tips.
    /// IDs already retired on the chosen version stay retired without a new request.
    pub fn resolve_retiring(
        &mut self,
        store: &dyn Store,
        signer: &SigningKey,
        reviewed: &Conflict,
        choice: Id,
        retire: &[&str],
    ) -> Result<Id> {
        self.ensure_current(store)?;
        self.writers.check(&signer.writer())?;
        let entry = self.entry(reviewed.record)?;
        if entry.conflict().as_ref() != Some(reviewed) || !reviewed.revisions.contains(&choice) {
            return Err(STALE);
        }
        let mut names = Vec::new();
        let mut external = Zeroizing::new(Vec::new());
        let mut aliases = Zeroizing::new(Vec::new());
        let mut withheld = false;
        let mut remaining = RESOLUTION_METADATA;
        for ticket in entry.tips().filter(|t| t.version() != choice) {
            let prior = self.read_version(store, reviewed.record, ticket.version())?;
            let prior_names = prior.names_for_restore();
            let ids = zeroize::Zeroizing::new(
                prior
                    .imported_ids()
                    .map(|(name, id)| (name.to_owned(), id.map(|i| *i.bytes())))
                    .collect::<Vec<_>>(),
            );
            for size in [
                crate::storage::encoded_size(&prior_names)?,
                crate::storage::encoded_size(&prior.metadata().former_names)?,
                crate::storage::encoded_size(&*ids)?,
            ] {
                remaining = remaining.checked_sub(size).ok_or(UNSUPPORTED)?;
            }
            names.extend(prior_names);
            aliases.extend(prior.metadata().former_names.iter().cloned());
            external.extend(ids.iter().cloned());
            withheld |= prior.names_withheld();
        }
        let mut row = self.read_version(store, reviewed.record, choice)?;
        row.retain_names(&names, withheld)?;
        if retire.len() > super::metadata::MAX_RETIRED {
            return Err(UNSUPPORTED);
        }
        let mut requested = retire.iter().copied().collect::<HashSet<_>>();
        if requested.len() != retire.len() {
            return Err(INVALID);
        }
        let mut additional = std::collections::BTreeMap::new();
        let mut conflicts = std::collections::BTreeMap::new();
        {
            let existing = row
                .imported_ids()
                .collect::<std::collections::HashMap<_, _>>();
            for (key, prior) in external.iter() {
                match existing.get(key.as_str()) {
                    Some(Some(active)) if Some(active.bytes()) != prior.as_ref() => {
                        conflicts.insert(key.as_str(), Some(*active));
                    }
                    None => {
                        // An omitted ID can still have competing meanings on the other tips.
                        let first = additional.entry(key.as_str()).or_insert(prior);
                        if *first != prior {
                            conflicts.insert(key.as_str(), None);
                        }
                        if additional.len() > super::metadata::MAX_RETIRED {
                            return Err(UNSUPPORTED);
                        }
                    }
                    _ => (),
                }
            }
        }
        for (name, field) in conflicts {
            if !requested.remove(name) {
                return Err("external_id_conflict");
            }
            if let Some(field) = field {
                let mut info = row.field_info(field)?.clone();
                zeroize::Zeroize::zeroize(&mut info.external_id);
                row.set_field_info(field, info)?;
            }
        }
        if !requested.is_empty() {
            return Err(INVALID);
        }
        let mut meta = row.metadata().clone();
        if meta.retired_ids.len() + additional.len() > super::metadata::MAX_RETIRED {
            return Err(UNSUPPORTED);
        }
        meta.retired_ids
            .extend(additional.into_keys().map(str::to_owned));
        for name in aliases.iter() {
            if !meta.former_names.contains(name) {
                meta.former_names.push(name.clone());
                if meta.former_names.len() > super::metadata::MAX_ALIASES {
                    return Err(UNSUPPORTED);
                }
            }
        }
        row.set_metadata(meta)?;
        for file in row.files() {
            self.read_file(store, &row, file.ticket.id())?;
        }
        row.restore_over(entry.current.version());
        self.append(store, signer, &row)
    }
}

#[cfg(test)]
mod tests;
