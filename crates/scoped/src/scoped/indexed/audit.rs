//! Verify either an entire retained group or exactly the change from a trusted predecessor.
use super::{IndexedGroup, Root};
use crate::{
    contract::Store,
    scoped::{
        authority::Checkpoint,
        envelope::Id,
        history::{Inspection, Issue},
        index::Entry,
        merge::review::Conflict,
        order, paged,
    },
};
use std::collections::HashSet;
use vault_base::{INVALID, Result, STALE};

fn add(total: &mut Inspection, batch: Inspection) -> Result<()> {
    for (field, value) in [
        (&mut total.records, batch.records),
        (&mut total.revisions, batch.revisions),
        (&mut total.files, batch.files),
        (&mut total.issues, batch.issues),
    ] {
        *field = field.checked_add(value).ok_or(INVALID)?;
    }
    Ok(())
}

impl IndexedGroup {
    pub(super) fn verified(&self, store: &dyn Store) -> Result<()> {
        self.ensure_saved(store)?;
        if Root::load(store, &self.key, &self.writers, self.pin.ok_or(STALE)?)? != self.root {
            return Err(INVALID);
        }
        Ok(())
    }

    /// Authenticate every reachable record, version and attachment in the accepted snapshot.
    /// A backup is usable only after a successful inspection with no issues.
    pub fn check_all(
        &self,
        store: &dyn Store,
        mut report: impl FnMut(Issue),
    ) -> Result<Inspection> {
        self.verified(store)?;
        let mut result = Inspection::default();
        let mut versions = HashSet::new();
        let view = self.published(store, self.pin.ok_or(STALE)?);
        self.tree(&view).visit(self.root.tree, |rows| {
            let batch =
                self.fragment(rows)?
                    .inspect_versions(&view, &mut versions, None, |issue| {
                        report(issue);
                        Ok(())
                    })?;
            add(&mut result, batch)
        })?;
        if result.records as u64 != self.committed_records() {
            return Err(INVALID);
        }
        self.ensure_current(store)?;
        Ok(result)
    }

    /// Verify an immediate signed successor, reading only changed paths in the candidate store.
    /// The predecessor comes from an independently accepted local store and checkpoint.
    /// A first publication checks all its data. A later publication inherits unchanged references.
    pub fn check_change(
        &self,
        store: &dyn Store,
        base: Option<(&dyn Store, Checkpoint)>,
    ) -> Result<Inspection> {
        self.verified(store)?;
        if self.root.parent != base.map(|(_, pin)| pin) {
            return Err(STALE);
        }
        let mut counts = Inspection::default();
        let Some((old, pin)) = base else {
            let total = self.check_all(store, |_| {})?;
            return if total.issues == 0 {
                Ok(total)
            } else {
                Err(INVALID)
            };
        };
        let prior_view = self.published(old, pin);
        let root = Root::load(&prior_view, &self.key, &self.writers, pin)?;
        let view = self.published(store, self.pin.ok_or(STALE)?);
        let mut versions = HashSet::new();
        self.tree(&view).diff(
            self.root.tree,
            &self.tree(&prior_view),
            root.tree,
            |prior, row| {
                let current = row.expanded_from(
                    &self.key,
                    &view,
                    prior.as_ref().map(|old| (old, &prior_view as &dyn Store)),
                )?;
                let previous = if let Some(prior) = prior {
                    let original = prior.expanded(&self.key, &prior_view)?;
                    let next = std::slice::from_ref(current.as_ref());
                    order::join(
                        std::slice::from_ref(original.as_ref()),
                        next,
                        next,
                        paged::HISTORY,
                    )?;
                    Some(crate::scoped::group::Group::fragment(
                        self.key.clone(),
                        self.writers.clone(),
                        Some(pin),
                        vec![original.into_owned()],
                    )?)
                } else {
                    None
                };
                let checked = self
                    .fragment(vec![current.into_owned()])?
                    .inspect_versions(
                        &view,
                        &mut versions,
                        previous.as_ref().map(|p| (p, &prior_view as &dyn Store)),
                        |issue| Err(issue.reason),
                    )?;
                add(&mut counts, checked)
            },
        )?;
        self.ensure_current(store)?;
        Ok(counts)
    }

    fn select<T>(
        &self,
        store: &dyn Store,
        mut choose: impl FnMut(&Entry) -> Option<T>,
    ) -> Result<Vec<T>> {
        self.verified(store)?;
        let mut result = Vec::new();
        self.tree(store).visit(self.root.tree, |rows| {
            result.extend(rows.iter().filter_map(&mut choose));
            Ok(())
        })?;
        self.ensure_current(store)?;
        Ok(result)
    }

    /// Explicit whole-index search. Single-record reads and writes never call this.
    pub fn search(&self, store: &dyn Store, term: &str) -> Result<Vec<Id>> {
        self.select(store, |r| {
            (r.alternatives.is_empty() && !r.trashed && r.search.matches(term))
                .then(|| r.current.id())
        })
    }
    pub fn records(&self, store: &dyn Store, trashed: bool) -> Result<Vec<Id>> {
        self.select(store, |r| {
            (r.alternatives.is_empty() && r.trashed == trashed).then(|| r.current.id())
        })
    }
    pub fn conflicts(&self, store: &dyn Store) -> Result<Vec<Conflict>> {
        let mut conflicts = self.select(store, Entry::conflict)?;
        conflicts.sort_unstable_by_key(|c| c.record);
        Ok(conflicts)
    }
}
