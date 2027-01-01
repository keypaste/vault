//! Three-way joins of independently pinned saved copies. An edit never guesses which tip won.
use super::{IndexedGroup, Root};
use crate::{
    contract::Store,
    scoped::{
        authority::Checkpoint,
        index::Entry,
        merge::{
            Combined, reaches,
            review::{MergeReport, review_records},
        },
        order, paged,
    },
};
use vault_base::{INVALID, Result, STALE};

impl IndexedGroup {
    fn descends(&self, store: &dyn Store, tip: Checkpoint, base: Checkpoint) -> Result<()> {
        reaches(store, tip, base, |pin, packet| {
            let root = Root::decode(&self.key, &self.writers, pin, packet)?;
            Ok([root.parent, root.merged])
        })
    }

    /// Inspect all visible references, including the staged outcome of a merge.
    pub fn review(&self, store: &dyn Store) -> Result<MergeReport> {
        self.ensure_current(store)?;
        let mut records = Vec::new();
        let mut conflicts = Vec::new();
        let mut collect = |row: &Entry| {
            if let Some(conflict) = row.conflict() {
                conflicts.push(conflict)
            } else if !row.trashed {
                records.push(row.current.id())
            }
        };
        self.tree(store).visit(self.root.tree, |rows| {
            for row in rows {
                if !self.changes.contains_key(&row.current.id()) {
                    collect(&row)
                }
            }
            Ok(())
        })?;
        self.changes.values().for_each(collect);
        conflicts.sort_unstable_by_key(|c| c.record);
        records.sort_unstable();
        let report = review_records(
            self.scope().group,
            conflicts,
            records,
            |id| self.read(store, id),
            |id| {
                let fragment = self.record(store, id)?;
                Ok(match fragment.entry(id) {
                    Err(reason) => Some(reason),
                    Ok(row) => row.link_issue(),
                })
            },
        )?;
        self.ensure_current(store)?;
        Ok(report)
    }

    /// Join two authenticated local copies descended from the host's exact common checkpoint.
    /// The destination stays unpublished until save. Conflicts retain every signed alternative.
    pub fn merge_saved(
        &mut self,
        local: &dyn Store,
        base: Checkpoint,
        peer: &dyn Store,
        incoming: Checkpoint,
    ) -> Result<MergeReport> {
        if local.historical() || peer.historical() {
            return Err(STALE);
        }
        self.verified(local)?;
        let saved = self.pin.ok_or(STALE)?;
        let remote = Self::open(peer, self.key.clone(), self.writers.clone(), incoming)?;
        let combined = Combined::new(local, peer);
        let ancestor = Root::load(&combined, &self.key, &self.writers, base)?;
        self.descends(&combined, saved, base)?;
        self.descends(&combined, incoming, base)?;
        let mut draft = Self::open(local, self.key.clone(), self.writers.clone(), saved)?;
        let tree = self.tree(&combined);
        // Even when the two tips agree, neither side may silently drop a record or revision.
        tree.diff(self.root.tree, &tree, ancestor.tree, |prior, current| {
            if let Some(before) = prior {
                let old = before.expanded(&self.key, &combined)?;
                let now = current.expanded(&self.key, &combined)?;
                let one = std::slice::from_ref(now.as_ref());
                order::join(std::slice::from_ref(old.as_ref()), one, one, paged::HISTORY)?;
            }
            Ok(())
        })?;
        if saved == incoming {
            // Matching roots are also an explicit request to recover missing published objects.
            if self.check_all(&combined, |_| {})?.issues != 0 {
                return Err(INVALID);
            }
            draft.repairing = combined.copied();
        } else {
            tree.diff(remote.root.tree, &tree, ancestor.tree, |prior, right| {
                let id = right.current.id();
                let left = tree.find(self.root.tree, id)?;
                let expanded = |row: Option<Entry>| -> Result<Vec<Entry>> {
                    row.into_iter()
                        .map(|r| r.expanded(&self.key, &combined).map(|e| e.into_owned()))
                        .collect()
                };
                let old = expanded(prior)?;
                let current = expanded(left)?;
                let incoming = expanded(Some(right))?;
                let mut rows = order::join(&old, &current, &incoming, paged::HISTORY)?;
                if rows != current {
                    let fragment = self.fragment(rows.clone())?;
                    fragment.verify_all(&combined)?;
                    fragment.check_resolution_space(&combined)?;
                    draft.changes.insert(id, rows.pop().ok_or(INVALID)?);
                }
                Ok(())
            })?;
            if !draft.changes.is_empty() {
                draft.merge_parent = Some(incoming)
            }
        }
        let report = draft.review(local)?;
        remote.ensure_current(peer)?;
        self.ensure_current(local)?;
        *self = draft;
        Ok(report)
    }
}
