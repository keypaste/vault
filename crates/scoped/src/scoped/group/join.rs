//! Install a reviewed join and reserve space to resolve each remaining conflict.
use super::Group;
use crate::{
    contract::Store,
    scoped::{
        authority::Checkpoint,
        budget::{byte_limit, check_rows, row_cost},
        envelope::Bytes,
        index::Entry,
        order, paged,
        search::Search,
        version::Ticket,
    },
};
use std::collections::HashSet;
use vault_base::{INVALID, Result, UNSUPPORTED};

impl Group {
    // A conflict temporarily removes the search terms. Budget for the largest
    // reviewed choice and one new ticket per conflict before accepting the join.
    pub(in crate::scoped) fn check_resolution_space(&self, store: &dyn Store) -> Result<()> {
        let mut total = self.bytes;
        let mut terms = self.pages.as_ref().map_or(0, |layout| layout.terms);
        for entry in self.rows.iter().filter(|e| !e.alternatives.is_empty()) {
            let full = entry.expanded(&self.key, store)?;
            let (history, depths) = order::advance(&full, self.history_limit())?;
            let mut preview = Entry {
                prior: Default::default(),
                current: Ticket::record_layout(entry.current.id(), vault_base::LIMIT)?,
                search: Search::new(""),
                trashed: false,
                history,
                alternatives: vec![],
                depths,
            };
            let mut largest = row_cost(entry, self.is_paged())?;
            let mut most_terms = 0;
            for tip in entry.tips() {
                let row = self.read_version(store, tip.id(), tip.version())?;
                preview.search = row.search().clone();
                preview.trashed = row.metadata().trash.is_some();
                largest = largest.max(row_cost(&preview, self.is_paged())?);
                most_terms = most_terms.max(preview.terms());
            }
            total += largest - row_cost(entry, self.is_paged())?;
            terms += most_terms;
            if total > byte_limit(self.is_paged()) || (self.is_paged() && terms > paged::LIST_TERMS)
            {
                return Err(UNSUPPORTED);
            }
        }
        Ok(())
    }

    pub(in crate::scoped) fn finish_staging(&mut self, staged: HashSet<Bytes<32>>) {
        self.staged = staged;
    }

    pub(in crate::scoped) fn prepare_repair(&mut self, staged: HashSet<Bytes<32>>) {
        self.finish_staging(staged);
        self.dirty = true;
    }

    pub(in crate::scoped) fn install_merge(
        &mut self,
        mut rows: Vec<Entry>,
        incoming: Checkpoint,
        left: &[Entry],
    ) -> Result<()> {
        if self.is_paged() {
            self.reuse_pages(&mut rows, left)?;
        } else {
            self.replace_rows(rows)?;
        }
        self.merge_parent = Some(incoming);
        self.dirty = true;
        Ok(())
    }

    // A merge can retain an identical local row or a prefix of its old history.
    fn reuse_pages(&mut self, rows: &mut Vec<Entry>, left: &[Entry]) -> Result<()> {
        let bytes = check_rows(rows, true)?;
        let layout = self.pages.as_mut().ok_or(INVALID)?;
        layout.slots = rows.iter().map(Entry::slots).sum();
        layout.terms = rows.iter().map(Entry::terms).sum();
        for row in rows.iter_mut() {
            let id = row.current.id();
            if let Ok(i) = left.binary_search_by_key(&id, |entry| entry.current.id()) {
                let prior = &self.rows[i].prior;
                if left[i] == *row {
                    *row = self.rows[i].clone();
                    continue;
                }
                let count = prior.count;
                if count != 0
                    && row.history.starts_with(&left[i].history)
                    && (0..count).all(|n| left[i].depth(n) == row.depth(n))
                {
                    row.history.drain(..count);
                    if !row.depths.is_empty() {
                        row.depths.drain(..count);
                    }
                    row.prior = prior.clone();
                }
            }
            layout.changed.insert(id);
        }
        self.rows = std::mem::take(rows);
        self.bytes = bytes;
        Ok(())
    }
}
