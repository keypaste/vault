//! Check a draft against its original revision and stage its next record version.
use super::Group;
use crate::{
    contract::Store,
    scoped::{
        budget::{byte_limit, row_cost},
        envelope::Id,
        index::{Entry, MAX_ROWS},
        order, paged,
        record::Record,
        sign::SigningKey,
        version::{ObjectKind, Ticket},
        wire,
    },
};
use std::borrow::Cow;
use vault_base::STALE;
use vault_base::{Result, UNSUPPORTED};

impl Group {
    pub(in crate::scoped) fn ensure_editable(&self, record: &Record) -> Result<()> {
        let present = self
            .rows
            .binary_search_by_key(&record.id(), |entry| entry.current.id())
            .ok()
            .map(|i| self.rows[i].single().map(Ticket::version))
            .transpose()?;
        if record.revision() == present {
            Ok(())
        } else {
            Err(STALE)
        }
    }

    /// Stage a revision against its original ID. Publication is deferred until save.
    pub fn put(&mut self, store: &dyn Store, signer: &SigningKey, record: &Record) -> Result<Id> {
        self.ensure_editable(record)?;
        self.append(store, signer, record)
    }

    // Conflict resolution also appends, after checking its exact set of reviewed revisions.
    pub(in crate::scoped) fn append(
        &mut self,
        store: &dyn Store,
        signer: &SigningKey,
        record: &Record,
    ) -> Result<Id> {
        self.writers.check(&signer.writer())?;
        self.ensure_current(store)?;
        let id = record.id();
        let index = self.rows.binary_search_by_key(&id, |e| e.current.id());
        let old = index.ok().map(|i| &self.rows[i]);
        if record.revision() != old.map(|entry| entry.current.version()) {
            return Err(STALE);
        }
        if old.is_none() && self.rows.len() >= MAX_ROWS {
            return Err(UNSUPPORTED);
        }
        let bytes = wire::encode(self.format().bodies(), record)?;
        for file in record.files() {
            // A newly signed revision vouches for every included file ticket.
            self.writers.check(&file.ticket.writer())?;
            self.key.version_key(&file.ticket)?;
        }
        if let Some(layout) = &self.pages
            && let Ok(i) = index
        {
            self.rows[i].archive_full_block(layout.profile, store, &self.key, &mut self.staged)?;
        }
        let old = index.ok().map(|i| &self.rows[i]);
        let mut cost = self.bytes;
        let (prior, history, depths) = if let Some(old) = old {
            cost -= row_cost(old, self.is_paged())?;
            let old = if old.alternatives.is_empty() && old.depths.is_empty() {
                Cow::Borrowed(old)
            } else {
                old.expanded(&self.key, store)?
            };
            let (history, depths) = order::advance(&old, self.history_limit())?;
            (old.prior.clone(), history, depths)
        } else {
            (Default::default(), vec![], vec![])
        };
        let mut row = Entry {
            prior,
            current: Ticket::record_layout(id, bytes.len())?,
            search: record.search().clone(),
            trashed: record.metadata().trash.is_some(),
            history,
            alternatives: vec![],
            depths,
        };
        cost += row_cost(&row, self.is_paged())?;
        let used = self.pages.as_ref().map_or(0, |layout| {
            layout.slots - old.map_or(0, Entry::slots) + row.slots()
        });
        let terms = self.pages.as_ref().map_or(0, |layout| {
            layout.terms - old.map_or(0, Entry::terms) + row.terms()
        });
        if cost > byte_limit(self.is_paged()) || used > paged::VERSIONS || terms > paged::LIST_TERMS
        {
            return Err(UNSUPPORTED);
        }
        row.current = self
            .key
            .stage_version(store, signer, ObjectKind::Record, id, &bytes)?;
        let version = row.current.version();
        self.staged.extend(row.current.parts());
        for file in record
            .files()
            .iter()
            .filter(|f| record.uploaded(f.ticket.version()))
        {
            self.staged.extend(file.ticket.parts());
        }
        match index {
            Ok(i) => self.rows[i] = row,
            Err(i) => self.rows.insert(i, row),
        }
        if let Some(layout) = &mut self.pages {
            layout.slots = used;
            layout.terms = terms;
            layout.changed.insert(id);
        }
        self.bytes = cost;
        self.dirty = true;
        Ok(version)
    }
}
