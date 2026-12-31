//! Open a specific record or borrow a current field using the authenticated index.
use super::Group;
use crate::{
    contract::Store,
    scoped::{
        envelope::Id, index::Entry, metadata::Reference, record::Record, status::LOCKED,
        version::Ticket, wire,
    },
};
use std::borrow::Cow;
use vault_base::{INVALID, Result, STALE};

impl Group {
    /// Check the target of one link without following any chain or guessing by name.
    /// Pass the result to [`Self::with_value`] for current-only use. Historical reads are explicit.
    pub fn check_reference(&self, store: &dyn Store, target: Reference) -> Result<Id> {
        if self.scope().group != target.group {
            return Err(LOCKED);
        }
        if store.historical() || self.is_dirty() {
            return Err(STALE);
        }
        let revision = self.current(store, target.record)?;
        if self.entry(target.record)?.trashed {
            return Err("record_in_trash");
        }
        if let Some(field) = target.field {
            self.read_version(store, target.record, revision)?
                .field_info(field)?;
        }
        Ok(revision)
    }

    fn ticket(&self, store: &dyn Store, id: Id, version: Id) -> Result<Cow<'_, Ticket>> {
        let entry = self.entry(id)?;
        if let Some(ticket) = entry
            .tips()
            .chain(&entry.history)
            .find(|t| t.version() == version)
        {
            return Ok(Cow::Borrowed(ticket));
        }
        let mut found = None;
        entry.visit_prior(&self.key, store, |ticket, _| {
            if ticket.version() == version {
                found = Some(ticket);
            }
        })?;
        found.map(Cow::Owned).ok_or("missing_version")
    }

    /// Verify authorship from the index alone without decrypting the record.
    pub fn author(&self, store: &dyn Store, id: Id, version: Id) -> Result<[u8; 32]> {
        self.ensure_current(store)?;
        let writer = self
            .ticket(store, id, version)?
            .verify_author(self.scope())?;
        self.ensure_current(store)?;
        self.writers.check(&writer)?;
        Ok(writer)
    }

    pub fn read(&self, store: &dyn Store, id: Id) -> Result<Record> {
        let entry = self.entry(id)?;
        self.read_ticket(store, entry, entry.single()?)
    }

    /// Open one record body. Older revisions can require the record’s history index.
    pub fn read_version(&self, store: &dyn Store, id: Id, version: Id) -> Result<Record> {
        self.ensure_current(store)?;
        let ticket = self.ticket(store, id, version)?;
        self.read_ticket(store, self.entry(id)?, &ticket)
    }

    pub(in crate::scoped) fn read_ticket(
        &self,
        store: &dyn Store,
        entry: &Entry,
        ticket: &Ticket,
    ) -> Result<Record> {
        self.ensure_current(store)?;
        let id = ticket.id();
        let version = ticket.version();
        self.writers.check(&ticket.writer())?;
        let record = wire::decode(
            self.format().bodies(),
            self.key.version_key(ticket)?.read(store)?,
            id,
            version,
        )?;
        if entry.alternatives.is_empty()
            && version == entry.current.version()
            && (record.search() != &entry.search
                || record.metadata().trash.is_some() != entry.trashed)
        {
            return Err(INVALID);
        }
        self.ensure_current(store)?;
        Ok(record)
    }

    /// Borrow one field of the specified saved current revision for a single synchronous use.
    /// Authorization, the result and any copies made by the caller remain the host's responsibility.
    ///
    /// ```compile_fail
    /// # use vault_scoped as vault;
    /// use vault::scoped::{Group, Id, Store};
    /// fn retain(group: &Group, store: &dyn Store, row: Id, revision: Id, field: Id) {
    ///     let borrowed = group.with_value(store, row, revision, field, |value| value).unwrap();
    ///     println!("{}", borrowed.len());
    /// }
    /// ```
    pub fn with_value<T>(
        &self,
        store: &dyn Store,
        id: Id,
        version: Id,
        field: Id,
        use_value: impl FnOnce(&[u8]) -> T,
    ) -> Result<T> {
        if store.historical() || self.is_dirty() || self.current(store, id)? != version {
            return Err(STALE);
        }
        if self.entry(id)?.trashed {
            return Err("record_in_trash");
        }
        let record = self.read_version(store, id, version)?;
        Ok(use_value(record.value(field)?))
    }
}
