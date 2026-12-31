//! Explicit history reads and an optional walk of the signed contents.
use super::{Group, Id, Record, SigningKey, Store, Ticket, index::Entry};
use crate::{INVALID, Result, recovery::STALE};
use std::borrow::Cow;

/// A problem with one object. The identifiers can themselves be sensitive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issue {
    pub record: Id,
    pub revision: Id,
    pub file: Option<Id>,
    pub reason: &'static str,
}

/// Counts record revisions and file references, including repeated references.
/// Files attached to unreadable records cannot be enumerated.
#[derive(Default, Debug, PartialEq, Eq)]
pub struct Inspection {
    pub records: usize,
    pub revisions: usize,
    pub files: usize,
    pub issues: usize,
}

impl Group {
    /// Prior versions in causal order, with concurrent versions ordered by ID.
    /// Use [Self::conflicts] for unresolved tips. Listing opens no record or file.
    pub fn history(&self, store: &dyn Store, id: Id) -> Result<Vec<Id>> {
        self.ensure_current(store)?;
        let entry = self.entry(id)?;
        let mut versions = Vec::with_capacity(entry.past_len());
        entry.visit_prior(&self.key, store, |ticket, _| {
            versions.push(ticket.version())
        })?;
        versions.extend(entry.history.iter().map(Ticket::version));
        self.ensure_current(store)?;
        Ok(versions)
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

    /// Open one record body. Older revisions can require the record’s history index.
    pub fn read_version(&self, store: &dyn Store, id: Id, version: Id) -> Result<Record> {
        self.ensure_current(store)?;
        let ticket = self.ticket(store, id, version)?;
        self.read_ticket(store, self.entry(id)?, &ticket)
    }

    pub(super) fn read_ticket(
        &self,
        store: &dyn Store,
        entry: &Entry,
        ticket: &Ticket,
    ) -> Result<Record> {
        self.ensure_current(store)?;
        let id = ticket.id();
        let version = ticket.version();
        self.writers.check(&ticket.writer())?;
        let record = Record::decode(self.key.version_key(ticket)?.read(store)?, id, version)?;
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

    /// Restore the selected values and files as a new revision. Retain prior spellings so
    /// the host can continue to recognize restricted fields after a rename or restore.
    pub fn restore(
        &mut self,
        store: &dyn Store,
        signer: &SigningKey,
        id: Id,
        expected: Id,
        prior: Id,
    ) -> Result<Id> {
        if expected == prior || self.current(store, id)? != expected {
            return Err(STALE);
        }
        // Preserve reservations or refuse the restore without changing the reviewed contents.
        let present = self.read_version(store, id, expected)?;
        let aliases = present.names_for_restore();
        let withheld = present.names_withheld();
        let existing = zeroize::Zeroizing::new(
            present
                .imported_ids()
                .map(|(name, field)| (name.to_owned(), field.map(|id| *id.bytes())))
                .collect::<Vec<_>>(),
        );
        drop(present);
        let mut chosen = self.read_version(store, id, prior)?;
        chosen.retain_names(&aliases, withheld)?;
        let mut restored = chosen
            .imported_ids()
            .collect::<std::collections::HashMap<_, _>>();
        if existing.iter().any(|(name, field)| {
            restored
                .remove(name.as_str())
                .is_none_or(|prior| prior.as_ref().map(Id::bytes) != field.as_ref())
        }) {
            return Err("external_id_conflict");
        }
        // An unmatched active ID could have been retired in the withheld history.
        if withheld && restored.values().any(Option::is_some) {
            return Err("external_id_history_withheld");
        }
        drop(restored);
        for attachment in chosen.files() {
            self.read_file(store, &chosen, attachment.ticket.id())?;
        }
        chosen.restore_over(expected);
        self.put(store, signer, &chosen)
    }

    pub(super) fn verify_all(&self, store: &dyn Store) -> Result<()> {
        self.inspect_versions(store, |issue| Err(issue.reason))
            .map(drop)
    }

    /// Best-effort full inspection of this version. A changed head invalidates the report.
    /// Only one record and at most one of its files need to be open at once.
    pub fn check_all(
        &self,
        store: &dyn Store,
        mut report: impl FnMut(Issue),
    ) -> Result<Inspection> {
        self.inspect_versions(store, |issue| {
            report(issue);
            Ok(())
        })
    }

    fn inspect_versions(
        &self,
        store: &dyn Store,
        mut report: impl FnMut(Issue) -> Result<()>,
    ) -> Result<Inspection> {
        self.ensure_current(store)?;
        let mut counts = Inspection {
            records: self.len(),
            ..Default::default()
        };
        let mut versions = std::collections::HashSet::new();
        for entry in &self.rows {
            let entry = entry.checked_versions(&self.key, store, &mut versions)?;
            // Rotation reuses each immutable file version within this record.
            let mut files = std::collections::HashMap::new();
            for ticket in entry.versions() {
                let record = ticket.id();
                let revision = ticket.version();
                counts.revisions += 1;
                let contents = match self.read_ticket(store, &entry, ticket) {
                    Ok(contents) => contents,
                    Err(reason) => {
                        self.ensure_current(store)?;
                        report(Issue {
                            record,
                            revision,
                            file: None,
                            reason,
                        })?;
                        counts.issues += 1;
                        continue;
                    }
                };
                for file in contents.files() {
                    counts.files += 1;
                    let id = file.ticket.id();
                    let digest = file.ticket.fingerprint()?;
                    // One authenticated read covers identical references within this inspection.
                    let (known, verified) =
                        files.entry(file.ticket.version()).or_insert_with(|| {
                            (digest, self.read_file(store, &contents, id).map(drop))
                        });
                    let result = if *known == digest {
                        *verified
                    } else {
                        Err(INVALID)
                    };
                    if let Err(reason) = result {
                        self.ensure_current(store)?;
                        report(Issue {
                            record,
                            revision,
                            file: Some(id),
                            reason,
                        })?;
                        counts.issues += 1;
                    }
                }
            }
        }
        self.ensure_current(store)?;
        Ok(counts)
    }
}
