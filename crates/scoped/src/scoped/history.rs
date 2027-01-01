//! Explicit history reads and an optional walk of the signed contents.
use super::{envelope::Id, group::Group, sign::SigningKey, version::Ticket};
use crate::contract::Store;
use vault_base::{INVALID, Result, STALE};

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
        self.inspect_versions(store, &mut Default::default(), None, |issue| {
            Err(issue.reason)
        })
        .map(drop)
    }

    /// Best-effort full inspection of this version. A changed head invalidates the report.
    /// Only one record and at most one of its files need to be open at once.
    pub fn check_all(
        &self,
        store: &dyn Store,
        mut report: impl FnMut(Issue),
    ) -> Result<Inspection> {
        self.inspect_versions(store, &mut Default::default(), None, |issue| {
            report(issue);
            Ok(())
        })
    }

    pub(super) fn inspect_versions(
        &self,
        store: &dyn Store,
        versions: &mut std::collections::HashSet<Id>,
        accepted: Option<(&Group, &dyn Store)>,
        mut report: impl FnMut(Issue) -> Result<()>,
    ) -> Result<Inspection> {
        self.ensure_current(store)?;
        let mut counts = Inspection {
            records: self.len(),
            ..Default::default()
        };
        for entry in &self.rows {
            let entry = entry.checked_versions(&self.key, store, versions)?;
            let base = accepted
                .map(|(prior, source)| {
                    let before = prior.entry(entry.current.id())?;
                    let known: std::collections::HashSet<_> =
                        before.versions().map(Ticket::version).collect();
                    Ok((prior, source, before, known))
                })
                .transpose()?;
            let mut inherited = false;
            // Rotation reuses each immutable file version within this record.
            let mut files = std::collections::HashMap::new();
            for ticket in entry.versions() {
                let record = ticket.id();
                let revision = ticket.version();
                // The caller has proved equality of the complete signed tickets against a trusted base.
                if base
                    .as_ref()
                    .is_some_and(|(_, _, _, known)| known.contains(&revision))
                {
                    continue;
                }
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
                // Read the prior signed record only when a new revision actually refers to files.
                if !inherited
                    && !contents.files().is_empty()
                    && let Some((prior, source, before, _)) = &base
                {
                    for tip in before.tips() {
                        let old = prior.read_ticket(*source, before, tip)?;
                        for file in old.files() {
                            let digest = file.ticket.file_fingerprint()?;
                            let cached = files
                                .entry(file.ticket.version())
                                .or_insert((digest, Ok(())));
                            if cached.0 != digest {
                                return Err(INVALID);
                            }
                        }
                    }
                    inherited = true;
                }
                for file in contents.files() {
                    counts.files += 1;
                    let id = file.ticket.id();
                    let digest = file.ticket.file_fingerprint()?;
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
