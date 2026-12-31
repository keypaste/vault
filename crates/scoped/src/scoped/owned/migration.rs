//! A profile conversion starts a new lineage in a separate private store.
use super::{Catalog, OwnedVault, Publication, replica::SavedView};
use crate::{
    contract::Store,
    scoped::{
        archive::Pinned, format::Format, group::Group, index::Entry, local::Factors, order,
        rotation::Renewal, sign::SigningKey, version::ObjectKind, wire,
    },
};
use std::collections::HashSet;
use vault_base::{INVALID, Result, STALE};

#[cfg(test)]
mod tests;

impl OwnedVault<'_> {
    /// Stage a verified conversion from Scoped 3 into a fresh private store.
    /// Set a journal and call [Self::publish] to accept the new catalog.
    ///
    /// Record and file versions keep their identities, keys, proofs and encrypted
    /// bodies. The converted groups begin new ancestry. Merge older replicas before
    /// converting, then make new replicas from the same converted checkpoint.
    pub fn migrate_to_paged<'a>(
        &self,
        destination: &'a dyn Store,
        factors: &Factors<'_>,
    ) -> Result<OwnedVault<'a>> {
        self.convert(destination, factors, Format::Scoped4, &mut |_| Ok(()))
    }

    /// Convert a saved Scoped 3, Scoped 4, CBOR records or Scoped 5 catalog into
    /// a fresh CompactLogin store. Save drafts and reconcile replicas first.
    /// Group access, file tickets and byte-identical record versions stay intact.
    /// Each changed encoding gets a fresh version, key and signature. Its [Renewal]
    /// is provisional until the new catalog is published and confirmed.
    ///
    /// Install the journal on the returned draft and call [Self::publish].
    /// Keep the original. Verify the new copy before switching all replicas.
    pub fn migrate_to_compact<'a>(
        &self,
        destination: &'a dyn Store,
        factors: &Factors<'_>,
        mut retain: impl FnMut(Renewal<'_>) -> Result<()>,
    ) -> Result<OwnedVault<'a>> {
        self.convert(destination, factors, Format::CompactLogin, &mut retain)
    }

    fn convert<'a>(
        &self,
        destination: &'a dyn Store,
        factors: &Factors<'_>,
        target: Format,
        retain: &mut dyn FnMut(Renewal<'_>) -> Result<()>,
    ) -> Result<OwnedVault<'a>> {
        let source = self.current()?;
        match (self.format(), target) {
            (Format::Scoped3, Format::Scoped4)
            | (
                Format::Scoped3 | Format::Scoped4 | Format::CborRecords | Format::Scoped5,
                Format::CompactLogin,
            ) => {}
            _ => return Err(INVALID),
        }
        if self.historical()
            || destination.historical()
            || destination.head(&self.vault().hex())?.is_some()
        {
            return Err(STALE);
        }
        let mut catalog = Catalog::decode(
            &self.get_published(&source.address())?,
            self.owner(),
            self.vault(),
            source,
        )?;
        let (personal, signer) = self.credentials(factors)?;
        let copying = SavedView {
            source: self,
            destination: Some(destination),
        };
        for grant in &mut catalog.grants {
            let group = self.open_group(grant, &personal)?;
            let rows = if target == Format::Scoped4 {
                group.verify_all(&copying)?;
                group.rows
            } else {
                compact_rows(&group, self, destination, &signer, retain)?
            };
            let mut fresh = Group::with_format(group.key, group.writers, target);
            fresh.replace_rows(rows)?;
            fresh.check_resolution_space(destination)?;
            grant.checkpoint = fresh.prepare_update(destination, &signer)?;
            let view = Pinned {
                store: destination,
                group: grant.scope.group,
                pin: grant.checkpoint,
                allow_staged: true,
            };
            let checked = Group::open(&view, fresh.key, fresh.writers, grant.checkpoint)?;
            if checked.format() != target {
                return Err(INVALID);
            }
            checked.verify_all(&view)?;
        }
        drop(personal);
        catalog.format = target;
        let candidate = catalog.stage(destination, &signer)?;
        self.current()?;
        Ok(OwnedVault {
            local: destination,
            catalog,
            publication: Publication::Staged(candidate),
            journal: None,
        })
    }
}

fn compact_rows(
    group: &Group,
    source: &dyn Store,
    destination: &dyn Store,
    signer: &SigningKey,
    retain: &mut dyn FnMut(Renewal<'_>) -> Result<()>,
) -> Result<Vec<Entry>> {
    let committed = SavedView {
        source,
        destination: None,
    };
    let copying = SavedView {
        source,
        destination: Some(destination),
    };
    let target = Format::CompactLogin.bodies();
    let mut versions = HashSet::new();
    let mut rows = Vec::with_capacity(group.len());
    for entry in &group.rows {
        let entry = entry.checked_versions(&group.key, &committed, &mut versions)?;
        let mut files = HashSet::new();
        rows.push(order::renewed(&entry, |previous| {
            let row = group.read_ticket(&committed, &entry, previous)?;
            for file in row.files() {
                if files.insert(file.ticket.file_fingerprint()?) {
                    group.read_file(&copying, &row, file.ticket.id())?;
                }
            }
            let encoded = wire::encode(target, &row)?;
            if group.has_cbor_records() && encoded.len() == previous.length() {
                let original = group.key.version_key(previous)?.read(&committed)?;
                if original.as_slice() == &*encoded {
                    for part in previous.parts() {
                        copying.get(&part.hex())?;
                    }
                    return Ok(previous.clone());
                }
            }
            let replacement = group.key.stage_version(
                destination,
                signer,
                ObjectKind::Record,
                row.id(),
                &encoded,
            )?;
            drop(encoded);
            let bytes = group.key.version_key(&replacement)?.read(destination)?;
            let check = wire::decode(target, bytes, row.id(), replacement.version())?;
            if check.contents() != row.contents() {
                return Err(INVALID);
            }
            retain(Renewal {
                record: row.id(),
                source: group.scope(),
                previous,
                destination: group.scope(),
                replacement: &replacement,
            })?;
            Ok(replacement)
        })?);
    }
    Ok(rows)
}
