//! Change readership by publishing fresh encrypted copies of the reviewed contents.
use super::{
    archive::Pinned,
    authority::{Checkpoint, Writers},
    device,
    envelope::{GroupKey, Id, Scope, Secret},
    group::Group,
    local::PersonalKey,
    metadata::ItemKind,
    order,
    publication::Prepared,
    record::Record,
    sign::SigningKey,
    version::{ObjectKind, Ticket},
    wire,
};
use crate::contract::Store;
use std::collections::{HashMap, HashSet};
use vault_base::STALE;
use vault_base::{INVALID, Result, UNSUPPORTED};

/// A reviewed previous record version with an explicit list of (file ID, file version).
/// An empty list discloses no prior files.
pub struct SelectedRevision {
    pub record: Id,
    pub revision: Id,
    pub files: Vec<(Id, Id)>,
}

/// Applies to every holder of the next generation. Earlier holders keep their old copies.
#[derive(Default, Clone, Copy)]
pub enum Disclosure<'a> {
    /// Live values and attachments only. Prior spellings and Trash stay behind.
    #[default]
    Current,
    /// Current contents plus the specified revisions of active items.
    Selected(&'a [SelectedRevision]),
    /// Preserve all versions, files, Trash and earlier names for a continuing audience.
    All,
}

// One cached replacement per immutable source version, discarded at the next record.
type Renewals = HashMap<Id, ([u8; 32], Ticket)>;

#[derive(Clone, Copy)]
pub(super) struct RekeyStores<'a> {
    pub(super) source: &'a dyn Store,
    pub(super) destination: &'a dyn Store,
}

impl<'a> RekeyStores<'a> {
    fn in_place(store: &'a dyn Store) -> Self {
        Self {
            source: store,
            destination: store,
        }
    }
}
type Selections<'a> = HashMap<(Id, Id), &'a [(Id, Id)]>;

impl<'a> Disclosure<'a> {
    fn selections(self) -> Result<Selections<'a>> {
        let mut selections = HashMap::new();
        if let Self::Selected(versions) = self {
            if versions.is_empty() || versions.len() > 16384 {
                return Err(INVALID);
            }
            for selected in versions {
                if selected.files.len() > super::attachment::MAX_FILES
                    || selections
                        .insert(
                            (selected.record, selected.revision),
                            selected.files.as_slice(),
                        )
                        .is_some()
                {
                    return Err(INVALID);
                }
            }
        }
        Ok(selections)
    }
}

/// A new group key must be recoverable by the host before the head moves.
/// Keep the old checkpoint and grant if continuing readers need the previous archive.
#[must_use]
pub struct Rotation {
    next: Group,
    publisher: [u8; 32],
}

/// One verified version and its freshly signed replacement. This is a provisional
/// observation by the host. Each signature covers its own ticket only.
///
/// Protect any retained pairs like the original index. Bind them to both trusted
/// checkpoints in the host journal and accept them only on confirmed publication.
/// A file version shared by several revisions is reported once per record.
pub struct Renewal<'a> {
    pub record: Id,
    pub source: Scope,
    pub previous: &'a Ticket,
    pub destination: Scope,
    pub replacement: &'a Ticket,
}

impl Group {
    /// Start from a clean, independently pinned group. Copy only the authorized audience's data.
    pub fn rotate(
        &self,
        store: &dyn Store,
        authority: &SigningKey,
        writers: Writers,
        access: Disclosure<'_>,
    ) -> Result<Rotation> {
        let next = self.rotated(store, authority, writers, authority, access)?;
        Ok(Rotation {
            next,
            publisher: authority.writer(),
        })
    }

    /// Copy all history, Trash, conflicts and attachments for a continuing audience.
    /// An error from the host stops staging without moving the head. See [Renewal].
    pub fn rotate_all_with(
        &self,
        store: &dyn Store,
        authority: &SigningKey,
        writers: Writers,
        mut retain: impl FnMut(Renewal<'_>) -> Result<()>,
    ) -> Result<Rotation> {
        let next = self.rotated_with(
            store,
            authority,
            writers,
            authority,
            Disclosure::All,
            &mut retain,
        )?;
        Ok(Rotation {
            next,
            publisher: authority.writer(),
        })
    }

    pub(super) fn rotated(
        &self,
        store: &dyn Store,
        authority: &SigningKey,
        writers: Writers,
        signer: &SigningKey,
        access: Disclosure<'_>,
    ) -> Result<Group> {
        self.rotated_with(store, authority, writers, signer, access, &mut |_| Ok(()))
    }

    pub(super) fn rotated_with(
        &self,
        store: &dyn Store,
        authority: &SigningKey,
        writers: Writers,
        signer: &SigningKey,
        access: Disclosure<'_>,
        retain: &mut dyn FnMut(Renewal<'_>) -> Result<()>,
    ) -> Result<Group> {
        self.ensure_current(store)?;
        self.writers.check(&authority.writer())?;
        writers.check(&signer.writer())?;

        let mut selected = access.selections()?;
        let mut scope = self.scope();
        scope.generation = scope.generation.checked_add(1).ok_or(UNSUPPORTED)?;
        let key = GroupKey {
            scope,
            key: Secret::random()?.into(),
        };
        let mut next = self.successor(key, writers)?;
        if matches!(access, Disclosure::All) {
            self.renew_all(RekeyStores::in_place(store), &mut next, signer, retain)?;
            self.ensure_current(store)?;
            return Ok(next);
        }
        self.require_resolved()?;
        let selected_records = selected.keys().map(|&(id, _)| id).collect::<HashSet<_>>();
        for entry in &self.rows {
            if entry.trashed {
                continue;
            }
            let id = entry.current.id();
            let entry = if selected_records.contains(&id) {
                entry.expanded(&self.key, store)?
            } else {
                std::borrow::Cow::Borrowed(entry)
            };
            let mut previous = None;
            let mut renewed = Renewals::new();
            for old in &entry.history {
                let Some(requested) = selected.remove(&(id, old.version())) else {
                    continue;
                };
                let mut row = self.read_ticket(store, &entry, old)?;
                if matches!(row.metadata().kind, ItemKind::TrashFolder) {
                    return Err(INVALID);
                }
                {
                    let mut required = requested.iter().copied().collect::<HashSet<_>>();
                    if required.len() != requested.len() {
                        return Err(INVALID);
                    }
                    row.files_mut()
                        .retain(|f| required.remove(&(f.ticket.id(), f.ticket.version())));
                    if !required.is_empty() {
                        return Err("missing_file_version");
                    }
                }
                row.for_generation(previous, false);
                previous = Some(self.copy_revision(store, &mut next, signer, row, &mut renewed)?);
            }
            let mut row = self.read(store, id)?;
            if row.metadata().kind == ItemKind::TrashFolder {
                if previous.is_some() {
                    return Err(INVALID);
                }
                continue;
            }
            row.for_generation(previous, false);
            self.copy_revision(store, &mut next, signer, row, &mut renewed)?;
        }
        if !selected.is_empty() {
            return Err("missing_version");
        }
        self.ensure_current(store)?;
        Ok(next)
    }

    // A full rekey preserves unresolved choices, including when the owner changes password.
    pub(super) fn renew_all(
        &self,
        stores: RekeyStores<'_>,
        next: &mut Group,
        signer: &SigningKey,
        retain: &mut dyn FnMut(Renewal<'_>) -> Result<()>,
    ) -> Result<()> {
        let mut rows = Vec::with_capacity(self.rows.len());
        let mut staged = HashSet::new();
        let mut versions = HashSet::new();
        for entry in &self.rows {
            let mut renewed = Renewals::new();
            let entry = entry.checked_versions(&self.key, stores.source, &mut versions)?;
            rows.push(order::renewed(&entry, |old| {
                let mut row = self.read_ticket(stores.source, &entry, old)?;
                self.renew_files(stores, next, signer, &mut row, &mut renewed, retain)?;
                for file in row.files() {
                    staged.extend(file.ticket.parts());
                }
                let fresh = next.key.stage_version(
                    stores.destination,
                    signer,
                    ObjectKind::Record,
                    row.id(),
                    &wire::encode(next.format().bodies(), &row)?,
                )?;
                staged.extend(fresh.parts());
                retain(Renewal {
                    record: row.id(),
                    source: self.scope(),
                    previous: old,
                    destination: next.scope(),
                    replacement: &fresh,
                })?;
                Ok(fresh)
            })?);
        }
        next.install_generation(rows, staged)
    }

    fn copy_revision(
        &self,
        store: &dyn Store,
        next: &mut Group,
        signer: &SigningKey,
        mut row: Record,
        renewed: &mut Renewals,
    ) -> Result<Id> {
        self.renew_files(
            RekeyStores::in_place(store),
            next,
            signer,
            &mut row,
            renewed,
            &mut |_| Ok(()),
        )?;
        next.put(store, signer, &row)
    }

    fn renew_files(
        &self,
        stores: RekeyStores<'_>,
        next: &Group,
        signer: &SigningKey,
        row: &mut Record,
        renewed: &mut Renewals,
        retain: &mut dyn FnMut(Renewal<'_>) -> Result<()>,
    ) -> Result<()> {
        for index in 0..row.files().len() {
            let old = &row.files()[index].ticket;
            let digest = old.file_fingerprint()?;
            let ticket = if let Some((existing, copy)) = renewed.get(&old.version()) {
                if *existing != digest {
                    return Err(INVALID);
                }
                copy.clone()
            } else {
                let data = self.read_file(stores.source, row, old.id())?;
                let fresh = next.key.stage_version(
                    stores.destination,
                    signer,
                    ObjectKind::File,
                    old.id(),
                    &data,
                )?;
                retain(Renewal {
                    record: row.id(),
                    source: self.scope(),
                    previous: old,
                    destination: next.scope(),
                    replacement: &fresh,
                })?;
                renewed.insert(old.version(), (digest, fresh.clone()));
                fresh
            };
            let version = ticket.version();
            row.files_mut()[index].ticket = ticket;
            row.note_file(version);
        }
        Ok(())
    }
}

impl Rotation {
    pub fn scope(&self) -> Scope {
        self.next.scope()
    }

    /// Persist the encrypted local grant before publication. It has no signing authority.
    pub fn wrap_local(&self, personal: &PersonalKey) -> Result<Vec<u8>> {
        personal.wrap_group(&self.next.key)
    }

    /// Verify the restored local envelope against the staged index before moving the head.
    /// The caller is responsible for durable storage of that envelope and the returned pin.
    pub fn publish(
        &mut self,
        store: &dyn Store,
        signer: &SigningKey,
        personal: &PersonalKey,
        saved_grant: &[u8],
    ) -> Result<Checkpoint> {
        self.publish_with(store, signer, personal, saved_grant, |_| Ok(()))
    }

    /// Journal both checkpoints together with their independently stored grants.
    pub fn publish_with(
        &mut self,
        store: &dyn Store,
        signer: &SigningKey,
        personal: &PersonalKey,
        saved_grant: &[u8],
        retain: impl FnOnce(Prepared) -> Result<()>,
    ) -> Result<Checkpoint> {
        if signer.writer() != self.publisher {
            return Err("wrong_publisher");
        }
        if !self.next.is_dirty() {
            return Err("already_published");
        }
        let saved = personal.open_group(saved_grant, self.scope())?;
        let pin = self.next.prepare_update(store, signer)?;
        let view = Pinned {
            allow_staged: true,
            store,
            group: self.scope().group,
            pin,
        };
        Group::open(&view, saved, self.next.writers.clone(), pin)?;
        retain(Prepared {
            namespace: self.scope().group,
            base: self.next.checkpoint(),
            candidate: pin,
        })?;
        self.next.publish_candidate(store, pin)
    }

    pub fn pending(&self) -> Option<Checkpoint> {
        self.next.pending()
    }

    pub fn resolve(&mut self, store: &dyn Store) -> Result<bool> {
        self.next.resolve(store)
    }

    /// The host authenticates the recipient and approver independently. Never issue to a
    /// newly added reader from an earlier generation. Make a new rotation for each change.
    pub fn for_device(
        &self,
        store: &dyn Store,
        recipient: &[u8; 1216],
        approver: &SigningKey,
    ) -> Result<Vec<u8>> {
        if self.next.is_dirty() {
            return Err("unpublished_rotation");
        }
        self.next.ensure_current(store)?;
        let pin = self.next.checkpoint().ok_or(STALE)?;
        let packet = device::deliver(&self.next.key, pin, recipient, approver)?;
        self.next.ensure_current(store)?;
        Ok(packet)
    }
}

/// A credential the host cannot rotate. Protecting the local copy with new factors
/// leaves the underlying group secret unchanged. Previous holders retain access.
#[must_use = "warn that copies of this grant still open future saves until the owner rotates it"]
pub struct UnchangedGrant {
    pub scope: Scope,
    pub wrapped: Vec<u8>,
}

impl UnchangedGrant {
    pub const WARNING: &str = "Old copies can still open future changes in this shared group until its owner replaces the group key.";
}

impl PersonalKey {
    /// Move a shared grant between two independently unlocked personal keys for the same vault.
    pub fn retain_shared(
        &self,
        bytes: &[u8],
        scope: Scope,
        new: &PersonalKey,
    ) -> Result<UnchangedGrant> {
        let grant = self.open_group(bytes, scope)?;
        Ok(UnchangedGrant {
            scope,
            wrapped: new.wrap_group(&grant)?,
        })
    }
}

#[cfg(test)]
mod tests;
