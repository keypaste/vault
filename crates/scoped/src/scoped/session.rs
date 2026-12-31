//! The host chooses when to grant a group. The session keeps no secret for a locked group.
use super::{
    authority::{Checkpoint, Writers},
    envelope::{GroupKey, Id, Scope, Secret},
    group::Group,
    local::PersonalKey,
    publication::Prepared,
    record::Record,
    sign::SigningKey,
    status::LOCKED,
};
use crate::contract::Store;
use std::collections::BTreeMap;
use vault_base::{INVALID, Result};

/// Valid for exactly one opening. The token is local to a trusted host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub struct Handle {
    group: Id,
    opening: Id,
}
impl Handle {
    pub fn group(self) -> Id {
        self.group
    }
}

/// Locking does no I/O. Save work first and retain uncertain publication IDs for reconciliation.
#[must_use]
#[derive(Debug)]
pub struct Locked {
    pub group: Id,
    pub accepted: Option<Checkpoint>,
    pub pending: Option<Checkpoint>,
    pub had_unsaved_changes: bool,
}

struct Active {
    opening: Id,
    group: Group,
}

/// The trusted host selects the grants for this opening. Supply each pin independently.
pub struct LocalGrant<'a> {
    pub scope: Scope,
    pub wrapped: &'a [u8],
    pub writers: &'a Writers,
    pub checkpoint: Checkpoint,
}

/// Open groups for one owner and vault. A host can keep an independent session for a different task.
pub struct Session {
    owner: Id,
    vault: Id,
    groups: BTreeMap<Id, Active>,
}

impl Session {
    pub fn new(owner: Id, vault: Id) -> Result<Self> {
        if owner == vault {
            return Err(INVALID);
        }
        Ok(Self {
            owner,
            vault,
            groups: BTreeMap::new(),
        })
    }

    /// Open exactly the selected groups or leave the session unchanged. The personal
    /// key is consumed, so the session cannot open anything else after this call.
    pub fn unlock_selected(
        &mut self,
        store: &dyn Store,
        personal: PersonalKey,
        grants: &[LocalGrant<'_>],
    ) -> Result<Vec<Handle>> {
        if grants.is_empty() || grants.len() > 4096 {
            return Err(INVALID);
        }
        let mut candidate = Self::new(self.owner, self.vault)?;
        let mut handles = Vec::with_capacity(grants.len());
        for grant in grants {
            let scope = grant.scope;
            if scope.owner != self.owner
                || scope.vault != self.vault
                || self.groups.contains_key(&scope.group)
            {
                return Err(LOCKED);
            }
            let key = personal.open_group(grant.wrapped, scope)?;
            handles.push(candidate.unlock(store, &key, grant.writers.clone(), grant.checkpoint)?);
        }
        self.groups.append(&mut candidate.groups);
        Ok(handles)
    }

    /// Borrow a grant to install an independent, session-owned key allocation.
    /// Protect the grant separately and drop any unlocked copy after the call.
    /// This session cannot recall independently retained grants or delivered values.
    pub fn unlock(
        &mut self,
        store: &dyn Store,
        key: &GroupKey,
        writers: Writers,
        pin: Checkpoint,
    ) -> Result<Handle> {
        let scope = key.scope();
        if scope.owner != self.owner || scope.vault != self.vault {
            return Err(LOCKED);
        }
        if self.groups.contains_key(&scope.group) {
            return Err("already_open");
        }
        let opening = Id::random()?;
        let mut local = Secret::empty();
        local.0.copy_from_slice(key.key.0.as_slice());
        let group = Group::open(
            store,
            GroupKey {
                scope,
                key: local.into(),
            },
            writers,
            pin,
        )?;
        self.groups.insert(scope.group, Active { opening, group });
        Ok(Handle {
            group: scope.group,
            opening,
        })
    }

    /// List the current handles, including any the caller forgot to retain.
    pub fn opened(&self) -> impl Iterator<Item = Handle> + '_ {
        self.groups.iter().map(|(&group, active)| Handle {
            group,
            opening: active.opening,
        })
    }

    /// A read borrow prevents locking while an operation is still using the key.
    pub fn access(&self, handle: Handle) -> Result<&Group> {
        let active = self.groups.get(&handle.group).ok_or(LOCKED)?;
        if active.opening != handle.opening {
            return Err(LOCKED);
        }
        Ok(&active.group)
    }

    // No mutable Group escapes. Moving the key out would defeat locking.
    fn edit(&mut self, handle: Handle) -> Result<&mut Group> {
        let active = self.groups.get_mut(&handle.group).ok_or(LOCKED)?;
        if active.opening != handle.opening {
            return Err(LOCKED);
        }
        Ok(&mut active.group)
    }

    pub fn put(
        &mut self,
        handle: Handle,
        store: &dyn Store,
        signer: &SigningKey,
        row: &Record,
    ) -> Result<Id> {
        self.edit(handle)?.put(store, signer, row)
    }

    pub fn save(
        &mut self,
        handle: Handle,
        store: &dyn Store,
        writer: &SigningKey,
    ) -> Result<Checkpoint> {
        self.edit(handle)?.save(store, writer)
    }

    /// Keep the independent checkpoint pair durable before allowing publication.
    pub fn save_with(
        &mut self,
        handle: Handle,
        store: &dyn Store,
        writer: &SigningKey,
        retain: impl FnOnce(Prepared) -> Result<()>,
    ) -> Result<Checkpoint> {
        self.edit(handle)?.save_with(store, writer, retain)
    }

    pub fn resolve(&mut self, handle: Handle, store: &dyn Store) -> Result<bool> {
        self.edit(handle)?.resolve(store)
    }

    pub fn restore(
        &mut self,
        handle: Handle,
        store: &dyn Store,
        signer: &SigningKey,
        id: Id,
        expected: Id,
        prior: Id,
    ) -> Result<Id> {
        self.edit(handle)?
            .restore(store, signer, id, expected, prior)
    }

    /// Immediately release this group's keys and draft, even if the store is offline.
    pub fn lock(&mut self, handle: Handle) -> Result<Locked> {
        self.access(handle)?;
        let slot = self.groups.remove(&handle.group).ok_or(LOCKED)?;
        Ok(slot.close())
    }

    /// Discard all open drafts and release every group key this session holds.
    #[must_use]
    pub fn lock_all(&mut self) -> Vec<Locked> {
        std::mem::take(&mut self.groups)
            .into_values()
            .map(Active::close)
            .collect()
    }
}

impl Active {
    fn close(self) -> Locked {
        Locked {
            group: self.group.scope().group,
            accepted: self.group.checkpoint(),
            pending: self.group.pending(),
            had_unsaved_changes: self.group.is_dirty(),
        }
    }
}
