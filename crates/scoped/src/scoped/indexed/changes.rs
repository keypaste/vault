//! Changes stay private until the immutable packets pass read-back and the old head matches.
use super::{IndexedGroup, Root};
use crate::{
    contract::Store,
    scoped::{
        archive::Pinned,
        authority::{Checkpoint, Writers},
        envelope::{GroupKey, Id},
        format::Pages,
        group::Group,
        merge::review::Conflict,
        publication::Prepared,
        record::Record,
        sign::SigningKey,
    },
};
use std::collections::HashSet;
use vault_base::{COMMIT_UNCERTAIN, INVALID, Result, STALE};

impl IndexedGroup {
    fn edit(
        &mut self,
        store: &dyn Store,
        id: Id,
        apply: impl FnOnce(&mut Group) -> Result<Id>,
    ) -> Result<Id> {
        if store.historical() {
            return Err(STALE);
        }
        let mut draft = self.record(store, id)?;
        let revision = apply(&mut draft)?;
        let row = draft.rows.pop().ok_or(INVALID)?;
        if row.current.id() != id || !draft.rows.is_empty() {
            return Err(INVALID);
        }
        self.changes.insert(id, row);
        Ok(revision)
    }
    /// Stage this record and retain its exact field and revision identities.
    pub fn put(&mut self, store: &dyn Store, signer: &SigningKey, row: &Record) -> Result<Id> {
        self.edit(store, row.id(), |group| group.put(store, signer, row))
    }
    pub fn attach(
        &self,
        store: &dyn Store,
        signer: &SigningKey,
        row: &mut Record,
        name: &str,
        data: &[u8],
    ) -> Result<Id> {
        if store.historical() {
            return Err(STALE);
        }
        self.record(store, row.id())?
            .attach(store, signer, row, name, data)
    }
    pub fn replace_file(
        &self,
        store: &dyn Store,
        signer: &SigningKey,
        row: &mut Record,
        id: Id,
        data: &[u8],
    ) -> Result<Id> {
        if store.historical() {
            return Err(STALE);
        }
        self.record(store, row.id())?
            .replace_file(store, signer, row, id, data)
    }
    /// Restore the exact reviewed revision as a new version.
    pub fn restore(
        &mut self,
        store: &dyn Store,
        signer: &SigningKey,
        id: Id,
        current: Id,
        prior: Id,
    ) -> Result<Id> {
        self.edit(store, id, |group| {
            group.restore(store, signer, id, current, prior)
        })
    }
    pub fn resolve_conflict(
        &mut self,
        store: &dyn Store,
        signer: &SigningKey,
        reviewed: &Conflict,
        choice: Id,
    ) -> Result<Id> {
        self.resolve_retiring(store, signer, reviewed, choice, &[])
    }

    /// Resolve the exact reviewed tips and retire only the listed ambiguous external IDs.
    pub fn resolve_retiring(
        &mut self,
        store: &dyn Store,
        signer: &SigningKey,
        reviewed: &Conflict,
        choice: Id,
        retire: &[&str],
    ) -> Result<Id> {
        self.edit(store, reviewed.record, |group| {
            group.resolve_retiring(store, signer, reviewed, choice, retire)
        })
    }

    fn prepare(&self, store: &dyn Store, signer: &SigningKey) -> Result<Root> {
        self.writers.check(&signer.writer())?;
        let mut changes = self.changes.clone();
        for row in changes.values_mut() {
            row.archive(Pages::CompactLogin, store, &self.key, &mut HashSet::new())?;
        }
        let tree = self.tree(store).replace(self.root.tree, changes)?;
        Ok(Root {
            parent: self.pin,
            merged: self.merge_parent,
            renewed_from: self.root.renewed_from.filter(|_| self.pin.is_none()),
            tree,
        })
    }

    fn accept(&mut self, pin: Checkpoint, root: Root) {
        self.pin = Some(pin);
        self.root = root;
        self.changes.clear();
        self.merge_parent = None;
        self.repairing = false;
        self.pending = None;
    }

    pub fn save(&mut self, store: &dyn Store, signer: &SigningKey) -> Result<Checkpoint> {
        self.save_with(store, signer, |_| Ok(()))
    }
    /// Persist both possible checkpoints outside the store before publication.
    pub fn save_with(
        &mut self,
        store: &dyn Store,
        signer: &SigningKey,
        retain: impl FnOnce(Prepared) -> Result<()>,
    ) -> Result<Checkpoint> {
        if store.historical() {
            return Err(STALE);
        }
        self.ensure_current(store)?;
        if !self.is_dirty()
            && let Some(pin) = self.pin
        {
            return Ok(pin);
        }
        let root = self.prepare(store, signer)?;
        let candidate = root.stage(store, &self.key, &self.writers, signer)?;
        let namespace = self.scope().group;
        // Reopen the staged bytes and verify the exact signed successor before moving the head.
        let view = Pinned {
            store,
            group: namespace,
            pin: candidate,
            allow_staged: true,
        };
        let checked = Self::open(&view, self.key.clone(), self.writers.clone(), candidate)?;
        checked.check_change(&view, self.pin.map(|pin| (store, pin)))?;
        if self.repairing && checked.check_all(&view, |_| {})?.issues != 0 {
            return Err(INVALID);
        }
        self.ensure_current(store)?;
        retain(Prepared {
            namespace,
            base: self.pin,
            candidate,
        })?;
        match store.compare_exchange(
            &namespace.hex(),
            self.pin.map(Checkpoint::address).as_deref(),
            &candidate.address(),
        ) {
            Ok(()) => {
                self.accept(candidate, root);
                Ok(candidate)
            }
            Err(COMMIT_UNCERTAIN) => {
                self.pending = Some((candidate, root));
                Err(COMMIT_UNCERTAIN)
            }
            Err(error) => Err(error),
        }
    }

    /// Recover an interrupted publication with the host's independently durable intent.
    /// A new head must still pass the same verification as it did before publication.
    pub fn resume(
        store: &dyn Store,
        key: GroupKey,
        writers: Writers,
        prepared: Prepared,
    ) -> Result<Option<Self>> {
        if store.historical()
            || prepared.namespace != key.scope().group
            || prepared.base == Some(prepared.candidate)
        {
            return Err(INVALID);
        }
        let visible = prepared.observed(store)?;
        let opened = visible
            .map(|pin| Self::open(store, key, writers, pin))
            .transpose()?;
        if let Some(group) = &opened
            && visible == Some(prepared.candidate)
        {
            group.check_change(store, prepared.base.map(|pin| (store, pin)))?;
        }
        if prepared.observed(store)? != visible {
            return Err(COMMIT_UNCERTAIN);
        }
        Ok(opened)
    }

    /// Only a durable old or new head settles a lost response. Keep any other possibility pending.
    pub fn resolve(&mut self, store: &dyn Store) -> Result<bool> {
        if store.historical() {
            return Err(STALE);
        }
        let (candidate, root) = self.pending.ok_or(INVALID)?;
        let prepared = Prepared {
            namespace: self.scope().group,
            base: self.pin,
            candidate,
        };
        let settled = Self::resume(store, self.key.clone(), self.writers.clone(), prepared)?;
        if settled.is_some_and(|group| group.pin == Some(candidate)) {
            self.accept(candidate, root);
            Ok(true)
        } else {
            self.pending = None;
            Ok(false)
        }
    }
}
