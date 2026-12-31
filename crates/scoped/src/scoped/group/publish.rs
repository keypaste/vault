//! Stage, publish and recover one signed group update.
use super::Group;
use crate::{
    contract::Store,
    scoped::{
        authority::Checkpoint, budget::check_rows, envelope::Id, index::Index,
        paged::write::Update, publication::Prepared, sign::SigningKey, version,
    },
};
use vault_base::{COMMIT_UNCERTAIN, json::encode};
use vault_base::{INVALID, Result, crypto};

impl Group {
    // The local multi-group publisher must prepare every replacement before switching any head.
    pub(in crate::scoped) fn prepare_update(
        &mut self,
        store: &dyn Store,
        signer: &SigningKey,
    ) -> Result<Checkpoint> {
        self.ensure_current(store)?;
        self.writers.check(&signer.writer())?;
        if !self.dirty {
            return self.accepted.ok_or(INVALID);
        }
        // A writer may have staged the draft through a different provider.
        for address in &self.staged {
            let bytes = store.get(&address.hex())?;
            if crypto::sha256(&bytes)? != address.0 {
                return Err(INVALID);
            }
        }
        self.bytes = check_rows(&self.rows, self.is_paged())?;
        let previous = if self.generation_start {
            None
        } else {
            self.accepted
        };
        let merged = self.merge_parent;
        let authority = self.writers.stamp();
        if let Some(layout) = &mut self.pages {
            let update = Update {
                previous,
                merged,
                authority,
                rows: &mut self.rows,
                staged: &mut self.staged,
            };
            return layout.prepare(store, &self.key, signer, update);
        }
        let index = Index {
            previous,
            merged,
            operation: Id::random()?,
            authority,
            rows: std::mem::take(&mut self.rows),
        };
        let encoded = encode(&index);
        self.rows = index.rows;
        let encoded = encoded?;
        let packet = self.key.seal_update(signer, &encoded)?;
        let head = version::stage(store, &packet)?;
        if self.key.open_update(&signer.writer(), &packet)?.as_slice() != &*encoded {
            return Err(INVALID);
        }
        Ok(Checkpoint::from_parts(head.0, signer.writer()))
    }

    pub(in crate::scoped) fn mark_saved(&mut self, checkpoint: Checkpoint) {
        self.accepted = Some(checkpoint);
        self.merge_parent = None;
        self.generation_start = false;
        self.pending = None;
        self.staged.clear();
        self.dirty = false;
    }

    /// Read back the signed update before replacing the single group head.
    pub fn save(&mut self, store: &dyn Store, signer: &SigningKey) -> Result<Checkpoint> {
        self.save_with(store, signer, |_| Ok(()))
    }

    /// Durably retain both possible checkpoints before publishing a direct group change.
    pub fn save_with(
        &mut self,
        store: &dyn Store,
        signer: &SigningKey,
        retain: impl FnOnce(Prepared) -> Result<()>,
    ) -> Result<Checkpoint> {
        let candidate = self.prepare_update(store, signer)?;
        if !self.dirty {
            return Ok(candidate);
        }
        retain(Prepared {
            namespace: self.scope().group,
            base: self.accepted,
            candidate,
        })?;
        self.publish_candidate(store, candidate)
    }

    pub(in crate::scoped) fn publish_candidate(
        &mut self,
        store: &dyn Store,
        candidate: Checkpoint,
    ) -> Result<Checkpoint> {
        let expected = self.accepted.map(Checkpoint::address);
        match store.compare_exchange(
            &self.scope().group.hex(),
            expected.as_deref(),
            &candidate.address(),
        ) {
            Ok(()) => {
                self.mark_saved(candidate);
                Ok(candidate)
            }
            Err(COMMIT_UNCERTAIN) => {
                self.pending = Some(candidate);
                Err(COMMIT_UNCERTAIN)
            }
            Err(e) => Err(e),
        }
    }

    /// After the store finishes its request, recognize only the candidate or the unchanged base.
    pub fn resolve(&mut self, store: &dyn Store) -> Result<bool> {
        let pending = self.pending.ok_or(INVALID)?;
        let observed = store.confirmed_head(&self.scope().group.hex())?;
        if observed == Some(pending.address()) {
            let bytes = store.get_published(&pending.address())?;
            if crypto::sha256(&bytes)? != pending.digest() {
                return Err(INVALID);
            }
            self.mark_saved(pending);
            Ok(true)
        } else if observed == self.accepted.map(Checkpoint::address) {
            self.pending = None;
            Ok(false)
        } else {
            Err(COMMIT_UNCERTAIN)
        }
    }
}
