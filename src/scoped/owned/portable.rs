//! Copy a saved private vault, optionally preserving a verified merge base.
use super::{Catalog, Checkpoint, Factors, OwnedVault, Store, version};
use crate::{
    INVALID, IO, Result, crypto,
    recovery::{COMMIT_UNCERTAIN, STALE},
};

pub(super) struct SavedView<'a> {
    pub(super) source: &'a dyn Store,
    pub(super) destination: Option<&'a dyn Store>,
}

impl Store for SavedView<'_> {
    fn historical(&self) -> bool {
        self.source.historical()
    }

    fn head(&self, id: &str) -> Result<Option<String>> {
        self.source.head(id)
    }

    fn get(&self, object: &str) -> Result<Vec<u8>> {
        let bytes = self.source.get_published(object)?;
        let Some(destination) = self.destination else {
            return Ok(bytes);
        };
        if crypto::fingerprint(&bytes)? != object {
            return Err(INVALID);
        }
        // Multiple revisions may share an attachment. Reuse an exact copy.
        let stored = match destination.get(object) {
            Err(IO) => {
                destination.put(object, &bytes)?;
                destination.get(object)?
            }
            existing => existing?,
        };
        if stored != bytes {
            return Err(INVALID);
        }
        Ok(stored)
    }

    fn put(&self, _: &str, _: &[u8]) -> Result<()> {
        Err(INVALID)
    }

    fn compare_exchange(&self, _: &str, _: Option<&str>, _: &str) -> Result<()> {
        Err(INVALID)
    }
}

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
        let source = self.current()?;
        if self.is_paged() {
            return Err(INVALID);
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
            group.verify_all(&copying)?;
            grant.checkpoint = group.reindex(destination, &signer)?;
        }
        drop(personal);
        catalog.paged = true;
        let candidate = catalog.stage(destination, &signer)?;
        self.current()?;
        Ok(OwnedVault {
            local: destination,
            catalog,
            publication: super::Publication::Staged(candidate),
            journal: None,
        })
    }

    /// Copy the published vault, including Trash, history and attachments,
    /// to a fresh private store. Save any drafts you want to keep first.
    /// For a later merge from an earlier root, use [Self::copy_replica_to].
    ///
    /// Retain the owner, vault ID and returned checkpoint separately. Reopen
    /// with [Self::open] and unlock with the same factors. A failure can leave
    /// unpublished objects. After [COMMIT_UNCERTAIN], check the destination
    /// against the original checkpoint before retrying.
    pub fn copy_to(&self, destination: &dyn Store, factors: &Factors<'_>) -> Result<Checkpoint> {
        self.copy_saved(destination, factors, None)
    }

    /// Copy a saved private vault and the ancestry needed by [Self::merge_saved]
    /// from an independently trusted common catalog checkpoint. Supply the same
    /// base when exporting both branches. The current root can itself be the base.
    ///
    /// Use a fresh private destination. Save drafts first. Retain the owner, vault
    /// ID, base and returned root separately. Only the returned root is published.
    /// Failures and uncertain publication are handled as for [Self::copy_to].
    pub fn copy_replica_to(
        &self,
        destination: &dyn Store,
        factors: &Factors<'_>,
        base: Checkpoint,
    ) -> Result<Checkpoint> {
        if self.historical() || destination.historical() {
            return Err(STALE);
        }
        self.copy_saved(destination, factors, Some(base))
    }

    fn copy_saved(
        &self,
        destination: &dyn Store,
        factors: &Factors<'_>,
        base: Option<Checkpoint>,
    ) -> Result<Checkpoint> {
        let pin = self.current()?;
        let id = self.vault().hex();
        if destination.head(&id)?.is_some() {
            return Err(STALE);
        }

        let address = pin.address();
        let packet = self.local.get_published(&address)?;
        let copying = SavedView {
            source: self.local,
            destination: Some(destination),
        };
        let view = OwnedVault {
            local: &copying,
            catalog: Catalog::decode(&packet, self.owner(), self.vault(), pin)?,
            publication: self.publication,
            journal: None,
        };
        let ancestor = if let Some(base) = base.filter(|base| *base != pin) {
            if base.writer() != pin.writer() {
                return Err(INVALID);
            }
            let bytes = self.local.get_published(&base.address())?;
            let catalog = Catalog::decode(&bytes, self.owner(), self.vault(), base)?;
            view.catalog.check_replica(&catalog)?;
            Some((catalog, bytes))
        } else {
            None
        };
        let (personal, _) = view.credentials(factors)?;
        for grant in &view.catalog.grants {
            let group = view.open_group(grant, &personal)?;
            group.verify_all(&view)?;
            if let Some((base, _)) = &ancestor
                && let Ok(index) = base.find(grant.scope.group)
            {
                group.verify_base(&view, base.grants[index].checkpoint)?;
            }
        }
        drop(personal);

        if let Some((_, bytes)) = ancestor {
            version::stage(destination, &bytes)?;
        }
        version::stage(destination, &packet)?;
        self.current()?;
        destination.compare_exchange(&id, None, &address)?;
        if destination.head(&id) != Ok(Some(address)) {
            return Err(COMMIT_UNCERTAIN);
        }
        Ok(pin)
    }
}

#[cfg(test)]
mod tests;
