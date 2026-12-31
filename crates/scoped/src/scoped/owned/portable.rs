//! Copy a saved private vault, optionally preserving a verified merge base.
use super::{Catalog, OwnedVault, replica::SavedView};
use crate::{
    contract::Store,
    scoped::{authority::Checkpoint, local::Factors, publication::Prepared, version},
};
use vault_base::{COMMIT_UNCERTAIN, STALE};
use vault_base::{INVALID, Result};

impl OwnedVault<'_> {
    /// Copy the published vault, including Trash, history and attachments,
    /// to a fresh private store. Save any drafts you want to keep first.
    /// For a later merge from an earlier root, use [Self::copy_replica_to].
    ///
    /// Retain the owner, vault ID and returned checkpoint separately. Reopen
    /// with [Self::open] and unlock with the same factors. A failure can leave
    /// unpublished objects. After [COMMIT_UNCERTAIN], check the destination
    /// against the original checkpoint before retrying.
    pub fn copy_to(&self, destination: &dyn Store, factors: &Factors<'_>) -> Result<Checkpoint> {
        self.copy_with(destination, factors, None, |_| Ok(()))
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
        self.copy_with(destination, factors, Some(base), |_| Ok(()))
    }

    /// Stage a current copy or a replica with a trusted merge base. After all
    /// packets have been checked, the host can inspect the destination size
    /// and journal the proposed first head. Its error prevents publication.
    ///
    /// Provide a fresh, private destination and exclusive access to both stores.
    /// The destination has no predecessor. Keep the original for recovery.
    /// Discard the destination after a definite refusal. Resolve uncertainty
    /// using the journal before retrying.
    pub fn copy_with(
        &self,
        destination: &dyn Store,
        factors: &Factors<'_>,
        merge_base: Option<Checkpoint>,
        retain: impl FnOnce(Prepared) -> Result<()>,
    ) -> Result<Checkpoint> {
        if merge_base.is_some() && (self.historical() || destination.historical()) {
            return Err(STALE);
        }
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
        let ancestor = if let Some(base) = merge_base.filter(|base| *base != pin) {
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
        retain(Prepared {
            namespace: self.vault(),
            base: None,
            candidate: pin,
        })?;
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
