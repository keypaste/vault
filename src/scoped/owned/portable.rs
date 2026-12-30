//! Copy the ciphertext reached by a full inspection of one accepted root.
use super::{Catalog, Checkpoint, Factors, OwnedVault, Store, version};
use crate::{
    INVALID, IO, Result, crypto,
    recovery::{COMMIT_UNCERTAIN, STALE},
};

pub(super) struct Copying<'a> {
    pub(super) source: &'a dyn Store,
    pub(super) destination: &'a dyn Store,
}

impl Store for Copying<'_> {
    fn head(&self, id: &str) -> Result<Option<String>> {
        self.source.head(id)
    }

    fn get(&self, object: &str) -> Result<Vec<u8>> {
        let bytes = self.source.get(object)?;
        if crypto::fingerprint(&bytes)? != object {
            return Err(INVALID);
        }
        // Multiple revisions may share an attachment. Reuse an exact copy.
        let stored = match self.destination.get(object) {
            Err(IO) => {
                self.destination.put(object, &bytes)?;
                self.destination.get(object)?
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
    /// Copy the published vault, including Trash, history and attachments,
    /// to a fresh private store. Save any drafts you want to keep first.
    ///
    /// Retain the owner, vault ID and returned checkpoint separately. Reopen
    /// with [Self::open] and unlock with the same factors. A failure can leave
    /// unpublished objects. After [COMMIT_UNCERTAIN], check the destination
    /// against the original checkpoint before retrying.
    pub fn copy_to(&self, destination: &dyn Store, factors: &Factors<'_>) -> Result<Checkpoint> {
        let pin = self.current()?;
        let id = self.vault().hex();
        if destination.head(&id)?.is_some() {
            return Err(STALE);
        }

        let address = pin.address();
        let packet = self.local.get(&address)?;
        let copying = Copying {
            source: self.local,
            destination,
        };
        let view = OwnedVault {
            local: &copying,
            catalog: Catalog::decode(&packet, self.owner(), self.vault(), pin)?,
            publication: self.publication,
            journal: None,
        };
        let (personal, _) = view.credentials(factors)?;
        for grant in &view.catalog.grants {
            let group = view.open_group(grant, &personal)?;
            group.verify_all(&view)?;
        }
        drop(personal);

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
