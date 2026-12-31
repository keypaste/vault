//! Verify catalog continuity and supply saved objects for copying and merging.
use super::Catalog;
use crate::contract::Store;
use vault_base::{INVALID, IO, Result, crypto};

impl Catalog {
    // Both catalogs are authenticated and sorted by group ID before this check.
    pub(super) fn check_replica(&self, base: &Self) -> Result<()> {
        if self.format != base.format
            || self.personal != base.personal
            || self.signer != base.signer
        {
            return Err(INVALID);
        }
        let mut inherited = base.grants.iter().peekable();
        for tip in &self.grants {
            match inherited.next_if(|grant| grant.scope.group == tip.scope.group) {
                Some(origin) if tip.scope == origin.scope && tip.wrapped == origin.wrapped => {}
                None if tip.scope.generation == 1 => {}
                _ => return Err(INVALID),
            }
        }
        if inherited.next().is_some() {
            return Err(INVALID);
        }
        Ok(())
    }
}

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
