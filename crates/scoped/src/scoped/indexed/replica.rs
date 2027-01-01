//! Transport-independent replication of exactly one signed snapshot or change.
use super::IndexedGroup;
use crate::{
    contract::Store,
    scoped::{
        archive::Pinned, authority::Checkpoint, envelope::Bytes, format::Format, group::Group,
        history::Inspection, publication::Prepared, sign::SigningKey, version,
    },
};
use std::{cell::RefCell, collections::BTreeSet};
use vault_base::{INVALID, Result, STALE, UNSUPPORTED, crypto};

// A receipt for an immediate change needs the new paths and newly reachable objects.
// Only collect addresses while the engine authenticates the paths selected by the signed root.
struct Traced<'a> {
    source: &'a dyn Store,
    stream: Option<&'a dyn Store>,
    addresses: RefCell<BTreeSet<Bytes<32>>>,
}

impl<'a> Traced<'a> {
    fn new(source: &'a dyn Store) -> Self {
        Self {
            source,
            stream: None,
            addresses: RefCell::default(),
        }
    }
}

impl Store for Traced<'_> {
    fn get(&self, id: &str) -> Result<Vec<u8>> {
        let digest = Bytes::parse(id)?;
        let data = self.source.get_published(id)?;
        if crypto::sha256(&data)? != digest.0 {
            return Err(INVALID);
        }
        if let Some(destination) = self.stream {
            version::stage(destination, &data)?;
        } else {
            self.addresses.borrow_mut().insert(digest);
        }
        Ok(data)
    }
    fn head(&self, id: &str) -> Result<Option<String>> {
        self.source.head(id)
    }
    fn historical(&self) -> bool {
        true
    }
    fn put(&self, _: &str, _: &[u8]) -> Result<()> {
        Err(INVALID)
    }
    fn compare_exchange(&self, _: &str, _: Option<&str>, _: &str) -> Result<()> {
        Err(INVALID)
    }
}

fn copy_packet(source: &dyn Store, destination: &dyn Store, digest: Bytes<32>) -> Result<()> {
    let bytes = source.get_published(&digest.hex())?;
    if crypto::sha256(&bytes)? != digest.0 {
        return Err(INVALID);
    }
    version::stage(destination, &bytes)?;
    Ok(())
}

impl IndexedGroup {
    /// Open one signed snapshot in this generation without treating it as current.
    /// The caller must still establish ancestry from its own trusted checkpoint.
    pub fn snapshot<'a>(
        &self,
        store: &'a dyn Store,
        pin: Checkpoint,
    ) -> Result<(Self, impl Store + use<'a>)> {
        let snapshot = self.published(store, pin);
        let group = Self::open(&snapshot, self.key.clone(), self.writers.clone(), pin)?;
        Ok((group, snapshot))
    }

    fn inspect_copy(
        &self,
        store: &dyn Store,
        base: Option<(&dyn Store, Checkpoint)>,
    ) -> Result<Inspection> {
        if base.is_some() {
            return self.check_change(store, base);
        }
        let inspection = self.check_all(store, |_| {})?;
        if inspection.issues != 0 {
            return Err(INVALID);
        }
        Ok(inspection)
    }

    /// Verify the source, copy immutable packets and inspect the staged result without publishing.
    /// Pass a trusted predecessor for an immediate change. Pass None for a self-contained snapshot.
    /// Use a dedicated staging area and a conditional commit against the same predecessor.
    pub fn stage_to(
        &self,
        source: &dyn Store,
        destination: &dyn Store,
        base: Option<(&dyn Store, Checkpoint)>,
    ) -> Result<Inspection> {
        if destination.historical() {
            return Err(STALE);
        }
        let pin = self.pin.ok_or(STALE)?;
        let mut traced = Traced::new(source);
        // A complete copy needs no set difference. Stream packets directly into private staging.
        if base.is_none() {
            traced.stream = Some(destination)
        }
        let prior = base.map(|(store, _)| Traced::new(store));
        let base_trace = prior
            .as_ref()
            .zip(base)
            .map(|(trace, (_, pin))| (trace as &dyn Store, pin));
        let expected = self.inspect_copy(&traced, base_trace)?;
        let known = prior
            .map(|trace| trace.addresses.into_inner())
            .unwrap_or_default();
        for digest in traced.addresses.into_inner().difference(&known) {
            copy_packet(source, destination, *digest)?;
        }
        let staged = Pinned {
            store: destination,
            group: self.scope().group,
            pin,
            allow_staged: true,
        };
        let group = Self::open(&staged, self.key.clone(), self.writers.clone(), pin)?;
        let checked = group.inspect_copy(&staged, base)?;
        if checked != expected {
            return Err(INVALID);
        }
        self.ensure_current(source)?;
        Ok(checked)
    }

    /// Create a complete, verified backup of the selected group and all retained record versions.
    /// The destination must be empty. Old group heads and abandoned staging are outside the snapshot.
    /// Independently retain the exact checkpoint and its key material for restoration.
    pub fn copy_verified(&self, source: &dyn Store, destination: &dyn Store) -> Result<Inspection> {
        let pin = self.pin.ok_or(STALE)?;
        let namespace = self.scope().group.hex();
        if destination.head(&namespace)?.is_some() {
            return Err(STALE);
        }
        let staged = self.stage_to(source, destination, None)?;
        destination.compare_exchange(&namespace, None, &pin.address())?;
        let saved = Self::open(destination, self.key.clone(), self.writers.clone(), pin)?;
        let checked = saved.inspect_copy(destination, None)?;
        if checked != staged {
            return Err(INVALID);
        }
        Ok(checked)
    }

    /// Fork a saved CompactLogin group into an empty indexed store. The new signed root starts
    /// an independent chain. Every record, file and revision keeps its original signed ticket.
    pub fn import_compact(
        original: &Group,
        source: &dyn Store,
        destination: &dyn Store,
        signer: &SigningKey,
        retain: impl FnOnce(Prepared) -> Result<()>,
    ) -> Result<Self> {
        if original.format() != Format::CompactLogin {
            return Err(UNSUPPORTED);
        }
        if original.is_dirty() || source.historical() || destination.historical() {
            return Err(STALE);
        }
        let pin = original.checkpoint().ok_or(STALE)?;
        original.ensure_current(source)?;
        original.writers.check(&signer.writer())?;
        let mut group = Self::new(original.key.clone(), original.writers.clone());
        group.ensure_current(destination)?;
        let view = group.published(source, pin);
        let verified = Group::open(&view, original.key.clone(), original.writers.clone(), pin)?;
        let mut trace = Traced::new(&view);
        trace.stream = Some(destination);
        verified.verify_all(&trace)?;
        for row in verified.rows {
            group.changes.insert(row.current.id(), row);
        }
        original.ensure_current(source)?;
        group.save_with(destination, signer, retain)?;
        Ok(group)
    }
}
