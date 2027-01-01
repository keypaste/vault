//! Issue a device grant or stage a complete new generation in a distinct store.
use super::{IndexedGroup, Root};
use crate::{
    contract::Store,
    scoped::{
        archive::Pinned,
        authority::Writers,
        device,
        envelope::{GroupKey, Secret},
        publication::Prepared,
        rotation::{RekeyStores, Renewal},
        sign::SigningKey,
    },
};
use vault_base::{INVALID, Result, STALE, UNSUPPORTED};

impl IndexedGroup {
    /// Deliver a signed, checkpoint-bound group key to an authenticated device public key.
    /// The host authorizes the recipient. A group key grants access to all retained versions.
    pub fn for_device(
        &self,
        store: &dyn Store,
        recipient: &[u8; 1216],
        approver: &SigningKey,
    ) -> Result<Vec<u8>> {
        if store.historical() {
            return Err(STALE);
        }
        self.verified(store)?;
        self.writers.check(&approver.writer())?;
        let result = device::deliver(&self.key, self.pin.ok_or(STALE)?, recipient, approver)?;
        self.ensure_current(store)?;
        Ok(result)
    }

    /// Re-encrypt and sign every retained version in an empty, separate store.
    ///
    /// The caller independently authorizes the next writer set, including after loss of all
    /// old signing devices. Record the provisional version mapping and recover the new key
    /// from durable protection in retain before the new file can be published. The old store
    /// stays authoritative until the host conditionally accepts the new generation.
    pub fn rotate_into(
        &self,
        source: &dyn Store,
        destination: &dyn Store,
        writers: Writers,
        signer: &SigningKey,
        mut renewal: impl FnMut(Renewal<'_>) -> Result<()>,
        retain: impl FnOnce(Prepared, &GroupKey) -> Result<GroupKey>,
    ) -> Result<Self> {
        if source.historical() || destination.historical() {
            return Err(STALE);
        }
        self.verified(source)?;
        writers.check(&signer.writer())?;
        let mut scope = self.scope();
        scope.generation = scope.generation.checked_add(1).ok_or(UNSUPPORTED)?;
        let key = GroupKey {
            scope,
            key: Secret::random()?.into(),
        };
        let mut next = Self::new(key.clone(), writers.clone());
        next.ensure_current(destination)?;
        let prior = self.pin.ok_or(STALE)?;
        next.root.renewed_from = Some(prior);
        let view = self.published(source, prior);
        let stores = RekeyStores {
            source: &view,
            destination,
        };
        let mut versions = std::collections::HashSet::new();
        self.tree(&view).visit(self.root.tree, |rows| {
            let before = self.fragment(rows)?;
            let mut after = before.successor(key.clone(), writers.clone())?;
            before.renew_all(stores, &mut after, signer, &mut |pair| {
                if pair.previous.kind() == crate::scoped::version::ObjectKind::Record
                    && !versions.insert(pair.previous.version())
                {
                    return Err(INVALID);
                }
                renewal(pair)
            })?;
            for entry in after.rows {
                if next.changes.insert(entry.current.id(), entry).is_some() {
                    return Err(INVALID);
                }
            }
            Ok(())
        })?;
        if next.changes.len() as u64 != self.committed_records() {
            return Err(INVALID);
        }
        self.ensure_current(source)?;
        next.save_with(destination, signer, |prepared| {
            let saved = retain(prepared, &key)?;
            if saved.scope() != scope {
                return Err(INVALID);
            }
            let staged = Pinned {
                store: destination,
                group: scope.group,
                pin: prepared.candidate,
                allow_staged: true,
            };
            Root::load(&staged, &saved, &writers, prepared.candidate)?;
            self.ensure_current(source)
        })?;
        Ok(next)
    }
}
