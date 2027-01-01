//! Local commits and remote receipts have independent lifetimes.
use crate::{
    COMMIT_UNCERTAIN, DENIED, STALE,
    batch::{Batch, Outbox},
    http::{Traffic, Transport},
    identity::DeviceProof,
    journal::{Attempt, Journal, Receipt},
    lineage::{at_sequence, suffix},
};
use vault::{
    INVALID, Result, UNSUPPORTED,
    scoped::{GroupKey, Id, IndexedGroup, Prepared, Scope, Store, Writers},
};

/// A device authenticated to one host. The host supplies a separate request proof and writer identity.
/// A published root still needs verification against the independent writer list and receipt.
pub struct Client<'a> {
    transport: Transport<'a>,
    writer: [u8; 32],
}

impl<'a> Client<'a> {
    /// Use the configured HTTPS URL with its usual trust roots, or one independent DER certificate
    /// for a private authority. Never accept endpoints or trust roots from an untrusted vault.
    pub fn https(
        endpoint: &str,
        token: String,
        proof: &'a DeviceProof,
        writer: [u8; 32],
        root: Option<&[u8]>,
    ) -> Result<Self> {
        Ok(Self {
            transport: Transport::new(endpoint.to_owned(), token, proof, false, root)?,
            writer,
        })
    }
    /// Plain HTTP only for synthetic tests on this computer.
    pub fn loopback(
        port: u16,
        token: String,
        proof: &'a DeviceProof,
        writer: [u8; 32],
    ) -> Result<Self> {
        let endpoint = format!("http://127.0.0.1:{port}/v1/vault");
        Ok(Self {
            transport: Transport::new(endpoint, token, proof, true, None)?,
            writer,
        })
    }
    /// Replace an expired bearer after a trusted host has rebound the same session.
    /// The origin, proof key, writer and request batch stay fixed.
    pub fn refresh_bearer(&self, token: String) -> Result<()> {
        self.transport.refresh(token)
    }

    /// Return the counters since creation or the preceding call.
    pub fn take_traffic(&self) -> Traffic {
        self.transport.traffic.take()
    }

    fn batch(&self, scope: Scope) -> Result<Batch<'_>> {
        Batch::new(&self.transport, scope, self.writer, Id::random()?)
    }

    /// The service's assertion. It cannot enroll a reader, writer, group key or first checkpoint.
    pub fn observed(&self, scope: Scope) -> Result<Option<Receipt>> {
        self.batch(scope)?.observe()
    }

    /// Bootstrap a new local store from an independently trusted receipt.
    pub fn restore(
        &self,
        receipt: Receipt,
        key: GroupKey,
        writers: Writers,
        empty: &dyn Store,
    ) -> Result<IndexedGroup> {
        receipt.valid()?;
        if receipt.scope != key.scope() {
            return Err(INVALID);
        }
        let remote = self.batch(receipt.scope)?;
        if remote.observe()? != Some(receipt) {
            return Err(STALE);
        }
        let source = IndexedGroup::open(&remote, key.clone(), writers.clone(), receipt.pin)?;
        match empty.head(&receipt.scope.group.hex())? {
            None => {
                source.copy_verified(&remote, empty)?;
            }
            Some(id) if id == receipt.pin.address() && !empty.historical() => {
                // A prior retry may have installed this exact snapshot before losing the reply.
                if empty.confirmed_head(&receipt.scope.group.hex())? != Some(id)
                    || source.check_all(empty, |_| {})?.issues != 0
                {
                    return Err(INVALID);
                }
            }
            Some(_) => return Err(STALE),
        }
        if remote.observe()? != Some(receipt) {
            return Err(STALE);
        }
        IndexedGroup::open(empty, key, writers, receipt.pin)
    }

    /// Upload one locally saved change from the recorded predecessor. The initial upload
    /// and generation changes require a complete inspection of the new generation.
    pub fn publish(
        &self,
        journal: &mut Journal,
        group: &IndexedGroup,
        source: &dyn Store,
    ) -> Result<Receipt> {
        self.publish_with(journal, group, source, |_| Ok(()))
    }

    /// Publish consecutive local edits from one writer, including after an offline restart.
    /// Acknowledgements are durable after each step. A divergent tip requires an explicit merge.
    pub fn publish_pending(
        &self,
        journal: &mut Journal,
        group: &IndexedGroup,
        source: &dyn Store,
        mut approve: impl FnMut(Receipt) -> Result<()>,
    ) -> Result<Receipt> {
        let base = journal.settled()?;
        let tip = group.checkpoint().ok_or(STALE)?;
        let namespace = group.scope().group.hex();
        if source.historical()
            || group.is_dirty()
            || group.scope() != journal.scope()
            || source.head(&namespace)?.as_deref() != Some(&tip.address())
        {
            return Err(STALE);
        }
        let path = suffix(group, source, base.map(|r| r.pin), tip, None)?;
        if path.iter().any(|pin| pin.writer() != self.writer) {
            return Err(INVALID);
        }
        if path.is_empty() && self.observed(group.scope())? != base {
            return Err(STALE);
        }
        for pin in path {
            let (point, view) = group.snapshot(source, pin)?;
            self.publish_point(journal, &point, &view, &mut approve)?;
        }
        journal.settled()?.ok_or(STALE)
    }

    /// Run an additional host approval after staging and before the commit. In owner recovery
    /// the proof and independent kit authorize this exact replacement checkpoint.
    pub fn publish_with(
        &self,
        journal: &mut Journal,
        group: &IndexedGroup,
        source: &dyn Store,
        approve: impl FnOnce(Receipt) -> Result<()>,
    ) -> Result<Receipt> {
        if source.historical() {
            return Err(INVALID);
        }
        self.publish_point(journal, group, source, approve)
    }

    fn publish_point(
        &self,
        journal: &mut Journal,
        group: &IndexedGroup,
        source: &dyn Store,
        approve: impl FnOnce(Receipt) -> Result<()>,
    ) -> Result<Receipt> {
        let base = journal.settled()?;
        let scope = journal.scope();
        let next = Receipt {
            scope: group.scope(),
            sequence: base.map_or(1, |r| r.sequence + 1),
            pin: group.checkpoint().ok_or(STALE)?,
        };
        next.valid()?;
        if group.is_dirty() || next.pin.writer() != self.writer {
            return Err(INVALID);
        }
        let mut permitted = scope;
        let rotate = next.scope != scope;
        if rotate {
            if base.is_none() {
                return Err(STALE);
            }
            permitted.generation = scope.generation.checked_add(1).ok_or(UNSUPPORTED)?;
        }
        let previous = base.filter(|_| !rotate).map(|r| (source, r.pin));
        if next.scope != permitted
            || group.parent() != previous.map(|(_, pin)| pin)
            || group.renewed_from() != base.filter(|_| rotate).map(|r| r.pin)
        {
            return Err(STALE);
        }
        let batch = self.batch(scope)?;
        if batch.observe()? != base {
            return Err(STALE);
        }
        let attempt = Attempt {
            next,
            batch: Some(batch.id),
            proof: Some(self.transport.proof.public_key()),
        };
        let outgoing = Outbox::new(&batch);
        let staged = group
            .stage_to(source, &outgoing, previous)
            .and_then(|_| outgoing.finish())
            .and_then(|ids| {
                approve(next)?;
                journal.prepare(attempt)?;
                Ok(ids)
            });
        let hint = match staged {
            Ok(ids) => ids,
            Err(error) => {
                // Nothing was submitted for publication. Unreachable reservations also expire.
                let _ = batch.abort();
                return Err(error);
            }
        };
        match batch.commit(base, next) {
            Err(COMMIT_UNCERTAIN) => Err(COMMIT_UNCERTAIN),
            Err(error) => {
                let _ = batch.abort();
                journal.finish(base)?;
                Err(error)
            }
            Ok(()) => {
                self.confirm(journal, group, source, next, &hint)
                    .map_err(|_| COMMIT_UNCERTAIN)?;
                Ok(next)
            }
        }
    }

    fn confirm(
        &self,
        journal: &mut Journal,
        group: &IndexedGroup,
        source: &dyn Store,
        next: Receipt,
        hint: &[String],
    ) -> Result<()> {
        // Only a fresh published read proves publication.
        let visible = self.batch(next.scope)?;
        let observed = visible.observe()?.ok_or(STALE)?;
        if group.scope() != next.scope
            || group.checkpoint() != Some(next.pin)
            || at_sequence(group, &visible, observed, next.sequence)? != next.pin
        {
            return Err(STALE);
        }
        let base = journal.accepted().filter(|old| old.scope == next.scope);
        visible.read_many(hint, true)?;
        let (saved, view) = group.snapshot(&visible, next.pin)?;
        saved.check_change(&view, base.map(|r| (source, r.pin)))?;
        if visible.observe()? != Some(observed) {
            return Err(STALE);
        }
        journal.finish(Some(next))
    }

    fn resolve_advanced(
        &self,
        journal: &mut Journal,
        group: &IndexedGroup,
        source: &dyn Store,
        observed: Receipt,
    ) -> Result<bool> {
        let next = journal.attempt()?.next;
        let visible = self.batch(observed.scope)?;
        let actual = at_sequence(group, &visible, observed, next.sequence)?;
        if actual == next.pin && observed.scope == next.scope {
            self.confirm(journal, group, source, next, &[])?;
            return Ok(true);
        }
        // A different signed successor can win only once. Keep the original copy for merging.
        let old = journal.accepted();
        if old.is_some_and(|r| r.scope != observed.scope) {
            return Err(COMMIT_UNCERTAIN);
        }
        let (sibling, view) = group.snapshot(&visible, actual)?;
        sibling.check_change(&view, old.map(|r| (source, r.pin)))?;
        if visible.observe()? != Some(observed) {
            return Err(COMMIT_UNCERTAIN);
        }
        journal.finish(old)?;
        Ok(false)
    }

    /// Resolve a lost commit acknowledgement after restart. A delayed commit can still arrive
    /// after an old head read. Fence the exact batch first, then observe the old head again.
    pub fn resolve(
        &self,
        journal: &mut Journal,
        group: &IndexedGroup,
        source: &dyn Store,
    ) -> Result<bool> {
        self.resolve_with_base(journal, group, source, None)
    }

    /// Settle a proposed rotation even if another writer advanced the outgoing generation.
    /// Keep the accepted source and its old verification keys until this decision is durable.
    pub fn resolve_rotation(
        &self,
        journal: &mut Journal,
        group: &IndexedGroup,
        source: &dyn Store,
        previous: &IndexedGroup,
        old_store: &dyn Store,
    ) -> Result<bool> {
        let prior = journal.accepted().ok_or(STALE)?;
        if journal.attempt()?.next.scope == prior.scope
            || previous.scope() != prior.scope
            || previous.checkpoint() != Some(prior.pin)
            || previous.is_dirty()
        {
            return Err(STALE);
        }
        self.resolve_with_base(journal, group, source, Some((previous, old_store)))
    }

    fn resolve_with_base(
        &self,
        journal: &mut Journal,
        group: &IndexedGroup,
        source: &dyn Store,
        rotation_base: Option<(&IndexedGroup, &dyn Store)>,
    ) -> Result<bool> {
        let attempt = journal.attempt()?;
        let next = attempt.next;
        if attempt.proof != Some(self.transport.proof.public_key())
            || self.writer != next.pin.writer()
            || group.scope() != next.scope
            || group.is_dirty()
        {
            return Err(INVALID);
        }
        // A lost reply can interrupt the first step of a longer local queue.
        let tip = group.checkpoint().ok_or(STALE)?;
        suffix(group, source, Some(next.pin), tip, None)?;
        let (proposal, historical) = group.snapshot(source, next.pin)?;
        let group = &proposal;
        let source = &historical;
        let old = journal.accepted();
        let scope = journal.scope();
        match self.observed(next.scope) {
            Ok(Some(r)) if r.sequence >= next.sequence => {
                return self.resolve_advanced(journal, group, source, r);
            }
            Ok(r) if r == old && next.scope == scope => {}
            Err(DENIED) if next.scope != scope => {}
            _ => return Err(COMMIT_UNCERTAIN),
        }
        let fence = Batch::new(
            &self.transport,
            scope,
            self.writer,
            attempt.batch.ok_or(INVALID)?,
        )?;
        fence.abort().map_err(|_| COMMIT_UNCERTAIN)?;
        let observed = fence.observe().map_err(|_| COMMIT_UNCERTAIN)?;
        if let Some(r) = observed
            && r.sequence >= next.sequence
        {
            if next.scope == scope {
                return self.resolve_advanced(journal, group, source, r);
            }
            let (previous, prior) = rotation_base.ok_or(COMMIT_UNCERTAIN)?;
            return self.resolve_advanced(journal, previous, prior, r);
        }
        if observed != old {
            return Err(COMMIT_UNCERTAIN);
        }
        // The prior receipt remains unchanged. Verify it before use just as on every ordinary open.
        journal.finish(old)?;
        Ok(false)
    }

    /// Install the signed first-parent path from the receipt to the observed tip.
    /// Each intermediate step can resume after restart. A divergent local copy is left intact.
    pub fn pull_next(
        &self,
        journal: &mut Journal,
        key: GroupKey,
        writers: Writers,
        local: &dyn Store,
    ) -> Result<IndexedGroup> {
        let mut base = journal.settled()?.ok_or(STALE)?;
        let namespace = base.scope.group;
        if key.scope() != base.scope
            || local.historical()
            || local.head(&namespace.hex())? != Some(base.pin.address())
        {
            return Err(STALE);
        }
        let remote = self.batch(base.scope)?;
        let tip = remote.observe()?.ok_or(STALE)?;
        if tip == base {
            return IndexedGroup::open(local, key, writers, base.pin);
        }
        let gap = tip.sequence.checked_sub(base.sequence).ok_or(STALE)?;
        let anchor = IndexedGroup::open(&remote, key.clone(), writers.clone(), tip.pin)?;
        let path = suffix(&anchor, &remote, Some(base.pin), tip.pin, Some(gap))?;
        for pin in path {
            let next = Receipt {
                pin,
                scope: base.scope,
                sequence: base.sequence + 1,
            };
            let (group, view) = anchor.snapshot(&remote, pin)?;
            group.stage_to(&view, local, Some((local, base.pin)))?;
            if remote.observe()? != Some(tip) {
                return Err(STALE);
            }
            journal.prepare(Attempt {
                next,
                batch: None,
                proof: None,
            })?;
            match local.compare_exchange(
                &namespace.hex(),
                Some(&base.pin.address()),
                &next.pin.address(),
            ) {
                Err(COMMIT_UNCERTAIN) => return Err(COMMIT_UNCERTAIN),
                Err(error) => {
                    journal.finish(Some(base))?;
                    return Err(error);
                }
                Ok(()) => {
                    Self::resume_pull(journal, key.clone(), writers.clone(), local)?;
                    if journal.settled()? != Some(next) {
                        return Err(STALE);
                    }
                    base = next;
                }
            }
        }
        IndexedGroup::open(local, key, writers, base.pin)
    }

    /// Finish an interrupted download from the independently recorded old and new checkpoints.
    pub fn resume_pull(
        journal: &mut Journal,
        key: GroupKey,
        writers: Writers,
        local: &dyn Store,
    ) -> Result<IndexedGroup> {
        let pending = journal.attempt()?;
        if pending.batch.is_some() || key.scope() != journal.scope() {
            return Err(INVALID);
        }
        let base = journal.accepted().ok_or(STALE)?;
        let prepared = Prepared {
            namespace: base.scope.group,
            base: Some(base.pin),
            candidate: pending.next.pin,
        };
        let group = IndexedGroup::resume(local, key, writers, prepared)?.ok_or(COMMIT_UNCERTAIN)?;
        let accepted = if group.checkpoint() == Some(pending.next.pin) {
            pending.next
        } else {
            base
        };
        journal.finish(Some(accepted))?;
        Ok(group)
    }
}
