//! Merge two saved private replicas of the same owner's catalog.
use super::{
    Catalog, Checkpoint, Factors, Grant, Id, MAX_GROUPS, OwnedVault, PersonalKey, Scope, Store,
    portable::SavedView,
};
use crate::{INVALID, IO, Result, UNSUPPORTED, recovery::STALE, scoped::MergeReport};
use std::collections::BTreeMap;

/// The accepted local root and a review of every group in catalog order.
#[derive(Debug, PartialEq, Eq)]
pub struct OwnedMerge {
    pub checkpoint: Checkpoint,
    pub groups: Vec<(Scope, MergeReport)>,
}

enum Update<'a> {
    Shared {
        local: &'a Grant,
        base: Checkpoint,
        incoming: Checkpoint,
    },
    Local(&'a Grant),
    Incoming(&'a Grant),
}

impl Catalog {
    // Both catalogs are authenticated and sorted by group ID before this check.
    pub(super) fn check_replica(&self, base: &Self) -> Result<()> {
        if self.paged != base.paged || self.personal != base.personal || self.signer != base.signer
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

// Check every grant before asking for factors or staging any objects.
fn plan<'a>(base: &'a Catalog, local: &'a Catalog, peer: &'a Catalog) -> Result<Vec<Update<'a>>> {
    local.check_replica(base)?;
    peer.check_replica(base)?;
    let mut groups = BTreeMap::<Id, [Option<&Grant>; 3]>::new();
    for (slot, catalog) in [base, local, peer].into_iter().enumerate() {
        for grant in &catalog.grants {
            groups.entry(grant.scope.group).or_default()[slot] = Some(grant);
            if groups.len() > MAX_GROUPS {
                return Err(UNSUPPORTED);
            }
        }
    }
    groups
        .into_values()
        .map(|grants| match grants {
            [Some(origin), Some(here), Some(there)] => Ok(Update::Shared {
                local: here,
                base: origin.checkpoint,
                incoming: there.checkpoint,
            }),
            [None, Some(here), there] if there.is_none_or(|g| g == here) => Ok(Update::Local(here)),
            [None, None, Some(there)] => Ok(Update::Incoming(there)),
            _ => Err(INVALID),
        })
        .collect()
}

impl OwnedVault<'_> {
    fn inspect_added(&self, grant: &Grant, personal: &PersonalKey) -> Result<(Grant, MergeReport)> {
        let group = self.open_group(grant, personal)?;
        group.verify_all(self)?;
        Ok((grant.clone(), group.review(self)?))
    }

    /// Merge saved private copies that still share the same signing identity.
    /// Keep the common base checkpoint independently and retain its catalog
    /// and group ancestry across the two stores. Save any drafts first.
    ///
    /// Only this vault's root can change. Retain the returned checkpoint and
    /// reopen groups to review conflicts and references. A failure can leave
    /// unpublished objects. Resolve any uncertain publication with [Self::resolve].
    pub fn merge_saved(
        &mut self,
        factors: &Factors<'_>,
        base: Checkpoint,
        peer: &OwnedVault<'_>,
    ) -> Result<OwnedMerge> {
        if self.historical() || peer.historical() {
            return Err(STALE);
        }
        let saved = self.current()?;
        let incoming = peer.current()?;
        if saved.writer() != base.writer() || incoming.writer() != base.writer() {
            return Err(INVALID);
        }
        let committed = SavedView {
            source: self.local,
            destination: None,
        };
        let receiver = OwnedVault::open(&committed, self.owner(), self.vault(), saved)?;
        let mut next = receiver.catalog.clone();
        let copying = SavedView {
            source: peer.local,
            destination: Some(self.local),
        };
        let source = OwnedVault {
            local: &copying,
            catalog: Catalog::decode(
                &peer.get_published(&incoming.address())?,
                self.owner(),
                self.vault(),
                incoming,
            )?,
            publication: peer.publication,
            journal: None,
        };
        let (packet, needs_base) = match self.get_published(&base.address()) {
            Err(IO) => (peer.get_published(&base.address())?, true),
            result => (result?, false),
        };
        let ancestor = Catalog::decode(&packet, self.owner(), self.vault(), base)?;
        let updates = plan(&ancestor, &self.catalog, &source.catalog)?;
        let (personal, signer) = self.credentials(factors)?;
        // A compact receiver must be able to export the same base after the peer leaves.
        if needs_base {
            super::version::stage(self.local, &packet)?;
        }
        let mut groups = Vec::with_capacity(updates.len());
        next.grants.clear();
        for update in updates {
            let (grant, report) = match update {
                Update::Shared {
                    local,
                    base,
                    incoming,
                } => {
                    let mut group = self.open_group(local, &personal)?;
                    let report = group.merge_saved(self, base, peer, incoming)?;
                    let mut grant = local.clone();
                    if group.is_dirty() {
                        grant.checkpoint = group.prepare_update(self, &signer)?;
                    }
                    (grant, report)
                }
                Update::Local(grant) => receiver.inspect_added(grant, &personal)?,
                Update::Incoming(grant) => source.inspect_added(grant, &personal)?,
            };
            groups.push((grant.scope, report));
            next.grants.push(grant);
        }
        if needs_base && next == self.catalog {
            // A transactional store needs a publication even for a metadata-only repair.
            let mut group = receiver.open_group(&next.grants[0], &personal)?;
            group.prepare_repair(Default::default());
            next.grants[0].checkpoint = group.prepare_update(self, &signer)?;
        }
        drop(personal);
        peer.current()?;
        self.current()?;
        let checkpoint = if next == self.catalog {
            saved
        } else {
            self.replace(next, &signer)?
        };
        Ok(OwnedMerge { checkpoint, groups })
    }
}

#[cfg(test)]
mod tests;
