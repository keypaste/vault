//! Merge two saved private replicas of the same owner's catalog.
use super::{
    Catalog, Checkpoint, Factors, Grant, Id, MAX_GROUPS, OwnedVault, PersonalKey, Scope, Store,
    portable::Copying,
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

// Check every grant before asking for factors or staging any objects.
fn plan<'a>(base: &'a Catalog, local: &'a Catalog, peer: &'a Catalog) -> Result<Vec<Update<'a>>> {
    let mut groups = BTreeMap::<Id, [Option<&Grant>; 3]>::new();
    for (slot, catalog) in [base, local, peer].into_iter().enumerate() {
        if catalog.personal != base.personal || catalog.signer != base.signer {
            return Err(INVALID);
        }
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
            [Some(origin), Some(here), Some(there)] => {
                for tip in [here, there] {
                    if tip.scope != origin.scope || tip.wrapped != origin.wrapped {
                        return Err(INVALID);
                    }
                }
                Ok(Update::Shared {
                    local: here,
                    base: origin.checkpoint,
                    incoming: there.checkpoint,
                })
            }
            // New groups start at generation one. A rotation changes the catalog signer.
            [None, Some(here), there]
                if here.scope.generation == 1 && there.is_none_or(|g| g == here) =>
            {
                Ok(Update::Local(here))
            }
            [None, None, Some(there)] if there.scope.generation == 1 => Ok(Update::Incoming(there)),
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
        let decode = |bytes: Vec<u8>, pin| Catalog::decode(&bytes, self.owner(), self.vault(), pin);
        let mut next = decode(self.get(&saved.address())?, saved)?;
        let copying = Copying {
            source: peer.local,
            destination: self.local,
        };
        let source = OwnedVault {
            local: &copying,
            catalog: decode(peer.get(&incoming.address())?, incoming)?,
            publication: peer.publication,
            journal: None,
        };
        let packet = match self.get(&base.address()) {
            Err(IO) => peer.get(&base.address())?,
            result => result?,
        };
        let ancestor = decode(packet, base)?;
        let updates = plan(&ancestor, &self.catalog, &source.catalog)?;
        let (personal, signer) = self.credentials(factors)?;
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
                Update::Local(grant) => self.inspect_added(grant, &personal)?,
                Update::Incoming(grant) => source.inspect_added(grant, &personal)?,
            };
            groups.push((grant.scope, report));
            next.grants.push(grant);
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
