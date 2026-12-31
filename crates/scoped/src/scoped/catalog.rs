//! The owner and all its grants must refer to the same vault and signing identity.
use super::{
    authority::Checkpoint,
    envelope::{Bytes, Id, OVERHEAD, Scope},
    format::Format,
};
use vault_base::{INVALID, Result, UNSUPPORTED, crypto, data::bounded, object};

pub(super) const MAX_GROUPS: usize = 4096;
type Wrapped = Bytes<{ OVERHEAD + 32 }>;
type Personal = Bytes<{ crypto::HEADER + 32 + crypto::TAG + 32 }>;

object! {
    pub(super) struct Grant {
        scope: Scope,
        checkpoint: Checkpoint,
        wrapped: Wrapped,
    }
}

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Catalog {
    #[serde(skip)]
    pub(super) format: Format,
    pub(super) owner: Id,
    pub(super) vault: Id,
    pub(super) personal: Personal,
    pub(super) signer: Wrapped,
    #[serde(deserialize_with = "bounded::<MAX_GROUPS, _, _>")]
    pub(super) grants: Vec<Grant>,
}

impl Catalog {
    pub(super) fn check(&self, owner: Id, vault: Id, writer: [u8; 32]) -> Result<()> {
        if self.grants.len() > MAX_GROUPS {
            return Err(UNSUPPORTED);
        }
        if self.owner != owner || self.vault != vault || self.grants.is_empty() {
            return Err(INVALID);
        }
        let mut previous = None;
        for grant in &self.grants {
            let scope = grant.scope;
            scope.check()?;
            if scope.owner != owner
                || scope.vault != vault
                || grant.checkpoint.writer() != writer
                || previous.is_some_and(|id| id >= scope.group)
            {
                return Err(INVALID);
            }
            previous = Some(scope.group);
        }
        Ok(())
    }
}
