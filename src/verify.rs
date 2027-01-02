//! The rules between records: chains, comparison, retention and what a file must keep.
use crate::contract::{Error, Hash, IdentityId, Place, Result, Source, ensure};
use crate::crypto::sha256;
use crate::record::{
    self, IdentityRecord, Keyring, OwnerRecord, Party, Receipt, SectionKeys, Signed, SigningPublic,
};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

mod audit;
mod compare;
mod content;
mod exchange;
mod file;
mod identity;
mod keep;
mod owner;
mod section;
#[cfg(test)]
mod tests;

pub use audit::{Audit, Fault, Undone, audit, faults, undone};
pub use compare::{Comparison, Followed, GivenUp, Losses, compare, follow};
pub use content::{Contents, open_keys};
pub(crate) use file::{Bookmarks, is_at, open_keyring};
pub use file::{
    LastSeen, OpenFile, OpenSection, Remembered, SectionPoint, Session, Unlock, Unlocked, Warning,
};
pub use identity::accepts_kit_proof;
pub(crate) use keep::Visit;
pub use keep::{Heads, KeepSet, keep_set, removable};
pub use owner::{Owner, check_own_copy, organization_keyring};
pub use section::{Access, AccessChange, Head, Line, Member, Rights};

/// Reads records of one unchanging state and remembers which ones passed.
pub struct Reader<'a> {
    pub(crate) source: &'a dyn Source,
    identities: Cache<Signed<IdentityRecord>>,
    owners: Cache<Signed<OwnerRecord>>,
    receipts: Cache<Receipt>,
    parties: Cache<Party>,
    /// Identity records whose whole chain passed.
    proven: RefCell<BTreeSet<Hash>>,
    /// Owner records whose whole chain passed.
    accepted: Cache<Owner>,
    /// The list and holder whose locked copy was opened last, because most saves follow one list.
    opened: RefCell<Option<(Hash, IdentityId, SectionKeys)>>,
    /// The owner record and the owner whose copy of the organization's keys was opened last.
    organization: RefCell<Option<((Hash, IdentityId), Keyring)>>,
}

type Cache<T> = RefCell<BTreeMap<Hash, Arc<T>>>;

fn cached<T>(cache: &Cache<T>, address: Hash, read: impl FnOnce() -> Result<T>) -> Result<Arc<T>> {
    if let Some(found) = cache.borrow().get(&address) {
        return Ok(found.clone());
    }
    let found = Arc::new(read().map_err(|error| error.at(Place::Block(address)))?);
    cache.borrow_mut().insert(address, found.clone());
    Ok(found)
}

impl<'a> Reader<'a> {
    pub fn new(source: &'a dyn Source) -> Self {
        Self {
            source,
            identities: Cache::default(),
            owners: Cache::default(),
            receipts: Cache::default(),
            parties: Cache::default(),
            proven: RefCell::default(),
            accepted: Cache::default(),
            opened: RefCell::default(),
            organization: RefCell::default(),
        }
    }

    pub(crate) fn identity_record(&self, address: Hash) -> Result<Arc<Signed<IdentityRecord>>> {
        cached(&self.identities, address, || {
            record::open(&self.source.block(address)?)
        })
    }

    pub(crate) fn owner_record(&self, address: Hash) -> Result<Arc<Signed<OwnerRecord>>> {
        cached(&self.owners, address, || {
            record::open(&self.source.block(address)?)
        })
    }

    pub(crate) fn receipt(&self, address: Hash) -> Result<Arc<Receipt>> {
        cached(&self.receipts, address, || {
            Receipt::open(&self.source.block(address)?)
        })
    }
}

/// The keys and proofs of the earlier records in one chain.
#[derive(Default)]
struct Past {
    signing: BTreeSet<SigningPublic>,
    opening: BTreeSet<Hash>,
    proofs: BTreeSet<SigningPublic>,
}

impl Past {
    /// False if either key occurred before.
    fn add_keys(&mut self, party: &Party) -> bool {
        let signing = self.signing.insert(party.signing);
        let opening = self.opening.insert(sha256(&[&party.opening]));
        signing && opening
    }
}

fn proven(holds: bool, reason: &'static str) -> Result<()> {
    ensure(holds, Error::InvitationNotProven, reason)
}

fn unused(holds: bool, reason: &'static str) -> Result<()> {
    ensure(holds, Error::InvitationExpiredOrUsed, reason)
}
