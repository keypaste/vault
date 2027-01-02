//! The chain of a vault's owner.
use super::{Past, Reader, cached, proven, unused};
use crate::contract::{Error, Hash, IdentityId, MAX_RECORDS, Place, Result, VaultId, ensure, need};
use crate::record::{
    Keyring, OwnerRecord, OwnerRow, Party, Purpose, Receipt, Role, Roster, SigningPublic, Target,
    encode_votes, identity_id, open_key_copy, valid_votes,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// An owner record whose whole chain passed.
#[derive(Debug)]
pub struct Owner {
    pub address: Hash,
    pub vault: VaultId,
    pub entity: Party,
    pub is_organization: bool,
    /// Who decides, in increasing order of their IDs. In a private vault, only the entity.
    pub owners: Vec<Party>,
    /// The rows of an organization, in the same order.
    pub rows: Vec<OwnerRow>,
    pub count: usize,
    pub receipt: Option<Hash>,
    /// The first record through this one or a later one.
    chain: Arc<[Hash]>,
    /// The place of this record in the chain.
    at: usize,
}

impl Owner {
    /// This record and every one before it, newest first.
    pub fn chain(&self) -> impl Iterator<Item = Hash> {
        self.chain
            .iter()
            .take(self.at.saturating_add(1))
            .rev()
            .copied()
    }

    pub fn follows(&self, earlier: Hash) -> bool {
        self.chain().any(|address| address == earlier)
    }

    /// An owner of an organization with its row.
    pub(crate) fn party(&self, id: &IdentityId) -> Option<(&Party, &OwnerRow)> {
        self.owners
            .iter()
            .zip(&self.rows)
            .find(|(party, _)| party.id == *id)
    }

    pub(crate) fn is_owned_by(&self, id: &IdentityId) -> bool {
        self.owners.iter().any(|owner| owner.id == *id)
    }

    pub(super) fn has_signer(&self, key: &SigningPublic) -> bool {
        self.owners.iter().any(|owner| owner.signing == *key)
    }
}

impl Reader<'_> {
    /// Checks the whole chain of an owner record of this vault.
    pub fn owner(&self, vault: VaultId, address: Hash) -> Result<Arc<Owner>> {
        self.owner_chain(vault, address, true)
    }

    /// As `owner`, for a record that can still lack votes. Nothing counts through it.
    pub(crate) fn proposed_owner(&self, vault: VaultId, address: Hash) -> Result<Arc<Owner>> {
        self.owner_chain(vault, address, false)
    }

    fn owner_chain(&self, vault: VaultId, address: Hash, needs_votes: bool) -> Result<Arc<Owner>> {
        if let Some(owner) = self.accepted.borrow().get(&address).cloned() {
            need(owner.vault == vault, "owner of another vault")?;
            return Ok(owner);
        }
        let (mut chain, mut next) = (Vec::new(), Some(address));
        while let Some(address) = next {
            need(chain.len() < MAX_RECORDS, "too many owner records")?;
            chain.push(address);
            next = self.owner_record(address)?.body.previous;
        }
        chain.reverse();
        let chain: Arc<[Hash]> = chain.into();
        let (mut past, mut before) = (Past::default(), None::<Arc<Owner>>);
        for (at, address) in chain.iter().enumerate() {
            let next = self
                .next_owner(vault, before.as_deref(), &chain, at, &mut past)
                .map_err(|error| error.at(Place::Block(*address)))?;
            let next = Arc::new(next);
            let is_last = at.saturating_add(1) == chain.len();
            if needs_votes || !is_last {
                self.check_votes(before.as_deref(), &next)?;
                self.accepted.borrow_mut().insert(*address, next.clone());
            }
            before = Some(next);
        }
        before.ok_or(Error::Missing)
    }

    fn next_owner(
        &self,
        vault: VaultId,
        before: Option<&Owner>,
        chain: &Arc<[Hash]>,
        at: usize,
        past: &mut Past,
    ) -> Result<Owner> {
        let address = *chain.get(at).ok_or(Error::Missing)?;
        let signed = self.owner_record(address)?;
        let (record, signer) = (&signed.body, &signed.signer);
        let entity = Party {
            id: record.id,
            signing: record.signing,
            opening: record.opening,
        };
        let (owners, rows, count) = match &record.roster {
            None => (vec![entity.clone()], Vec::new(), 1),
            Some(roster) => {
                let (owners, count) = self.roster(&entity, roster, before)?;
                (owners, roster.owners.clone(), count)
            }
        };
        let is_organization = record.roster.is_some();
        let keeps_keys = match before {
            None => {
                need(address == vault, "owner of another vault")?;
                let named = entity.id == identity_id(&entity.signing);
                need(named, "owner ID without its key")?;
                let is_first = owners.len() == 1 && record.receipt.is_none();
                need(is_first, "first owner")?;
                need(*signer == entity.signing, "owner succession")?;
                true
            }
            Some(before) => {
                let same =
                    before.entity.id == entity.id && before.is_organization == is_organization;
                need(same, "owner identity changed")?;
                need(*signer == before.entity.signing, "owner succession")?;
                before.entity == entity
            }
        };
        let is_new = past.add_keys(&entity);
        need(keeps_keys || is_new, "owner keys used before")?;
        if is_organization {
            let before_owners = before.map_or(&owners, |before| &before.owners);
            let gone = before_owners.iter().any(|owner| !owners.contains(owner));
            need(!gone || !keeps_keys, "removed owner keeps the keys")?;
            self.check_new_owner(vault, record, before, &owners, past)?;
        } else {
            need(record.receipt.is_none(), "unexpected owner proof")?;
        }
        Ok(Owner {
            address,
            vault,
            entity,
            is_organization,
            owners,
            rows,
            count,
            receipt: record.receipt,
            chain: chain.clone(),
            at,
        })
    }

    /// The owners of an organization, from the identity records that the rows name.
    fn roster(
        &self,
        entity: &Party,
        roster: &Roster,
        before: Option<&Owner>,
    ) -> Result<(Vec<Party>, usize)> {
        let known = |id: &IdentityId| Some(before?.party(id)?.1.identity_record);
        let owners = roster
            .owners
            .iter()
            .map(|row| {
                Ok(Party::clone(
                    &*self.named_party(row.identity_record, &known)?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        need(owners.is_sorted_by(|a, b| a.id < b.id), "owner order")?;
        let count = usize::try_from(roster.count).unwrap_or(usize::MAX);
        need((1..=owners.len()).contains(&count), "owner count")?;
        let signing: BTreeSet<_> = owners.iter().map(|owner| owner.signing).collect();
        let opening: BTreeSet<_> = owners.iter().map(|owner| owner.opening).collect();
        let distinct = signing.len() == owners.len() && opening.len() == owners.len();
        need(distinct, "owner keys")?;
        let apart = owners.iter().all(|owner| {
            owner.id != entity.id
                && owner.signing != entity.signing
                && owner.opening != entity.opening
        });
        need(apart, "shared key")?;
        Ok((owners, count))
    }

    /// The person that a row names. While the ID stays listed, only a later record can follow.
    pub(super) fn named_party(
        &self,
        address: Hash,
        known: &dyn Fn(&IdentityId) -> Option<Hash>,
    ) -> Result<Arc<Party>> {
        let record = self.identity(address)?;
        if let Some(earlier) = known(&record.body.id) {
            let continues = self.identity_continues(address, earlier)?;
            need(continues, "identity does not match last seen")?;
        }
        cached(&self.parties, address, || Ok(record.body.party()))
    }

    fn check_votes(&self, before: Option<&Owner>, next: &Owner) -> Result<()> {
        if !next.is_organization {
            return Ok(());
        }
        let voting = before.map_or(&next.owners, |before| &before.owners);
        let necessary = before.map_or(next.count, |before| before.count.max(next.count));
        let count = |lists: &[&[u8]]| {
            let lists = lists.iter();
            let mut votes: BTreeMap<_, _> = lists
                .flat_map(|list| valid_votes(list, &next.address))
                .collect();
            votes.retain(|signer, _| voting.iter().any(|owner| owner.signing == *signer));
            let is_enough = votes.len() >= necessary;
            let votes: Vec<_> = votes.into_values().collect();
            is_enough.then(|| encode_votes(&votes)).transpose()
        };
        ensure(
            self.source.has_votes(next.address, &count)?,
            Error::MoreOwnersMustSign,
            "more owners must sign",
        )
    }

    fn check_new_owner(
        &self,
        vault: VaultId,
        record: &OwnerRecord,
        before: Option<&Owner>,
        owners: &[Party],
        past: &mut Past,
    ) -> Result<()> {
        let (Some(before), Some(roster)) = (before, &record.roster) else {
            return Ok(());
        };
        let mut added = owners
            .iter()
            .zip(&roster.owners)
            .filter(|(owner, _)| before.party(&owner.id).is_none())
            .map(|(_, row)| row.identity_record);
        let Some(new) = added.next() else {
            return need(record.receipt.is_none(), "extra owner invitation");
        };
        let receipt = self.receipt(record.receipt.ok_or(Error::InvitationNotProven)?)?;
        let terms = &receipt.terms;
        let scope = terms.purpose == Purpose::Owner && terms.vault == vault;
        proven(scope, "owner invitation")?;
        let rights = terms.role == Role::Manager as u64 && terms.history;
        proven(rights, "owner invitation rights")?;
        let issuer = self.parties(&receipt)?.0;
        proven(before.owners.contains(&issuer), "owner inviter")?;
        let named = terms.target == Target::IdentityRecord(new) && added.next().is_none();
        proven(named, "owner invitation of another person")?;
        unused(
            past.proofs.insert(receipt.proof_key),
            "owner invitation used",
        )
    }

    /// Receipts of the owners that were added after one owner record, oldest first.
    pub(super) fn owner_receipts(&self, newest: &Owner, after: Hash) -> Result<Vec<Arc<Receipt>>> {
        let mut receipts = Vec::new();
        for address in newest.chain().take_while(|address| *address != after) {
            if let Some(receipt) = self.owner_record(address)?.body.receipt {
                receipts.push(self.receipt(receipt)?);
            }
        }
        receipts.reverse();
        Ok(receipts)
    }
}

/// Opens an owner's own copy of the organization's keyring.
///
/// Each pair that the copy lacks comes from the own copy in an earlier record, so a section that
/// is not renewed still opens.
pub fn organization_keyring(reader: &Reader<'_>, owner: &Owner, ring: &Keyring) -> Result<Keyring> {
    let name = (owner.address, ring.id);
    if let Some((opened, found)) = &*reader.organization.borrow()
        && *opened == name
    {
        return Ok(found.clone());
    }
    let mut found = own_copy(reader, owner, ring)?;
    let lacking = lacking(reader, owner, &found)?;
    let chain = owner.chain().skip(1).filter(|_| !lacking.is_empty());
    let mut copies = Vec::new();
    for address in chain {
        match own_copy(reader, &*reader.owner(owner.vault, address)?, ring) {
            Ok(copy) => copies.push(copy),
            Err(Error::Storage) => return Err(Error::Storage),
            Err(_) => {}
        }
    }
    for earlier in lacking {
        let (signing, opening) = (&earlier.entity.signing, &earlier.entity.opening);
        let mut pairs = copies
            .iter()
            .filter_map(|copy| copy.pair(signing, opening).ok());
        found.earlier.extend(pairs.next().cloned());
    }
    *reader.organization.borrow_mut() = Some((name, found.clone()));
    Ok(found)
}

/// Requires that an owner's own copy has every pair that the organization ever had. Otherwise this
/// owner could not renew a section that is still under an earlier one.
pub fn check_own_copy(reader: &Reader<'_>, owner: &Owner, ring: &Keyring) -> Result<()> {
    let found = own_copy(reader, owner, ring)?;
    let has_all = lacking(reader, owner, &found)?.is_empty();
    need(has_all, "earlier organization keys")
}

/// The records before this one whose keys are not in this keyring, newest first. This one can be a
/// proposal without votes.
fn lacking(reader: &Reader<'_>, owner: &Owner, ring: &Keyring) -> Result<Vec<Arc<Owner>>> {
    let mut known: Vec<_> = ring.parties().collect();
    let mut lacking = Vec::new();
    for address in owner.chain().skip(1) {
        let earlier = reader.owner(owner.vault, address)?;
        if !known.contains(&earlier.entity) {
            known.push(earlier.entity.clone());
            lacking.push(earlier);
        }
    }
    Ok(lacking)
}

fn own_copy(reader: &Reader<'_>, owner: &Owner, ring: &Keyring) -> Result<Keyring> {
    let own = owner.party(&ring.id);
    ensure(own.is_some(), Error::NotAllowed, "no copy")?;
    let (party, row) = own.ok_or(Error::NotAllowed)?;
    let pair = ring.pair(&party.signing, &party.opening)?;
    let copy = reader.source.block(row.key_copy)?;
    let place = Place::Block(row.key_copy);
    let found = open_key_copy(&pair.opening, &owner.entity.id, &ring.id, &copy)
        .map_err(|error| error.at(place))?;
    let matches = found.party() == owner.entity;
    need(matches, "organization keys").map_err(|error| error.at(place))?;
    Ok(found)
}
