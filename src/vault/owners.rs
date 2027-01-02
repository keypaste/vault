//! An organization and its owners. Each change of the owners needs votes and new locked copies.
use super::change::{Change, NextList};
use super::invite::{Fetch, Invitation, Records, proven};
use super::{Done, Section, ServiceHeads, Vault};
use crate::contract::{
    Error, Hash, HeadName, IdentityId, Result, SectionId, Source, VaultId, ensure,
};
use crate::crypto::{self, sha256, signing_public};
use crate::record::{
    KeyPair, Keyring, OwnerRecord, OwnerRow, Purpose, Role, Roster, Target, Terms, Vote,
    encode_votes, identity_id, open, seal, seal_key_copy, voters,
};
use crate::tree::Pointer;
use crate::verify::{OpenFile, Owner, Reader, organization_keyring};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// What changes in the owners of an organization. Everything else stays.
#[derive(Default)]
pub struct OwnerChange<'a> {
    pub remove: &'a [IdentityId],
    /// The invitation of one new owner, the proof and the present time.
    pub add: Option<(&'a Invitation, &'a [u8], u64)>,
    /// The newest identity records of other owners who changed their keys. The own one is known.
    pub identity_records: &'a [Hash],
    /// How many owners must sign from now on. If it equals the number of owners, one lost owner
    /// freezes the owners permanently.
    pub count: Option<u64>,
}

/// A change of owners that waits for votes. It holds no open secret. Send it to each owner who
/// votes, and back.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Proposal {
    pub owner_record: Hash,
    pub blocks: Vec<Vec<u8>>,
    /// The signed votes, in any order.
    pub votes: Vec<Vec<u8>>,
}

/// What a proposal says. Show it before a vote.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposedOwners {
    pub owners: Vec<IdentityId>,
    pub count: usize,
    /// The organization gets new keys, so each other section must be renewed.
    pub has_new_keys: bool,
}

/// The stored blocks with those of a proposal beside them.
struct Beside<'a> {
    file: &'a dyn Source,
    more: BTreeMap<Hash, Vec<u8>>,
}

impl<'a> Beside<'a> {
    fn new(file: &'a dyn Source, blocks: &[Vec<u8>]) -> Self {
        let mut beside = Self {
            file,
            more: BTreeMap::new(),
        };
        for block in blocks {
            beside.add(block.clone());
        }
        beside
    }

    fn add(&mut self, block: Vec<u8>) -> Hash {
        let address = sha256(&[&block]);
        self.more.insert(address, block);
        address
    }

    fn bring(&mut self, record: Hash, block: Fetch<'_>) -> Result<()> {
        for block in Records(block).of_identity(record)? {
            self.add(block);
        }
        Ok(())
    }
}

impl Source for Beside<'_> {
    fn block(&self, address: Hash) -> Result<Vec<u8>> {
        let more = self.more.get(&address);
        more.map_or_else(|| self.file.block(address), |block| Ok(block.clone()))
    }

    fn head(&self, name: HeadName) -> Result<Option<Vec<u8>>> {
        self.file.head(name)
    }
}

/// The present owner record of an organization, for one of its owners.
fn present_owner(
    reader: &Reader<'_>,
    file: &OpenFile<'_>,
    first: SectionId,
) -> Result<(VaultId, Arc<Owner>)> {
    ensure(
        file.is_first_section(first),
        Error::NotAllowed,
        "first section",
    )?;
    let vault = reader.vault_of(first)?;
    let owner = file.owner(vault)?;
    let is_mine = owner.party(&file.keyring.id).is_some();
    ensure(is_mine, Error::NotAllowed, "not an owner")?;
    Ok((vault, owner))
}

fn key_copies(
    source: &mut Beside<'_>,
    owners: &BTreeMap<IdentityId, Hash>,
    ring: &Keyring,
) -> Result<Vec<OwnerRow>> {
    let mut rows = Vec::new();
    for (id, identity_record) in owners {
        let opening = Reader::new(source).identity(*identity_record)?.body.opening;
        rows.push(OwnerRow {
            identity_record: *identity_record,
            key_copy: source.add(seal_key_copy(&opening, id, ring)?),
        });
    }
    Ok(rows)
}

fn owner_record(
    ring: &Keyring,
    previous: Option<Hash>,
    roster: Roster,
    receipt: Option<Hash>,
) -> OwnerRecord {
    let entity = ring.party();
    OwnerRecord {
        previous,
        salt: crypto::random(),
        id: entity.id,
        signing: entity.signing,
        opening: entity.opening,
        roster: Some(roster),
        receipt,
    }
}

impl Vault {
    /// Makes an organization with this identity as its only owner, and its first section. That
    /// section lists the others, and only owners open it.
    pub fn create_organization(&mut self) -> Result<Done<SectionId>> {
        self.change(|change| {
            change.seen(change.session.home().section)?.may_change()?;
            let current = KeyPair::random();
            let ring = Keyring {
                id: identity_id(&signing_public(&current.signing)),
                current,
                earlier: Vec::new(),
            };
            let (me, mut source) = (&change.session, Beside::new(&**change.writer, &[]));
            let owners = BTreeMap::from([(me.keyring.id, me.address)]);
            let owners = key_copies(&mut source, &owners, &ring)?;
            let record = owner_record(&ring, None, Roster { owners, count: 1 }, None);
            let vault = source.add(seal(&ring.current.signing, &record)?);
            for block in source.more.values() {
                change.writer.add_block(block)?;
            }
            let vote = seal(&change.session.keyring.current.signing, &Vote(vault))?;
            change.install_owner(vault, vault, &[vote])?;
            let first = change.first_list(vault, true)?;
            change.confirm_new(first)?;
            Ok(first)
        })
    }

    /// Makes an empty section of an organization and lists it in the first section.
    pub fn create_organization_section(&mut self, first: &Section) -> Result<Done<SectionId>> {
        let first = first.id();
        self.change(|change| {
            change.seen(first)?.may_change()?;
            let (vault, _) = present_owner(change.reader, &change.file(), first)?;
            let section = change.first_list(vault, false)?;
            change.confirm_new(section)?;
            Ok(section)
        })
    }

    /// Offers to make one person an owner. Nothing is written. See [`Vault::invite_member`].
    pub fn invite_owner(
        &self,
        first: &Section,
        identity_record: Hash,
        (time, expiry): (u64, u64),
        block: Fetch<'_>,
    ) -> Result<Invitation> {
        let open = self.sections.get(&first.id()).ok_or(Error::Locked)?;
        let access = &open.accepted()?.access;
        let is_owner = access.owner.is_owned_by(&self.identity());
        let can_invite = access.list.is_first_section && is_owner;
        ensure(can_invite, Error::NotAllowed, "not an owner")?;
        self.may_invite_by_name(access)?;
        let terms = Terms {
            purpose: Purpose::Owner,
            vault: open.line.vault,
            section: open.line.section,
            issuer: self.session.address,
            target: Target::IdentityRecord(identity_record),
            role: Role::Manager as u64,
            history: true,
            expiry,
        };
        self.invite_person(terms, time, block)
    }

    /// Prepares the next owner record, with the newest keys of this owner. Nothing is written.
    ///
    /// The organization gets new keys if an owner goes or has new keys. Next, each owner whose
    /// vote is necessary uses [`Vault::vote`], also this one.
    pub fn propose_owners(
        &self,
        first: SectionId,
        next: &OwnerChange<'_>,
        block: Fetch<'_>,
    ) -> Result<Proposal> {
        self.look(|view, file| {
            let (vault, old) = present_owner(&Reader::new(view), file, first)?;
            let ring = organization_keyring(&Reader::new(view), &old, &self.session.keyring)?;
            let mut source = Beside::new(view, &[]);
            let rows = old.owners.iter().zip(&old.rows);
            let rows = rows.map(|(owner, row)| (owner.id, row.identity_record));
            let mut owners: BTreeMap<_, _> = rows.collect();
            for record in next.identity_records {
                source.bring(*record, block)?;
            }
            let mut newer = next.identity_records.to_vec();
            let me = self.session.identity.body.party();
            let has_new_keys = old.party(&me.id).is_some_and(|(listed, _)| *listed != me);
            newer.extend(has_new_keys.then_some(self.session.address));
            for record in newer {
                let reader = Reader::new(&source);
                let id = reader.identity(record)?.body.id;
                let listed = owners.get_mut(&id).ok_or(Error::Missing)?;
                let continues = reader.identity_continues(record, *listed)?;
                proven(continues, "record of another chain")?;
                *listed = record;
            }
            for id in next.remove {
                let was_listed = owners.remove(id).is_some();
                ensure(was_listed, Error::Missing, "no such owner")?;
            }
            let mut receipt = None;
            if let Some((invitation, proof, time)) = next.add {
                let issuer = &self.session.keyring.current;
                let (terms, signed) = invitation.confirm(issuer, Purpose::Owner, proof, time)?;
                let Target::IdentityRecord(record) = terms.target else {
                    return Err(Error::InvitationNotProven);
                };
                source.bring(record, block)?;
                let id = Reader::new(&source).identity(record)?.body.id;
                let is_new = owners.insert(id, record).is_none();
                ensure(is_new, Error::NotAllowed, "already an owner")?;
                receipt = Some(source.add(signed));
            }
            let count = next.count.unwrap_or(old.count as u64);
            let is_possible = (1..=owners.len() as u64).contains(&count);
            ensure(is_possible, Error::InvalidInput, "owner count")?;

            let mut is_exposed = false;
            for owner in &old.owners {
                let record = owners.get(&owner.id);
                let keeps = match record {
                    Some(record) => Reader::new(&source).identity(*record)?.body.party() == *owner,
                    None => false,
                };
                is_exposed |= !keeps;
            }
            let signer = ring.current.clone();
            let ring = if is_exposed {
                let earlier = std::iter::once(&ring.current).chain(&ring.earlier);
                Keyring {
                    id: ring.id,
                    earlier: earlier.cloned().collect(),
                    current: KeyPair::random(),
                }
            } else {
                ring
            };
            let owners = key_copies(&mut source, &owners, &ring)?;
            let roster = Roster { owners, count };
            let record = owner_record(&ring, Some(old.address), roster, receipt);
            let owner_record = source.add(seal(&signer.signing, &record)?);
            Reader::new(&source).proposed_owner(vault, owner_record)?;
            Ok(Proposal {
                owner_record,
                blocks: source.more.into_values().collect(),
                votes: Vec::new(),
            })
        })
    }

    /// What a proposal changes, after a check of everything except its votes.
    pub fn read_proposal(&self, first: SectionId, proposal: &Proposal) -> Result<ProposedOwners> {
        self.with_proposal(first, proposal, |_, old, next| {
            Ok(ProposedOwners {
                owners: next.owners.iter().map(|owner| owner.id).collect(),
                count: next.count,
                has_new_keys: next.entity != old.entity,
            })
        })
    }

    /// Adds the vote of this owner. An owner who stays first opens its own copy of the keys, so
    /// that nobody can keep them alone. An owner who leaves votes after all who stay.
    pub fn vote(&self, first: SectionId, proposal: &mut Proposal) -> Result<()> {
        let record = proposal.owner_record;
        let vote = self.with_proposal(first, proposal, |reader, old, next| {
            let (ring, me) = (&self.session.keyring, self.identity());
            if next.party(&me).is_some() {
                organization_keyring(reader, next, ring)?;
            } else {
                let voted = voters(&encode_votes(&proposal.votes)?, &record);
                let mut staying = old.owners.iter().filter(|one| next.is_owned_by(&one.id));
                let have_voted = staying.all(|owner| voted.contains(&owner.signing));
                ensure(have_voted, Error::MoreOwnersMustSign, "owners who stay")?;
            }
            let (party, _) = old.party(&me).ok_or(Error::NotAllowed)?;
            let keys = ring.pair(&party.signing, &party.opening)?;
            seal(&keys.signing, &Vote(record))
        })?;
        if !proposal.votes.contains(&vote) {
            proposal.votes.push(vote);
        }
        Ok(())
    }

    fn with_proposal<T>(
        &self,
        first: SectionId,
        proposal: &Proposal,
        work: impl FnOnce(&Reader<'_>, &Owner, &Owner) -> Result<T>,
    ) -> Result<T> {
        self.look(|view, file| {
            let (vault, old) = present_owner(&Reader::new(view), file, first)?;
            let source = Beside::new(view, &proposal.blocks);
            let reader = Reader::new(&source);
            let next = reader.proposed_owner(vault, proposal.owner_record)?;
            is_next(&next, &old)?;
            work(&reader, &old, &next)
        })
    }

    /// Writes a proposal that has enough votes, with the next save of the first section. An owner
    /// who stays does this.
    ///
    /// The sections in the result can only be read until an owner renews each one: see
    /// [`Vault::renew`]. If this stops halfway, any owner can go on with the sections that are
    /// [not renewed](super::Warning::NotRenewed). With a service, use it in [`Vault::prepare`].
    pub fn change_owners(
        &mut self,
        first: SectionId,
        proposal: &Proposal,
    ) -> Result<Done<Vec<SectionId>>> {
        self.load(first)?;
        let service = self.rehearsal.as_ref().map(|one| one.service.clone());
        self.change(|change| change.change_owners(first, proposal, service.as_ref()))
    }
}

/// Requires that an owner record directly follows the present one.
fn is_next(next: &Owner, old: &Owner) -> Result<()> {
    let follows = next.chain().nth(1) == Some(old.address);
    ensure(follows, Error::OutOfDate, "owners changed")
}

impl Change<'_> {
    /// Names an owner record as the newest one of its vault.
    fn install_owner(&mut self, vault: VaultId, record: Hash, votes: &[Vec<u8>]) -> Result<()> {
        let votes = votes.iter().filter_map(|vote| {
            let signer = open::<Vote>(vote).ok()?;
            (signer.body.0 == record).then_some((signer.signer, vote.clone()))
        });
        let votes: BTreeMap<_, _> = votes.collect();
        let votes = encode_votes(&votes.into_values().collect::<Vec<_>>())?;
        self.writer
            .set_head(HeadName::Votes(record), None, Some(votes))?;
        self.reader.owner(vault, record)?;
        let name = HeadName::Owner(vault);
        let stored = self.writer.head(name)?;
        self.writer
            .set_head(name, stored, Some(record.0.to_vec()))?;
        self.session.owners.insert(vault, record);
        Ok(())
    }

    fn change_owners(
        &mut self,
        first: SectionId,
        proposal: &Proposal,
        service: Option<&ServiceHeads>,
    ) -> Result<Vec<SectionId>> {
        self.may_change_access()?;
        let open = self.seen(first)?;
        open.may_change()?;
        let (vault, old) = present_owner(self.reader, &self.file(), first)?;
        for block in &proposal.blocks {
            self.writer.add_block(block)?;
        }
        let contents = self.contents(open.line.head()?)?;
        self.note_sections()?;
        self.install_owner(vault, proposal.owner_record, &proposal.votes)?;
        let next = self.file().owner(vault)?;
        is_next(&next, &old)?;
        let stays = next.party(&self.session.keyring.id).is_some();
        ensure(stays, Error::NotAllowed, "an owner who stays does this")?;
        // Nobody signs for an organization whose keys do not open.
        organization_keyring(self.reader, &next, &self.session.keyring)?;

        let others = match service {
            Some(service) => service.clone(),
            None => self.accepted_saves()?,
        };
        let changes = self.bookmarks_at(&contents, &others)?;
        let (rows, written) = self.new_rows(&contents, changes)?;
        let open_node = |kind, pointer: &Pointer| contents.object(kind, pointer);
        let roots = self.lists(&first, &contents.roots(), rows, &open_node)?;
        self.new_list(&open, &roots, NextList::default(), &written)?;
        let mut waiting = BTreeSet::new();
        for section in self.section_names()? {
            if section != first && self.reader.vault_of(section) == Ok(vault) {
                waiting.insert(section);
                // The warnings of a section depend on the owner record.
                if let Ok(open) = self.look(section) {
                    self.note(section, Some(open));
                }
            }
        }
        Ok(waiting.into_iter().collect())
    }
}
