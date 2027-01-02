//! Sharing one section: invite people, show who has access, change their rights and remove them.
use super::change::{Change, Grant, NextList};
use super::invite::{self, Fetch, Invitation, Records, proven};
use super::{Done, Section, Vault};
use crate::contract::{Error, Hash, IdentityId, Result, SectionId, ensure};
use crate::crypto::Key;
use crate::record::{Purpose, Role, Target, Terms};
use crate::verify::{Access, Addition};
use std::collections::BTreeSet;
use std::sync::Arc;

/// Who has access to a section, and who added whom since its first save.
#[derive(Clone, Debug)]
pub struct WhoHasAccess {
    /// The identity or organization that owns the section.
    pub owner: IdentityId,
    pub is_organization: bool,
    /// The people who decide for the owner, each with full access.
    pub owners: Vec<IdentityId>,
    /// How many of them must sign a change of the owners.
    pub count: usize,
    pub members: Vec<MemberAccess>,
    /// Signed additions, oldest first. They stay when a person leaves.
    pub additions: Vec<Addition>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemberAccess {
    pub id: IdentityId,
    /// The record that proves who holds the keys.
    pub identity_record: Hash,
    pub role: Role,
    pub history: bool,
}

impl WhoHasAccess {
    fn new(access: &Access, additions: Vec<Addition>) -> Self {
        let members = access.members.iter().map(|member| MemberAccess {
            id: member.party.id,
            identity_record: member.identity_record,
            role: member.role,
            history: member.history,
        });
        let owner = &access.owner;
        Self {
            owner: owner.entity.id,
            is_organization: owner.is_organization,
            owners: owner.owners.iter().map(|owner| owner.id).collect(),
            count: owner.count,
            members: members.collect(),
            additions,
        }
    }

    /// The members that this person added, and those that they added in turn. Show them before
    /// the person goes, because a removal takes only the members that it names.
    pub fn added_by(&self, person: &IdentityId) -> Vec<IdentityId> {
        let mut found = BTreeSet::from([*person]);
        loop {
            let more = self.additions.iter();
            let more = more.filter(|one| found.contains(&one.issuer));
            let more: Vec<_> = more.map(|one| one.target).collect();
            let before = found.len();
            found.extend(more);
            if found.len() == before {
                break;
            }
        }
        let members = self.members.iter().map(|member| member.id);
        members
            .filter(|id| id != person && found.contains(id))
            .collect()
    }
}

/// What an invitation gives one person.
#[derive(Clone, Copy, Debug)]
pub struct Rights {
    pub role: Role,
    /// Always true for an editor or a manager.
    pub history: bool,
}

impl Rights {
    fn check(self) -> Result<()> {
        let is_valid = self.role == Role::Reader || self.history;
        ensure(is_valid, Error::InvalidInput, "a writer needs the history")
    }
}

impl Vault {
    /// Who has access to this section, by its accepted list.
    pub fn who_has_access(&self, section: &Section) -> Result<WhoHasAccess> {
        let open = self.sections.get(&section.id()).ok_or(Error::Locked)?;
        let access = &open.accepted()?.access;
        let additions = open.line.additions().copied().collect();
        Ok(WhoHasAccess::new(access, additions))
    }

    /// Offers access to one person. Nothing is written. A manager or an owner can do this.
    ///
    /// `identity_record` is the newest record of the person, as the service names it. `block`
    /// gives its blocks.
    pub fn invite_member(
        &self,
        section: &Section,
        identity_record: Hash,
        rights: Rights,
        (time, expiry): (u64, u64),
        block: Fetch<'_>,
    ) -> Result<Invitation> {
        rights.check()?;
        let id = self.session.identity.body.id;
        let open = self.sections.get(&section.id()).ok_or(Error::Locked)?;
        let access = &open.accepted()?.access;
        let may_invite = access.owner.is_owned_by(&id) || access.is_manager(&id);
        ensure(may_invite, Error::NotAllowed, "not a manager")?;
        self.may_invite_by_name(access)?;
        let is_shared = open.line.section != self.home() && !access.list.is_first_section;
        ensure(is_shared, Error::NotAllowed, "not for members")?;
        let terms = Terms {
            purpose: Purpose::Member,
            vault: open.line.vault,
            section: open.line.section,
            issuer: self.session.address,
            target: Target::IdentityRecord(identity_record),
            role: rights.role as u64,
            history: rights.history,
            expiry,
        };
        self.invite_person(terms, time, block)
    }

    /// The list must name the keys that sign an invitation.
    pub(super) fn may_invite_by_name(&self, access: &Access) -> Result<()> {
        let me = self.session.identity.body.party();
        let is_listed = access.party_of(&me.id) == Some(&me);
        ensure(is_listed, Error::NotAllowed, "earlier keys are listed")
    }

    pub(super) fn invite_person(
        &self,
        terms: Terms,
        time: u64,
        block: Fetch<'_>,
    ) -> Result<Invitation> {
        let Target::IdentityRecord(target) = terms.target else {
            return Err(Error::InvalidInput);
        };
        let records = Records(block);
        let target = crate::verify::Reader::new(&records).identity(target)?;
        let signer = &self.session.keyring.current.signing;
        Invitation::make(signer, &target.body.opening, terms, time)
    }

    /// Answers an invitation to a section or to an organization. Nothing is written.
    ///
    /// First show what [`Invitation::read`] gives. `block` gives the records of the inviter.
    pub fn accept_invitation(
        &self,
        package: &[u8],
        secret: &Key,
        time: u64,
        block: Fetch<'_>,
    ) -> Result<Vec<u8>> {
        let target = Target::IdentityRecord(self.session.address);
        let (keys, records) = (&self.session.keyring.current, Records(block));
        let (_, proof) = invite::answer(keys, &target, package, secret, time, &records)?;
        Ok(proof)
    }

    /// Adds the person who answered. `block` gives the records of that person.
    ///
    /// With a service, use this and each other change of access in [`Vault::prepare`].
    pub fn add_member(
        &mut self,
        invitation: &Invitation,
        proof: &[u8],
        time: u64,
        block: Fetch<'_>,
    ) -> Result<Done<()>> {
        let issuer = &self.session.keyring.current;
        let (terms, receipt) = invitation.confirm(issuer, Purpose::Member, proof, time)?;
        let role = Role::from_number(terms.role);
        let (Target::IdentityRecord(identity_record), Some(role)) = (terms.target, role) else {
            return Err(Error::InvitationNotProven);
        };
        let grant = Grant {
            identity_record,
            role,
            history: terms.history,
        };
        self.change_list(terms.section, |change, access| {
            change.bring(identity_record, block)?;
            let mut grants = Grant::all(access);
            grants.push(grant);
            Ok(NextList {
                grants: Some(grants),
                receipt: Some(change.writer.add_block(&receipt)?),
                ..NextList::default()
            })
        })
    }

    /// Changes what a member can do from the next save on. A manager cannot lower itself.
    ///
    /// Also give the newest identity record of the member, as in [`Vault::list_new_keys`], because
    /// a changed row with an earlier one could be that of a thief.
    pub fn change_role(
        &mut self,
        section: SectionId,
        member: IdentityId,
        rights: Rights,
        identity_record: Hash,
        block: Fetch<'_>,
    ) -> Result<Done<()>> {
        rights.check()?;
        self.change_member(section, member, |change, grant| {
            (grant.role, grant.history) = (rights.role, rights.history);
            change.name_newest(grant, identity_record, block)
        })
    }

    /// Lists the newest identity record of a member who changed all keys. Until then the earlier
    /// keys still open the section. Take the record from the service, as for an invitation.
    pub fn list_new_keys(
        &mut self,
        section: SectionId,
        member: IdentityId,
        identity_record: Hash,
        block: Fetch<'_>,
    ) -> Result<Done<()>> {
        self.change_member(section, member, |change, grant| {
            change.name_newest(grant, identity_record, block)
        })
    }

    fn change_member(
        &mut self,
        section: SectionId,
        member: IdentityId,
        edit: impl FnOnce(&Change<'_>, &mut Grant) -> Result<()>,
    ) -> Result<Done<()>> {
        self.change_list(section, |change, access| {
            let at = access.members.iter().position(|one| one.party.id == member);
            let mut grants = Grant::all(access);
            let grant = at.and_then(|at| grants.get_mut(at));
            edit(change, grant.ok_or(Error::Missing)?)?;
            Ok(NextList {
                grants: Some(grants),
                ..NextList::default()
            })
        })
    }

    /// Removes exactly these members, with new keys for the section. An old copy still opens what
    /// it held. [`WhoHasAccess::added_by`] says whom a removed person added.
    pub fn remove_members(
        &mut self,
        section: SectionId,
        members: &[IdentityId],
    ) -> Result<Done<()>> {
        ensure(!members.is_empty(), Error::InvalidInput, "no member")?;
        self.change_list(section, |_, access| {
            Ok(NextList {
                grants: Some(grants_without(access, members)?),
                ..NextList::default()
            })
        })
    }

    fn change_list(
        &mut self,
        section: SectionId,
        next: impl FnOnce(&Change<'_>, &Access) -> Result<NextList>,
    ) -> Result<Done<()>> {
        self.load(section)?;
        self.change(|change| {
            change.may_change_access()?;
            let open = change.seen(section)?;
            open.may_change()?;
            let head = open.line.head()?;
            let next = next(change, &head.access)?;
            let roots = change.contents(head)?.roots();
            change.new_list(&open, &roots, next, &[])?;
            change.confirm(section, false)
        })
    }

    /// Notes a section of another owner in home, after the person agreed to it. From then on, a
    /// missing or older copy of it shows. A save in the section does the same.
    pub fn confirm_section(&mut self, section: &Section) -> Result<Done<()>> {
        let open: Arc<_> = self.load(section.id())?;
        let is_shared = open.line.vault != self.session.home().vault;
        ensure(is_shared, Error::NotAllowed, "own section")?;
        self.change(|change| change.confirm_accepted(section.id(), false))
    }
}

impl Change<'_> {
    fn name_newest(&self, grant: &mut Grant, newest: Hash, block: Fetch<'_>) -> Result<()> {
        if newest == grant.identity_record {
            return Ok(());
        }
        self.bring(newest, block)?;
        let listed = grant.identity_record;
        let continues = self.reader.identity_continues(newest, listed)?;
        proven(continues, "record of another chain")?;
        grant.identity_record = newest;
        Ok(())
    }
}

/// The members of a list except these. Each one must be there, so that no wrong name passes.
pub(super) fn grants_without(access: &Access, removed: &[IdentityId]) -> Result<Vec<Grant>> {
    let is_listed = |id: &IdentityId| access.member(id).is_some();
    ensure(
        removed.iter().all(is_listed),
        Error::Missing,
        "no such member",
    )?;
    let all = access.members.iter().zip(Grant::all(access));
    let kept = all.filter(|(member, _)| !removed.contains(&member.party.id));
    Ok(kept.map(|(_, grant)| grant).collect())
}
