//! The chain of a section: who signed each save, with what right and in what order.
use super::{Owner, Reader, SectionPoint, proven, unused};
use crate::contract::{Error, Hash, IdentityId, Place, Result, SectionId, VaultId, ensure, need};
use crate::record::{
    self, AccessList, Party, Purpose, Receipt, Role, Save, Signed, SigningPublic, Target,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const KEYS_ALONE: &str = "owner keys without an identity record";

/// A member with the keys of the identity record that the row names.
#[derive(Clone, Debug)]
pub struct Member {
    /// All lists that name the same record share it.
    pub party: Arc<Party>,
    pub identity_record: Hash,
    pub role: Role,
    pub history: bool,
    pub copy: Hash,
}

/// What a list lets one member do.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rights {
    pub role: Role,
    /// Always true for an editor or a manager.
    pub history: bool,
}

/// What one list changed for one person.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccessChange {
    pub revision: u64,
    /// Who signed it, or who invited a new person. An organization, if an owner used its keys.
    pub by: IdentityId,
    pub person: IdentityId,
    /// `None` if the person was no member before.
    pub before: Option<Rights>,
    /// `None` after a removal.
    pub after: Option<Rights>,
}

impl AccessChange {
    /// True if the person can do something that was not possible before.
    pub fn gives_more(&self) -> bool {
        let rights = |one: Option<Rights>| one.map(|one| (one.role, one.history));
        rights(self.after) > rights(self.before)
    }
}

impl Member {
    fn rights(&self) -> Rights {
        Rights {
            role: self.role,
            history: self.history,
        }
    }

    fn has_same_rights(&self, other: &Self) -> bool {
        self.party == other.party
            && self.identity_record == other.identity_record
            && self.role == other.role
            && self.history == other.history
    }
}

/// An access list whose signer and rows passed.
#[derive(Debug)]
pub struct Access {
    pub address: Hash,
    pub list: AccessList,
    pub owner: Arc<Owner>,
    pub members: Vec<Member>,
    /// In home: the newest identity record that a list names.
    pub identity: Option<Hash>,
    /// The people that this list added.
    pub(super) additions: Vec<Addition>,
}

/// An accepted invitation.
#[derive(Clone, Copy, Debug)]
pub(super) struct Addition {
    issuer: IdentityId,
    target: IdentityId,
    proof_key: SigningPublic,
}

impl Access {
    pub fn member(&self, id: &IdentityId) -> Option<&Member> {
        self.members.iter().find(|member| member.party.id == *id)
    }

    /// True if this identity or entity has a locked copy.
    pub fn names(&self, id: &IdentityId) -> bool {
        self.owner.entity.id == *id || self.member(id).is_some()
    }

    /// The keys with which this identity acts here. As an owner it can do more than as a member.
    pub(crate) fn party_of(&self, id: &IdentityId) -> Option<&Party> {
        let owner = self.owner.owners.iter().find(|owner| owner.id == *id);
        owner.or_else(|| self.member(id).map(|member| &*member.party))
    }

    /// True if this identity may save, whatever keys the list names for it.
    pub(crate) fn can_write(&self, id: &IdentityId) -> bool {
        let edits = |member: &Member| member.role >= Role::Editor;
        self.owner.is_owned_by(id) || self.member(id).is_some_and(edits)
    }

    /// Who signed with a key that may write here.
    fn signer_id(&self, key: &SigningPublic) -> IdentityId {
        let members = self.members.iter().map(|member| &*member.party);
        let mut people = self.owner.owners.iter().chain(members);
        let signer = people.find(|party| party.signing == *key);
        signer.unwrap_or(&self.owner.entity).id
    }

    pub(crate) fn is_manager(&self, id: &IdentityId) -> bool {
        self.member(id)
            .is_some_and(|member| member.role == Role::Manager)
    }

    fn is_writer(&self, key: &SigningPublic) -> bool {
        let writes = |member: &Member| member.party.signing == *key && member.role >= Role::Editor;
        self.owner.has_signer(key) || self.members.iter().any(writes)
    }
}

/// A save whose signature, signer and place in the order passed.
#[derive(Clone, Debug)]
pub struct Head {
    pub address: Hash,
    pub save: Save,
    pub signer: SigningPublic,
    pub access: Arc<Access>,
    /// The last check by any owner, or zero.
    pub last_check: u64,
    /// For each current owner, the last check by that owner and the first save that names it.
    owners: Arc<BTreeMap<IdentityId, OwnerMarks>>,
}

#[derive(Clone, Copy, Debug)]
struct OwnerMarks {
    last_check: Option<u64>,
    since: u64,
}

impl Head {
    pub fn signer_id(&self) -> IdentityId {
        self.access.signer_id(&self.signer)
    }

    fn changes_from(&self, before: &Self) -> Vec<AccessChange> {
        let (old, new) = (&before.access, &self.access);
        let people = old.members.iter().chain(&new.members);
        let people: BTreeSet<_> = people.map(|member| member.party.id).collect();
        let rights = |access: &Access, id: IdentityId| access.member(&id).map(Member::rights);
        let change = |person: IdentityId| {
            let mut added = new.additions.iter().filter(|one| one.target == person);
            AccessChange {
                revision: self.save.revision,
                by: added.next().map_or(self.signer_id(), |one| one.issuer),
                person,
                before: rights(old, person),
                after: rights(new, person),
            }
        };
        let changes = people.into_iter().map(change);
        changes.filter(|one| one.before != one.after).collect()
    }

    pub fn point(&self) -> SectionPoint {
        SectionPoint {
            section: self.save.section,
            revision: self.save.revision,
            save: self.address,
        }
    }

    /// The revision of the last save that every necessary owner has checked, or zero.
    pub fn last_full_check(&self) -> u64 {
        if !self.access.list.is_first_section {
            return self.last_check;
        }
        let checks = self.owners.values().map(|owner| owner.last_check);
        checks.min().flatten().unwrap_or(0)
    }

    /// The revision after which this owner has not checked anything, or zero.
    pub(crate) fn last_check_of(&self, id: &IdentityId) -> u64 {
        if !self.access.list.is_first_section {
            return self.last_check;
        }
        let marks = self.owners.get(id);
        marks.and_then(|owner| owner.last_check).unwrap_or(0)
    }

    /// The first revision that is kept. Earlier ones can go.
    pub fn retention_point(&self) -> u64 {
        if !self.access.list.is_first_section {
            return self.last_check.max(1);
        }
        let points = self.owners.values();
        points
            .map(|owner| owner.last_check.unwrap_or(owner.since))
            .min()
            .unwrap_or(1)
    }
}

/// The saves of a section from the first one on.
#[derive(Clone, Debug)]
pub struct Line {
    pub vault: VaultId,
    pub section: SectionId,
    saves: Vec<Arc<Head>>,
    /// The proof key of each accepted invitation. None works twice.
    used: BTreeSet<SigningPublic>,
}

impl Line {
    fn new(vault: VaultId, section: SectionId) -> Self {
        Self {
            vault,
            section,
            saves: Vec::new(),
            used: BTreeSet::new(),
        }
    }

    fn push(&mut self, head: Arc<Head>) {
        let is_new = |last: &Arc<Head>| last.access.address != head.access.address;
        if self.saves.last().is_none_or(is_new) {
            let additions = head.access.additions.iter();
            self.used.extend(additions.map(|added| added.proof_key));
        }
        self.saves.push(head);
    }

    /// Every change of the members after this revision, oldest first.
    pub fn access_changes(&self, after: u64) -> Vec<AccessChange> {
        let saves = self.saves.iter().zip(self.saves.iter().skip(1));
        let lists = saves.filter(|(old, new)| old.access.address != new.access.address);
        let later = lists.filter(|(_, new)| new.save.revision > after);
        later.flat_map(|(old, new)| new.changes_from(old)).collect()
    }

    pub fn head(&self) -> Result<&Arc<Head>> {
        self.saves.last().ok_or(Error::Missing)
    }

    pub fn saves(&self) -> &[Arc<Head>] {
        &self.saves
    }

    pub fn at(&self, revision: u64) -> Option<&Arc<Head>> {
        let index = usize::try_from(revision.checked_sub(1)?).ok()?;
        self.saves.get(index)
    }

    /// The revision of a save of this line.
    pub fn revision_of(&self, save: Hash) -> Option<u64> {
        let found = self.saves.iter().rev().find(|head| head.address == save);
        found.map(|head| head.save.revision)
    }

    /// The same line as it was at this revision.
    pub fn until(&self, revision: u64) -> Self {
        let mut line = Self::new(self.vault, self.section);
        let saves = self.saves.iter();
        for save in saves.take_while(|save| save.save.revision <= revision) {
            line.push(save.clone());
        }
        line
    }

    /// True if each necessary owner has checked every change.
    pub(crate) fn is_checked(&self) -> bool {
        let Ok(head) = self.head() else {
            return false;
        };
        let (last, saves) = (head.last_full_check(), self.saves.iter());
        let mut later = saves.skip_while(|save| save.save.revision <= last);
        last > 0 && later.all(|save| save.save.is_check)
    }

    /// True if the section was at this point.
    pub fn has(&self, point: &SectionPoint) -> bool {
        self.at(point.revision)
            .is_some_and(|save| save.point() == *point)
    }

    /// What a save is compared with: the save before it, or the one that it goes back to.
    pub fn base(&self, save: &Head) -> Option<(&Arc<Head>, bool)> {
        let before = self.at(save.save.revision.checked_sub(1)?)?;
        if save.access.address == before.access.address {
            return Some((before, false));
        }
        let Some(source) = save.access.list.source else {
            return Some((before, false));
        };
        let source = self.saves.iter().find(|save| save.address == source)?;
        Some((source, true))
    }
}

impl Reader<'_> {
    /// Checks every save from the first one through this one.
    pub fn line(&self, vault: VaultId, section: SectionId, newest: Hash) -> Result<Line> {
        let mut line = Line::new(vault, section);
        for address in self.save_chain(newest)?.iter().rev() {
            let head = self.next_save(&line, *address)?;
            line.push(head);
        }
        Ok(line)
    }

    /// As `line` for a stored section, but stops before the first save or list of a newer app.
    ///
    /// The flag says that it stopped.
    pub fn known_line(
        &self,
        vault: VaultId,
        section: SectionId,
        chain: &[Hash],
    ) -> Result<(Line, bool)> {
        let mut line = Line::new(vault, section);
        for address in chain.iter().rev() {
            match self.next_save(&line, *address) {
                Ok(head) => line.push(head),
                Err(Error::NeedsNewerApp)
                    if !line.saves.is_empty() && self.is_newer(*address)? =>
                {
                    return Ok((line, true));
                }
                Err(error) => return Err(error.stored_at(Place::Block(*address))),
            }
        }
        Ok((line, false))
    }

    // A newer identity or owner record closes the whole section, so it does not count here.
    fn is_newer(&self, save: Hash) -> Result<bool> {
        let needs_newer = |error| match error {
            Error::NeedsNewerApp => Ok(true),
            other => Err(other),
        };
        let save = match record::open::<Save>(&self.source.block(save)?) {
            Ok(save) => save.body,
            Err(error) => return needs_newer(error),
        };
        match record::open::<AccessList>(&self.source.block(save.list)?) {
            Ok(_) => Ok(false),
            Err(error) => needs_newer(error.at(Place::Block(save.list))),
        }
    }

    /// The addresses from a save back to the first one. It also reads saves of a newer app.
    pub fn save_chain(&self, newest: Hash) -> Result<Vec<Hash>> {
        let (mut chain, mut next) = (Vec::new(), Some(newest));
        while let Some(address) = next {
            chain.push(address);
            let (save, _) = record::open_known::<Save>(&self.source.block(address)?)
                .map_err(|error| error.at(Place::Block(address)))?;
            next = save
                .map_err(|error| error.at(Place::Block(address)))?
                .body
                .previous;
        }
        Ok(chain)
    }

    /// Adds the saves after the head, in order. The last one must name the newest owner record.
    pub fn extend(&self, line: &Line, newest: Hash, owner_record: Hash) -> Result<Line> {
        let owner = self.owner(line.vault, owner_record)?;
        let named = line.head()?.access.owner.address;
        need(owner.follows(named), "old owner record")?;
        let line = self.successors(line, newest)?;
        let named = line.head()?.access.owner.address == owner_record;
        ensure(named, Error::OutOfDate, "owner change pending")?;
        Ok(line)
    }

    /// Adds the saves after the head, in order.
    pub(crate) fn successors(&self, line: &Line, newest: Hash) -> Result<Line> {
        let mut line = line.clone();
        let head = line.head()?.clone();
        let (mut path, mut next) = (Vec::new(), Some(newest));
        while let Some(address) = next.filter(|address| *address != head.address) {
            let save = record::open::<Save>(&self.source.block(address)?)
                .map_err(|error| error.at(Place::Block(address)))?
                .body;
            path.push(address);
            next = save.previous.filter(|_| save.revision > head.save.revision);
        }
        for address in path.into_iter().rev() {
            let head = self.next_save(&line, address)?;
            line.push(head);
        }
        Ok(line)
    }

    /// Checks signature, rights and order of the save after this line. No key is necessary.
    fn next_save(&self, line: &Line, address: Hash) -> Result<Arc<Head>> {
        let place = Place::Block(address);
        let signed =
            record::open::<Save>(&self.source.block(address)?).map_err(|error| error.at(place))?;
        self.check_save(line, address, signed)
            .map(Arc::new)
            .map_err(|error| error.at(place))
    }

    fn check_save(&self, line: &Line, address: Hash, signed: Signed<Save>) -> Result<Head> {
        let Signed { body: save, signer } = signed;
        let before = line.saves.last();
        need(save.section == line.section, "save of another section")?;
        let revision = before.map_or(Some(1), |before| before.save.revision.checked_add(1));
        let in_order = save.previous == before.map(|before| before.address);
        ensure(
            in_order && Some(save.revision) == revision,
            Error::OutOfDate,
            "out of date",
        )?;
        let access = match before {
            Some(before) if before.access.address == save.list => {
                let can_write = before.access.is_writer(&signer);
                need(save.is_check || can_write, "writer removed or read only")?;
                before.access.clone()
            }
            _ => {
                let is_first_list = before.is_some() || save.list == line.section;
                need(is_first_list, "second first list")?;
                let access = self.access(line, save.list, &signer);
                Arc::new(access.map_err(|error| error.at(Place::Block(save.list)))?)
            }
        };
        let owners = owner_marks(&access.owner, before, save.revision);
        let mut head = Head {
            address,
            signer,
            last_check: before.map_or(0, |before| before.last_check),
            owners,
            access,
            save,
        };
        if head.save.is_check {
            check_by_owner(&mut head, before)?;
        }
        Ok(head)
    }

    fn access(&self, line: &Line, address: Hash, save_signer: &SigningPublic) -> Result<Access> {
        let signed = record::open::<AccessList>(&self.source.block(address)?)?;
        let (list, signer) = (signed.body, signed.signer);
        let before = line.saves.last();
        let before_access = before.map(|before| &before.access);
        need(list.vault == line.vault, "wrong vault")?;
        let owner = self.owner(line.vault, list.owner_record)?;
        need(signer == *save_signer, "list and save signer")?;
        let known = |id: &IdentityId| Some(before_access?.member(id)?.identity_record);
        let members = list
            .members
            .iter()
            .map(|row| {
                Ok(Member {
                    party: self.named_party(row.identity_record, &known)?,
                    identity_record: row.identity_record,
                    role: row.role,
                    history: row.history,
                    copy: row.copy,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        check_people(&owner, &members)?;
        let next = Access {
            address,
            list,
            owner,
            members,
            identity: before_access.and_then(|before| before.identity),
            additions: Vec::new(),
        };
        match before {
            Some(before) => self.check_later_list(&next, before, &signer)?,
            None => {
                let list = &next.list;
                let is_bare = [list.previous_list, list.previous_save, list.source] == [None; 3];
                need(is_bare, "first list")?;
                need(signer == next.owner.entity.signing, "first list signer")?;
            }
        }
        self.check_grants(line, next, &signer)
    }

    fn check_later_list(&self, next: &Access, before: &Head, signer: &SigningPublic) -> Result<()> {
        let (list, old) = (&next.list, &before.access);
        let names = [list.previous_list, list.previous_save];
        need(
            names == [Some(old.address), Some(before.address)],
            "old list",
        )?;
        need(next.owner.follows(old.owner.address), "old owner")?;
        let same_kind = list.is_first_section == old.list.is_first_section;
        need(same_kind, "first section changed")?;
        let by_entity = *signer == next.owner.entity.signing;
        let same_limit = list.history_limit == old.list.history_limit;
        need(same_limit || by_entity, "history setting")?;
        let same_owner = next.owner.address == old.owner.address;
        // A manager who stays signs with the keys in this list.
        let by_manager = next.members.iter().any(|member| {
            member.party.signing == *signer
                && member.role == Role::Manager
                && old.is_manager(&member.party.id)
        });
        let allowed = next.owner.has_signer(signer) || by_manager;
        need(by_entity || (same_owner && allowed), "access signer")?;
        if !same_owner && !list.is_first_section && next.owner.is_organization {
            let gone = self.removed_owners(&next.owner, old.owner.address)?;
            let stays = next
                .members
                .iter()
                .any(|member| gone.contains(&member.party.id));
            need(!stays, "removed owner is still a member")?;
        }
        Ok(())
    }

    /// Everyone who was an owner from an earlier record on and is none now.
    pub(crate) fn removed_owners(&self, now: &Owner, from: Hash) -> Result<BTreeSet<IdentityId>> {
        let mut gone = BTreeSet::new();
        for address in now.chain() {
            let earlier = self.owner(now.vault, address)?;
            gone.extend(earlier.owners.iter().map(|owner| owner.id));
            if address == from {
                break;
            }
        }
        for owner in &now.owners {
            gone.remove(&owner.id);
        }
        Ok(gone)
    }

    /// Checks who may be in the list and why: a return, the owners or one invitation.
    fn check_grants(
        &self,
        line: &Line,
        mut next: Access,
        signer: &SigningPublic,
    ) -> Result<Access> {
        let before = line.saves.last();
        let by_entity = *signer == next.owner.entity.signing;
        let mut receipt = next.list.receipt;
        let is_empty =
            next.members.is_empty() && before.is_none_or(|before| before.access.members.is_empty());
        let can_be_home = before.is_some() && !next.owner.is_organization && is_empty;
        if let Some(address) = receipt.take_if(|_| can_be_home) {
            self.check_home_record(line, &next, address)?;
            next.identity = Some(address);
        } else if let Some(known) = next.identity {
            let same_keys = self.identity(known)?.body.party() == next.owner.entity;
            need(same_keys, KEYS_ALONE)?;
        }
        if let (Some(source), Some(before)) = (next.list.source, before) {
            need(by_entity, "owner restore")?;
            need(receipt.is_none(), "restore grant proof")?;
            check_return(line, &next, before, source)?;
        } else if next.list.is_first_section {
            need(
                next.owner.is_organization,
                "first section of an organization",
            )?;
            need(receipt.is_none(), "receipt in the first section")?;
            need(by_entity, "first section signer")?;
            let are_owners = next.members.len() == next.owner.rows.len()
                && next
                    .members
                    .iter()
                    .zip(&next.owner.rows)
                    .all(|(member, row)| {
                        member.identity_record == row.identity_record
                            && member.role == Role::Manager
                    });
            need(are_owners, "first section rows")?;
            if let Some(before) = before {
                for receipt in self.owner_receipts(&next.owner, before.access.owner.address)? {
                    let here = receipt.terms.section == line.section;
                    proven(here, "owner invitation here")?;
                    self.add(&mut next, &receipt)?;
                }
            }
        } else {
            self.check_new_member(line, &mut next, receipt, signer)?;
        }
        Ok(next)
    }

    fn check_home_record(&self, line: &Line, next: &Access, address: Hash) -> Result<()> {
        let record = self.identity(address)?;
        if let Some(earlier) = next.identity {
            let continues = self.identity_continues(address, earlier)?;
            need(continues, "identity does not match last seen")?;
        }
        let home = record.body.home;
        let here = home.vault == line.vault && home.section == line.section;
        need(here, "identity record of another home")?;
        let same_keys = record.body.party() == next.owner.entity;
        need(same_keys, "identity record with other keys")
    }

    /// Home names its identity records from the second one on. Until then it has the keys of the
    /// first owner record. Only a caller who knows that this is home can check that.
    pub(crate) fn check_home_keys(&self, home: &Line) -> Result<()> {
        let first = self.owner(home.vault, home.vault)?;
        let saves = home.saves.iter();
        let mut unnamed = saves.take_while(|save| save.access.identity.is_none());
        let same_keys = unnamed.all(|save| save.access.owner.entity == first.entity);
        need(same_keys, KEYS_ALONE)
    }

    fn check_new_member(
        &self,
        line: &Line,
        next: &mut Access,
        receipt: Option<Hash>,
        signer: &SigningPublic,
    ) -> Result<()> {
        let before = line.saves.last().map(|before| before.access.clone());
        let is_new = |member: &&Member| {
            before
                .as_ref()
                .is_none_or(|before| before.member(&member.party.id).is_none())
        };
        let mut added = next.members.iter().filter(is_new);
        let Some(new) = added.next() else {
            return need(receipt.is_none(), "extra invitation");
        };
        let receipt = self.receipt(receipt.ok_or(Error::InvitationNotProven)?)?;
        let terms = &receipt.terms;
        let scope = (terms.purpose, terms.vault, terms.section);
        let here = scope == (Purpose::Member, line.vault, line.section);
        proven(here, "invitation of another section")?;
        let grant = terms.target == Target::IdentityRecord(new.identity_record)
            && terms.role == new.role as u64
            && terms.history == new.history;
        proven(grant && added.next().is_none(), "invitation scope")?;
        let issuer = self.parties(&receipt)?.0;
        let was_manager = before.as_ref().is_some_and(|before| {
            let listed = before.member(&issuer.id);
            listed.is_some_and(|member| *member.party == issuer && member.role == Role::Manager)
        });
        let may_invite = was_manager || next.owner.owners.contains(&issuer);
        proven(may_invite && issuer.signing == *signer, "inviter")?;
        unused(!line.used.contains(&receipt.proof_key), "invitation used")?;
        self.add(next, &receipt)
    }

    fn add(&self, next: &mut Access, receipt: &Receipt) -> Result<()> {
        let (issuer, target) = self.parties(receipt)?;
        next.additions.push(Addition {
            issuer: issuer.id,
            target: target.id,
            proof_key: receipt.proof_key,
        });
        Ok(())
    }
}

/// IDs and keys are unique across all holders.
fn check_people(owner: &Owner, members: &[Member]) -> Result<()> {
    need(
        members.is_sorted_by(|a, b| a.party.id < b.party.id),
        "duplicate person",
    )?;
    let entity = &owner.entity;
    let mut signing = BTreeSet::from([entity.signing]);
    let mut opening = BTreeSet::from([entity.opening]);
    for member in members {
        need(member.party.id != entity.id, "owner as a member")?;
        need(
            signing.insert(member.party.signing),
            "duplicate signing key",
        )?;
        need(
            opening.insert(member.party.opening),
            "duplicate opening key",
        )?;
        // A record can name the public keys of anyone, and the saves would show the wrong person.
        for other in owner.owners.iter().filter(|one| one.id != member.party.id) {
            let (own, party) = (other, &member.party);
            need(own.signing != party.signing, "signing key of an owner")?;
            need(own.opening != party.opening, "opening key of an owner")?;
        }
    }
    Ok(())
}

fn check_return(line: &Line, next: &Access, before: &Head, source: Hash) -> Result<()> {
    let old = &before.access;
    let is_first_section = next.list.is_first_section;
    let same_owner = next.owner.address == old.owner.address;
    need(!is_first_section || same_owner, "return with other owners")?;
    let was_listed = |member: &Member| {
        let earlier = old.member(&member.party.id);
        earlier.is_some_and(|earlier| earlier.has_same_rights(member))
    };
    need(next.members.iter().all(was_listed), "restore grants")?;
    let is_complete = next.members.len() == old.members.len();
    need(
        !is_first_section || is_complete,
        "first section without an owner",
    )?;
    let first = before.retention_point();
    let is_kept = |save: &Arc<Head>| save.address == source && save.save.revision >= first;
    need(line.saves.iter().any(is_kept), "not a kept save")
}

/// A check changes nothing, and an individual owner of this save signs it.
fn check_by_owner(head: &mut Head, before: Option<&Arc<Head>>) -> Result<()> {
    let owner = head
        .access
        .owner
        .owners
        .iter()
        .find(|owner| owner.signing == head.signer);
    need(owner.is_some(), "owner check")?;
    let same = before.is_some_and(|before| {
        let (new, old) = (&head.save, &before.save);
        (new.list, new.current_top, new.history_top) == (old.list, old.current_top, old.history_top)
    });
    need(same, "a check changes nothing")?;
    let id = owner.map(|owner| owner.id);
    head.last_check = head.save.revision;
    let marks = Arc::make_mut(&mut head.owners);
    if let Some(marks) = id.and_then(|id| marks.get_mut(&id)) {
        marks.last_check = Some(head.last_check);
    }
    Ok(())
}

fn owner_marks(
    owner: &Owner,
    before: Option<&Arc<Head>>,
    revision: u64,
) -> Arc<BTreeMap<IdentityId, OwnerMarks>> {
    if let Some(before) = before.filter(|before| before.access.owner.address == owner.address) {
        return before.owners.clone();
    }
    let new = OwnerMarks {
        last_check: None,
        since: revision,
    };
    let marks = |id| before.and_then(|before| before.owners.get(id)).copied();
    let owners = owner.owners.iter();
    Arc::new(
        owners
            .map(|owner| (owner.id, marks(&owner.id).unwrap_or(new)))
            .collect(),
    )
}
