//! Organizations: their owners, their sections and everyone who joins and leaves.
use super::service::Service;
use super::sharing::{EDITOR, MANAGER, Person, READER, opening_keys, opens_nothing};
use super::*;
use crate::contract::IdentityId;
use crate::record::{Keyring, RecoveryCode};
use crate::testing::refused;
use crate::verify::organization_keyring;

impl Service {
    /// Makes an organization and sends it.
    fn found(&mut self, founder: &mut Person) -> SectionId {
        let first = founder.create_organization().unwrap().value;
        self.sync(founder);
        first
    }

    fn section_of(&mut self, owner: &mut Person, first: SectionId) -> SectionId {
        self.bring(owner);
        let first = owner.open(first);
        let section = owner.create_organization_section(&first).unwrap().value;
        self.sync(owner);
        section
    }

    /// One change of the owners, with the votes of these people.
    fn change_owners(
        &mut self,
        by: &mut Person,
        first: SectionId,
        next: &OwnerChange<'_>,
        voters: &[&Person],
    ) -> Result<Vec<SectionId>> {
        let mut proposal = by.propose_owners(first, next, &|block| self.block(block))?;
        by.vote(first, &mut proposal)?;
        for voter in voters {
            voter.vote(first, &mut proposal)?;
        }
        self.change(by, |vault| vault.change_owners(first, &proposal))
    }

    fn add_owner(
        &mut self,
        by: &mut Person,
        first: SectionId,
        new: &Person,
        count: Option<u64>,
        voters: &[&Person],
    ) -> Result<Vec<SectionId>> {
        let (invitation, proof) = self.invite_owner(by, first, new)?;
        let next = OwnerChange {
            add: Some((&invitation, &proof, 3)),
            count,
            ..OwnerChange::default()
        };
        self.change_owners(by, first, &next, voters)
    }

    pub fn invite_owner(
        &self,
        by: &mut Person,
        first: SectionId,
        new: &Person,
    ) -> Result<(Invitation, Vec<u8>)> {
        let (record, block) = (self.record_of(&new.id), |block| self.block(block));
        let open = by.open_section(first)?.value.0;
        let invitation = by.invite_owner(&open, record, (1, 9), &block)?;
        let (package, secret) = (&invitation.package, &invitation.secret);
        let proof = new.accept_invitation(package, secret, 2, &block)?;
        Ok((invitation, proof))
    }

    fn renew_all(&mut self, owner: &mut Person, sections: Vec<SectionId>) {
        for section in sections {
            self.change(owner, |vault| vault.renew(section)).unwrap();
        }
    }

    fn revision(&self, section: SectionId) -> u64 {
        self.head_of(section).save.revision
    }
}

impl Person {
    /// The keys of the organization that this owner holds now.
    fn organization_keys(&self, first: SectionId) -> Keyring {
        self.look(|view, file| {
            let reader = Reader::new(view);
            let owner = file.owner(reader.vault_of(first)?)?;
            organization_keyring(&reader, &owner, &self.session.keyring)
        })
        .unwrap()
    }

    fn not_renewed(&self) -> Vec<SectionId> {
        let all = self.sections().unwrap().into_iter();
        let old = all.filter(|one| {
            let state = one.state.as_ref().unwrap();
            state.warnings.contains(&Warning::NotRenewed)
        });
        old.map(|one| one.section).collect()
    }

    fn check_and_send(&mut self, service: &mut Service, section: SectionId) {
        service.bring(self);
        self.check(section).unwrap();
        service.sync(self);
    }

    /// Opens the file again with the password, as after a restart of the app.
    fn restart(&mut self, password: &str) {
        let known = self.remembered();
        let unlock = by(password);
        let path = self.file.path.clone();
        let found = Vault::unlock(&path, LastSeen::Known(&known), unlock, AcceptedBy::Service);
        self.file.vault = found.unwrap().value;
    }
}

fn upload_of(service: &Service, person: &mut Person, section: SectionId) -> Upload {
    let given = person.give(&service.heads).unwrap().into_iter();
    let mut given = given.filter(|one| one.section == section);
    given.next().unwrap().uploads.unwrap().remove(0)
}

fn no_change<T>(result: Result<T>) -> Result<()> {
    result.map(|_| ())
}

fn state(person: &Person, section: SectionId) -> SectionState {
    let all = person.sections().unwrap();
    let mut all = all.into_iter().filter(|one| one.section == section);
    all.next().unwrap().state.unwrap()
}

#[test]
fn an_organization_lives_from_its_first_owner_to_its_last_check() {
    let mut service = Service::default();
    let (mut ana, mut ben) = (service.person(), service.person());
    let first = service.found(&mut ana);
    let waiting = service.add_owner(&mut ana, first, &ben, None, &[]).unwrap();
    assert!(waiting.is_empty());
    service.bring(&mut ben);
    for owner in [&mut ana, &mut ben] {
        owner.check_and_send(&mut service, first);
    }
    let (left, right) = (
        service.section_of(&mut ana, first),
        service.section_of(&mut ana, first),
    );
    let mut items = Vec::new();
    for (section, text) in [(left, "first"), (right, "second")] {
        let open = ana.open(section);
        items.push(ana.add(&open, text));
        service.sync(&mut ana);
    }
    let (item, other) = (items[0], items[1]);
    service.bring(&mut ben);
    assert_eq!(ben.reads(right, other), Ok("second".into()));
    assert!(ben.warnings(left).is_empty());

    // Each person joins with an own file. An app is a person too.
    let (mut mia, mut ed) = (service.person(), service.person());
    let (mut rae, mut app) = (service.person(), service.person());
    service.enroll(&mut ana, left, &mia, MANAGER).unwrap();
    service.bring(&mut mia);
    service.enroll(&mut mia, left, &ed, EDITOR).unwrap();
    service.enroll(&mut mia, left, &rae, READER).unwrap();
    service.bring(&mut ben);
    service.enroll(&mut ben, left, &app, READER).unwrap();
    service.bring(&mut ana);
    service.enroll(&mut ana, right, &ben, EDITOR).unwrap();
    service.edit(&mut ed, left, item, "edited");
    for person in [&mut mia, &mut ed, &mut rae, &mut app] {
        service.bring(person);
        assert_eq!(person.reads(left, item), Ok("edited".into()));
        assert!(!service.heads_of(&person.id).contains_key(&first));
    }
    service.bring(&mut mia);
    service.change_role(&mut mia, left, rae.id, EDITOR).unwrap();

    // The manager loses a device and changes all keys.
    service
        .change(&mut mia, |v| v.change_keys(&lock("next"), None))
        .unwrap();
    service.change(&mut mia, |v| v.renew(left)).unwrap();

    // Two people work offline. Then the manager leaves with one of the people it added.
    service.bring(&mut ed);
    service.bring(&mut rae);
    let open = ed.open(left);
    ed.set(&open, item, "sent after leaving").unwrap();
    let open = rae.open(left);
    let offline = rae.add(&open, "written offline");
    service.bring(&mut ana);
    let open = ana.open(left);
    let access = ana.who_has_access(&open).unwrap();
    assert_eq!(access.added_by(&mia.id).len(), 2);
    service
        .change(&mut ana, |v| v.remove_members(left, &[mia.id, ed.id]))
        .unwrap();
    let after_members = service.revision(left);
    service.bring(&mut rae);
    service.sync(&mut rae);
    service.edit(&mut rae, left, item, "after both left");

    // An owner goes. It stops after the first section and one other section.
    service.bring(&mut ben);
    let before = ben.organization_keys(first);
    service.bring(&mut ana);
    let gone = [ben.id];
    let next = OwnerChange {
        remove: &gone,
        ..OwnerChange::default()
    };
    let mut waiting = service.change_owners(&mut ana, first, &next, &[]).unwrap();
    assert_eq!(waiting.len(), 2);
    waiting.retain(|section| *section != left);
    service.renew_all(&mut ana, vec![left]);
    assert_eq!(ana.not_renewed(), [right]);
    let open = ben.open(right);
    ben.set(&open, other, "from a removed owner").unwrap();
    let upload = upload_of(&service, &mut ben, right);
    let sent = service.clone().send(&upload, &|block| ben.block(block));
    refused("owner record behind the first section", sent);

    // Another day, only with the service and the own file: go on where it stopped.
    ana.restart(PASSWORD);
    service.bring(&mut ana);
    let waiting = ana.not_renewed();
    assert_eq!(waiting, [right]);
    service.renew_all(&mut ana, waiting);
    assert!(ana.not_renewed().is_empty());
    let after_ben = [first, left, right].map(|section| (section, service.revision(section)));
    let open = ana.open(right);
    let access = ana.who_has_access(&open).unwrap();
    assert!(access.members.is_empty() && access.owners == [ana.id]);

    // A new owner joins and never comes back to check. Only the first section waits.
    let mut cleo = service.person();
    let waiting = service
        .add_owner(&mut ana, first, &cleo, None, &[])
        .unwrap();
    service.renew_all(&mut ana, waiting);
    service.bring(&mut cleo);
    assert_eq!(cleo.reads(right, other), Ok("second".into()));
    for section in [first, left, right] {
        ana.check_and_send(&mut service, section);
    }
    let state_of = |section| state(&ana, section);
    assert!(state_of(left).is_checked && !state_of(first).is_checked);
    let stored = ana.clean_up().unwrap();
    assert!(stored.deleted > 0 && stored.waiting.is_empty());

    // An owner lost every device and file. The own code and the service are enough.
    let lost = ana.keys();
    let old_entity = ana.organization_keys(first);
    let mut ana = service.back_with_code(ana);
    let waiting = service
        .change(&mut ana, |v| v.change_keys(&lock("found"), None))
        .unwrap();
    assert_eq!(waiting.len(), 3);
    for section in [left, right] {
        let heads = service.heads_of(&ana.id);
        let renewed = ana.prepare(&heads, |v| v.renew(section));
        refused("the owners need the new keys first", no_change(renewed));
    }
    let next = OwnerChange::default();
    let waiting = service.change_owners(&mut ana, first, &next, &[]).unwrap();
    assert_eq!(waiting.len(), 2);
    service.renew_all(&mut ana, waiting);
    let after_loss = [first, left, right].map(|section| (section, service.revision(section)));
    service.edit(&mut ana, left, item, "last");

    for (section, from) in after_loss {
        opens_nothing(&service, section, from, &lost);
        opens_nothing(&service, section, from, &opening_keys(&old_entity));
    }
    for (section, from) in after_ben {
        opens_nothing(&service, section, from, &ben.keys());
        opens_nothing(&service, section, from, &opening_keys(&before));
    }
    for person in [&mia, &ed] {
        opens_nothing(&service, left, after_members, &person.keys());
    }
    for person in [&mut rae, &mut app, &mut cleo] {
        service.bring(person);
        assert_eq!(person.reads(left, item), Ok("last".into()));
        assert_eq!(person.reads(left, offline), Ok("written offline".into()));
    }

    // Both owners check, and everything that the service still holds opens.
    for owner in [&mut ana, &mut cleo] {
        owner.check_and_send(&mut service, first);
    }
    for section in [left, right] {
        cleo.check_and_send(&mut service, section);
    }
    // The bookmarks of these checks are saves of the first section.
    for owner in [&mut ana, &mut cleo] {
        owner.check_and_send(&mut service, first);
    }
    service.bring(&mut ana);
    for owner in [&mut ana, &mut cleo] {
        assert!(owner.clean_up().unwrap().waiting.is_empty());
        assert!(owner.check_vault(None).unwrap().is_empty());
        for section in [first, left, right] {
            assert!(state(owner, section).is_checked);
        }
    }
}

impl Service {
    /// The person has only the code. Everything else comes from the service.
    fn back_with_code(&self, lost: Person) -> Person {
        let Person { file, id } = lost;
        let (folder, code) = (Folder::new(), file.code.clone());
        let path = folder.path("again.vault");
        let heads = self.heads_of(&id);
        let changes = Changes {
            heads: &heads,
            block: &|block| self.block(block),
            votes: &|record| self.votes(record),
        };
        let unlock = Unlock::Code(RecoveryCode::parse(&code).unwrap());
        let done = Vault::download(&path, self.record_of(&id), &changes, unlock);
        let (mut vault, taken) = done.unwrap().value;
        for section in taken.sections {
            assert!(section.change.unwrap().missing.is_empty());
        }
        let home = vault.home();
        let home = vault.open(home);
        let file = Mine {
            folder,
            path,
            vault,
            home,
            code,
        };
        Person { file, id }
    }
}

/// Three owners, a section with one value, and everything taken by everyone.
fn three_owners(count: u64) -> (Service, [Person; 3], SectionId, SectionId, Id) {
    let mut service = Service::default();
    let mut all = [service.person(), service.person(), service.person()];
    let [ana, ben, cleo] = &mut all;
    let first = service.found(ana);
    service.add_owner(ana, first, ben, None, &[]).unwrap();
    service
        .add_owner(ana, first, cleo, Some(count), &[])
        .unwrap();
    service.bring(ana);
    let section = service.section_of(ana, first);
    let open = ana.open(section);
    let item = ana.add(&open, "first");
    service.sync(ana);
    for person in &mut all {
        service.bring(person);
    }
    (service, all, first, section, item)
}

fn removal(ids: &[IdentityId]) -> OwnerChange<'_> {
    OwnerChange {
        remove: ids,
        ..OwnerChange::default()
    }
}

#[test]
fn a_change_of_owners_needs_the_votes_before_and_after() {
    let (mut service, all, first, section, _) = three_owners(1);
    let [mut ana, mut ben, mut cleo] = all;
    let count = |count| OwnerChange {
        count: Some(count),
        ..OwnerChange::default()
    };
    // To raise the count to two, two owners sign. To lower it again, also.
    let raise = count(2);
    let alone = service.change_owners(&mut ana, first, &raise, &[]);
    assert_eq!(alone, Err(Error::MoreOwnersMustSign));
    let waiting = service
        .change_owners(&mut ana, first, &raise, &[&cleo])
        .unwrap();
    service.renew_all(&mut ana, waiting);
    let alone = service.change_owners(&mut ana, first, &count(1), &[]);
    assert_eq!(alone, Err(Error::MoreOwnersMustSign));
    for bad in [0, 4] {
        let none = |_| Err(Error::Missing);
        refused("owner count", ana.propose_owners(first, &count(bad), &none));
    }
    for person in [&mut ben, &mut cleo] {
        service.bring(person);
    }

    // The votes of one owner count once, and a vote for another record does not count.
    let none = |_| Err(Error::Missing);
    let gone = [cleo.id];
    let mut proposal = ana.propose_owners(first, &removal(&gone), &none).unwrap();
    let shown = ana.read_proposal(first, &proposal).unwrap();
    assert!(shown.has_new_keys && shown.count == 2 && !shown.owners.contains(&cleo.id));
    let mut other = ana.propose_owners(first, &removal(&gone), &none).unwrap();
    ana.vote(first, &mut proposal).unwrap();
    ana.vote(first, &mut proposal).unwrap();
    assert_eq!(proposal.votes.len(), 1);
    ben.vote(first, &mut other).unwrap();
    let with = |votes: &[Vec<u8>]| Proposal {
        votes: votes.to_vec(),
        ..proposal.clone()
    };
    let false_votes = with(&[proposal.votes[0].clone(), other.votes[0].clone(), vec![1]]);
    let twice = with(&[proposal.votes[0].clone(), proposal.votes[0].clone()]);
    for proposal in [&proposal, &false_votes, &twice] {
        let result = service.change(&mut ana, |v| v.change_owners(first, proposal));
        assert_eq!(result, Err(Error::MoreOwnersMustSign));
    }

    // An owner who leaves votes after all who stay, so the keys are never with one alone.
    refused("owners who stay", cleo.vote(first, &mut proposal));
    ben.vote(first, &mut proposal).unwrap();
    cleo.vote(first, &mut proposal).unwrap();
    assert_eq!(proposal.votes.len(), 3);
    let by_cleo = service.prepare(&mut cleo, |v| v.change_owners(first, &proposal));
    refused("an owner who stays does this", no_change(by_cleo));
    let by_other = service.prepare(&mut ana, |v| v.change_owners(section, &proposal));
    refused("first section", no_change(by_other));
    // Another owner than the one who proposed it can write it.
    let waiting = service
        .change(&mut ben, |v| v.change_owners(first, &proposal))
        .unwrap();
    service.renew_all(&mut ben, waiting);
    service.bring(&mut ana);
    let heads = service.heads_of(&ana.id);
    let again = ana.prepare(&heads, |v| v.change_owners(first, &proposal));
    assert_eq!(no_change(again), Err(Error::OutOfDate));
    refused("owners changed", ana.vote(first, &mut other));
    refused(
        "no such owner",
        ana.propose_owners(first, &removal(&gone), &none),
    );
}

/// The same proposal with another copy of the organization's keys for one owner.
fn with_copy(
    service: &Service,
    by: &Person,
    first: SectionId,
    to: &Person,
    one: &mut Proposal,
    ring: &Keyring,
) {
    let opening = to.session.identity.body.opening;
    let copy = crate::record::seal_key_copy(&opening, &to.id, ring).unwrap();
    let record = one
        .blocks
        .iter()
        .find_map(|block| crate::record::open::<crate::record::OwnerRecord>(block).ok());
    let mut record = record.unwrap().body;
    let roster = record.roster.as_mut().unwrap();
    let mut rows = roster.owners.iter_mut();
    let row = rows.find(|row| row.identity_record == service.record_of(&to.id));
    row.unwrap().key_copy = crate::crypto::sha256(&[&copy]);
    let signer = by.organization_keys(first).current.signing;
    let record = seal(&signer, &record).unwrap();
    one.owner_record = crate::crypto::sha256(&[&record]);
    one.blocks.extend([record, copy]);
}

/// The new keys of the organization, as the copy of this owner in the proposal holds them.
fn proposed_keys(owner: &Person, one: &Proposal) -> Keyring {
    let (ring, me) = (&owner.session.keyring, owner.id);
    let open = |block: &Vec<u8>| {
        let organization = one.blocks.iter().find_map(|block| {
            let record = crate::record::open::<crate::record::OwnerRecord>(block);
            Some(record.ok()?.body.id)
        });
        let id = organization.unwrap();
        crate::record::open_key_copy(&ring.current.opening, &id, &me, block).ok()
    };
    one.blocks.iter().find_map(open).unwrap()
}

#[test]
fn an_owner_votes_only_for_keys_that_open() {
    let (mut service, [mut ana, mut ben, cleo], first, section, item) = three_owners(1);
    let gone = [cleo.id];
    let none = |_| Err(Error::Missing);
    let mut proposal = ana.propose_owners(first, &removal(&gone), &none).unwrap();
    // The proposer keeps the new keys alone: the copy of the other owner holds other ones.
    let false_ring = Keyring {
        current: crate::record::KeyPair::random(),
        ..ana.organization_keys(first)
    };
    with_copy(&service, &ana, first, &ben, &mut proposal, &false_ring);
    refused("organization keys", ben.vote(first, &mut proposal));

    // With one vote, a dishonest owner can still do it. The other one then signs no check, and
    // the first one writes a good copy.
    ana.vote(first, &mut proposal).unwrap();
    service
        .change(&mut ana, |v| v.change_owners(first, &proposal))
        .unwrap();
    // The earlier copy still opens what is not renewed.
    service.bring(&mut ben);
    assert_eq!(ben.reads(section, item), Ok("first".into()));
    service.change(&mut ana, |v| v.renew(section)).unwrap();
    for taken in service.give_to(&mut ben).unwrap().sections {
        // The sections of the organization stay as they were. The first one has an own copy.
        let is_same = taken.change.is_err() == (taken.section == section);
        assert!(is_same, "{:?} {first:?}", taken);
    }
    refused("organization keys", ben.check(first));
    let waiting = service
        .change_owners(&mut ana, first, &OwnerChange::default(), &[])
        .unwrap();
    service.renew_all(&mut ana, waiting);
    service.bring(&mut ben);
    ben.check(first).unwrap();
    assert_eq!(ben.reads(section, item), Ok("first".into()));
}

#[test]
fn a_copy_without_the_earlier_keys_gets_no_vote_and_stops_no_renewal() {
    let (mut service, [mut ana, mut ben, cleo], first, section, item) = three_owners(1);
    let gone = [cleo.id];
    let none = |_| Err(Error::Missing);
    let mut proposal = ana.propose_owners(first, &removal(&gone), &none).unwrap();
    let short = Keyring {
        earlier: Vec::new(),
        ..proposed_keys(&ana, &proposal)
    };
    with_copy(&service, &ana, first, &ben, &mut proposal, &short);
    refused("earlier organization keys", ben.vote(first, &mut proposal));

    // With one vote it happens anyway, and the first owner stops after the first section.
    ana.vote(first, &mut proposal).unwrap();
    let by_ben = service.prepare(&mut ben, |v| v.change_owners(first, &proposal));
    refused("earlier organization keys", no_change(by_ben));
    service
        .change(&mut ana, |v| v.change_owners(first, &proposal))
        .unwrap();
    service.bring(&mut ben);
    assert_eq!(ben.reads(section, item), Ok("first".into()));
    refused("earlier organization keys", ben.check(first));
    assert_eq!(ben.not_renewed(), [section]);
    service.renew_all(&mut ben, vec![section]);
    service.edit(&mut ben, section, item, "renewed by the other");

    // The next owner record gives everyone all keys again.
    let waiting = service
        .change_owners(&mut ben, first, &OwnerChange::default(), &[])
        .unwrap();
    service.renew_all(&mut ben, waiting);
    ben.check(first).unwrap();
}

#[test]
fn a_wrong_answer_about_votes_is_asked_again() {
    let (mut service, [mut ana, mut ben, _], first, _, _) = three_owners(1);
    let raise = OwnerChange {
        count: Some(2),
        ..OwnerChange::default()
    };
    let waiting = service.change_owners(&mut ana, first, &raise, &[&ben]);
    service.renew_all(&mut ana, waiting.unwrap());
    let record = service.head_of(first).access.owner.address;
    let all = service.votes(record).unwrap();
    let list = crate::wire::decode(&all, |votes| {
        crate::wire::list(votes, |vote| Ok(vote.bytes()?.to_vec()))
    });
    let list = list.unwrap();
    let part = |at: usize| crate::record::encode_votes(&list[at..=at]).unwrap();
    for bad in [vec![0x80], vec![1, 2, 3], part(0)] {
        let changes = Changes {
            heads: &service.heads_of(&ben.id),
            block: &|block| service.block(block),
            votes: &|_| Ok(bad.clone()),
        };
        let taken = ben.take(&changes, None).unwrap().value.sections;
        let mut taken = taken.into_iter().filter(|one| one.section == first);
        let change = taken.next().unwrap().change;
        assert_eq!(no_change(change), Err(Error::MoreOwnersMustSign));
        let stored = ben.look(|view, _| view.head(HeadName::Votes(record)));
        assert_eq!(stored, Ok(None));
        ben.restart(PASSWORD);
    }
    // A file can have only some votes. The service then gives the others.
    let name = HeadName::Votes(record);
    ben.change(|change| change.writer.set_head(name, None, Some(part(0))))
        .unwrap();
    service.blocks.heads.insert(name, part(1)).unwrap();
    service.bring(&mut ben);
    let stored = ben.look(|view, _| view.head(name)).unwrap();
    assert_eq!(stored, Some(all));
}

#[test]
fn another_owner_finishes_a_removal_that_stopped_after_the_first_section() {
    let (mut service, [mut ana, mut ben, mut cleo], first, section, item) = three_owners(1);
    // One owner has missed the last save under the old keys. The change of the owners names it.
    service.edit(&mut ana, section, item, "last before the change");
    let gone = [ben.id];
    let waiting = service
        .change_owners(&mut ana, first, &removal(&gone), &[])
        .unwrap();
    assert_eq!(waiting, [section]);
    let keys = (ben.keys(), opening_keys(&ben.organization_keys(first)));
    let from = service.revision(first);

    // A dishonest service helps the removed owner with one more save under the old keys.
    let mut dishonest = service.clone();
    dishonest.bring_to(&mut ben, section);
    let open = ben.open(section);
    ben.set(&open, item, "planted").unwrap();
    let upload = upload_of(&dishonest, &mut ben, section);
    let block = |block| ben.block(block);
    refused(
        "owner record behind the first section",
        service.clone().send(&upload, &block),
    );
    for address in &upload.blocks {
        dishonest.blocks.add(block(*address).unwrap());
    }
    dishonest.heads.insert(section, upload.save);
    let heads = dishonest.heads.clone();
    let changes = Changes {
        heads: &heads,
        block: &|block| dishonest.block(block),
        votes: &|record| dishonest.votes(record),
    };
    let taken = cleo.take(&changes, None).unwrap().value.sections;
    let planted = taken.into_iter().find(|one| one.section == section);
    assert_eq!(planted.unwrap().change.err(), Some(Error::OutOfDate));
    // The true bookmark shows it, so nobody can agree to it either.
    let taken = cleo.take_unconfirmed(section, &changes).unwrap().value;
    let planted = taken
        .sections
        .into_iter()
        .find(|one| one.section == section);
    assert_eq!(planted.unwrap().change.err(), Some(Error::OutOfDate));

    // The app restarts, so the bookmark names a save that this file does not have yet.
    cleo.restart(PASSWORD);
    service.bring(&mut cleo);
    assert_eq!(cleo.warnings(section), [Warning::NotRenewed]);
    assert_eq!(
        cleo.reads(section, item),
        Ok("last before the change".into())
    );
    let open = cleo.open(section);
    assert_eq!(cleo.set(&open, item, "no").err(), Some(Error::NotAllowed));
    cleo.restart(PASSWORD);
    let waiting = cleo.not_renewed();
    assert_eq!(waiting, [section]);
    service.renew_all(&mut cleo, waiting);
    service.edit(&mut cleo, section, item, "goes on");
    opens_nothing(&service, first, from, &keys.0);
    opens_nothing(&service, section, service.revision(section) - 1, &keys.0);
    opens_nothing(&service, section, service.revision(section) - 1, &keys.1);
    service.bring(&mut ana);
    assert_eq!(ana.reads(section, item), Ok("goes on".into()));
}

impl Service {
    /// Gives one section, whatever becomes of the others.
    fn bring_to(&self, person: &mut Person, section: SectionId) {
        let heads = ServiceHeads::from([(section, self.heads[&section])]);
        let changes = Changes {
            heads: &heads,
            block: &|block| self.block(block),
            votes: &|record| self.votes(record),
        };
        let taken = person.take(&changes, None).unwrap().value.sections;
        taken.into_iter().for_each(|one| drop(one.change.unwrap()));
    }
}

#[test]
fn an_organization_works_in_one_file_without_a_service() {
    let mut mine = made();
    let vault = &mut mine.vault;
    let first = vault.create_organization().unwrap().value;
    let directory = vault.open(first);
    let section = vault.create_organization_section(&directory).unwrap().value;
    let open = vault.open(section);
    assert!(vault.warnings(first).is_empty() && vault.warnings(section).is_empty());
    let item = vault.add(&open, "one");
    vault.false_bookmark(first, section);
    assert_eq!(vault.warnings(section), [Warning::BookmarkDoesNotMatch]);
    vault.set(&open, item, "two").unwrap();
    assert!(vault.warnings(section).is_empty());
    let directory = vault.open(first);
    let noted = vault.add(&directory, "for owners");
    // The person cannot change the list of sections by hand.
    let id = Id::new(bookmark_id(&section)).unwrap();
    let seen = vault.current(&directory, id);
    refused(
        "bookmark",
        vault.save(&directory, vec![Edit::delete(id, seen)]),
    );
    let home = vault.open(vault.home());
    refused(
        "first section",
        no_change(vault.create_organization_section(&home)),
    );

    // Going back in the first section keeps its list and its owners.
    let kept = vault.kept_saves(first).unwrap();
    vault.go_back(kept.last().unwrap(), &[]).unwrap();
    assert!(vault.warnings(section).is_empty());
    let directory = vault.open(first);
    assert_eq!(vault.secret(&directory, noted).err(), Some(Error::Missing));
    let (me, record) = (vault.identity(), vault.remembered().identity_record);
    refused(
        "owners only",
        vault.list_new_keys(first, me, record, &|_| Err(Error::Missing)),
    );
    let kept = vault.kept_saves(section).unwrap();
    vault.go_back(&kept[1], &[]).unwrap();
    let open = vault.open(section);
    assert_eq!(vault.secret(&open, item), Ok("one".into()));

    // New keys of the only owner reach each section through a new owner record.
    let waiting = vault.change_keys(&lock("next"), None).unwrap().value;
    assert_eq!(
        waiting,
        BTreeMap::from([(first, ()), (section, ())])
            .into_keys()
            .collect::<Vec<_>>()
    );
    assert_eq!(vault.warnings(section), [Warning::EarlierKeysListed]);
    let none = |_| Err(Error::Missing);
    let mut proposal = vault
        .propose_owners(first, &OwnerChange::default(), &none)
        .unwrap();
    vault.vote(first, &mut proposal).unwrap();
    assert_eq!(
        vault.change_owners(first, &proposal).unwrap().value,
        [section]
    );
    assert_eq!(vault.warnings(section), [Warning::NotRenewed]);
    vault.renew(section).unwrap();
    assert!(vault.warnings(section).is_empty());

    for section in [section, first, vault.home()] {
        vault.check(section).unwrap();
    }
    // The check of a section raises its bookmark in the first section.
    vault.check(first).unwrap();
    assert!(vault.clean_up().unwrap().waiting.is_empty());
    assert!(vault.check_vault(None).unwrap().is_empty());
    let known = vault.remembered();
    let copy = mine.folder.path("copy.vault");
    let missing = vault.back_up(&copy, by("next")).unwrap();
    assert!(missing.blocks.is_empty() && missing.sections.is_empty());
    let mut again = Vault::unlock(
        &copy,
        LastSeen::Known(&known),
        by("next"),
        AcceptedBy::ThisFile,
    )
    .unwrap()
    .value;
    let open = again.open(section);
    assert_eq!(again.secret(&open, item), Ok("one".into()));
}

#[test]
fn a_lost_first_section_and_a_lost_section_of_an_organization_come_to_an_end() {
    let mut mine = made();
    let vault = &mut mine.vault;
    let first = vault.create_organization().unwrap().value;
    let directory = vault.open(first);
    let sections = [(); 2].map(|()| vault.create_organization_section(&directory).unwrap().value);
    let [kept, lost] = sections;
    let open = vault.open(kept);
    let item = vault.add(&open, "kept");
    vault.check(lost).unwrap();
    vault.clean_up().unwrap();

    // A section that never opens goes from the list of the organization too.
    vault.spoil(vault.head_of(lost).save.current_top);
    let loss = vault.loss(lost).unwrap().unwrap();
    assert!(matches!(loss, Loss::Section { .. }));
    vault.give_up(&loss).unwrap();
    assert!(
        vault
            .sections()
            .unwrap()
            .iter()
            .all(|one| one.section != lost)
    );
    let directory = vault.open(first);
    let listed = Id::new(bookmark_id(&lost)).unwrap();
    assert!(vault.history(&directory, listed).unwrap().current[0].1);
    assert!(vault.clean_up().unwrap().waiting.is_empty());

    // The first section cannot go. It starts again without a list, and each section that an
    // owner changes comes back on it.
    for save in vault.sections[&first].line.saves().to_vec() {
        vault.store.spoil(save.save.current_top, Some(&[0]));
    }
    let loss = vault.loss(first).unwrap().unwrap();
    assert!(matches!(loss, Loss::Parts(PartsLost { unnamed: None, .. })));
    vault.give_up(&loss).unwrap();
    assert_eq!(vault.warnings(kept), [Warning::NotConfirmedByHome]);
    let open = vault.open(kept);
    vault.set(&open, item, "again").unwrap();
    assert!(vault.warnings(kept).is_empty());
    vault.check(first).unwrap();
}

#[test]
fn a_removed_inviter_and_a_stolen_key_add_nobody() {
    let (mut service, [mut ana, mut ben, mut cleo], first, section, _) = three_owners(1);
    let dan = service.person();
    let (invitation, proof) = service.invite_owner(&mut ben, first, &dan).unwrap();
    let gone = [ben.id];
    let waiting = service
        .change_owners(&mut ana, first, &removal(&gone), &[])
        .unwrap();
    service.renew_all(&mut ana, waiting);
    service.bring(&mut cleo);
    let next = OwnerChange {
        add: Some((&invitation, &proof, 3)),
        ..OwnerChange::default()
    };
    let block = |block| service.block(block);
    refused("inviter", cleo.propose_owners(first, &next, &block));
    refused("inviter", ana.propose_owners(first, &next, &block));
    let late = ben.propose_owners(first, &next, &block).unwrap();
    assert!(ana.read_proposal(first, &late).is_err());

    // A manager gets the record of a thief, signed with the stolen key of a person.
    let mut thief = service.person();
    let stolen = service.prepare(&mut thief, |v| v.change_keys(&lock("x"), None));
    let stolen = stolen.unwrap();
    let record = stolen.upload.blocks.iter().find(|address| {
        let block = stolen.block(&thief, **address).unwrap();
        crate::record::open::<crate::record::IdentityRecord>(&block)
            .is_ok_and(|one| one.body.previous.is_some())
    });
    let record = *record.unwrap();
    service.enroll(&mut ana, section, &thief, EDITOR).unwrap();
    let copy = service.clone();
    let block = |address| match copy.block(address) {
        Err(_) => stolen.block(&thief, address),
        found => found,
    };
    let id = thief.id;
    let listed = service.change(&mut ana, |v| v.list_new_keys(section, id, record, &block));
    assert!(listed.is_err());
    assert_eq!(service.heads, copy.heads);
}

#[test]
fn a_member_who_becomes_an_owner_gets_everything_that_an_owner_checks() {
    let mut service = Service::default();
    let (mut ana, mut rae) = (service.person(), service.person());
    let first = service.found(&mut ana);
    let section = service.section_of(&mut ana, first);
    let open = ana.open(section);
    let item = ana.add(&open, "one");
    ana.set(&open, item, "two").unwrap();
    let directory = ana.open(first);
    let noted = ana.add(&directory, "for owners");
    service.sync(&mut ana);
    service.enroll(&mut ana, section, &rae, READER).unwrap();
    service.bring(&mut rae);
    let open = rae.open(section);
    refused("history locked", rae.history(&open, item));

    let waiting = service.add_owner(&mut ana, first, &rae, None, &[]).unwrap();
    service.renew_all(&mut ana, waiting);
    service.bring(&mut rae);
    let open = rae.open(section);
    let earlier = rae.history(&open, item).unwrap().earlier[0].0;
    assert_eq!(rae.secret_of(&open, item, Some(earlier)), Ok("one".into()));
    // The first section has saves from before. Nobody else needs them in this file.
    assert!(rae.clean_up().unwrap().waiting.is_empty());
    rae.check(section).unwrap();
    service.sync(&mut rae);
    // A service that forgot the first section gets it only from an owner who opens all of it.
    let given = rae.give(&ServiceHeads::new()).unwrap().into_iter();
    let mut given = given.filter(|one| one.section == first);
    refused(
        "an earlier holder sends this",
        given.next().unwrap().uploads,
    );

    // Each owner confirms each loss in the first section, also after the check of another one.
    service.bring(&mut ana);
    let directory = ana.open(first);
    let seen = ana.current(&directory, noted);
    ana.save(&directory, vec![Edit::delete(noted, seen)])
        .unwrap();
    service.sync(&mut ana);
    service.bring(&mut rae);
    assert_eq!(rae.check(first).unwrap().deleted, 1);
    service.sync(&mut rae);
    service.bring(&mut ana);
    assert!(!state(&ana, first).is_checked);
    assert_eq!(ana.check(first).unwrap().deleted, 1);
    service.sync(&mut ana);
    let state = state(&ana, first);
    assert!(state.is_checked && state.last_check < state.point.revision);
}

#[test]
fn a_refused_section_of_another_owner_changes_nothing_here() {
    let (mut service, [mut ana, mut ben, _], first, section, item) = three_owners(1);
    service.edit(&mut ana, section, item, "next");
    let waiting = service.change_owners(
        &mut ana,
        first,
        &OwnerChange {
            count: Some(2),
            ..OwnerChange::default()
        },
        &[&ben],
    );
    service.renew_all(&mut ana, waiting.unwrap());
    let before = ben.remembered();
    let take = |person: &mut Person, votes: Fetch<'_>, sections: &[SectionId]| {
        let heads = sections
            .iter()
            .map(|one| (*one, service.heads[one]))
            .collect();
        let changes = Changes {
            heads: &heads,
            block: &|block| service.block(block),
            votes,
        };
        let taken = person.take(&changes, None).unwrap().value.sections;
        let changes = taken.into_iter().map(|one| one.change.map(|_| ()));
        changes.collect::<Vec<_>>()
    };
    // Without its votes an owner record never counts, and a service can send only so much.
    let none = |_| Err(Error::Missing);
    let large = |_| Ok(vec![0; crate::contract::MAX_BLOCK + 1]);
    assert_eq!(
        take(&mut ben, &none, &[first]),
        [Err(Error::MoreOwnersMustSign)]
    );
    assert_eq!(take(&mut ben, &large, &[first]), [Err(Error::TooLarge)]);
    // A section that is refused after its owner record passed takes the record back with it.
    let heads = ServiceHeads::from([(section, service.heads[&section])]);
    let changes = Changes {
        heads: &heads,
        block: &|block| service.block(block),
        votes: &|record| service.votes(record),
    };
    let mut mia = service.clone().person();
    let taken = mia.take(&changes, None).unwrap().value.sections.remove(0);
    refused("no copy", taken.change);
    assert_eq!(mia.remembered().owners.len(), 1);
    assert_eq!(ben.remembered(), before);
    let all = take(&mut ben, &|record| service.votes(record), &[first, section]);
    assert_eq!(all, [Ok(()), Ok(())]);
}

#[test]
fn a_second_device_of_an_owner_follows_every_change() {
    use super::sync::{invite, joined};
    let (mut service, [mut ana, mut ben, _], first, section, item) = three_owners(1);
    // This owner also has an own row in the section.
    service.enroll(&mut ben, section, &ana, EDITOR).unwrap();
    service.edit(&mut ana, section, item, "first");
    invite(&mut service, &mut ana.file.vault, DevicePlace::Here);
    let other = invite(&mut service, &mut ana.file.vault, DevicePlace::Elsewhere);
    let code = ana.file.code.clone();
    let mut device = joined(&service, &other, PASSWORD, &code);
    let open = device.vault.open(section);
    assert_eq!(device.vault.secret(&open, item), Ok("first".into()));
    assert!(device.vault.warnings(section).is_empty());
    device
        .vault
        .set(&open, item, "from the other device")
        .unwrap();
    service.send_all(&mut device.vault).unwrap();

    // The app restarts. Then everything changes at once: the keys, an owner and the section.
    let known = device.vault.remembered();
    drop(device.vault);
    let path = device.file.path("b.vault");
    let unlock = || Unlock::Device(&device.key, factors(PASSWORD));
    let found = Vault::unlock(
        &path,
        LastSeen::Known(&known),
        unlock(),
        AcceptedBy::Service,
    );
    let mut vault = found.unwrap().value;
    let old = ana.keys();
    service.bring(&mut ana);
    service
        .change(&mut ana, |v| v.change_keys(&lock("next"), None))
        .unwrap();
    let gone = [ben.id];
    let waiting = service
        .change_owners(&mut ana, first, &removal(&gone), &[])
        .unwrap();
    service.renew_all(&mut ana, waiting);
    service.edit(&mut ana, section, item, "after the change");
    refused("new keys", service.give_to(&mut vault));
    let unlock = Unlock::Device(&device.key, factors("next"));
    let taken = service.give_with(&mut vault, Some(unlock)).unwrap();
    for one in taken.sections {
        let change = one.change.unwrap();
        assert!(
            change.missing.is_empty() && change.warnings.is_empty(),
            "{change:?}"
        );
    }
    let open = vault.open(section);
    assert_eq!(vault.secret(&open, item), Ok("after the change".into()));
    vault.set(&open, item, "both work").unwrap();
    service.send_all(&mut vault).unwrap();
    service.bring(&mut ana);
    assert_eq!(ana.reads(section, item), Ok("both work".into()));
    for one in [first, section] {
        opens_nothing(&service, one, service.revision(one), &old);
        assert!(vault.warnings(one).is_empty());
    }

    // Without the own row, an owner still opens the section that home lists.
    let me = ana.id;
    service
        .change(&mut ana, |v| v.remove_members(section, &[me]))
        .unwrap();
    assert_eq!(ana.reads(section, item), Ok("both work".into()));
    service.give_to(&mut vault).unwrap();
    let open = vault.open(section);
    assert_eq!(vault.secret(&open, item), Ok("both work".into()));
}

#[test]
fn lost_votes_close_the_organization_until_a_backup_gives_them_back() {
    let mut mine = made();
    let first = mine.vault.create_organization().unwrap().value;
    let directory = mine.vault.open(first);
    let item = mine.vault.add(&directory, "for owners");
    let copy = mine.folder.path("copy.vault");
    mine.vault.back_up(&copy, by(PASSWORD)).unwrap();
    mine.vault.lock().unwrap();
    let connection = rusqlite::Connection::open(&mine.path).unwrap();
    let removed = connection.execute("DELETE FROM head WHERE substr(name, 1, 1) = x'4E'", []);
    assert_eq!(removed, Ok(1));
    connection.close().unwrap();
    let unlocked = Vault::unlock(
        &mine.path,
        LastSeen::FirstUse,
        by(PASSWORD),
        AcceptedBy::ThisFile,
    );
    let mut vault = unlocked.unwrap().value;
    assert!(matches!(vault.open_section(first), Err(Error::Damaged(_))));
    let backup = Backup::open(&copy, by(PASSWORD)).unwrap();
    vault.mend(&backup).unwrap();
    let directory = vault.open(first);
    assert_eq!(vault.secret(&directory, item), Ok("for owners".into()));
}

#[test]
fn an_owner_who_is_also_a_member_follows_the_list_of_the_first_section() {
    let (mut service, [mut ana, mut ben, mut cleo], first, section, item) = three_owners(1);
    service.enroll(&mut ben, section, &ana, EDITOR).unwrap();
    service.edit(&mut ana, section, item, "noted in home");
    service.edit(&mut cleo, section, item, "missed");
    service.bring(&mut ben);
    // The other section waits for its new keys. Only the first section names its last save.
    let waiting = service
        .change_owners(&mut ben, first, &OwnerChange::default(), &[])
        .unwrap();
    service.bring(&mut ana);
    assert_eq!(ana.reads(section, item), Ok("missed".into()));
    service.renew_all(&mut ben, waiting);

    // The same person goes and comes back. Home still lists the section, which has no row now.
    let gone = [ana.id];
    let waiting = service
        .change_owners(&mut ben, first, &removal(&gone), &[])
        .unwrap();
    service.renew_all(&mut ben, waiting);
    service.edit(&mut ben, section, item, "while away");
    service.add_owner(&mut ben, first, &ana, None, &[]).unwrap();
    service.bring(&mut ana);
    assert_eq!(ana.warnings(section), [Warning::NotRenewed]);
    assert_eq!(ana.reads(section, item), Ok("while away".into()));
}

#[test]
fn a_change_of_members_shows_which_owner_made_it() {
    let (mut service, [mut ana, mut ben, mut cleo], _, section, _) = three_owners(1);
    let (rae, max) = (service.person(), service.person());
    service.enroll(&mut ana, section, &rae, READER).unwrap();
    service.enroll(&mut ana, section, &max, READER).unwrap();
    service.bring(&mut ben);
    service
        .change_role(&mut ben, section, rae.id, MANAGER)
        .unwrap();
    service.bring(&mut cleo);
    service
        .change(&mut cleo, |v| v.remove_members(section, &[max.id]))
        .unwrap();
    service.bring(&mut ana);
    let open = ana.open(section);
    let access = ana.who_has_access(&open).unwrap();
    let by: Vec<_> = access.changes.iter().map(|one| one.by).collect();
    assert_eq!(by, [ana.id, ana.id, ben.id, cleo.id]);
    let signers: Vec<_> = ana.kept_saves(section).unwrap();
    assert_eq!(signers[0].signer, cleo.id);
    assert_eq!(access.added_by(&ben.id), [rae.id]);
}

impl Vault {
    /// Writes a bookmark of a save that does not exist, as an altered app of an owner can.
    fn false_bookmark(&mut self, first: SectionId, section: SectionId) {
        self.open(first);
        self.change(|change| {
            let open = change.seen(first)?;
            let contents = change.contents(open.line.head()?)?;
            let bookmark = crate::item::Bookmark {
                vault: open.line.vault,
                section,
                revision: 1_000_000,
                save: Hash([7; 32]),
            };
            let edit = change.bookmark_change(&contents, &bookmark)?;
            change.save_items(first, vec![edit])
        })
        .unwrap();
    }
}

impl Service {
    fn false_bookmark(&mut self, by: &mut Person, first: SectionId, section: SectionId) {
        self.bring(by);
        by.false_bookmark(first, section);
        self.sync(by);
    }
}

#[test]
fn a_false_bookmark_of_an_owner_closes_no_section_for_the_others() {
    let (mut service, [mut ana, mut ben, mut cleo], first, section, item) = three_owners(1);
    let mut ed = service.person();
    service.enroll(&mut ana, section, &ed, EDITOR).unwrap();
    service.false_bookmark(&mut ana, first, section);
    service.edit(&mut ed, section, item, "by an editor");
    for owner in [&mut ben, &mut cleo] {
        service.bring(owner);
        assert_eq!(owner.warnings(section), [Warning::BookmarkDoesNotMatch]);
        assert_eq!(owner.bookmark_signer(section), Ok(Some(ana.id)));
        assert_eq!(owner.reads(section, item), Ok("by an editor".into()));
        owner.restart(PASSWORD);
        assert_eq!(owner.reads(section, item), Ok("by an editor".into()));
    }
    // After all owners checked, the save that wrote it can be gone. A check is not its writer.
    for owner in [&mut ana, &mut ben, &mut cleo] {
        owner.check_and_send(&mut service, first);
    }
    service.bring(&mut ben);
    assert_eq!(ben.bookmark_signer(section), Ok(None));
    // The next save of an owner corrects it, and so does a removal.
    service.edit(&mut cleo, section, item, "by an owner");
    assert!(cleo.warnings(section).is_empty());
    service.bring(&mut ben);
    assert!(ben.warnings(section).is_empty());
    service.false_bookmark(&mut ana, first, section);
    service.bring(&mut ben);
    assert_eq!(ben.warnings(section), [Warning::BookmarkDoesNotMatch]);
    let open = ben.open(section);
    ben.confirm_section(&open).unwrap();
    service.sync(&mut ben);
    service.bring(&mut cleo);
    assert!(cleo.warnings(section).is_empty());
    service.false_bookmark(&mut ana, first, section);
    service.edit(&mut ed, section, item, "again");
    service.bring(&mut ben);
    let gone = [ana.id];
    let waiting = service
        .change_owners(&mut ben, first, &removal(&gone), &[])
        .unwrap();
    assert_eq!(waiting, [section]);
    service.renew_all(&mut ben, waiting);
    service.bring(&mut cleo);
    assert!(cleo.warnings(section).is_empty());
    assert_eq!(cleo.reads(section, item), Ok("again".into()));
}

#[test]
fn going_back_in_the_first_section_corrects_a_false_bookmark() {
    let (mut service, [mut ana, mut ben, mut cleo], first, section, item) = three_owners(1);
    let mut ed = service.person();
    service.enroll(&mut ana, section, &ed, EDITOR).unwrap();
    service.false_bookmark(&mut ana, first, section);
    service.edit(&mut ed, section, item, "by an editor");
    service.bring(&mut ben);
    let kept = ben.kept_saves(first).unwrap();
    // One of them is before the false bookmark, and the newest one has it.
    for (source, taker) in [(&kept[0], &mut cleo), (&kept[1], &mut ana)] {
        let mut service = service.clone();
        let pending = service.prepare(&mut ben, |v| v.go_back(source, &[]));
        let pending = pending.unwrap();
        let sent = service.send(&pending.upload, &|block| pending.block(&ben, block));
        assert_eq!(sent, Ok(()));
        service.bring(taker);
        assert!(taker.warnings(section).is_empty());
    }
}

#[test]
fn a_false_bookmark_in_a_change_of_owners_stops_no_renewal() {
    let (mut service, [mut ana, mut ben, mut cleo], first, section, item) = three_owners(1);
    service.edit(&mut ana, section, item, "missed by the others");
    service
        .change_owners(&mut ana, first, &OwnerChange::default(), &[])
        .unwrap();
    service.false_bookmark(&mut ana, first, section);
    // Nobody can tell which save was the last one under the old keys. So an owner decides.
    let of = |taken: Taken| {
        let mut all = taken.sections.into_iter();
        all.find(|one| one.section == section).unwrap().change
    };
    let refused = of(service.give_to(&mut ben).unwrap());
    assert_eq!(refused.err(), Some(Error::OutOfDate));
    assert_eq!(ben.reads(section, item), Ok("first".into()));
    let changes = Changes {
        heads: &service.heads_of(&ben.id),
        block: &|block| service.block(block),
        votes: &|record| service.votes(record),
    };
    let taken = ben.take_unconfirmed(section, &changes).unwrap().value;
    let expected = [Warning::NotRenewed, Warning::BookmarkDoesNotMatch];
    assert_eq!(of(taken).unwrap().warnings, expected);
    assert_eq!(ben.kept_saves(section).unwrap()[0].signer, ana.id);
    service.renew_all(&mut ben, vec![section]);
    service.sync(&mut ben);
    service.bring(&mut cleo);
    assert!(cleo.warnings(section).is_empty());
    assert_eq!(cleo.reads(section, item), Ok("missed by the others".into()));
}

#[test]
fn an_invitation_with_wrong_rights_or_records_is_never_made() {
    let (service, [mut ana, ben, _], first, section, _) = three_owners(1);
    let record = service.record_of(&ben.id);
    let block = |block| service.block(block);
    let (directory, open) = (ana.open(first), ana.open(section));
    let writes_blind = Rights {
        history: false,
        ..EDITOR
    };
    let invite = |rights, block: Fetch<'_>| {
        let made = ana.invite_member(&open, record, rights, (1, 9), block);
        made.map(|_| ())
    };
    refused("a writer needs the history", invite(writes_blind, &block));
    let other = |_| service.block(service.record_of(&ana.id));
    refused("another block", invite(EDITOR, &other));
    let elsewhere = ana.invite_owner(&open, record, (1, 9), &block);
    refused("not an owner", elsewhere.map(|_| ()));

    // An owner cannot become an owner again.
    let again = ana.invite_owner(&directory, record, (1, 9), &block);
    let again = again.unwrap();
    let proof = ben.accept_invitation(&again.package, &again.secret, 2, &block);
    let next = OwnerChange {
        add: Some((&again, &proof.unwrap(), 3)),
        ..OwnerChange::default()
    };
    refused("already an owner", ana.propose_owners(first, &next, &block));
    let heads = service.heads_of(&ana.id);
    let nobody = ana.prepare(&heads, |v| v.remove_members(section, &[]));
    refused("no member", no_change(nobody));
}
