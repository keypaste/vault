//! Organizations: their owners, their sections and everyone who joins and leaves.
use super::service::Service;
use super::sharing::{EDITOR, MANAGER, Person, READER, opening_keys, opens_nothing};
use super::*;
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

    fn invite_owner(
        &self,
        by: &mut Person,
        first: SectionId,
        new: &Person,
    ) -> Result<(Invitation, Vec<u8>)> {
        let (record, block) = (self.record_of(&new.id), |block| self.block(block));
        let open = by.open(first);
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
    service
        .change(&mut mia, |v| v.change_role(left, rae.id, EDITOR))
        .unwrap();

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
