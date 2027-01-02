//! People who share sections. Each one has an own file, and all use one pretend service.
use super::service::Service;
use super::*;
use crate::contract::IdentityId;
use crate::crypto::Key;
use crate::record::{
    KeyPair, Keyring, RecoveryCode, Role, SectionKeys, open_copy, open_key_copy, seal_copy,
};
use crate::testing::refused;

pub const EDITOR: Rights = Rights {
    role: Role::Editor,
    history: true,
};
pub const MANAGER: Rights = Rights {
    role: Role::Manager,
    history: true,
};
pub const READER: Rights = Rights {
    role: Role::Reader,
    history: false,
};

/// A person with an own file.
pub struct Person {
    pub file: Mine,
    pub id: IdentityId,
}

impl std::ops::Deref for Person {
    type Target = Vault;

    fn deref(&self) -> &Vault {
        &self.file.vault
    }
}

impl std::ops::DerefMut for Person {
    fn deref_mut(&mut self) -> &mut Vault {
        &mut self.file.vault
    }
}

impl Service {
    pub fn person(&mut self) -> Person {
        let mut file = made();
        file.vault.use_service();
        self.send_all(&mut file.vault).unwrap();
        let id = file.vault.identity();
        Person { file, id }
    }

    /// Prepares one change of access without sending it.
    pub fn prepare<T>(
        &self,
        person: &mut Person,
        change: impl FnOnce(&mut Vault) -> Result<Done<T>>,
    ) -> Result<Pending<T>> {
        let heads = self.heads_of(&person.id);
        person.prepare(&heads, change)
    }

    /// Runs one change of access through the service.
    pub fn change<T>(
        &mut self,
        person: &mut Person,
        change: impl FnOnce(&mut Vault) -> Result<Done<T>>,
    ) -> Result<T> {
        let pending = self.prepare(person, change)?;
        for section in self.finish(person, &pending)?.sections {
            section.change?;
        }
        Ok(pending.value)
    }

    /// The whole exchange of an invitation, each part in the file of its person.
    pub fn enroll(
        &mut self,
        issuer: &mut Person,
        section: SectionId,
        target: &Person,
        rights: Rights,
    ) -> Result<()> {
        let record = self.record_of(&target.id);
        let (me, block) = (self.clone(), |block| self.block(block));
        let section = issuer.open_section(section)?.value.0;
        let invitation = issuer.invite_member(&section, record, rights, (1, 9), &block)?;
        let (package, secret) = (&invitation.package, &invitation.secret);
        let proof = target.accept_invitation(package, secret, 2, &block)?;
        let block = |block| me.block(block);
        self.change(issuer, |vault| {
            vault.add_member(&invitation, &proof, 3, &block)
        })
    }

    /// Changes the role of a member, with its newest record.
    pub fn change_role(
        &mut self,
        by: &mut Person,
        section: SectionId,
        member: IdentityId,
        rights: Rights,
    ) -> Result<()> {
        let (record, copy) = (self.record_of(&member), self.clone());
        let block = |block| copy.block(block);
        self.change(by, |vault| {
            vault.change_role(section, member, rights, record, &block)
        })
    }

    /// Takes everything that the person can open. Each section must arrive.
    pub fn bring(&self, person: &mut Person) {
        for section in self.give_to(person).unwrap().sections {
            let change = section.change.unwrap();
            assert!(change.missing.is_empty(), "{change:?}");
        }
    }

    pub fn sync(&mut self, person: &mut Person) {
        self.send_all(person).unwrap();
    }

    /// Takes, sets one value and sends it.
    pub fn edit(&mut self, person: &mut Person, section: SectionId, item: Id, secret: &str) {
        self.bring(person);
        let section = person.open(section);
        person.set(&section, item, secret).unwrap();
        self.sync(person);
    }
}

impl Person {
    pub fn reads(&mut self, section: SectionId, item: Id) -> Result<String> {
        let section = self.open_section(section)?.value.0;
        self.secret(&section, item)
    }

    /// All keys that this person ever had.
    pub fn keys(&self) -> Vec<Key> {
        opening_keys(&self.session.keyring)
    }
}

pub fn opening_keys(ring: &Keyring) -> Vec<Key> {
    let pairs = std::iter::once(&ring.current).chain(&ring.earlier);
    pairs.map(|pair: &KeyPair| pair.opening.clone()).collect()
}

/// Tries every key on every locked copy of the section and of the organization's keys, in each
/// save from this revision on. It does not ask whose copy it is.
pub fn opens_nothing(service: &Service, section: SectionId, from: u64, keys: &[Key]) {
    let reader = Reader::new(&service.copies);
    let newest = service.heads[&section];
    let vault = reader.vault_of(section).unwrap();
    let line = reader.line(vault, section, newest).unwrap();
    assert!(line.head().unwrap().save.revision >= from);
    let mut saves = line.saves().iter().collect::<Vec<_>>();
    saves.retain(|save| save.save.revision >= from);
    assert!(!saves.is_empty());
    saves.dedup_by_key(|save| save.access.address);
    for access in saves.iter().map(|save| &save.access) {
        let list = &access.list;
        let entity = &access.owner.entity.id;
        let mut copies = vec![(*entity, true, list.owner_copy.clone())];
        for member in &access.members {
            let copy = reader.source.block(member.copy).unwrap();
            copies.push((member.party.id, member.history, copy));
        }
        for key in keys {
            for (holder, history, copy) in &copies {
                assert!(open_copy(key, list, holder, *history, copy).is_err());
            }
            for (owner, row) in access.owner.owners.iter().zip(&access.owner.rows) {
                let copy = reader.source.block(row.key_copy).unwrap();
                assert!(open_key_copy(key, entity, &owner.id, &copy).is_err());
            }
        }
    }
}

/// An owner with a shared section and one value in it.
fn shared() -> (Service, Person, SectionId, Id) {
    let mut service = Service::default();
    let mut owner = service.person();
    let section = owner.create_section().unwrap().value;
    service.sync(&mut owner);
    let open = owner.open(section);
    let item = owner.add(&open, "first");
    service.sync(&mut owner);
    (service, owner, section, item)
}

#[test]
fn a_shared_section_opens_for_each_member_with_its_own_rights() {
    let (mut service, mut ana, section, item) = shared();
    let (mut mia, mut ed, mut rae) = (service.person(), service.person(), service.person());
    service.enroll(&mut ana, section, &mia, MANAGER).unwrap();
    service.bring(&mut mia);
    service.enroll(&mut mia, section, &ed, EDITOR).unwrap();
    service.enroll(&mut mia, section, &rae, READER).unwrap();
    service.edit(&mut ana, section, item, "second");
    let mia_id = mia.id;
    for person in [&mut mia, &mut ed, &mut rae] {
        service.bring(person);
        assert_eq!(person.reads(section, item), Ok("second".into()));
        // A change of the list is a save, so it also confirmed the section for the manager.
        let is_new = person.id != mia_id;
        let expected = is_new.then_some(Warning::NotConfirmedByHome);
        assert_eq!(person.warnings(section), Vec::from_iter(expected));
    }
    // The person agrees to the section, or saves in it. Then home knows it.
    let open = rae.open(section);
    rae.confirm_section(&open).unwrap();
    assert!(rae.warnings(section).is_empty());
    service.edit(&mut ed, section, item, "third");
    assert!(ed.warnings(section).is_empty());

    // A reader has no history here and saves nothing.
    service.bring(&mut rae);
    let open = rae.open(section);
    assert!(rae.history(&open, item).is_err());
    let seen = rae.items(&open).unwrap().items[0].versions[0].id;
    let edit = Edit::replace(item, vec![seen], login("no"));
    refused("only reads", rae.save(&open, vec![edit]));
    refused("another owner", rae.check(section));
    let own = rae.file.home.id();
    refused(
        "no such member",
        service.change(&mut rae, |v| v.remove_members(own, &[mia.id])),
    );
    for (person, reason) in [(&mut rae, "not a manager"), (&mut ed, "not a manager")] {
        let record = service.record_of(&mia.id);
        let block = |block| service.block(block);
        let open = person.open(section);
        let invitation = person.invite_member(&open, record, READER, (1, 9), &block);
        refused(reason, invitation.map(|_| ()));
        refused(reason, service.change_role(person, section, mia.id, READER));
    }
    let heads = service.heads_of(&mia.id);
    let open = mia.open(section);
    for reason in ["only an owner", "a manager stays"] {
        let change = mia.prepare(&heads, |vault| {
            if reason == "only an owner" {
                return vault.change_history_limit(&open, 3);
            }
            let (me, record) = (vault.identity(), vault.remembered().identity_record);
            vault.change_role(section, me, READER, record, &|_| Err(Error::Missing))
        });
        assert_eq!(
            change.map(|_| ()).err(),
            Some(Error::NotAllowed),
            "{reason}"
        );
    }

    // The list shows everyone, and who added them.
    service.bring(&mut ana);
    let open = ana.open(section);
    let access = ana.who_has_access(&open).unwrap();
    assert_eq!((access.owner, access.is_organization), (ana.id, false));
    assert_eq!(access.members.len(), 3);
    let mut added = access.added_by(&mia.id);
    added.sort();
    let mut expected = vec![ed.id, rae.id];
    expected.sort();
    assert_eq!(added, expected);
    assert_eq!(access.added_by(&ana.id).len(), 3);
    assert!(access.added_by(&ed.id).is_empty());

    // A new role starts with the next save. The new editor gets the history too.
    service
        .change_role(&mut ana, section, rae.id, EDITOR)
        .unwrap();
    service.edit(&mut rae, section, item, "fourth");
    let open = rae.open(section);
    assert_eq!(rae.history(&open, item).unwrap().earlier.len(), 3);
    assert!(rae.check_vault(None).unwrap().is_empty());
}

#[test]
fn an_invitation_is_for_one_person_one_secret_and_one_time() {
    let (mut service, mut ana, section, _) = shared();
    let (mut ben, cleo) = (service.person(), service.person());
    let copy = service.clone();
    let block = |block| copy.block(block);
    let open = ana.open(section);
    let invite = |ana: &Person| {
        let record = copy.record_of(&ben.id);
        ana.invite_member(&open, record, EDITOR, (1, 9), &block)
            .unwrap()
    };
    let (one, other) = (invite(&ana), invite(&ana));
    let terms = Invitation::read(&one.package).unwrap();
    assert_eq!((terms.section, terms.role), (section, Role::Editor as u64));
    let package = &one.package;
    refused(
        "proof secret",
        ben.accept_invitation(package, &other.secret, 2, &block),
    );
    refused(
        "invitation of another target",
        cleo.accept_invitation(package, &one.secret, 2, &block),
    );
    refused(
        "after expiry",
        ben.accept_invitation(package, &one.secret, 9, &block),
    );
    let proof = ben
        .accept_invitation(package, &one.secret, 2, &block)
        .unwrap();
    let heads = service.heads_of(&ana.id);
    let add = |ana: &mut Person, invitation: &Invitation, time| {
        let pending = ana.prepare(&heads, |v| v.add_member(invitation, &proof, time, &block));
        pending.map(|_| ())
    };
    refused("proof secret", add(&mut ana, &other, 3));
    refused("after expiry", add(&mut ana, &one, 9));
    refused(
        "inviter",
        ben.prepare(&heads, |v| v.add_member(&one, &proof, 3, &block))
            .map(|_| ()),
    );
    service
        .change(&mut ana, |v| v.add_member(&one, &proof, 3, &block))
        .unwrap();
    // After the person left, the same invitation adds nobody again.
    service
        .change(&mut ana, |v| v.remove_members(section, &[ben.id]))
        .unwrap();
    let heads = service.heads_of(&ana.id);
    let again = ana.prepare(&heads, |v| v.add_member(&one, &proof, 3, &block));
    refused("invitation used", again.map(|_| ()));
    // Home is for one person.
    let home = ana.home();
    let home = ana.open(home);
    let record = service.record_of(&ben.id);
    refused(
        "not for members",
        ana.invite_member(&home, record, EDITOR, (1, 9), &block)
            .map(|_| ()),
    );
    // A draft never changes access.
    refused(
        "prepare this for the service",
        ana.remove_members(section, &[ben.id]),
    );
}

#[test]
fn a_removal_takes_exactly_the_named_people_and_their_unsent_work() {
    let (mut service, mut ana, section, item) = shared();
    let (mut mia, mut ed, mut rae) = (service.person(), service.person(), service.person());
    service.enroll(&mut ana, section, &mia, MANAGER).unwrap();
    service.bring(&mut mia);
    service.enroll(&mut mia, section, &ed, EDITOR).unwrap();
    service.enroll(&mut mia, section, &rae, EDITOR).unwrap();
    for person in [&mut ed, &mut rae, &mut ana] {
        service.bring(person);
    }
    // Two people work offline while the owner removes one of them with the person who added both.
    let open = ed.open(section);
    ed.set(&open, item, "written after leaving").unwrap();
    let open = rae.open(section);
    let kept = rae.add(&open, "written offline");
    let me = ana.id;
    let wrong = service.change(&mut ana, |v| v.remove_members(section, &[mia.id, me]));
    refused("no such member", wrong);
    service
        .change(&mut ana, |v| v.remove_members(section, &[mia.id, ed.id]))
        .unwrap();
    let from = service.head_of(section).save.revision;
    let access = ana.who_has_access(&Section(section, Part::Newest)).unwrap();
    assert_eq!(
        access.members.iter().map(|one| one.id).collect::<Vec<_>>(),
        [rae.id]
    );
    let removed = access.changes.iter().filter(|one| one.after.is_none());
    let mut removed: Vec<_> = removed.map(|one| (one.by, one.person)).collect();
    removed.sort();
    let mut expected = [(me, mia.id), (me, ed.id)];
    expected.sort();
    assert_eq!(
        (removed.as_slice(), access.changes.len()),
        (&expected[..], 5)
    );
    service.bring(&mut rae);
    service.sync(&mut rae);
    service.edit(&mut rae, section, item, "after both left");
    service.bring(&mut ana);
    assert_eq!(ana.reads(section, kept), Ok("written offline".into()));

    // The service no longer names the section for them. A direct copy of its saves opens nothing.
    assert!(!service.heads_of(&ed.id).contains_key(&section));
    for person in [&mut ed, &mut mia] {
        let changes = Changes {
            heads: &service.heads,
            block: &|block| service.copies.block(block),
            votes: &|record| service.votes(record),
        };
        let taken = person.take(&changes, None).unwrap().value;
        let taken = taken
            .sections
            .into_iter()
            .find(|one| one.section == section);
        refused("no copy", taken.unwrap().change);
        opens_nothing(&service, section, from, &person.keys());
        person.close_section(Section(section, Part::Newest));
        let old = person.reads(section, item).unwrap();
        assert_ne!(old, "after both left");
    }
    // The late edit is signed by a person who may not write any more.
    let before = ServiceHeads::from([(section, ed.sections[&section].newest)]);
    let uploads = ed.give(&before);
    let uploads = uploads
        .unwrap()
        .into_iter()
        .find(|one| one.section == section);
    let upload = uploads.unwrap().uploads.unwrap().remove(0);
    refused(
        "another successor",
        service.clone().send(&upload, &|block| ed.block(block)),
    );
    ed.leave(section).unwrap();
    assert!(
        !ed.sections()
            .unwrap()
            .iter()
            .any(|one| one.section == section)
    );
}

#[test]
fn a_member_with_new_keys_works_on_until_a_manager_lists_them() {
    let (mut service, mut ana, section, item) = shared();
    let (mut mia, mut ed) = (service.person(), service.person());
    service.enroll(&mut ana, section, &mia, MANAGER).unwrap();
    service.enroll(&mut ana, section, &ed, EDITOR).unwrap();
    let manager = mia.id;
    for person in [&mut mia, &mut ed] {
        service.bring(person);
        let open = person.open(section);
        person.confirm_section(&open).unwrap();
        service.sync(person);
        let old = person.session.keyring.current.opening.clone();
        let pending = service.change(person, |v| v.change_keys(&lock("next"), None));
        assert_eq!(pending, Ok(vec![section]));
        assert_eq!(person.warnings(section), [Warning::EarlierKeysListed]);
        // The earlier keys still work here, for the person and for a thief.
        service.edit(person, section, item, "with earlier keys");
        if person.id == manager {
            let block = |block| service.block(block);
            let open = person.open(section);
            let record = service.record_of(&manager);
            let invitation = person.invite_member(&open, record, READER, (1, 9), &block);
            refused("earlier keys are listed", invitation.map(|_| ()));
        }
        assert!(opens_with(&service, section, &old));
    }
    // A manager lists the own keys. An editor waits for a manager or an owner.
    service.bring(&mut ed);
    let heads = service.heads_of(&ed.id);
    refused(
        "not a manager",
        ed.prepare(&heads, |v| v.renew(section)).map(|_| ()),
    );
    service.bring(&mut mia);
    service.change(&mut mia, |v| v.renew(section)).unwrap();
    assert!(mia.warnings(section).is_empty());
    let (record, copy) = (service.record_of(&ed.id), service.clone());
    let block = |block| copy.block(block);
    let list = |v: &mut Vault, id| v.list_new_keys(section, id, record, &block);
    let me = mia.id;
    refused(
        "record of another chain",
        service.change(&mut mia, |v| list(v, me)),
    );
    // A new role also names the newest record, or a thief with the earlier keys could get it.
    let listed = service
        .head_of(section)
        .access
        .member(&ed.id)
        .unwrap()
        .identity_record;
    let by_old = |v: &mut Vault| v.change_role(section, ed.id, MANAGER, listed, &block);
    refused(
        "identity record without its save",
        service.change(&mut mia, by_old),
    );
    service.change(&mut mia, |v| list(v, ed.id)).unwrap();
    let from = service.head_of(section).save.revision;
    service.edit(&mut ed, section, item, "with new keys");
    assert!(ed.warnings(section).is_empty());
    for person in [&mia, &ed] {
        opens_nothing(&service, section, from, &person.keys()[1..]);
    }
    // The list is taken with the next exchange, also over unsent work.
    service.bring(&mut ana);
    assert_eq!(ana.reads(section, item), Ok("with new keys".into()));
}

fn opens_with(service: &Service, section: SectionId, key: &Key) -> bool {
    let head = service.head_of(section);
    let list = &head.access.list;
    head.access.members.iter().any(|member| {
        let copy = service.copies.block(member.copy).unwrap();
        open_copy(key, list, &member.party.id, member.history, &copy).is_ok()
    })
}

#[test]
fn an_owner_with_new_keys_gives_shared_sections_new_keys_too() {
    let (mut service, mut ana, section, item) = shared();
    let mut ed = service.person();
    service.enroll(&mut ana, section, &ed, EDITOR).unwrap();
    service.bring(&mut ed);
    let waiting = service
        .change(&mut ana, |v| v.change_keys(&lock("next"), None))
        .unwrap();
    assert_eq!(waiting, [section]);
    // Until the renewal, nobody saves there.
    let open = ed.open(section);
    ed.set(&open, item, "meanwhile").unwrap();
    refused(
        "owner record behind the first section",
        service.send_all(&mut ed),
    );
    service.change(&mut ana, |v| v.renew(section)).unwrap();
    let from = service.head_of(section).save.revision;
    service.bring(&mut ed);
    service.sync(&mut ed);
    service.bring(&mut ana);
    assert_eq!(ana.reads(section, item), Ok("meanwhile".into()));
    opens_nothing(&service, section, from, &ana.keys()[1..]);
    // A lost owner comes back with the code.
    let code = RecoveryCode::parse(&ana.file.code).unwrap();
    let path = ana.file.folder.path("again.vault");
    let heads = service.heads_of(&ana.id);
    let changes = Changes {
        heads: &heads,
        block: &|block| service.block(block),
        votes: &|record| service.votes(record),
    };
    let record = service.record_of(&ana.id);
    let done = Vault::download(&path, record, &changes, Unlock::Code(code)).unwrap();
    let mut vault = done.value.0;
    let open = vault.open(section);
    assert_eq!(vault.secret(&open, item), Ok("meanwhile".into()));
}

/// Writes a true list by the owner or a manager, except for the copy of one holder.
fn with_false_copy(change: &mut Change<'_>, open: &Arc<Open>, holder: IdentityId) -> Hash {
    let head = open.line.head().unwrap();
    let roots = change.contents(head).unwrap().roots();
    change
        .new_list(open, &roots, super::super::change::NextList::default(), &[])
        .unwrap();
    let true_list = change
        .seen(open.line.section)
        .unwrap()
        .line
        .head()
        .unwrap()
        .clone();
    let keys = change.contents(&true_list).unwrap();
    let keyring = &change.session.keyring;
    let ring = change.file().holder(&true_list).unwrap();
    let section_keys = crate::verify::open_keys(change.reader, &true_list, &ring).unwrap();
    let mut list = true_list.access.list.clone();
    let other = SectionKeys {
        current: Key::random(),
        history: section_keys.history.clone().map(|_| Key::random()),
    };
    let access = &true_list.access;
    if access.owner.entity.id == holder {
        let opening = &access.owner.entity.opening;
        list.owner_copy = seal_copy(opening, &list.vault, &list.salt, &holder, &other).unwrap();
    }
    for (row, member) in list.members.iter_mut().zip(&access.members) {
        if member.party.id == holder {
            let opening = &member.party.opening;
            let other = SectionKeys {
                history: other.history.clone().filter(|_| member.history),
                ..other.clone()
            };
            let copy = seal_copy(opening, &list.vault, &list.salt, &holder, &other).unwrap();
            row.copy = change.writer.add_block(&copy).unwrap();
        }
    }
    let seed = &keyring.current.signing;
    let list = change
        .writer
        .add_block(&seal(seed, &list).unwrap())
        .unwrap();
    let top = |top, key: &Key, root| {
        let section = &open.line.section;
        let top = crate::tree::seal_top(top, key, section, &list, root).unwrap();
        change.writer.add_block(&top).unwrap()
    };
    let (current, history) = keys.roots();
    let save = Save {
        list,
        current_top: top(Top::Current, &section_keys.current, &current),
        history_top: top(
            Top::History,
            section_keys.history.as_ref().unwrap(),
            &history,
        ),
        ..true_list.save.clone()
    };
    change
        .writer
        .add_block(&seal(seed, &save).unwrap())
        .unwrap()
}

/// Lets the service accept a false list, as it cannot see the copies.
fn spread_false_copy(
    service: &mut Service,
    author: &mut Person,
    section: SectionId,
    holder: IdentityId,
) {
    author.forge_shared(section, holder);
    let save = author
        .look(|view, _| section_head(view, section))
        .unwrap()
        .unwrap();
    for block in author.store.read(|view| view.addresses()).unwrap() {
        let block = author.block(block).unwrap();
        service.copies.add(block.clone());
        service.blocks.add(block);
    }
    service.accept_broken(author, section, save);
    let all = author.store.read(|view| view.addresses()).unwrap();
    service.needs.get_mut(&section).unwrap().extend(all);
}

impl Person {
    fn forge_shared(&mut self, section: SectionId, holder: IdentityId) {
        self.syncs = false;
        self.load(section).unwrap();
        self.change(|change| {
            let open = change.seen(section)?;
            let save = with_false_copy(change, &open, holder);
            let good = change.seen(section)?.newest;
            let value = |save: Hash| Some(save.0.to_vec());
            change
                .writer
                .set_head(HeadName::Section(section), value(good), value(save))
        })
        .unwrap();
        // The true list was only a step on the way.
        Arc::make_mut(&mut self.session).points.remove(&section);
        self.syncs = true;
    }
}

#[test]
fn a_false_copy_stops_one_member_until_the_next_good_list() {
    let (mut service, mut ana, section, item) = shared();
    let (mut mia, mut ed) = (service.person(), service.person());
    service.enroll(&mut ana, section, &mia, MANAGER).unwrap();
    service.enroll(&mut ana, section, &ed, EDITOR).unwrap();
    service.bring(&mut mia);
    service.bring(&mut ed);
    spread_false_copy(&mut service, &mut mia, section, ed.id);

    // The member keeps what opened last, and the rest of the file goes on.
    let change = change_of(&service, &mut ed, section);
    assert!(
        matches!(change, Err(Error::Damaged(_) | Error::DidNotOpen)),
        "{change:?}"
    );
    assert_eq!(ed.reads(section, item), Ok("first".into()));
    // The check of the owner cannot see it. Then the owner writes a good list.
    service.bring(&mut ana);
    ana.check(section).unwrap();
    service.sync(&mut ana);
    service
        .change_role(&mut ana, section, ed.id, EDITOR)
        .unwrap();
    service.edit(&mut ana, section, item, "after");
    change_of(&service, &mut ed, section).unwrap();
    assert_eq!(ed.reads(section, item), Ok("after".into()));
    service.edit(&mut ed, section, item, "and more");
}

fn change_of(service: &Service, person: &mut Person, section: SectionId) -> Result<SectionChange> {
    let taken = service.give_to(person).unwrap().sections.into_iter();
    let mut taken = taken.filter(|one| one.section == section);
    taken.next().unwrap().change
}

#[test]
fn an_owner_goes_back_over_a_false_copy_and_removes_its_author_in_one_save() {
    let (mut service, mut ana, section, item) = shared();
    let (mut mia, mut ed) = (service.person(), service.person());
    service.enroll(&mut ana, section, &mia, MANAGER).unwrap();
    service.enroll(&mut ana, section, &ed, EDITOR).unwrap();
    service.bring(&mut mia);
    service.bring(&mut ed);
    spread_false_copy(&mut service, &mut mia, section, ana.id);
    service.give_to(&mut ana).unwrap();
    assert!(ana.open_section(section).is_err());
    let kept = ana.kept_saves(section).unwrap();
    assert!(kept[0].fault.is_some() && kept[0].signer == mia.id);
    let good = kept.iter().find(|save| save.fault.is_none()).unwrap();
    // Without the owner's keys, a manager cannot go back.
    let heads = service.heads_of(&mia.id);
    let own = mia.kept_saves(section).unwrap().remove(1);
    refused(
        "only an owner",
        mia.prepare(&heads, |v| v.go_back(&own, &[])).map(|_| ()),
    );
    service
        .change(&mut ana, |v| v.go_back(good, &[mia.id]))
        .unwrap();
    let from = service.head_of(section).save.revision;
    opens_nothing(&service, section, from, &mia.keys());
    assert_eq!(ana.reads(section, item), Ok("first".into()));
    service.edit(&mut ed, section, item, "goes on");
    service.bring(&mut ana);
    ana.check(section).unwrap();
    service.sync(&mut ana);
    assert_eq!(ana.clean_up().unwrap().waiting, []);
}

#[test]
fn an_owner_sees_every_change_of_rights_and_who_made_it() {
    let (mut service, mut ana, section, _) = shared();
    let (mut mia, rob, max) = (service.person(), service.person(), service.person());
    service.enroll(&mut ana, section, &mia, MANAGER).unwrap();
    service.enroll(&mut ana, section, &rob, READER).unwrap();
    service.enroll(&mut ana, section, &max, MANAGER).unwrap();
    ana.check(section).unwrap();
    service.sync(&mut ana);
    // A manager raises one person and removes another one. Nothing else changes.
    service.bring(&mut mia);
    service
        .change_role(&mut mia, section, rob.id, MANAGER)
        .unwrap();
    service
        .change(&mut mia, |v| v.remove_members(section, &[max.id]))
        .unwrap();
    service.bring(&mut ana);
    let change = |revision, person: &Person, before, after| AccessChange {
        revision,
        by: mia.id,
        person: person.id,
        before,
        after,
    };
    let last = service.head_of(section).save.revision;
    let expected = [
        change(last - 1, &rob, Some(READER), Some(MANAGER)),
        change(last, &max, Some(MANAGER), None),
    ];
    let open = ana.open(section);
    let access = ana.who_has_access(&open).unwrap();
    assert_eq!(access.changes[3..], expected);
    assert_eq!(access.added_by(&mia.id), [rob.id]);
    let review = ana.review(section).unwrap();
    assert_eq!(review.audit().access, expected);
    ana.sign_check(review).unwrap();
    service.sync(&mut ana);
    assert!(ana.review(section).unwrap().audit().access.is_empty());
}
