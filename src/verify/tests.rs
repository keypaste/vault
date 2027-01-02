//! Records that a hostile key holder can build. Each test changes one thing in a valid record.
#![allow(clippy::arithmetic_side_effects)]
use super::*;
use crate::record::*;
use crate::testing::refused;
use world::*;

mod content;
mod file;
mod world;

/// Checks an identity record with one change.
fn identity(
    world: &mut World,
    signer: &Keyring,
    ring: &Keyring,
    previous: Option<Hash>,
    edit: impl FnOnce(&mut IdentityRecord),
) -> (Hash, Result<()>) {
    let mut record = world.identity_record(ring, previous);
    edit(&mut record);
    let address = world.add(signer, &record);
    let found = Reader::new(&world.memory).identity(address).map(|_| ());
    (address, found)
}

#[test]
fn only_the_last_keys_continue_an_identity() {
    let world = &mut World::default();
    let me = world.person();
    let (thief, second) = (ring(), renewed(&me.ring));
    let first = Some(me.record);
    let same = |_: &mut IdentityRecord| {};
    let (next, accepted) = identity(world, &me.ring, &second, first, same);
    assert_eq!(accepted, Ok(()));
    refused(
        "identity succession",
        identity(world, &thief, &second, first, same).1,
    );
    let other_id = |record: &mut IdentityRecord| record.id = thief.id;
    refused(
        "identity ID changed",
        identity(world, &me.ring, &second, first, other_id).1,
    );
    let moved = |record: &mut IdentityRecord| record.home.section = Hash([9; 32]);
    refused(
        "home changed",
        identity(world, &me.ring, &second, first, moved).1,
    );
    let back = identity(world, &second, &me.ring, Some(next), same).1;
    refused("identity keys used before", back);
    let half = |record: &mut IdentityRecord| record.opening = me.ring.party().opening;
    refused(
        "identity keys used before",
        identity(world, &me.ring, &second, first, half).1,
    );

    refused(
        "first identity signer",
        identity(world, &thief, &me.ring, None, same).1,
    );
    refused(
        "identity ID without its key",
        identity(world, &thief, &thief, None, |record| {
            record.id = me.ring.id;
        })
        .1,
    );
}

#[test]
fn a_new_code_or_a_removed_device_changes_the_keys() {
    let world = &mut World::default();
    let me = world.person();
    let first = Some(me.record);
    let code = |record: &mut IdentityRecord| {
        record.code = RecoveryCode::new(&record.id, crate::crypto::Key::random()).keys();
    };
    refused(
        "removed device keeps the keys",
        identity(world, &me.ring, &me.ring, first, code).1,
    );
    let second = renewed(&me.ring);
    assert_eq!(identity(world, &me.ring, &second, first, code).1, Ok(()));
    let half = |record: &mut IdentityRecord| record.code.proving = [9; 32];
    refused(
        "half a new code",
        identity(world, &me.ring, &second, first, half).1,
    );

    let (device, line) = (ring(), home_line(world));
    let receipt = device_receipt(world, &me, &device, |_| {});
    let add = |record: &mut IdentityRecord| add_device(record, &device, receipt);
    let (with_device, accepted) = identity(world, &me.ring, &me.ring, first, add);
    assert_eq!(accepted, Ok(()));
    let gone = |_: &mut IdentityRecord| {};
    let result = identity(world, &me.ring, &me.ring, Some(with_device), gone).1;
    refused("removed device keeps the keys", result);
    assert_eq!(
        identity(world, &me.ring, &second, Some(with_device), gone).1,
        Ok(())
    );
    let changed = |record: &mut IdentityRecord| {
        add_device(record, &device, receipt);
        record.device_receipt = None;
        record.devices[0].delivery = Hash([9; 32]);
    };
    let result = identity(world, &me.ring, &me.ring, Some(with_device), changed).1;
    refused("device delivery changed", result);
    let again = |record: &mut IdentityRecord| add_device(record, &device, receipt);
    let result = identity(world, &me.ring, &me.ring, Some(with_device), again).1;
    refused("extra device receipt", result);
    drop(line);
}

/// The line of the home that `World::identity_record` names.
fn home_line(world: &mut World) -> Line {
    let mut line = world.private(&ring());
    (line.vault, line.section) = (Hash([1; 32]), Hash([2; 32]));
    line
}

fn device_receipt(
    world: &mut World,
    issuer: &Person,
    device: &Keyring,
    edit: impl FnOnce(&mut Terms),
) -> Hash {
    let mut terms = Terms {
        role: 0,
        history: false,
        ..terms(Purpose::Device, &home_line(world), Role::Reader)
    };
    edit(&mut terms);
    let device = Person {
        ring: device.clone(),
        record: issuer.record,
    };
    world.receipt(issuer, &device, terms, Lies::default())
}

fn add_device(record: &mut IdentityRecord, device: &Keyring, receipt: Hash) {
    record.devices.push(Device {
        public: device.party().opening,
        delivery: Hash([5; 32]),
    });
    record.devices.sort_by_key(|device| device.public);
    record.device_receipt = Some(receipt);
}

#[test]
fn a_device_needs_its_own_receipt_from_the_keys_before() {
    let world = &mut World::default();
    let (me, other) = (world.person(), world.person());
    let (device, second) = (ring(), ring());
    let first = Some(me.record);
    let good = device_receipt(world, &me, &device, |_| {});
    let add = |receipt| {
        let device = device.clone();
        move |record: &mut IdentityRecord| add_device(record, &device, receipt)
    };
    let result = identity(world, &me.ring, &me.ring, None, add(good)).1;
    refused("first devices", result);
    let result = identity(world, &me.ring, &renewed(&me.ring), first, add(good)).1;
    refused("device added with a key change", result);
    let wrong = device_receipt(world, &me, &device, |terms| terms.section = Hash([9; 32]));
    let result = identity(world, &me.ring, &me.ring, first, add(wrong)).1;
    refused("device invitation scope", result);
    let wrong = device_receipt(world, &me, &device, |terms| terms.role = 1);
    let result = identity(world, &me.ring, &me.ring, first, add(wrong)).1;
    refused("device invitation rights", result);
    let wrong = device_receipt(world, &other, &device, |_| {});
    let result = identity(world, &me.ring, &me.ring, first, add(wrong)).1;
    refused("device inviter", result);
    let wrong = device_receipt(world, &me, &second, |_| {});
    let result = identity(world, &me.ring, &me.ring, first, add(wrong)).1;
    refused("device grant", result);
    let two = |record: &mut IdentityRecord| {
        add_device(record, &second, good);
        add_device(record, &device, good);
    };
    refused(
        "device grant",
        identity(world, &me.ring, &me.ring, first, two).1,
    );

    // A device that was removed cannot come back with its old receipt.
    let (one, accepted) = identity(world, &me.ring, &me.ring, first, add(good));
    assert_eq!(accepted, Ok(()));
    let next = renewed(&me.ring);
    let (two, accepted) = identity(world, &me.ring, &next, Some(one), |_| {});
    assert_eq!(accepted, Ok(()));
    let result = identity(world, &next, &next, Some(two), add(good)).1;
    refused("device inviter", result);
}

fn owner(
    world: &mut World,
    vault: Option<Hash>,
    signer: &Keyring,
    record: &OwnerRecord,
    voters: &[&Person],
) -> (Hash, Result<Arc<Owner>>) {
    let address = world.add_voted(signer, record, voters);
    let found = Reader::new(&world.memory).owner(vault.unwrap_or(address), address);
    (address, found)
}

#[test]
fn only_the_last_keys_continue_an_owner() {
    let world = &mut World::default();
    let (me, thief) = (ring(), ring());
    let second = renewed(&me);
    let first = world.owner_record(&me, None);
    let (vault, accepted) = owner(world, None, &me, &first, &[]);
    assert!(accepted.is_ok());
    let vault = Some(vault);
    let next = world.owner_record(&second, vault);
    let (two, accepted) = owner(world, vault, &me, &next, &[]);
    assert!(accepted.is_ok());
    refused(
        "owner succession",
        owner(world, vault, &thief, &next, &[]).1,
    );
    let back = world.owner_record(&me, Some(two));
    refused(
        "owner keys used before",
        owner(world, vault, &second, &back, &[]).1,
    );
    let mut half = next.clone();
    half.opening = me.party().opening;
    refused(
        "owner keys used before",
        owner(world, vault, &me, &half, &[]).1,
    );
    let other = world.owner_record(&thief, vault);
    refused(
        "owner identity changed",
        owner(world, vault, &me, &other, &[]).1,
    );
    let other = world.owner_record(&thief, None);
    refused(
        "owner of another vault",
        owner(world, vault, &thief, &other, &[]).1,
    );
    let mut posing = other.clone();
    posing.id = me.id;
    refused(
        "owner ID without its key",
        owner(world, None, &thief, &posing, &[]).1,
    );
    refused("owner succession", owner(world, None, &me, &other, &[]).1);
    let mut with_receipt = next;
    with_receipt.receipt = Some(Hash([1; 32]));
    refused(
        "unexpected owner proof",
        owner(world, vault, &me, &with_receipt, &[]).1,
    );
}

/// An organization with one owner, and the line of its first section.
fn company(world: &mut World) -> (Keyring, Person, Line) {
    let (entity, boss) = (ring(), world.person());
    let record = world.organization(&entity, None, &[&boss], 1);
    let vault = owner(world, None, &entity, &record, &[&boss]).0;
    let next = Next {
        rows: vec![row(&boss, Role::Manager)],
        first_section: true,
        ..Next::new(vault, &entity)
    };
    let line = world.change(vault, None, &next, NO_EDIT).unwrap();
    (entity, boss, line)
}

#[test]
fn an_owner_enters_with_a_receipt_and_enough_votes() {
    let world = &mut World::default();
    let (entity, boss, line) = company(world);
    let (ana, ben) = (world.person(), world.person());
    let vault = Some(line.vault);
    let terms = || terms(Purpose::Owner, &line, Role::Manager);
    let good = world.receipt(&boss, &ana, terms(), Lies::default());
    let mut record = world.organization(&entity, vault, &[&boss, &ana], 1);
    record.receipt = Some(good);
    refused(
        "more owners must sign",
        owner(world, vault, &entity, &record, &[]).1,
    );
    refused(
        "more owners must sign",
        owner(world, vault, &entity, &record, &[&ana]).1,
    );
    let (two, accepted) = owner(world, vault, &entity, &record, &[&boss]);
    assert_eq!(accepted.unwrap().owners.len(), 2);

    let with = |receipt| OwnerRecord {
        receipt: Some(receipt),
        ..record.clone()
    };
    let member = Terms {
        purpose: Purpose::Member,
        ..terms()
    };
    let reader = Terms { role: 1, ..terms() };
    for (reason, receipt) in [
        (
            "owner invitation",
            world.receipt(&boss, &ana, member, Lies::default()),
        ),
        (
            "owner invitation rights",
            world.receipt(&boss, &ana, reader, Lies::default()),
        ),
        (
            "owner inviter",
            world.receipt(&ben, &ana, terms(), Lies::default()),
        ),
        (
            "owner invitation of another person",
            world.receipt(&boss, &ben, terms(), Lies::default()),
        ),
    ] {
        refused(
            reason,
            owner(world, vault, &entity, &with(receipt), &[&boss]).1,
        );
    }
    let missing = OwnerRecord {
        receipt: None,
        ..record.clone()
    };
    let result = owner(world, vault, &entity, &missing, &[&boss]).1;
    assert_eq!(result.err(), Some(Error::InvitationNotProven));
    let mut swapped = record.clone();
    swapped.roster.as_mut().unwrap().owners.reverse();
    refused(
        "owner order",
        owner(world, vault, &entity, &swapped, &[&boss]).1,
    );
    for count in [0, 3] {
        let mut wrong = record.clone();
        wrong.roster.as_mut().unwrap().count = count;
        refused(
            "owner count",
            owner(world, vault, &entity, &wrong, &[&boss]).1,
        );
    }
    let both = world.organization(&entity, None, &[&boss, &ana], 1);
    refused(
        "first owner",
        owner(world, None, &entity, &both, &[&boss, &ana]).1,
    );

    // One owner can never give the two votes that a higher number needs.
    let mut early = record.clone();
    early.roster.as_mut().unwrap().count = 2;
    refused(
        "more owners must sign",
        owner(world, vault, &entity, &early, &[&boss]).1,
    );
    let both = world.organization(&entity, Some(two), &[&boss, &ana], 2);
    refused(
        "more owners must sign",
        owner(world, vault, &entity, &both, &[&boss]).1,
    );
    let (two, accepted) = owner(world, vault, &entity, &both, &[&boss, &ana]);
    assert_eq!(accepted.unwrap().count, 2);

    // Two votes are necessary now, and a removal replaces the keys.
    let alone = world.organization(&entity, Some(two), &[&boss], 1);
    let result = owner(world, vault, &entity, &alone, &[&boss, &ana]).1;
    refused("removed owner keeps the keys", result);
    let next = renewed(&entity);
    let alone = world.organization(&next, Some(two), &[&boss], 1);
    refused(
        "more owners must sign",
        owner(world, vault, &entity, &alone, &[&boss]).1,
    );
    let (three, accepted) = owner(world, vault, &entity, &alone, &[&boss, &ana]);
    assert!(accepted.is_ok());

    // The old receipt does not work twice.
    let mut again = world.organization(&next, Some(three), &[&boss, &ana], 1);
    again.receipt = Some(good);
    refused(
        "owner invitation used",
        owner(world, vault, &next, &again, &[&boss]).1,
    );
    let mut extra = world.organization(&next, Some(three), &[&boss], 1);
    extra.receipt = Some(good);
    refused(
        "extra owner invitation",
        owner(world, vault, &next, &extra, &[&boss]).1,
    );
}

#[test]
fn an_owner_opens_only_a_true_copy_of_the_organization_keys() {
    let world = &mut World::default();
    let (entity, boss, line) = company(world);
    let reader = Reader::new(&world.memory);
    let record = &line.head().unwrap().access.owner;
    let found = organization_keyring(&reader, record, &boss.ring).unwrap();
    assert_eq!(found.party(), entity.party());
    refused("no copy", organization_keyring(&reader, record, &ring()));

    // The copy holds keys that the record does not name.
    let next = renewed(&entity);
    let mut false_copy = world.organization(&next, Some(line.vault), &[&boss], 1);
    let other = world
        .organization(&entity, None, &[&boss], 1)
        .roster
        .unwrap();
    false_copy.roster.as_mut().unwrap().owners = other.owners;
    let record = owner(world, Some(line.vault), &entity, &false_copy, &[&boss])
        .1
        .unwrap();
    let reader = Reader::new(&world.memory);
    refused(
        "organization keys",
        organization_keyring(&reader, &record, &boss.ring),
    );
}

// An identity record can name the public keys of anyone, because only the key before it signs.
#[test]
fn a_row_never_has_the_keys_of_an_owner() {
    let world = &mut World::default();
    let (entity, boss, first) = company(world);
    let vault = first.vault;
    let line = world
        .change(vault, None, &Next::new(vault, &entity), NO_EDIT)
        .unwrap();
    let liar = world.person();
    let line = world.enroll_by(&boss, &line, &entity, vec![row(&liar, Role::Reader)]);
    let other = || Person {
        ring: renewed(&liar.ring),
        ..liar.clone()
    };
    let (mut signs, mut opens) = (other(), other());
    signs.ring.current.signing = boss.ring.current.signing.clone();
    opens.ring.current.opening = boss.ring.current.opening.clone();
    for (one, reason) in [
        (&mut signs, "signing key of an owner"),
        (&mut opens, "opening key of an owner"),
    ] {
        let record = world.identity_record(&one.ring, Some(liar.record));
        one.record = world.add(&liar.ring, &record);
        let next = Next {
            rows: vec![row(one, Role::Reader)],
            ..Next::new(vault, &entity)
        };
        refused(reason, world.change(vault, Some(&line), &next, NO_EDIT));
    }
    // The owner itself can also be a member.
    let rows = vec![row(&liar, Role::Reader), row(&boss, Role::Editor)];
    world.enroll_by(&boss, &line, &entity, rows);
}

fn added(line: &Line) -> Vec<(Hash, Hash)> {
    let changes = line.access_changes(0).into_iter();
    let added = changes.filter(|one| one.before.is_none());
    added.map(|one| (one.by, one.person)).collect()
}

// Otherwise a long section with many members fills the memory.
#[test]
fn a_list_holds_only_its_own_additions_and_shares_its_members() {
    let world = &mut World::default();
    let me = world.person();
    let (ana, ben) = (world.person(), world.person());
    let line = world.private(&me.ring);
    let one = vec![row(&ana, Role::Editor)];
    let line = world.enroll_by(&me, &line, &me.ring, one);
    let both = vec![row(&ana, Role::Editor), row(&ben, Role::Editor)];
    let line = world.enroll_by(&me, &line, &me.ring, both);
    let line = world.check(&line, &me.ring, |_| {}).unwrap();
    let me = me.ring.id;
    assert_eq!(added(&line), [(me, ana.ring.id), (me, ben.ring.id)]);
    let list = |revision| &line.at(revision).unwrap().access;
    assert_eq!(list(3).additions.len(), 1);
    let party = |revision| &list(revision).member(&ana.ring.id).unwrap().party;
    assert!(Arc::ptr_eq(party(2), party(3)));
}

#[test]
fn a_member_enters_only_with_a_true_receipt_for_this_grant() {
    let world = &mut World::default();
    let me = world.person();
    let line = world.private(&me.ring);
    let (eve, mia) = (world.person(), world.person());
    let vault = line.vault;
    let good_terms = || terms(Purpose::Member, &line, Role::Editor);
    let enter = |world: &mut World, receipt, role| {
        let next = Next {
            rows: vec![row(&eve, role)],
            receipt,
            ..Next::new(vault, &me.ring)
        };
        world.change(vault, Some(&line), &next, NO_EDIT)
    };
    let good = world.receipt(&me, &eve, good_terms(), Lies::default());
    let joined = enter(world, Some(good), Role::Editor).unwrap();
    assert_eq!(added(&joined), [(me.ring.id, eve.ring.id)]);
    refused("invitation scope", enter(world, Some(good), Role::Manager));
    let none = enter(world, None, Role::Editor);
    assert_eq!(none.err(), Some(Error::InvitationNotProven));
    let key = || Some(crate::crypto::Key::random());
    let wrong = Some(Hash([8; 32]));
    let lies = [
        (
            "offer signer",
            Lies {
                offer_signer: key(),
                confirm_signer: None,
                ..Lies::default()
            },
        ),
        (
            "answer signer",
            Lies {
                answer_signer: key(),
                ..Lies::default()
            },
        ),
        (
            "proof secret",
            Lies {
                answer_secret: key(),
                ..Lies::default()
            },
        ),
        (
            "offer answer",
            Lies {
                check: wrong,
                ..Lies::default()
            },
        ),
        (
            "answer to another offer",
            Lies {
                answered_offer: wrong,
                ..Lies::default()
            },
        ),
        (
            "confirmation of another offer",
            Lies {
                confirmed_offer: wrong,
                ..Lies::default()
            },
        ),
        (
            "confirmation of another answer",
            Lies {
                confirmed_answer: wrong,
                ..Lies::default()
            },
        ),
        (
            "confirmation answer",
            Lies {
                last_challenge: Some([8; 32]),
                ..Lies::default()
            },
        ),
        (
            "confirmation signer",
            Lies {
                confirm_signer: key(),
                ..Lies::default()
            },
        ),
        (
            "confirmed after expiry",
            Lies {
                time: 10,
                ..Lies::default()
            },
        ),
    ];
    for (reason, mut lie) in lies {
        if reason == "offer signer" {
            // The same false key signs the confirmation, so only the party differs.
            lie.confirm_signer = lie.offer_signer.clone();
        }
        let receipt = world.receipt(&me, &eve, good_terms(), lie);
        refused(reason, enter(world, Some(receipt), Role::Editor));
    }
    let elsewhere = Terms {
        section: Hash([8; 32]),
        ..good_terms()
    };
    let receipt = world.receipt(&me, &eve, elsewhere, Lies::default());
    refused(
        "invitation of another section",
        enter(world, Some(receipt), Role::Editor),
    );
    let receipt = world.receipt(&mia, &eve, good_terms(), Lies::default());
    refused("inviter", enter(world, Some(receipt), Role::Editor));
    let receipt = world.receipt(&me, &mia, good_terms(), Lies::default());
    refused(
        "invitation scope",
        enter(world, Some(receipt), Role::Editor),
    );

    // Only the manager who invited signs the list, and no other identity with the same key.
    let noah = world.person();
    let one = world.enroll(&line, &me.ring, vec![row(&mia, Role::Manager)]);
    let both = || vec![row(&mia, Role::Manager), row(&noah, Role::Manager)];
    let two = world.enroll(&one, &me.ring, both());
    let posing = world.posing_as(&mia);
    for issuer in [&noah, &posing] {
        let receipt = world.receipt(issuer, &eve, good_terms(), Lies::default());
        let mut rows = both();
        rows.push(row(&eve, Role::Editor));
        let next = Next {
            rows,
            receipt: Some(receipt),
            signer: &mia.ring,
            ..Next::new(vault, &me.ring)
        };
        refused("inviter", world.change(vault, Some(&two), &next, NO_EDIT));
    }

    // A removed member cannot use the same secret again.
    let secret = crate::crypto::Key::random();
    let once = || Lies {
        secret: Some(secret.clone()),
        ..Lies::default()
    };
    let receipt = world.receipt(&me, &eve, good_terms(), once());
    let joined = enter(world, Some(receipt), Role::Editor).unwrap();
    let removed = world
        .change(vault, Some(&joined), &Next::new(vault, &me.ring), NO_EDIT)
        .unwrap();
    let receipt = world.receipt(&me, &eve, good_terms(), once());
    let next = Next {
        rows: vec![row(&eve, Role::Editor)],
        receipt: Some(receipt),
        ..Next::new(vault, &me.ring)
    };
    refused(
        "invitation used",
        world.change(vault, Some(&removed), &next, NO_EDIT),
    );
}

#[test]
fn a_list_follows_its_predecessor_and_has_an_allowed_signer() {
    let world = &mut World::default();
    let me = world.person();
    let line = world.private(&me.ring);
    let (mia, rob, eve) = (world.person(), world.person(), world.person());
    let line = world.enroll(&line, &me.ring, vec![row(&mia, Role::Manager)]);
    let all = || vec![row(&mia, Role::Manager), row(&rob, Role::Reader)];
    let line = world.enroll(&line, &me.ring, all());
    let vault = line.vault;
    let next = |signer| Next {
        signer,
        rows: all(),
        ..Next::new(vault, &me.ring)
    };
    let mut change =
        |next: &Next<'_>, edit: fn(&mut AccessList)| world.change(vault, Some(&line), next, edit);
    assert!(change(&next(&me.ring), NO_EDIT).is_ok());
    assert!(change(&next(&mia.ring), NO_EDIT).is_ok());
    refused("access signer", change(&next(&rob.ring), NO_EDIT));
    refused("access signer", change(&next(&eve.ring), NO_EDIT));
    let promoted = Next {
        rows: vec![row(&mia, Role::Manager), row(&rob, Role::Manager)],
        ..next(&rob.ring)
    };
    refused("access signer", change(&promoted, NO_EDIT));
    refused(
        "history setting",
        change(
            &Next {
                limit: 11,
                ..next(&mia.ring)
            },
            NO_EDIT,
        ),
    );
    assert!(
        change(
            &Next {
                limit: 11,
                ..next(&me.ring)
            },
            NO_EDIT
        )
        .is_ok()
    );
    let mine = next(&me.ring);
    refused(
        "wrong vault",
        change(&mine, |list| list.vault = Hash([8; 32])),
    );
    refused(
        "old list",
        change(&mine, |list| list.previous_save = Some(Hash([8; 32]))),
    );
    refused("old list", change(&mine, |list| list.previous_list = None));
    refused(
        "extra invitation",
        change(&mine, |list| list.receipt = Some(Hash([8; 32]))),
    );
    refused(
        "duplicate person",
        change(&mine, |list| list.members.swap(0, 1)),
    );
    refused(
        "first section changed",
        change(&mine, |list| list.is_first_section = true),
    );

    // The save has another signer than its new list.
    let (list, keys) = world.list(vault, Some(&line), &mine, NO_EDIT);
    let save = world.save(Some(&line), (list, &keys), &mia.ring, &(None, None));
    refused(
        "list and save signer",
        world.line_to(vault, Some(&line), list, save),
    );

    // The first list belongs to the owner.
    let first = Next {
        signer: &eve.ring,
        ..Next::new(vault, &me.ring)
    };
    refused(
        "first list signer",
        world.change(vault, None, &first, NO_EDIT),
    );
}

#[test]
fn a_row_continues_the_chain_of_the_same_person() {
    let world = &mut World::default();
    let me = world.person();
    let line = world.private(&me.ring);
    let mia = world.person();
    let line = world.enroll(&line, &me.ring, vec![row(&mia, Role::Editor)]);
    let vault = line.vault;
    let list = |world: &mut World, person: &Person| {
        let next = Next {
            rows: vec![row(person, Role::Editor)],
            ..Next::new(vault, &me.ring)
        };
        world.change(vault, Some(&line), &next, NO_EDIT)
    };
    let later = world.renew(&mia);
    assert!(list(world, &later).is_ok());
    // Another first record of the same key is not in the chain.
    let mut rival = world.identity_record(&mia.ring, None);
    rival.recovery_box = Hash([9; 32]);
    let rival = Person {
        record: world.add(&mia.ring, &rival),
        ..mia.clone()
    };
    refused("identity does not match last seen", list(world, &rival));

    let as_owner = Person {
        ring: me.ring.clone(),
        record: me.record,
    };
    refused("owner as a member", list(world, &as_owner));
}

#[test]
fn a_save_needs_its_place_and_the_right_to_write() {
    let world = &mut World::default();
    let me = world.person();
    let line = world.private(&me.ring);
    let (rob, eve) = (world.person(), world.person());
    let line = world.enroll(&line, &me.ring, vec![row(&rob, Role::Reader)]);
    let line = world.enroll(
        &line,
        &me.ring,
        vec![row(&rob, Role::Reader), row(&eve, Role::Editor)],
    );
    let head = line.head().unwrap().clone();
    let mut next = |signer: &Keyring, edit: fn(&mut Save)| {
        let mut save = Save {
            revision: head.save.revision + 1,
            previous: Some(head.address),
            ..head.save.clone()
        };
        edit(&mut save);
        let save = world.add(signer, &save);
        world.line_to(line.vault, Some(&line), head.access.address, save)
    };
    assert!(next(&eve.ring, |_| {}).is_ok());
    refused("writer removed or read only", next(&rob.ring, |_| {}));
    refused("writer removed or read only", next(&ring(), |_| {}));
    refused("out of date", next(&me.ring, |save| save.revision += 1));
    refused("out of date", next(&me.ring, |save| save.previous = None));
    refused(
        "save of another section",
        next(&me.ring, |save| save.section = Hash([8; 32])),
    );
    assert!(next(&me.ring, |save| save.is_check = true).is_ok());
    refused("owner check", next(&eve.ring, |save| save.is_check = true));
    refused(
        "a check changes nothing",
        next(&me.ring, |save| {
            save.is_check = true;
            save.current_top = save.history_top;
        }),
    );

    // Flip one bit of the signature.
    let mut sealed = world.memory.blocks[&line.head().unwrap().address].clone();
    *sealed.last_mut().unwrap() ^= 1;
    let forged = world.memory.add(sealed);
    refused(
        "signature",
        world.line_to(line.vault, Some(&line), head.access.address, forged),
    );
}

#[test]
fn the_first_section_has_exactly_the_owners() {
    let world = &mut World::default();
    let (entity, boss, line) = company(world);
    let (ana, eve) = (world.person(), world.person());
    let vault = line.vault;
    let next = |rows| Next {
        rows,
        first_section: true,
        ..Next::new(vault, &entity)
    };
    let owners = || vec![row(&boss, Role::Manager)];
    let mut change = |next: &Next<'_>| world.change(vault, Some(&line), next, NO_EDIT);
    assert!(change(&next(owners())).is_ok());
    let more = vec![row(&boss, Role::Manager), row(&eve, Role::Manager)];
    refused("first section rows", change(&next(more)));
    refused(
        "first section rows",
        change(&next(vec![row(&boss, Role::Editor)])),
    );
    refused(
        "first section signer",
        change(&Next {
            signer: &boss.ring,
            ..next(owners())
        }),
    );
    let receipt = Some(Hash([8; 32]));
    refused(
        "receipt in the first section",
        change(&Next {
            receipt,
            ..next(owners())
        }),
    );
    refused(
        "first section changed",
        change(&Next {
            first_section: false,
            ..next(owners())
        }),
    );

    let private = ring();
    let own = world.private(&private).vault;
    let false_first = Next {
        first_section: true,
        ..Next::new(own, &private)
    };
    let result = world.change(own, None, &false_first, NO_EDIT);
    refused("first section of an organization", result);

    // The receipt of a new owner names this section.
    let mut add = |section, line: &Line| {
        let terms = Terms {
            section,
            ..terms(Purpose::Owner, line, Role::Manager)
        };
        let receipt = world.receipt(&boss, &ana, terms, Lies::default());
        let mut record = world.organization(&entity, Some(vault), &[&boss, &ana], 1);
        record.receipt = Some(receipt);
        let record = owner(world, Some(vault), &entity, &record, &[&boss]).0;
        let next = Next {
            rows: vec![row(&boss, Role::Manager), row(&ana, Role::Manager)],
            first_section: true,
            ..Next::new(record, &entity)
        };
        world.change(vault, Some(line), &next, NO_EDIT)
    };
    let both = add(line.section, &line).unwrap();
    assert_eq!(added(&both), [(boss.ring.id, ana.ring.id)]);
    refused("owner invitation here", add(Hash([8; 32]), &line));

    // Each owner checks the first section for itself.
    assert_eq!(both.head().unwrap().retention_point(), 1);
    let checked = world.check(&both, &boss.ring, |_| {}).unwrap();
    assert_eq!(checked.head().unwrap().last_check, 3);
    assert_eq!(checked.head().unwrap().retention_point(), 2);
    let checked = world.check(&checked, &ana.ring, |_| {}).unwrap();
    assert_eq!(checked.head().unwrap().retention_point(), 3);
}

#[test]
fn a_removed_owner_leaves_every_section() {
    let world = &mut World::default();
    let (entity, boss, line) = company(world);
    let ana = world.person();
    let vault = line.vault;
    let receipt = {
        let terms = terms(Purpose::Owner, &line, Role::Manager);
        world.receipt(&boss, &ana, terms, Lies::default())
    };
    let mut record = world.organization(&entity, Some(vault), &[&boss, &ana], 1);
    record.receipt = Some(receipt);
    let two = owner(world, Some(vault), &entity, &record, &[&boss]).0;
    let section = world
        .change(vault, None, &Next::new(two, &entity), NO_EDIT)
        .unwrap();
    let section = world.enroll_by(&boss, &section, &entity, vec![row(&ana, Role::Editor)]);

    let next_keys = renewed(&entity);
    let record = world.organization(&next_keys, Some(two), &[&boss], 1);
    let three = owner(world, Some(vault), &entity, &record, &[&boss]).0;
    // The entity opens the old content with its earlier keys.
    let keeps = Next {
        rows: vec![row(&ana, Role::Editor)],
        ..Next::new(three, &next_keys)
    };
    let result = world.change(vault, Some(&section), &keeps, NO_EDIT);
    refused("removed owner is still a member", result);
    let without = Next::new(three, &next_keys);
    let renewed = world
        .change(vault, Some(&section), &without, NO_EDIT)
        .unwrap();
    // After the renewal, the earlier owner record changes nothing.
    let back = world.change(vault, Some(&renewed), &Next::new(two, &entity), NO_EDIT);
    refused("old owner", back);
    // An individual owner cannot renew with its own key.
    let by_owner = Next {
        signer: &boss.ring,
        ..Next::new(three, &next_keys)
    };
    refused(
        "access signer",
        world.change(vault, Some(&section), &by_owner, NO_EDIT),
    );
}

#[test]
fn only_the_entity_goes_back_and_only_to_a_kept_save() {
    let world = &mut World::default();
    let me = world.person();
    let line = world.private(&me.ring);
    let (mia, eve) = (world.person(), world.person());
    let vault = line.vault;
    let first = line.head().unwrap().address;
    let line = world.enroll(&line, &me.ring, vec![row(&mia, Role::Manager)]);
    let next = |source, signer, rows| Next {
        source: Some(source),
        signer,
        rows,
        ..Next::new(vault, &me.ring)
    };
    let listed = |person| vec![row(person, Role::Manager)];
    let mut back = |line: &Line, next: &Next<'_>| world.change(vault, Some(line), next, NO_EDIT);
    assert!(back(&line, &next(first, &me.ring, listed(&mia))).is_ok());
    assert!(back(&line, &next(first, &me.ring, Vec::new())).is_ok());
    refused(
        "owner restore",
        back(&line, &next(first, &mia.ring, listed(&mia))),
    );
    refused(
        "restore grants",
        back(&line, &next(first, &me.ring, listed(&eve))),
    );
    let demoted = vec![row(&mia, Role::Editor)];
    refused(
        "restore grants",
        back(&line, &next(first, &me.ring, demoted)),
    );
    let other = Hash([8; 32]);
    refused(
        "not a kept save",
        back(&line, &next(other, &me.ring, listed(&mia))),
    );
    let receipt = Some(Hash([8; 32]));
    let with_receipt = Next {
        receipt,
        ..next(first, &me.ring, listed(&mia))
    };
    refused("restore grant proof", back(&line, &with_receipt));
    let checked = world.check(&line, &me.ring, |_| {}).unwrap();
    let late = next(first, &me.ring, listed(&mia));
    refused(
        "not a kept save",
        world.change(vault, Some(&checked), &late, NO_EDIT),
    );
}

#[test]
fn home_names_only_the_next_record_of_its_own_identity() {
    let world = &mut World::default();
    let me = ring();
    let line = world.private(&me);
    let home = Home {
        vault: line.vault,
        section: line.section,
    };
    let mut record = world.identity_record(&me, None);
    record.home = home;
    let first = world.add(&me, &record);
    let name = |world: &mut World, line: &Line, receipt, owner, entity: &Keyring| {
        let next = Next {
            receipt: Some(receipt),
            ..Next::new(owner, entity)
        };
        world.change(line.vault, Some(line), &next, NO_EDIT)
    };
    let named = name(world, &line, first, line.vault, &me).unwrap();
    assert_eq!(named.head().unwrap().access.identity, Some(first));

    let elsewhere = world.add(&me, &world.identity_record(&me, None));
    let result = name(world, &line, elsewhere, line.vault, &me);
    refused("identity record of another home", result);
    let next = renewed(&me);
    let mut later = world.identity_record(&next, Some(first));
    later.home = home;
    let later = world.add(&me, &later);
    let result = name(world, &named, later, line.vault, &me);
    refused("identity record with other keys", result);
    let owner = world.add(&me, &world.owner_record(&next, Some(line.vault)));
    let moved = name(world, &named, later, owner, &next).unwrap();
    assert_eq!(moved.head().unwrap().access.identity, Some(later));

    record.recovery_box = Hash([9; 32]);
    let rival = world.add(&me, &record);
    let result = name(world, &named, rival, line.vault, &me);
    refused("identity does not match last seen", result);
}

#[test]
fn later_saves_are_taken_only_in_order_and_under_the_newest_owner() {
    let world = &mut World::default();
    let me = ring();
    let line = world.private(&me);
    let vault = line.vault;
    let one = world
        .change(vault, Some(&line), &Next::new(vault, &me), NO_EDIT)
        .unwrap();
    let two = world.check(&one, &me, |_| {}).unwrap();
    let rival = world
        .change(vault, Some(&line), &Next::new(vault, &me), NO_EDIT)
        .unwrap();
    let next = renewed(&me);
    let newer = world.add(&me, &world.owner_record(&next, Some(vault)));
    let reader = Reader::new(&world.memory);
    let newest = two.head().unwrap().address;
    let taken = reader.extend(&line, newest, vault).unwrap();
    assert_eq!(taken.saves().len(), 3);
    assert_eq!(taken.at(3).unwrap().address, newest);
    refused(
        "out of date",
        reader.extend(&two, rival.head().unwrap().address, vault),
    );
    refused("owner change pending", reader.extend(&line, newest, newer));
    assert_eq!(reader.extend(&two, newest, vault).unwrap().saves().len(), 3);
}

#[test]
fn a_draft_needs_a_signer_who_may_still_write_with_the_same_key() {
    let world = &mut World::default();
    let (me, editor) = (ring(), world.person());
    let line = world.private(&me);
    let shared = world.enroll(&line, &me, vec![row(&editor, Role::Editor)]);
    let (vault, start) = (line.vault, shared.head().unwrap().save.revision);
    let draft = world.write(&shared, &editor.ring, Vec::new(), Vec::new());
    let draft = draft.unwrap();
    let renewed = world.renew(&editor);
    let mut later = |rows: Vec<Row<'_>>| {
        let next = Next {
            rows,
            ..Next::new(vault, &me)
        };
        world.change(vault, Some(&shared), &next, NO_EDIT).unwrap()
    };
    let same = later(vec![row(&editor, Role::Editor)]);
    let removed = later(Vec::new());
    let reader_only = later(vec![row(&editor, Role::Reader)]);
    let new_keys = later(vec![row(&renewed, Role::Editor)]);
    let reader = Reader::new(&world.memory);
    let check = |accepted: &Line, by: &Keyring| {
        let (line, found) = reader.unsent(accepted, draft.head()?.address)?;
        assert_eq!(found, start);
        reader.check_draft(accepted, &line, start, &by.id)
    };
    assert_eq!(check(&same, &me), Ok(()));
    refused("revoked draft", check(&removed, &editor.ring));
    refused("revoked draft", check(&reader_only, &editor.ring));
    refused("draft under a replaced key", check(&new_keys, &me));
    // The person itself can join own work with the new keys.
    assert_eq!(check(&new_keys, &editor.ring), Ok(()));

    // A change of the list is no edit, and another section has other saves.
    let (list, _) = reader
        .unsent(&shared, removed.head().unwrap().address)
        .unwrap();
    let result = reader.check_draft(&shared, &list, start, &me.id);
    refused("access is not an edit", result);
    let other = world.private(&me);
    let reader = Reader::new(&world.memory);
    let result = reader.unsent(&other, draft.head().unwrap().address);
    refused("draft of another chain", result);
}

#[test]
fn a_kit_proof_answers_one_challenge_of_one_service() {
    let world = World::default();
    let me = ring();
    let record = world.identity_record(&me, None);
    let code = RecoveryCode::new(&me.id, crate::crypto::Key::from_slice(&[3; 32]).unwrap());
    let proof = |id, seed: &crate::crypto::Key| {
        let proof = KitProof {
            id,
            service: "sync.example".into(),
            purpose: "recover".into(),
            challenge: [7; 32],
        };
        seal(seed, &proof).unwrap()
    };
    let good = proof(me.id, &code.proving_seed());
    let accepts = |proof: &[u8], service, purpose, challenge| {
        accepts_kit_proof(&record, proof, service, purpose, &[challenge; 32])
    };
    assert_eq!(accepts(&good, "sync.example", "recover", 7), Ok(()));
    let (service, challenge) = ("proof for another service", "proof for another challenge");
    refused(service, accepts(&good, "other.example", "recover", 7));
    refused(service, accepts(&good, "sync.example", "remove", 7));
    refused(challenge, accepts(&good, "sync.example", "recover", 8));
    let other = proof(me.id, &crate::crypto::Key::random());
    refused(
        "proof by another code",
        accepts(&other, "sync.example", "recover", 7),
    );
    let other = proof(Hash([1; 32]), &code.proving_seed());
    refused(
        "proof for another person",
        accepts(&other, "sync.example", "recover", 7),
    );
}

#[test]
fn an_identity_has_a_limited_number_of_records() {
    let world = &mut World::default();
    let me = ring();
    let mut record = world.identity_record(&me, None);
    for _ in 0..4_096 {
        record.previous = Some(world.add(&me, &record));
    }
    let last = record.previous.unwrap();
    assert!(Reader::new(&world.memory).identity(last).is_ok());
    let more = world.add(&me, &record);
    let result = Reader::new(&world.memory).identity(more);
    refused("too many identity records", result);
}

#[test]
fn an_owner_has_a_limited_number_of_records() {
    let world = &mut World::default();
    let me = ring();
    let mut record = world.owner_record(&me, None);
    let vault = world.add(&me, &record);
    record.previous = Some(vault);
    for _ in 1..4_096 {
        record.previous = Some(world.add(&me, &record));
    }
    let last = record.previous.unwrap();
    assert!(Reader::new(&world.memory).owner(vault, last).is_ok());
    let more = world.add(&me, &record);
    let result = Reader::new(&world.memory).owner(vault, more);
    refused("too many owner records", result);
}

#[test]
fn one_key_never_opens_two_rows() {
    let world = &mut World::default();
    let me = world.person();
    let line = world.private(&me.ring);
    let (rob, eve) = (world.person(), world.person());
    let line = world.enroll(&line, &me.ring, vec![row(&rob, Role::Reader)]);
    let both = vec![row(&rob, Role::Reader), row(&eve, Role::Reader)];
    let line = world.enroll(&line, &me.ring, both);
    let mut take = |edit: &dyn Fn(&mut IdentityRecord)| {
        let mut record = world.identity_record(&renewed(&eve.ring), Some(eve.record));
        edit(&mut record);
        let record = world.add(&eve.ring, &record);
        let twin = Person {
            record,
            ..eve.clone()
        };
        let next = Next {
            rows: vec![row(&rob, Role::Reader), row(&twin, Role::Reader)],
            ..Next::new(line.vault, &me.ring)
        };
        world.change(line.vault, Some(&line), &next, NO_EDIT)
    };
    assert!(take(&|_| {}).is_ok());
    let party = rob.ring.party();
    refused(
        "duplicate signing key",
        take(&|record| record.signing = party.signing),
    );
    refused(
        "duplicate opening key",
        take(&|record| record.opening = party.opening),
    );
}

#[test]
fn a_keyring_has_exactly_the_keys_of_its_record() {
    let world = World::default();
    let (me, other) = (ring(), ring());
    let record = world.identity_record(&me, None);
    assert_eq!(record.check_keyring(&me), Ok(()));
    refused("keyring commitment", record.check_keyring(&other));
    let naming = |ring: &Keyring| IdentityRecord {
        keyring: ring.commitment().unwrap(),
        ..record.clone()
    };
    refused(
        "keyring of another person",
        naming(&other).check_keyring(&other),
    );
    let mut swapped = me.clone();
    swapped.current.opening = other.current.opening.clone();
    refused("keyring keys", naming(&swapped).check_keyring(&swapped));
}

#[test]
fn a_section_starts_with_the_list_that_names_it() {
    let world = &mut World::default();
    let line = world.private(&ring());
    let head = line.head().unwrap();
    let mut save = head.save.clone();
    save.section = Hash([8; 32]);
    let me = ring();
    let save = world.add(&me, &save);
    let result = Reader::new(&world.memory).line(line.vault, Hash([8; 32]), save);
    refused("second first list", result);
}

#[test]
fn going_back_in_the_first_section_keeps_the_owner_record() {
    let world = &mut World::default();
    let (entity, boss, line) = company(world);
    let keys = renewed(&entity);
    let record = world.organization(&keys, Some(line.vault), &[&boss], 1);
    let record = owner(world, Some(line.vault), &entity, &record, &[&boss]).0;
    let source = Some(line.head().unwrap().address);
    let mut back = |owner, entity: &Keyring, rows| {
        let next = Next {
            rows,
            source,
            first_section: true,
            ..Next::new(owner, entity)
        };
        world.change(line.vault, Some(&line), &next, NO_EDIT)
    };
    let owners = || vec![row(&boss, Role::Manager)];
    assert!(back(line.vault, &entity, owners()).is_ok());
    refused("return with other owners", back(record, &keys, owners()));
    refused(
        "first section without an owner",
        back(line.vault, &entity, Vec::new()),
    );
}
