//! Devices of one person and a pretend ordering service.
use super::service::Service;
use super::*;
use crate::testing::refused;

/// A device with its own file.
pub struct Device {
    pub file: Folder,
    pub vault: Vault,
    pub home: Section,
    pub key: crate::crypto::Key,
    pub code: String,
}

/// Invites a device from this vault, through the service if it has the vault already.
pub fn invite(service: &mut Service, vault: &mut Vault, place: DevicePlace) -> NewDevice {
    let mut device = NewDevice::prepare();
    let invitation = vault.invite_device(device.target(), 1, 9).unwrap();
    let (package, secret) = (&invitation.package, &invitation.secret);
    let block = |block| vault.block(block);
    let proof = device.accept(package, secret, 2, &block).unwrap();
    let pending = vault.prepare(&service.heads, |vault| {
        vault.add_device(&invitation, &proof, 3, place)
    });
    service.finish(vault, &pending.unwrap()).unwrap();
    device
}

/// The device that an invitation made, with its copy from the service.
pub fn joined(service: &Service, device: &NewDevice, password: &str, code: &str) -> Device {
    let file = Folder::new();
    let record = device.identity_record().unwrap();
    let id = Reader::new(&service.blocks)
        .identity(record)
        .unwrap()
        .body
        .id;
    let changes = Changes {
        heads: &service.heads_of(&id),
        block: &|block| service.block(block),
        votes: &|record| service.votes(record),
    };
    let key = device.key().clone();
    let unlock = Unlock::Device(&key, factors(password));
    let done = Vault::download(&file.path("b.vault"), record, &changes, unlock).unwrap();
    let (mut vault, taken) = done.value;
    for section in taken.sections {
        let change = section.change.unwrap();
        assert!(change.missing.is_empty() && change.gone.is_empty());
    }
    let home = vault.open(vault.home());
    Device {
        file,
        vault,
        home,
        key,
        code: code.to_owned(),
    }
}

/// Two devices that both have everything.
pub fn pair() -> (Service, Device, Device) {
    let (mut service, mut mine) = (Service::default(), made());
    mine.vault.use_service();
    service.send_all(&mut mine.vault).unwrap();
    let here = invite(&mut service, &mut mine.vault, DevicePlace::Here);
    let other = invite(&mut service, &mut mine.vault, DevicePlace::Elsewhere);
    let b = joined(&service, &other, PASSWORD, &mine.code);
    let a = Device {
        file: mine.folder,
        vault: mine.vault,
        home: mine.home,
        key: here.key().clone(),
        code: mine.code,
    };
    (service, a, b)
}

/// The only change of home in this result.
fn home_of(taken: &Taken) -> SectionChange {
    taken.sections[0].change.clone().unwrap()
}

impl Vault {
    /// The secrets of all current versions, in order.
    pub fn values(&self, section: &Section, item: Id) -> Vec<String> {
        let history = self.history(section, item).unwrap();
        let live = history.current.iter().filter(|version| !version.1);
        let mut all: Vec<_> = live
            .map(|version| self.secret_of(section, item, Some(version.0)).unwrap())
            .collect();
        all.sort();
        all
    }
}

#[test]
fn the_service_keeps_one_order_and_a_lost_reply_makes_no_clash() {
    let (mut service, mut a, mut b) = pair();
    let (mine, other) = (
        a.vault.add(&a.home, "from A"),
        b.vault.add(&b.home, "from B"),
    );
    let accepted = a.vault.remembered();
    let [upload] = <[Upload; 1]>::try_from(
        a.vault.give(&service.heads).unwrap()[0]
            .uploads
            .clone()
            .unwrap(),
    )
    .unwrap();

    // The service accepts the save of A. The reply is lost, and B continues.
    service
        .send(&upload, &|block| a.vault.block(block))
        .unwrap();
    assert_eq!(a.vault.remembered(), accepted);
    let uploads = b.vault.give(&ServiceHeads::from([(
        b.home.id(),
        b.vault.sections[&b.home.id()].newest,
    )]));
    let late = uploads.unwrap()[0].uploads.clone().unwrap();
    refused(
        "another successor",
        service.send(&late[0], &|block| b.vault.block(block)),
    );
    refused(
        "the service has later saves",
        b.vault.give(&service.heads).unwrap()[0].uploads.clone(),
    );
    let taken = service.give_to(&mut b.vault).unwrap();
    assert_eq!(home_of(&taken).draft, DraftFate::Joined);
    service.send_all(&mut b.vault).unwrap();
    assert_eq!(b.vault.secret(&b.home, mine), Ok("from A".into()));
    // The same bytes again are no second save.
    service
        .send(&upload, &|block| a.vault.block(block))
        .unwrap();
    let taken = service.give_to(&mut a.vault).unwrap();
    assert_eq!(home_of(&taken).draft, DraftFate::Accepted);
    assert!(home_of(&taken).clashes.is_empty());
    assert_eq!(a.vault.secret(&a.home, other), Ok("from B".into()));
    assert_eq!(
        a.vault.head_of(a.home.id()).address,
        b.vault.head_of(b.home.id()).address
    );
    assert!(a.vault.give(&service.heads).unwrap().is_empty());
}

#[test]
fn another_successor_of_a_seen_save_is_refused() {
    let (mut service, mut a, mut b) = pair();
    let mut dishonest = service.clone();
    a.vault.add(&a.home, "seen");
    service.send_all(&mut a.vault).unwrap();
    b.vault.add(&b.home, "hidden");
    dishonest.send_all(&mut b.vault).unwrap();
    let before = a.vault.remembered();
    refused("does not match last seen", dishonest.give_to(&mut a.vault));
    assert_eq!(a.vault.remembered(), before);
    // The same for a service that went back to an earlier state.
    let old = service.clone();
    a.vault.add(&a.home, "more");
    service.send_all(&mut a.vault).unwrap();
    refused("older than last seen", old.give_to(&mut a.vault));
}

#[test]
fn both_values_of_two_offline_edits_stay_until_someone_chooses() {
    let (mut service, mut a, mut b) = pair();
    let item = a.vault.add(&a.home, "start");
    service.send_all(&mut a.vault).unwrap();
    service.give_to(&mut b.vault).unwrap();
    for at in 0..12 {
        a.vault.set(&a.home, item, &format!("A{at}")).unwrap();
    }
    service.send_all(&mut a.vault).unwrap();
    // Written on the first value, twelve edits behind.
    b.vault.set(&b.home, item, "B").unwrap();
    let taken = service.give_to(&mut b.vault).unwrap();
    assert_eq!(home_of(&taken).clashes, [item]);
    service.send_all(&mut b.vault).unwrap();
    let taken = service.give_to(&mut a.vault).unwrap();
    assert_eq!(home_of(&taken).clashes, [item]);
    assert_eq!(a.vault.values(&a.home, item), ["A11", "B"]);
    assert_eq!(a.vault.secret(&a.home, item), Err(Error::Clash));

    let both = a.vault.current(&a.home, item);
    let low = both[0];
    let one = Edit::replace(item, vec![low], login("without the other"));
    assert_eq!(a.vault.save(&a.home, vec![one]).err(), Some(Error::Clash));
    a.vault.set(&a.home, item, "chosen").unwrap();
    let history = a.vault.history(&a.home, item).unwrap();
    assert!(
        both.iter()
            .all(|id| history.earlier.contains(&(*id, false)))
    );
    a.vault.set(&a.home, item, "next").unwrap();
    assert!(
        a.vault
            .history(&a.home, item)
            .unwrap()
            .erased
            .contains(&low)
    );
}

#[test]
fn more_offline_edits_than_the_history_limit_still_join() {
    let (mut service, mut a, mut b) = pair();
    let item = a.vault.add(&a.home, "shared");
    service.send_all(&mut a.vault).unwrap();
    service.give_to(&mut b.vault).unwrap();
    let shared = b.vault.current(&b.home, item)[0];
    for at in 0..12 {
        b.vault.set(&b.home, item, &format!("B{at}")).unwrap();
    }
    a.vault.add(&a.home, "another item");
    service.send_all(&mut a.vault).unwrap();
    service.give_to(&mut b.vault).unwrap();
    service.send_all(&mut b.vault).unwrap();
    assert_eq!(b.vault.values(&b.home, item), ["B11"]);
    let history = b.vault.history(&b.home, item).unwrap();
    assert!(history.earlier.contains(&(shared, false)));
}

#[test]
fn a_draft_survives_a_lock_and_joins_with_its_file() {
    let (mut service, mut a, mut b) = pair();
    let mut bytes: &[u8] = &[7; PIECE + 1];
    let edit = Edit::add(login("with a file")).with_file("a.txt", &mut bytes);
    let item = b.vault.save(&b.home, vec![edit]).unwrap().value[0].0;
    let (path, known) = (b.file.path("b.vault"), b.vault.remembered());
    b.vault.lock().unwrap();
    let unlock = Unlock::Device(&b.key, factors(PASSWORD));
    let mut vault = Vault::unlock(&path, LastSeen::Known(&known), unlock, AcceptedBy::ThisFile)
        .unwrap()
        .value;
    let home = vault.open(vault.home());
    let state = vault.sections().unwrap()[0].state.clone().unwrap();
    assert!(state.has_draft);
    let old = vault.blocks_of(home.id(), item, None);
    a.vault.add(&a.home, "meanwhile");
    service.send_all(&mut a.vault).unwrap();
    service.give_to(&mut vault).unwrap();
    // The joined version has new object keys.
    assert_ne!(vault.blocks_of(home.id(), item, None), old);
    service.send_all(&mut vault).unwrap();
    service.give_to(&mut a.vault).unwrap();
    let file = a.vault.item(&a.home, item, None).unwrap().details.files[0].id;
    let mut read = Vec::new();
    a.vault
        .read_file(&a.home, item, None, file, |piece| {
            read.extend_from_slice(piece);
            Ok(())
        })
        .unwrap();
    assert_eq!(read, vec![7; PIECE + 1]);
    assert!(vault.clean_up().unwrap().waiting.is_empty());
    assert!(vault.check_vault(None).unwrap().is_empty());
}

#[test]
fn a_device_far_behind_continues_from_the_newest_check() {
    let (mut service, mut a, mut late) = pair();
    let kept = a.vault.add(&a.home, "kept");
    let item = a.vault.add(&a.home, "0");
    service.send_all(&mut a.vault).unwrap();
    service.give_to(&mut late.vault).unwrap();
    for at in 1..15 {
        a.vault.set(&a.home, item, &at.to_string()).unwrap();
    }
    service.send_all(&mut a.vault).unwrap();
    let blocks = service.blocks.blocks.len();
    a.vault.check(a.home.id()).unwrap();
    service.send_all(&mut a.vault).unwrap();
    assert!(service.blocks.blocks.len() < blocks);
    // The service has exactly what the saves from the check on need.
    let line = &a.vault.sections[&a.home.id()].line;
    let needed = a.vault.look(|view, file| {
        let reader = Reader::new(view);
        let first = line.head()?.retention_point();
        reader.line_blocks(line, &[&file.keyring], first)
    });
    assert_eq!(service.needs[&a.home.id()], needed.unwrap());
    a.vault.set(&a.home, item, "after the check").unwrap();
    service.send_all(&mut a.vault).unwrap();

    late.vault
        .set(&late.home, kept, "offline for long")
        .unwrap();
    let change = home_of(&service.give_to(&mut late.vault).unwrap());
    assert_eq!(change.draft, DraftFate::Joined);
    assert!(change.warnings.is_empty() && change.missing.is_empty() && change.gone.is_empty());
    service.send_all(&mut late.vault).unwrap();
    assert_eq!(late.vault.values(&late.home, item), ["after the check"]);
    assert_eq!(late.vault.values(&late.home, kept), ["offline for long"]);
    late.vault.clean_up().unwrap();
    assert!(late.vault.check_vault(None).unwrap().is_empty());
}

#[test]
fn a_moved_item_leaves_its_source_only_after_the_destination_is_accepted() {
    let (mut service, mut a, mut b) = pair();
    let side = a.vault.create_section().unwrap().value;
    service.send_all(&mut a.vault).unwrap();
    let side = a.vault.open(side);
    assert!(a.vault.warnings(side.id()).is_empty());
    let (item, edited) = (
        a.vault.add(&a.home, "moved"),
        a.vault.add(&a.home, "edited"),
    );
    service.send_all(&mut a.vault).unwrap();
    service.give_to(&mut b.vault).unwrap();

    let version = a.vault.current(&a.home, item)[0];
    let new = a
        .vault
        .move_item(&a.home, item, version, &side)
        .unwrap()
        .value;
    assert_eq!(a.vault.secret(&a.home, item), Ok("moved".into()));
    assert_eq!(a.vault.secret(&side, new), Ok("moved".into()));
    // An exchange without the destination changes nothing about that.
    service.give_to(&mut a.vault).unwrap();
    assert_eq!(a.vault.secret(&a.home, item), Ok("moved".into()));
    let version = a.vault.current(&a.home, edited)[0];
    a.vault.move_item(&a.home, edited, version, &side).unwrap();
    a.vault.set(&a.home, edited, "changed meanwhile").unwrap();
    let given = a.vault.give(&service.heads).unwrap();
    let uploads = given.iter().find(|one| one.section == side.id()).unwrap();
    let uploads = uploads.uploads.clone().unwrap();
    let mut in_two_places = Vec::new();
    for upload in &uploads {
        service.send(upload, &|block| a.vault.block(block)).unwrap();
        in_two_places.extend(a.vault.accepted(upload).unwrap().value.in_two_places);
    }
    assert!(a.vault.values(&a.home, item).is_empty());
    assert_eq!(in_two_places, [(a.home.id(), edited)]);
    assert_eq!(a.vault.values(&a.home, edited), ["changed meanwhile"]);
    service.send_all(&mut a.vault).unwrap();

    // Someone else changed the source of a move in between. The deletion is a clash, not a loss.
    b.vault.set(&b.home, item, "newer").unwrap();
    service.give_to(&mut b.vault).unwrap();
    assert_eq!(b.vault.values(&b.home, item), ["newer"]);
    assert_eq!(b.vault.current(&b.home, item).len(), 2);
}

#[test]
fn a_bookmark_waits_until_its_save_is_accepted() {
    let (mut service, mut a, mut b) = pair();
    let side = a.vault.create_section().unwrap().value;
    let bookmark = |vault: &Vault| {
        let known = vault.session.bookmarks.by_section.get(&side);
        known.map(|all| all.iter().map(|one| one.revision).max().unwrap())
    };
    assert_eq!(bookmark(&a.vault), None);
    assert_eq!(a.vault.warnings(side), [Warning::NotConfirmedByHome]);
    service.send_all(&mut a.vault).unwrap();
    assert_eq!(bookmark(&a.vault), Some(1));
    service.give_to(&mut b.vault).unwrap();
    assert_eq!(bookmark(&b.vault), Some(1));

    // The check of B loses the order. It covers nothing and raises nothing.
    let (sa, sb) = (a.vault.open(side), b.vault.open(side));
    let item = b.vault.add(&sb, "unsent");
    b.vault.check(side).unwrap();
    assert_eq!(bookmark(&b.vault), Some(1));
    a.vault.add(&sa, "accepted");
    service.send_all(&mut a.vault).unwrap();
    service.give_to(&mut b.vault).unwrap();
    assert_eq!(b.vault.head_of(side).last_check, 0);
    assert_eq!(b.vault.secret(&sb, item), Ok("unsent".into()));
    service.send_all(&mut b.vault).unwrap();
    assert_eq!(bookmark(&b.vault), Some(1));
    b.vault.check(side).unwrap();
    service.send_all(&mut b.vault).unwrap();
    assert_eq!(bookmark(&b.vault), Some(b.vault.revision(side)));

    // Two checks raise one bookmark to two values. Nobody has to choose.
    service.give_to(&mut a.vault).unwrap();
    a.vault.check(side).unwrap();
    let mut heads = service.heads.clone();
    for given in a.vault.give(&heads).unwrap() {
        for upload in given.uploads.unwrap() {
            service
                .send(&upload, &|block| a.vault.block(block))
                .unwrap();
            a.vault.accepted(&upload).unwrap();
        }
    }
    heads = service.heads.clone();
    heads.remove(&b.home.id());
    let changes = Changes {
        heads: &heads,
        block: &|block| service.block(block),
        votes: &|_| Err(Error::Missing),
    };
    b.vault.take(&changes, None).unwrap();
    b.vault.check(side).unwrap();
    service.send_all(&mut b.vault).unwrap();
    service.give_to(&mut a.vault).unwrap();
    service.send_all(&mut a.vault).unwrap();
    assert_eq!(bookmark(&a.vault), Some(a.vault.revision(side)));
    assert!(a.vault.warnings(side).is_empty());
}

#[test]
fn keys_change_only_after_acceptance_and_another_device_follows() {
    let (mut service, mut a, mut b) = pair();
    let side = a.vault.create_section().unwrap().value;
    service.send_all(&mut a.vault).unwrap();
    service.give_to(&mut b.vault).unwrap();
    let (sa, sb) = (a.vault.open(side), b.vault.open(side));
    let item = b.vault.add(&b.home, "unsent at home");
    let other = b.vault.add(&sb, "unsent beside");

    let direct = a.vault.change_keys(&lock("next"), None);
    refused("prepare this for the service", direct);
    let change = |vault: &mut Vault, service: &Service, password: &str| {
        vault.prepare(&service.heads, |vault| {
            vault.change_keys(&lock(password), None)
        })
    };
    let lost = change(&mut a.vault, &service, "never sent").unwrap();
    drop(lost);
    let (path, known) = (a.file.path("a.vault"), a.vault.remembered());
    let old = Unlock::Device(&a.key, factors(PASSWORD));
    assert!(Vault::unlock(&path, LastSeen::Known(&known), old, AcceptedBy::ThisFile).is_ok());

    // An edit made between the two steps is joined with the new keys.
    let pending = change(&mut a.vault, &service, "next").unwrap();
    let between = a.vault.add(&a.home, "between");
    let taken = service.finish(&mut a.vault, &pending).unwrap();
    assert_eq!(home_of(&taken).draft, DraftFate::Joined);
    assert_eq!(a.vault.secret(&a.home, between), Ok("between".into()));
    service.send_all(&mut a.vault).unwrap();

    // Without the new password, B keeps what it has.
    refused("new keys", service.give_to(&mut b.vault));
    assert_eq!(b.vault.secret(&b.home, item), Ok("unsent at home".into()));
    let unlock = |password| Some(Unlock::Device(&b.key, factors(password)));
    let wrong = service.give_with(&mut b.vault, unlock(PASSWORD)).err();
    assert_eq!(wrong, Some(Error::DidNotOpen));
    let taken = service.give_with(&mut b.vault, unlock("next")).unwrap();
    assert_eq!(home_of(&taken).draft, DraftFate::Joined);
    assert_eq!(b.vault.secret(&b.home, item), Ok("unsent at home".into()));
    assert_eq!(b.vault.secret(&sb, other), Ok("unsent beside".into()));
    let (given, heads) = (b.vault.give(&service.heads).unwrap(), &service.heads);
    let waits = given.iter().find(|one| one.section == side).unwrap();
    assert_eq!(waits.uploads.as_ref().err(), Some(&Error::NotAllowed));

    // B renews the section. Its own edit there then follows.
    let renewal = b.vault.prepare(heads, |vault| vault.renew(side)).unwrap();
    let taken = service.finish(&mut b.vault, &renewal).unwrap();
    let mut beside = taken.sections.iter().filter(|one| one.section == side);
    let beside = beside.next().unwrap().change.clone().unwrap();
    assert_eq!(beside.draft, DraftFate::Joined);
    service.send_all(&mut b.vault).unwrap();
    service.give_to(&mut a.vault).unwrap();
    assert_eq!(a.vault.secret(&sa, other), Ok("unsent beside".into()));
    assert_eq!(a.vault.secret(&a.home, item), Ok("unsent at home".into()));
    b.vault.clean_up().unwrap();
    assert!(b.vault.check_vault(None).unwrap().is_empty());
}

#[test]
fn a_lost_reply_to_a_key_change_ends_with_the_new_password() {
    let (mut service, mut a, _) = pair();
    let item = a.vault.add(&a.home, "kept");
    service.send_all(&mut a.vault).unwrap();
    let pending = a.vault.prepare(&service.heads, |vault| {
        vault.change_keys(&lock("next"), None)
    });
    let pending = pending.unwrap();
    service
        .send(&pending.upload, &|block| pending.block(&a.vault, block))
        .unwrap();
    drop(pending);
    let unlock = Unlock::Device(&a.key, factors("next"));
    service.give_with(&mut a.vault, Some(unlock)).unwrap();
    assert_eq!(a.vault.secret(&a.home, item), Ok("kept".into()));
    let (path, known) = (a.file.path("a.vault"), a.vault.remembered());
    a.vault.lock().unwrap();
    let unlock = Unlock::Device(&a.key, factors("next"));
    assert!(Vault::unlock(&path, LastSeen::Known(&known), unlock, AcceptedBy::ThisFile).is_ok());
}

#[test]
fn a_rival_identity_record_of_a_stolen_key_does_not_count() {
    let (mut service, mut a, mut b) = pair();
    let thief = b.vault.prepare(&service.heads, |vault| {
        vault.change_keys(&lock("thief"), None)
    });
    let mine = a.vault.prepare(&service.heads, |vault| {
        vault.change_keys(&lock("next"), None)
    });
    let (thief, mine) = (thief.unwrap(), mine.unwrap());
    let old_boxes: Vec<_> = a
        .vault
        .session
        .identity
        .body
        .devices
        .iter()
        .map(|one| one.delivery)
        .collect();
    service.finish(&mut a.vault, &mine).unwrap();
    refused(
        "another successor",
        service.send(&thief.upload, &|block| thief.block(&b.vault, block)),
    );
    assert!(old_boxes.iter().all(|one| service.block(*one).is_err()));
    let unlock = Unlock::Device(&b.key, factors("next"));
    service.give_with(&mut b.vault, Some(unlock)).unwrap();
    assert_eq!(b.vault.session.address, a.vault.session.address);
    // A rival home that follows an older save is refused by the device too.
    assert!(
        b.vault
            .finish(
                &thief,
                &Changes {
                    heads: &ServiceHeads::new(),
                    block: &|_| Err(Error::Missing),
                    votes: &|_| Err(Error::Missing),
                }
            )
            .is_err()
    );
}

#[test]
fn a_broken_accepted_save_is_taken_and_an_owner_goes_back() {
    for loses_everything in [true, false] {
        let (mut service, mut a, mut b) = pair();
        let item = a.vault.add(&a.home, "good");
        service.send_all(&mut a.vault).unwrap();
        service.give_to(&mut b.vault).unwrap();
        // A wrong app of A signs a save without the item, or one whose list nobody has.
        let good = a.vault.head_of(a.home.id()).address;
        let home = a.home.id();
        a.vault.change(|change| {
            let open = change.seen(home)?;
            let save = if loses_everything {
                empty_save(change, &open)
            } else {
                bare_save(change, &open, |save| save.current_top = Hash([9; 32]))
            };
            change
                .writer
                .set_head(HeadName::Draft(home), None, Some(save.0.to_vec()))
        });
        let save = a
            .vault
            .store
            .read(|view| view.head(HeadName::Draft(home)))
            .unwrap()
            .unwrap();
        let save = Hash(save.try_into().unwrap());
        // The service cannot open it, so its lists are all that it checks.
        service.accept_broken(&a.vault, home, save);

        let change = home_of(&service.give_to(&mut b.vault).unwrap());
        if loses_everything {
            assert_eq!(change.warnings, [Warning::DoesNotFollowTheSaveBefore]);
            assert_eq!(b.vault.secret(&b.home, item), Ok("good".into()));
        } else {
            assert_eq!(change.missing, [Hash([9; 32])]);
        }
        let edit = b.vault.save(&b.home, vec![Edit::add(login("more"))]).err();
        assert!(edit.is_some());
        let saves = b.vault.kept_saves(home).unwrap();
        let source = saves.iter().find(|one| one.point.save == good).unwrap();
        let pending = b
            .vault
            .prepare(&service.heads, |vault| vault.go_back(source, &[]))
            .unwrap();
        assert_eq!(pending.value.len(), 1);
        service.finish(&mut b.vault, &pending).unwrap();
        assert_eq!(b.vault.values(&b.home, item), ["good"]);
        b.vault.add(&b.home, "goes on");
        service.send_all(&mut b.vault).unwrap();
    }
}

#[test]
fn a_refused_draft_stays_readable_until_the_person_settles_it() {
    let (mut service, mut a, mut b) = pair();
    let item = a.vault.add(&a.home, "start");
    service.send_all(&mut a.vault).unwrap();
    service.give_to(&mut b.vault).unwrap();
    // Sixteen versions are current, so one more cannot join.
    let home = a.home.id();
    a.vault
        .change(|change| {
            let open = change.seen(home)?;
            let contents = change.contents(open.line.head()?)?;
            let row = contents.row(&item)?.unwrap();
            let mut versions: Vec<_> = (0..16)
                .map(|at| {
                    change
                        .version(&home, item, 2, Some(login(&format!("A{at}"))))
                        .unwrap()
                })
                .collect();
            versions.sort_by_key(|version| version.id);
            let written: Vec<_> = versions
                .iter()
                .map(|version| (item, version.clone()))
                .collect();
            let history = contents.history(&item)?.after(&row.versions, 10);
            let seal = |kind, bytes: &[u8]| change.sealed(&home, kind, bytes);
            let past = vec![history.write(item, &seal)?];
            let rows = super::super::change::NewRows {
                current: vec![CurrentRow { item, versions }],
                past,
            };
            change.save_rows(&open, &contents, rows, &written)
        })
        .unwrap();
    service.send_all(&mut a.vault).unwrap();

    b.vault.set(&b.home, item, "B").unwrap();
    let extra = b.vault.add(&b.home, "B too");
    let change = home_of(&service.give_to(&mut b.vault).unwrap());
    assert_eq!(change.draft, DraftFate::Refused(Error::Clash));
    assert_eq!(b.vault.values(&b.home, item).len(), 16);
    let draft = b.vault.open_refused(home).unwrap();
    assert_eq!(b.vault.secret(&draft, item), Ok("B".into()));
    assert_eq!(b.vault.secret(&draft, extra), Ok("B too".into()));
    let edit = vec![Edit::add(login("x"))];
    refused("refused draft", b.vault.save(&draft, edit));
    let edit = vec![Edit::add(login("x"))];
    refused("settle the draft", b.vault.save(&b.home, edit));
    // Another exchange and a cleanup keep it.
    service.give_to(&mut b.vault).unwrap();
    b.vault.clean_up().unwrap();
    let draft = b.vault.open_refused(home).unwrap();
    assert_eq!(b.vault.secret(&draft, item), Ok("B".into()));

    let kept = b.vault.item(&draft, extra, None).unwrap();
    let chosen = b.vault.current(&b.home, item);
    let edits = vec![Edit::add(kept), Edit::replace(item, chosen, login("B"))];
    let (path, known) = (b.file.path("b.vault"), b.vault.remembered());
    let unlock = Unlock::Device(&b.key, factors(PASSWORD));
    let other = Vault::unlock(&path, LastSeen::Known(&known), unlock, AcceptedBy::ThisFile);
    let mut other = other.unwrap().value;
    other.open(home);
    b.vault.settle_refused(home, edits).unwrap();
    // Another process does not drop the draft that took its place.
    let late = other.settle_refused(home, Vec::new());
    assert_eq!(late.err(), Some(Error::OutOfDate));
    assert_eq!(b.vault.open_refused(home).err(), Some(Error::Missing));
    assert_eq!(b.vault.values(&b.home, item), ["B"]);
    assert_eq!(b.vault.values(&b.home, extra), ["B too"]);
    service.send_all(&mut b.vault).unwrap();
}

#[test]
fn a_vault_with_a_long_past_starts_with_the_service() {
    let mut mine = made();
    let item = mine.vault.add(&mine.home, "0");
    let side = mine.vault.side();
    mine.vault.add(&side, "beside");
    for at in 1..14 {
        mine.vault.set(&mine.home, item, &at.to_string()).unwrap();
    }
    mine.vault.change_keys(&lock("next"), None).unwrap();
    mine.vault.check(mine.home.id()).unwrap();
    mine.vault.set(&mine.home, item, "newest").unwrap();
    mine.vault.clean_up().unwrap();
    mine.vault.use_service();
    let mut service = Service::default();
    service.send_all(&mut mine.vault).unwrap();
    let device = invite(&mut service, &mut mine.vault, DevicePlace::Elsewhere);
    let mut b = joined(&service, &device, "next", &mine.code);
    assert_eq!(b.vault.secret(&b.home, item), Ok("newest".into()));
    assert!(b.vault.check_vault(None).unwrap().is_empty());
    assert!(b.vault.warnings(side.id()).is_empty());
}

/// What a dishonest service offers: these heads, with the blocks of two states.
pub fn offer<'a>(
    heads: &'a ServiceHeads,
    block: &'a dyn Fn(Hash) -> Result<Vec<u8>>,
) -> Changes<'a> {
    Changes {
        heads,
        block,
        votes: &|_| Err(Error::Missing),
    }
}

#[test]
fn a_block_from_the_service_must_be_the_one_that_was_asked_for() {
    let (mut service, mut a, mut b) = pair();
    a.vault.add(&a.home, "new");
    service.send_all(&mut a.vault).unwrap();
    let other = |block| {
        let mut block = service.block(block)?;
        block.push(0);
        Ok(block)
    };
    let result = b.vault.take(&offer(&service.heads, &other), None);
    refused("another block", result);
    // A broken connection stops everything and leaves the file as it was.
    let before = b.vault.remembered();
    let stops = b
        .vault
        .take(&offer(&service.heads, &|_| Err(Error::Storage)), None);
    assert_eq!(stops.err(), Some(Error::Storage));
    assert_eq!(b.vault.remembered(), before);
    service.give_to(&mut b.vault).unwrap();
}

#[test]
fn the_service_gets_no_open_unlock_box() {
    let (mut service, mut a, _) = pair();
    let pending = a.vault.prepare(&service.heads, |vault| {
        vault.change_keys(&lock("next"), None)
    });
    service.finish(&mut a.vault, &pending.unwrap()).unwrap();
    let boxes = service.blocks.blocks.values();
    assert!(boxes.into_iter().all(|block| !block.starts_with(b"KPB2")));
    assert!(a.vault.factor_box.as_ref().unwrap().starts_with(b"KPB2"));
}

#[test]
fn an_old_key_changes_no_section_after_a_key_change() {
    let (mut service, mut a, mut b) = pair();
    let side = a.vault.create_section().unwrap().value;
    service.send_all(&mut a.vault).unwrap();
    service.give_to(&mut b.vault).unwrap();
    let mut old = service.clone();
    let pending = a.vault.prepare(&service.heads, |vault| {
        vault.change_keys(&lock("next"), None)
    });
    service.finish(&mut a.vault, &pending.unwrap()).unwrap();
    // B still has the old keys. An honest service refuses its save now.
    let sb = b.vault.open(side);
    b.vault.add(&sb, "with an old key");
    let given = b.vault.give(&service.heads);
    let given = given.unwrap().into_iter().find(|one| one.section == side);
    let upload = given.unwrap().uploads.unwrap().remove(0);
    refused(
        "owner record behind the first section",
        service.send(&upload, &|block| b.vault.block(block)),
    );
    old.send(&upload, &|block| b.vault.block(block)).unwrap();
    let heads = ServiceHeads::from([(side, upload.save)]);
    let block = |block| service.block(block).or_else(|_| old.block(block));
    let before = a.vault.remembered();
    let taken = a.vault.take(&offer(&heads, &block), None).unwrap().value;
    assert_eq!(
        taken.sections[0].change.as_ref().err(),
        Some(&Error::OutOfDate)
    );
    assert_eq!(a.vault.remembered(), before);
}

#[test]
fn a_section_that_is_older_than_its_bookmark_is_not_taken() {
    let (mut service, mut a, _) = pair();
    let side = a.vault.create_section().unwrap().value;
    service.send_all(&mut a.vault).unwrap();
    let first = service.heads[&side];
    let sa = a.vault.open(side);
    a.vault.add(&sa, "newer");
    a.vault.check(side).unwrap();
    service.send_all(&mut a.vault).unwrap();
    let device = invite(&mut service, &mut a.vault, DevicePlace::Elsewhere);
    let mut heads = service.heads.clone();
    heads.insert(side, first);
    let file = Folder::new();
    let path = file.path("c.vault");
    let record = device.identity_record().unwrap();
    let unlock = || Unlock::Device(device.key(), factors(PASSWORD));
    let block = |block| service.block(block);
    let done = Vault::download(&path, record, &offer(&heads, &block), unlock());
    let (mut vault, taken) = done.unwrap().value;
    let change = taken
        .sections
        .iter()
        .find(|one| one.section == side)
        .unwrap();
    assert_eq!(
        change.change.as_ref().err(),
        Some(&Error::OlderThanLastSeen)
    );
    assert_eq!(vault.open_section(side).err(), Some(Error::Missing));
    service.give_to(&mut vault).unwrap();
    assert!(vault.warnings(side).is_empty());

    // Home from before the record that invited is refused, and leaves no file.
    let (mut early, mut x, _) = pair();
    let old = early.heads.clone();
    let device = invite(&mut early, &mut x.vault, DevicePlace::Elsewhere);
    let late = invite(&mut early, &mut x.vault, DevicePlace::Elsewhere);
    let other = file.path("d.vault");
    let unlock = Unlock::Device(device.key(), factors(PASSWORD));
    let block = |block| early.block(block);
    let record = late.identity_record().unwrap();
    let result = Vault::download(&other, record, &offer(&old, &block), unlock);
    refused("record after home", result);
    assert!(!other.exists());
}

#[test]
fn a_thief_who_starts_with_the_service_first_does_not_replace_newer_keys() {
    let mut mine = made();
    let copy = mine.folder.path("stolen.vault");
    fs::copy(&mine.path, &copy).unwrap();
    // Home is damaged here, so it still names the old record after the key change.
    let top = mine.vault.head_of(mine.home.id()).save.current_top;
    mine.vault.spoil(top);
    let waiting = mine.vault.change_keys(&lock("next"), None).unwrap().value;
    assert_eq!(waiting, [mine.home.id()]);
    let unlock = Vault::unlock(
        &copy,
        LastSeen::FirstUse,
        by(PASSWORD),
        AcceptedBy::ThisFile,
    );
    let mut thief = unlock.unwrap().value;
    thief.change_keys(&lock("thief"), None).unwrap();
    thief.use_service();
    let mut service = Service::default();
    service.send_all(&mut thief).unwrap();
    refused(
        "identity does not match last seen",
        service.give_to(&mut mine.vault),
    );
}

#[test]
fn an_item_moves_only_once_at_a_time_and_old_boxes_go() {
    let (mut service, mut a, mut b) = pair();
    let side = a.vault.create_section().unwrap().value;
    let side = a.vault.open(side);
    let item = a.vault.add(&a.home, "moves");
    let version = a.vault.current(&a.home, item)[0];
    a.vault.move_item(&a.home, item, version, &side).unwrap();
    let again = a.vault.move_item(&a.home, item, version, &side);
    refused("this item moves already", again);
    service.send_all(&mut a.vault).unwrap();

    let old = b.vault.session.identity.body.clone();
    let pending = a.vault.prepare(&service.heads, |vault| {
        vault.change_keys(&lock("next"), None)
    });
    service.finish(&mut a.vault, &pending.unwrap()).unwrap();
    let unlock = Unlock::Device(&b.key, factors("next"));
    service.give_with(&mut b.vault, Some(unlock)).unwrap();
    let boxes = old.devices.iter().map(|device| device.delivery);
    for old_box in boxes.chain([old.recovery_box]) {
        assert!(!a.vault.has(old_box) && !b.vault.has(old_box));
    }
}

#[test]
fn an_unsent_draft_is_not_a_refused_one() {
    let (mut service, mut a, _) = pair();
    let item = a.vault.add(&a.home, "unsent");
    let result = a.vault.settle_refused(a.home.id(), Vec::new());
    refused("no refused draft", result);
    assert_eq!(a.vault.secret(&a.home, item), Ok("unsent".into()));
    // A prepared change is one save, so the service must have the saves before it.
    let older = service.heads.clone();
    service.send_all(&mut a.vault).unwrap();
    let home = a.home.id();
    let limit = |vault: &mut Vault| vault.change_history_limit(&Section(home, Part::Newest), 5);
    assert_eq!(a.vault.prepare(&older, limit).err(), Some(Error::OutOfDate));
    let pending = a.vault.prepare(&service.heads, limit).unwrap();
    service.finish(&mut a.vault, &pending).unwrap();
}

#[test]
fn another_process_cannot_build_on_an_older_draft() {
    let (_, mut a, _) = pair();
    let (path, known) = (a.file.path("a.vault"), a.vault.remembered());
    let unlock = Unlock::Device(&a.key, factors(PASSWORD));
    let mut other = Vault::unlock(&path, LastSeen::Known(&known), unlock, AcceptedBy::ThisFile)
        .unwrap()
        .value;
    let home = other.open(other.home());
    let item = a.vault.add(&a.home, "first");
    let late = other.save(&home, vec![Edit::add(login("second"))]);
    assert_eq!(late.err(), Some(Error::OutOfDate));
    assert_eq!(other.items(&home).err(), Some(Error::OutOfDate));
    let home = other.open(other.home());
    other.add(&home, "second");
    a.home = a.vault.open(a.home.id());
    assert_eq!(a.vault.secret(&a.home, item), Ok("first".into()));
    assert_eq!(a.vault.items(&a.home).unwrap().items.len(), 2);
}

impl Upload {
    fn dropped(&self) -> usize {
        let lists = self.lists.iter();
        let lists = lists.map(|list| crate::record::open::<crate::record::BlockList>(list));
        lists.map(|list| list.unwrap().body.dropped.len()).sum()
    }
}

#[test]
fn a_check_over_damage_lets_the_service_drop_nothing() {
    for is_damaged in [false, true] {
        let (mut service, mut a, _) = pair();
        let item = a.vault.add(&a.home, "old");
        let version = a.vault.set(&a.home, item, "newer").unwrap();
        a.vault.set(&a.home, item, "newest").unwrap();
        service.send_all(&mut a.vault).unwrap();
        if is_damaged {
            let [_, details] = a.vault.blocks_of(a.home.id(), item, Some(version));
            a.vault.spoil(details);
        }
        let audit = a.vault.check(a.home.id()).unwrap();
        assert_eq!(audit.lost.is_empty(), !is_damaged);
        let given = a.vault.give(&service.heads).unwrap().remove(0);
        let upload = given.uploads.unwrap().remove(0);
        assert_eq!(upload.dropped() == 0, is_damaged);
    }
}

#[test]
fn a_section_that_was_given_up_comes_back_only_with_a_new_save() {
    let (mut service, mut a, mut b) = pair();
    let side = a.vault.create_section().unwrap().value;
    service.send_all(&mut a.vault).unwrap();
    service.give_to(&mut b.vault).unwrap();
    a.vault.spoil(service.heads[&side]);
    let loss = a.vault.loss(side).unwrap().unwrap();
    a.vault.give_up(&loss).unwrap();
    service.send_all(&mut a.vault).unwrap();
    let taken = service.give_to(&mut a.vault).unwrap();
    assert!(taken.sections.iter().all(|one| one.section != side));
    assert!(
        a.vault
            .sections()
            .unwrap()
            .iter()
            .all(|one| one.section != side)
    );

    service.give_to(&mut b.vault).unwrap();
    service.give_to(&mut b.vault).unwrap();
    assert!(b.vault.give(&service.heads).unwrap().is_empty());
    assert_eq!(b.vault.warnings(side), [Warning::NotConfirmedByHome]);
    let sb = b.vault.open(side);
    let item = b.vault.add(&sb, "still used");
    service.send_all(&mut b.vault).unwrap();
    service.give_to(&mut a.vault).unwrap();
    let sa = a.vault.open(side);
    assert_eq!(a.vault.secret(&sa, item), Ok("still used".into()));
    assert!(a.vault.warnings(side).is_empty());
}

#[test]
fn what_the_service_did_not_have_is_asked_for_again() {
    let (mut service, mut a, mut b) = pair();
    let item = a.vault.add(&a.home, "late");
    service.send_all(&mut a.vault).unwrap();
    let top = a.vault.head_of(a.home.id()).save.current_top;
    let block = service.blocks.blocks.remove(&top).unwrap();
    let change = home_of(&service.give_to(&mut b.vault).unwrap());
    assert_eq!(change.missing, [top]);
    assert_eq!(b.vault.items(&b.home).err(), Some(Error::Missing));
    service.blocks.blocks.insert(top, block);
    let change = home_of(&service.give_to(&mut b.vault).unwrap());
    assert!(change.missing.is_empty() && change.warnings.is_empty());
    assert_eq!(b.vault.secret(&b.home, item), Ok("late".into()));
    assert!(b.vault.check_vault(None).unwrap().is_empty());
}

#[test]
fn one_edit_in_a_large_section_sends_and_takes_few_blocks() {
    let (mut service, mut a, mut b) = pair();
    let edits = (0..1_000).map(|_| Edit::add(login("many")));
    let all = a.vault.save(&a.home, edits.collect()).unwrap().value;
    service.send_all(&mut a.vault).unwrap();
    service.give_to(&mut b.vault).unwrap();
    a.vault.set(&a.home, all[0].0, "one").unwrap();
    let given = a.vault.give(&service.heads).unwrap().remove(0);
    assert!(given.uploads.unwrap()[0].blocks.len() < 20);
    service.send_all(&mut a.vault).unwrap();
    let asked = std::cell::Cell::new(0);
    let block = |block| {
        asked.set(asked.get() + 1);
        service.block(block)
    };
    b.vault.take(&offer(&service.heads, &block), None).unwrap();
    assert!(asked.get() < 20);
    assert_eq!(b.vault.secret(&b.home, all[0].0), Ok("one".into()));
}
