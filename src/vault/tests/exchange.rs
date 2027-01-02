//! What an exchange does when something is late, missing, older or dishonest.
use super::service::{Service, read_lists};
use super::sync::{Device, invite, joined, offer, pair};
use super::*;
use crate::contract::MAX_LISTED_BLOCKS;
use crate::crypto::{opening_public, random, signing_public};
use crate::record::{
    AccessList, BlockList, KeyPair, OwnerRecord, RecoveryCode, SectionKeys, seal_copy,
};
use crate::testing::refused;
use std::collections::BTreeSet;

fn change_of(taken: &Taken, section: SectionId) -> Result<SectionChange> {
    let mut all = taken.sections.iter();
    all.find(|one| one.section == section)
        .unwrap()
        .change
        .clone()
}

fn upload_of(vault: &mut Vault, service: &Service, section: SectionId) -> Upload {
    let given = vault.give(&service.heads).unwrap().into_iter();
    let mut given = given.filter(|one| one.section == section);
    given.next().unwrap().uploads.unwrap().remove(0)
}

/// Two devices and a section that both have.
fn with_side() -> (Service, Device, Device, SectionId) {
    let (mut service, mut a, mut b) = pair();
    let side = a.vault.create_section().unwrap().value;
    service.send_all(&mut a.vault).unwrap();
    service.give_to(&mut b.vault).unwrap();
    (service, a, b, side)
}

fn key_change(vault: &mut Vault, service: &Service) -> Result<Pending<Vec<SectionId>>> {
    vault.prepare(&service.heads, |vault| {
        vault.change_keys(&lock("next"), None)
    })
}

fn remove(
    vault: &mut Vault,
    service: &Service,
    device: &Device,
) -> Result<Pending<Vec<SectionId>>> {
    let lost = opening_public(&device.key);
    vault.prepare(&service.heads, |vault| {
        vault.remove_device(&lost, &lock("next"), None)
    })
}

/// A section with everything that one object can need, and the addresses of its blocks.
fn with_a_file(vault: &mut Vault, home: &Section) -> (Id, Id, Vec<Hash>) {
    let mut bytes: &[u8] = &[7; PIECE + 1];
    let edit = Edit::add(login("with a file")).with_file("a.txt", &mut bytes);
    let item = vault.save(home, vec![edit]).unwrap().value[0].0;
    vault.set(home, item, "newer").unwrap();
    let old = vault.history(home, item).unwrap().earlier[0].0;
    let file = vault
        .item(home, item, Some(old))
        .unwrap()
        .details
        .files
        .remove(0);
    let record = vault
        .read(home, |contents| contents.file_record(&file))
        .unwrap();
    let mut blocks = vault.blocks_of(home.id(), item, None).to_vec();
    blocks.extend(vault.way_to(home.id(), Top::Current, item));
    blocks.extend(vault.way_to(home.id(), Top::History, item));
    blocks.push(file.file.address);
    blocks.extend(record.pieces.iter().map(|piece| piece.address));
    (item, file.id, blocks)
}

#[test]
fn every_block_that_was_missing_once_is_asked_for_again() {
    let (mut service, mut a, b) = pair();
    let (item, _, mut blocks) = with_a_file(&mut a.vault, &a.home);
    service.send_all(&mut a.vault).unwrap();
    blocks.push(a.vault.session.identity.body.recovery_box);
    blocks.sort();
    blocks.dedup();
    assert!(blocks.len() >= 9);
    b.vault.store.close().unwrap();
    let (path, key) = (b.file.path("b.vault"), b.key);
    let copy = b.file.path("copy.vault");
    for lost in blocks {
        fs::copy(&path, &copy).unwrap();
        let open = || {
            let unlock = Unlock::Device(&key, factors(PASSWORD));
            let accepted_by = AcceptedBy::ThisFile;
            let done = Vault::unlock(&copy, LastSeen::FirstUse, unlock, accepted_by);
            done.unwrap().value
        };
        let mut vault = open();
        let removes_box = lost == vault.session.identity.body.recovery_box;
        if removes_box {
            vault
                .change(|change| change.writer.remove_block(lost))
                .unwrap();
        }
        let lacks = |block| match block == lost {
            true => Err(Error::Missing),
            false => service.block(block),
        };
        let home = vault.home();
        let taken = vault
            .take(&offer(&service.heads, &lacks), None)
            .unwrap()
            .value;
        assert_eq!(change_of(&taken, home).unwrap().missing, [lost]);
        // The same without a new save, also after the vault was locked.
        let mut vault = if removes_box {
            vault
        } else {
            drop(vault);
            open()
        };
        let taken = service.give_to(&mut vault).unwrap();
        assert!(change_of(&taken, home).unwrap().missing.is_empty());
        assert!(vault.has(lost));
        assert!(vault.check_vault(None).unwrap().is_empty());
        let home = vault.open(home);
        assert_eq!(vault.secret(&home, item), Ok("newer".into()));
    }
}

#[test]
fn a_backup_gives_back_what_the_file_lacks() {
    let (mut service, mut a, _) = pair();
    let (item, file, _) = with_a_file(&mut a.vault, &a.home);
    service.send_all(&mut a.vault).unwrap();
    let unsent = a.vault.add(&a.home, "unsent");
    let good = a.file.path("backup.vault");
    a.vault.back_up(&good, by(PASSWORD)).unwrap();
    let old = a.vault.history(&a.home, item).unwrap().earlier[0].0;
    let [_, first] = a.vault.blocks_of(a.home.id(), item, Some(old));
    let [_, second] = a.vault.blocks_of(a.home.id(), unsent, None);
    let recovery_box = a.vault.session.identity.body.recovery_box;
    let lost = [first, second, recovery_box];
    a.vault
        .change(|change| {
            lost.iter()
                .try_for_each(|one| change.writer.remove_block(*one))
        })
        .unwrap();
    assert_eq!(a.vault.secret(&a.home, unsent), Err(Error::Missing));
    let backup = Backup::open(&good, by(PASSWORD)).unwrap();
    assert_eq!(a.vault.mend(&backup), Ok(3));
    assert_eq!(a.vault.mend(&backup), Ok(0));
    assert_eq!(a.vault.secret(&a.home, unsent), Ok("unsent".into()));
    a.vault
        .read_file(&a.home, item, Some(old), file, |_| Ok(()))
        .unwrap();
    assert!(a.vault.check_vault(None).unwrap().is_empty());
}

#[test]
fn a_section_that_was_left_out_of_a_key_change_is_taken_later() {
    for is_withheld in [false, true] {
        let (mut service, mut a, mut c, side) = with_side();
        // The last save of a device that is then lost.
        let sc = c.vault.open(side);
        let item = c.vault.add(&sc, "last save");
        service.send_all(&mut c.vault).unwrap();
        let early = remove(&mut a.vault, &service, &c);
        refused("take this section first", early);
        service.give_to(&mut a.vault).unwrap();
        let other = invite(&mut service, &mut a.vault, DevicePlace::Elsewhere);
        let mut b = joined(&service, &other, PASSWORD, &a.code);
        service.give_to(&mut c.vault).unwrap();
        c.vault.set(&sc, item, "newest save").unwrap();
        service.send_all(&mut c.vault).unwrap();
        service.give_to(&mut a.vault).unwrap();
        let pending = remove(&mut a.vault, &service, &c).unwrap();
        service.finish(&mut a.vault, &pending).unwrap();

        let (mut heads, newest) = (service.heads.clone(), service.heads[&side]);
        if !is_withheld {
            heads.remove(&side);
        }
        let once = |block| match is_withheld && block == newest {
            true => Err(Error::Missing),
            false => service.block(block),
        };
        let unlock = Unlock::Device(&b.key, factors("next"));
        let taken = b.vault.take(&offer(&heads, &once), Some(unlock)).unwrap();
        if is_withheld {
            assert!(change_of(&taken.value, side).is_err());
        }
        let taken = service.give_to(&mut b.vault).unwrap();
        let change = change_of(&taken, side).unwrap();
        assert_eq!(change.warnings, [Warning::NotRenewed]);
        let sb = b.vault.open(side);
        assert_eq!(b.vault.secret(&sb, item), Ok("newest save".into()));
        let renewal = b.vault.prepare(&service.heads, |vault| vault.renew(side));
        service.finish(&mut b.vault, &renewal.unwrap()).unwrap();
        service.give_to(&mut a.vault).unwrap();
        assert!(a.vault.warnings(side).is_empty());
    }
}

#[test]
fn a_save_between_a_key_change_and_its_acceptance_is_not_lost() {
    let (mut service, mut a, mut c, side) = with_side();
    let pending = remove(&mut a.vault, &service, &c).unwrap();
    let sc = c.vault.open(side);
    let item = c.vault.add(&sc, "just before");
    service.send_all(&mut c.vault).unwrap();
    let sent = service.send(&pending.upload, &|block| pending.block(&a.vault, block));
    refused("another save of a section", sent);
    drop(pending);
    service.give_to(&mut a.vault).unwrap();
    let pending = remove(&mut a.vault, &service, &c).unwrap();
    service.finish(&mut a.vault, &pending).unwrap();
    let sa = a.vault.open(side);
    assert_eq!(a.vault.secret(&sa, item), Ok("just before".into()));
}

#[test]
fn a_key_change_names_the_saves_that_only_an_unsent_bookmark_names() {
    let (mut service, mut a, mut b, side) = with_side();
    let sa = a.vault.open(side);
    a.vault.add(&sa, "checked");
    a.vault.check(side).unwrap();
    // The bookmark of the accepted check waits in a draft of home.
    for upload in a
        .vault
        .give(&service.heads)
        .unwrap()
        .remove(0)
        .uploads
        .unwrap()
    {
        let block = |block| a.vault.block(block);
        service.send(&upload, &block).unwrap();
        a.vault.accepted(&upload).unwrap();
    }
    let pending = key_change(&mut a.vault, &service).unwrap();
    service.finish(&mut a.vault, &pending).unwrap();
    let unlock = Unlock::Device(&b.key, factors("next"));
    let taken = service.give_with(&mut b.vault, Some(unlock)).unwrap();
    assert!(change_of(&taken, side).is_ok());
}

#[test]
fn a_section_that_is_not_here_is_nothing_to_send() {
    let (mut service, mut a, mut b) = pair();
    let side = a.vault.create_section().unwrap().value;
    service.send_all(&mut a.vault).unwrap();
    let mut heads = service.heads.clone();
    heads.remove(&side);
    let block = |block| service.block(block);
    b.vault.take(&offer(&heads, &block), None).unwrap();
    assert!(
        b.vault
            .sections()
            .unwrap()
            .iter()
            .any(|one| one.section == side)
    );
    assert!(b.vault.give(&service.heads).unwrap().is_empty());
}

#[test]
fn a_removed_device_plants_nothing_while_others_take_the_key_change() {
    let (mut service, mut a, mut b, side) = with_side();
    let sa = a.vault.open(side);
    let item = a.vault.add(&sa, "true value");
    service.send_all(&mut a.vault).unwrap();
    let other = invite(&mut service, &mut a.vault, DevicePlace::Elsewhere);
    let mut c = joined(&service, &other, PASSWORD, &a.code);
    service.give_to(&mut b.vault).unwrap();
    let mut dishonest = service.clone();
    let pending = remove(&mut a.vault, &service, &b).unwrap();
    service.finish(&mut a.vault, &pending).unwrap();
    let sb = b.vault.open(side);
    b.vault.set(&sb, item, "value of the thief").unwrap();
    dishonest.send_all(&mut b.vault).unwrap();

    // The true home, with the save of the thief beside it.
    let mut heads = service.heads.clone();
    heads.insert(side, dishonest.heads[&side]);
    let block = |block| service.block(block).or_else(|_| dishonest.block(block));
    let false_offer = offer(&heads, &block);
    let unlock = || Unlock::Device(&c.key, factors("next"));
    let taken = c.vault.take(&false_offer, Some(unlock())).unwrap().value;
    assert_eq!(change_of(&taken, side).err(), Some(Error::OutOfDate));
    let sc = c.vault.open(side);
    assert_eq!(c.vault.secret(&sc, item), Ok("true value".into()));
    // The same for a new file.
    let path = c.file.path("new.vault");
    let record = c.vault.session.address;
    let done = Vault::download(&path, record, &false_offer, unlock()).unwrap();
    let taken = done.value.1;
    assert_eq!(change_of(&taken, side).err(), Some(Error::OutOfDate));

    let renewal = a.vault.prepare(&service.heads, |vault| vault.renew(side));
    service.finish(&mut a.vault, &renewal.unwrap()).unwrap();
    service.give_to(&mut c.vault).unwrap();
    assert!(c.vault.warnings(side).is_empty());
}

#[test]
fn only_what_cannot_be_read_is_an_error_of_its_section() {
    let (service, mut a, _) = pair();
    let item = a.vault.add(&a.home, "unsent");
    let [_, details] = a.vault.blocks_of(a.home.id(), item, None);
    a.vault
        .change(|change| change.writer.remove_block(details))
        .unwrap();
    let given = a.vault.give(&service.heads).unwrap();
    assert_eq!(given[0].uploads.as_ref().err(), Some(&Error::Missing));
}

#[test]
fn a_service_behind_a_cleanup_goes_on_from_the_check() {
    let (mut service, mut a, mut b) = pair();
    let item = a.vault.add(&a.home, "0");
    service.send_all(&mut a.vault).unwrap();
    service.give_to(&mut b.vault).unwrap();
    let mut old = service.clone();
    for at in 1..14 {
        a.vault.set(&a.home, item, &at.to_string()).unwrap();
    }
    service.send_all(&mut a.vault).unwrap();
    a.vault.check(a.home.id()).unwrap();
    service.send_all(&mut a.vault).unwrap();
    a.vault.clean_up().unwrap();
    a.vault.set(&a.home, item, "after the check").unwrap();

    // The service comes back from a backup that is older than the check.
    let home = a.home.id();
    let upload = upload_of(&mut a.vault, &old, home);
    let block = |block| a.vault.block(block);
    let past = a.vault.history(&a.home, item).unwrap().earlier[0].0;
    let lost = a.vault.blocks_of(home, item, Some(past))[1];
    refused(
        "upload not complete",
        old.clone().send(&upload, &|block| match block == lost {
            true => Err(Error::Missing),
            false => a.vault.block(block),
        }),
    );
    refused("block list not complete", {
        let mut all = upload.clone();
        let save = upload.save;
        all.lists = relisted(&a.vault, &upload, |list| {
            list.added.retain(|one| *one != save)
        });
        old.clone().send(&all, &block)
    });
    // Only a check can take the place of the saves before it.
    let newest = upload_of(&mut a.vault, &Service::default(), home);
    let block = |block| a.vault.block(block);
    refused("another successor", old.clone().send(&newest, &block));
    old.send_all(&mut a.vault).unwrap();
    assert_eq!(
        old.heads,
        ServiceHeads::from([(home, a.vault.head_of(home).address)])
    );
    let line = &a.vault.sections[&home].line;
    let needed = a.vault.look(|view, file| {
        let reader = Reader::new(view);
        reader.line_blocks(line, &[&file.keyring], line.head()?.retention_point())
    });
    assert_eq!(old.needs[&home], needed.unwrap());
    let needed = &old.needs[&home] | &old.owned_blocks();
    assert!(old.blocks.blocks.keys().eq(&needed));
    old.give_to(&mut b.vault).unwrap();
    assert_eq!(b.vault.secret(&b.home, item), Ok("after the check".into()));
    assert!(b.vault.check_vault(None).unwrap().is_empty());
}

#[test]
fn a_service_from_before_a_key_change_gets_it_again() {
    let (mut service, mut a, mut b, side) = with_side();
    let mut old = service.clone();
    let pending = key_change(&mut a.vault, &service).unwrap();
    service.finish(&mut a.vault, &pending).unwrap();
    let renewal = a.vault.prepare(&service.heads, |vault| vault.renew(side));
    service.finish(&mut a.vault, &renewal.unwrap()).unwrap();
    let sa = a.vault.open(side);
    let item = a.vault.add(&sa, "under the new keys");
    old.send_all(&mut a.vault).unwrap();
    assert_eq!(old.heads[&side], a.vault.head_of(side).address);
    let unlock = Unlock::Device(&b.key, factors("next"));
    old.give_with(&mut b.vault, Some(unlock)).unwrap();
    let sb = b.vault.open(side);
    assert_eq!(b.vault.secret(&sb, item), Ok("under the new keys".into()));
}

/// A file of the same person that no device list names.
fn by_code(service: &Service, mine: &Mine, path: &Path) -> Vault {
    let code = Unlock::Code(RecoveryCode::parse(&mine.code).unwrap());
    let block = |block| service.block(block);
    let record = mine.vault.session.address;
    let changes = offer(&service.heads, &block);
    Vault::download(path, record, &changes, code)
        .unwrap()
        .value
        .0
}

#[test]
fn a_file_without_devices_says_who_accepts_its_saves() {
    let (mut service, mut mine) = (Service::default(), made());
    let side = mine.vault.side();
    let item = mine.vault.add(&side, "start");
    mine.vault.use_service();
    service.send_all(&mut mine.vault).unwrap();
    let path = mine.folder.path("other.vault");
    let other = by_code(&service, &mine, &path);
    let known = other.remembered();
    other.lock().unwrap();
    let open = |known: &Remembered, accepted_by| {
        let code = Unlock::Code(RecoveryCode::parse(&mine.code).unwrap());
        let done = Vault::unlock(&path, LastSeen::Known(known), code, accepted_by);
        done.unwrap().value
    };
    let has_draft = |vault: &Vault| {
        vault.sections().unwrap()[0]
            .state
            .clone()
            .unwrap()
            .has_draft
    };
    let mut right = open(&known, AcceptedBy::Service);
    let home = right.open(right.home());
    right.add(&home, "a draft");
    assert!(has_draft(&right));
    service.send_all(&mut right).unwrap();
    service.give_to(&mut mine.vault).unwrap();
    let known = right.remembered();
    right.lock().unwrap();

    // The app forgets the service. Then this file accepts edits alone, and a check.
    let mut wrong = open(&known, AcceptedBy::ThisFile);
    let (home, beside) = (wrong.open(wrong.home()), wrong.open(side.id()));
    let alone = wrong.add(&home, "alone");
    wrong.set(&beside, item, "alone beside").unwrap();
    wrong.check(side.id()).unwrap();
    assert!(!has_draft(&wrong));
    mine.vault.add(&mine.home, "first");
    mine.vault.add(&side, "first beside");
    service.send_all(&mut mine.vault).unwrap();
    wrong.use_service();
    refused("does not match last seen", service.give_to(&mut wrong));
    let block = |block| service.block(block);
    let changes = offer(&service.heads, &block);
    let drafts = wrong.draft_again(&changes).unwrap();
    assert_eq!(drafts.value, [wrong.home(), side.id()]);
    assert!(wrong.draft_again(&changes).unwrap().value.is_empty());
    wrong.lock().unwrap();
    // The new value opens the file, which has drafts now.
    let mut wrong = open(&drafts.remember, AcceptedBy::ThisFile);
    let taken = service.give_to(&mut wrong).unwrap();
    for section in [wrong.home(), side.id()] {
        let fate = change_of(&taken, section).unwrap().draft;
        assert_eq!(fate, DraftFate::Joined);
    }
    service.send_all(&mut wrong).unwrap();
    service.give_to(&mut mine.vault).unwrap();
    assert_eq!(mine.vault.secret(&mine.home, alone), Ok("alone".into()));
    assert_eq!(mine.vault.secret(&side, item), Ok("alone beside".into()));
    assert!(mine.vault.warnings(side.id()).is_empty());
}

#[test]
fn a_key_change_that_only_this_file_has_is_no_draft() {
    let (mut service, mut mine) = (Service::default(), made());
    mine.vault.use_service();
    service.send_all(&mut mine.vault).unwrap();
    let path = mine.folder.path("other.vault");
    let mut other = by_code(&service, &mine, &path);
    other.syncs = false;
    other
        .change_history_limit(&Section(mine.home.id(), Part::Newest), 5)
        .unwrap();
    mine.vault.add(&mine.home, "first");
    service.send_all(&mut mine.vault).unwrap();
    let block = |block| service.block(block);
    let result = other.draft_again(&offer(&service.heads, &block));
    refused("access is not an edit", result);
}

#[test]
fn a_change_that_the_heads_do_not_have_is_not_finished() {
    let (mut service, mut a, _, side) = with_side();
    let old = service.heads.clone();
    let pending = key_change(&mut a.vault, &service).unwrap();
    let before = (a.vault.session.address, a.vault.remembered());
    service
        .send(&pending.upload, &|block| pending.block(&a.vault, block))
        .unwrap();
    let result = {
        let block = |block| service.block(block);
        a.vault.finish(&pending, &offer(&old, &block))
    };
    refused("the accepted saves are older", result);
    assert_eq!(before, (a.vault.session.address, a.vault.remembered()));
    let block = |block| service.block(block);
    a.vault
        .finish(&pending, &offer(&service.heads, &block))
        .unwrap();
    assert_ne!(before.0, a.vault.session.address);

    // The same beside home.
    let old = service.heads.clone();
    let renewal = a.vault.prepare(&old, |vault| vault.renew(side)).unwrap();
    service
        .send(&renewal.upload, &|block| renewal.block(&a.vault, block))
        .unwrap();
    let result = {
        let block = |block| service.block(block);
        a.vault.finish(&renewal, &offer(&old, &block))
    };
    refused("the accepted saves are older", result);
    service.give_to(&mut a.vault).unwrap();
    assert!(a.vault.warnings(side).is_empty());
}

#[test]
fn a_vault_starts_with_its_home_and_the_first_record() {
    let mut mine = made();
    let side = mine.vault.side().id();
    mine.vault.use_service();
    let mut service = Service::default();
    let mut all = Vec::new();
    for section in [side, mine.home.id()] {
        let mut upload = upload_of(&mut mine.vault, &service, section);
        upload.identity_record = None;
        all.push(upload);
    }
    for upload in all {
        let result = service.send(&upload, &|block| mine.vault.block(block));
        refused("a vault starts with its home", result);
    }
    service.send_all(&mut mine.vault).unwrap();
    assert_eq!(service.heads.len(), 2);
}

/// The lists of a save, signed again after a change of the first one.
fn relisted(vault: &Vault, upload: &Upload, edit: impl FnOnce(&mut BlockList)) -> Vec<Vec<u8>> {
    let opened = crate::record::open::<BlockList>(&upload.lists[0]);
    let mut list = opened.unwrap().body;
    edit(&mut list);
    vec![seal(&vault.session.keyring.current.signing, &list).unwrap()]
}

#[test]
fn new_owner_keys_need_an_identity_record() {
    for is_first in [true, false] {
        let (mut service, mut mine) = (Service::default(), made());
        mine.vault.use_service();
        service.send_all(&mut mine.vault).unwrap();
        if !is_first {
            invite(&mut service, &mut mine.vault, DevicePlace::Elsewhere);
        }
        let upload = with_other_keys(&mut mine);
        let result = service.send(&upload, &|block| mine.vault.block(block));
        refused("owner keys without an identity record", result);
        // A dishonest service offers it, and the error names the reason.
        let heads = ServiceHeads::from([(upload.section, upload.save)]);
        let taken = mine
            .vault
            .take(&offer(&heads, &|block| service.block(block)), None);
        refused("owner keys without an identity record", taken);
        // The same if it is in the file.
        let (home, vault) = (mine.home.id(), mine.vault.session.home().vault);
        mine.vault
            .change(|change| {
                for (name, value) in [
                    (HeadName::Section(home), upload.save),
                    (HeadName::Owner(vault), upload.blocks_owner(change.reader)),
                ] {
                    let stored = change.writer.head(name)?;
                    change
                        .writer
                        .set_head(name, stored, Some(value.0.to_vec()))?;
                }
                Ok(())
            })
            .unwrap();
        refused(
            "owner keys without an identity record",
            mine.vault.load(home),
        );
    }
}

impl Upload {
    fn blocks_owner(&self, reader: &Reader<'_>) -> Hash {
        let mut blocks = self.blocks.iter();
        *blocks
            .find(|one| reader.owner_record(**one).is_ok())
            .unwrap()
    }
}

/// Signs an owner record for other keys with the present ones, and a home list that names it.
fn with_other_keys(mine: &mut Mine) -> Upload {
    let home = mine.home.id();
    let (ring, new) = (mine.vault.session.keyring.clone(), KeyPair::random());
    let opening = opening_public(&new.opening);
    let made = mine.vault.change(|change| {
        let head = change.seen(home)?.line.head()?.clone();
        let vault = head.access.owner.vault;
        let owner = OwnerRecord {
            previous: Some(change.file().owner(vault)?.address),
            salt: random(),
            id: ring.id,
            signing: signing_public(&new.signing),
            opening,
            roster: None,
            receipt: None,
        };
        let owner = change.signed(&ring.current.signing, &owner)?;
        let key = crate::crypto::Key::random;
        let keys = SectionKeys {
            current: key(),
            history: Some(key()),
        };
        let salt = random();
        let list = AccessList {
            owner_record: owner,
            previous_list: Some(head.access.address),
            previous_save: Some(head.address),
            salt,
            owner_copy: seal_copy(&opening, &vault, &salt, &ring.id, &keys)?,
            receipt: None,
            source: None,
            ..head.access.list.clone()
        };
        let list = change.signed(&new.signing, &list)?;
        let top = |top, key: &crate::crypto::Key| {
            let bytes = crate::tree::seal_top(top, key, &home, &list, &None)?;
            change.writer.add_block(&bytes)
        };
        let save = Save {
            section: home,
            revision: head.save.revision + 1,
            previous: Some(head.address),
            list,
            current_top: top(Top::Current, &keys.current)?,
            history_top: top(Top::History, keys.history.as_ref().unwrap())?,
            is_check: false,
        };
        let address = change.signed(&new.signing, &save)?;
        let tops = [save.current_top, save.history_top];
        let mut added = vec![owner, list, address, tops[0], tops[1]];
        added.sort();
        let lists = BlockList {
            section: home,
            save: address,
            part: 1,
            parts: 1,
            added: added.clone(),
            dropped: Vec::new(),
        };
        Ok(Upload {
            votes: Vec::new(),
            section: home,
            save: address,
            lists: vec![seal(&new.signing, &lists)?],
            blocks: added,
            identity_record: None,
            sections: Some(ServiceHeads::new()),
        })
    });
    made.unwrap().value
}

#[test]
fn a_check_drops_nothing_that_it_needs_itself() {
    let (mut service, mut a, _) = pair();
    a.vault.add(&a.home, "needed");
    service.send_all(&mut a.vault).unwrap();
    a.vault.check(a.home.id()).unwrap();
    let mut upload = upload_of(&mut a.vault, &service, a.home.id());
    let top = a.vault.head_of(a.home.id()).save.current_top;
    let lists = relisted(&a.vault, &upload, |list| {
        list.dropped.push(top);
        list.dropped.sort();
    });
    let good = std::mem::replace(&mut upload.lists, lists);
    let block = |block| a.vault.block(block);
    refused("drops what it needs", service.send(&upload, &block));
    upload.lists = good;
    service.send(&upload, &block).unwrap();
}

#[test]
fn a_long_block_list_has_full_parts_and_only_one_form() {
    let (_, a, _) = pair();
    let head = a.vault.head_of(a.home.id());
    let signer = &a.vault.session.keyring.current.signing;
    let names = |count: usize| -> BTreeSet<_> { (0..count).map(|_| Hash(random())).collect() };
    let upload = |lists| Upload {
        votes: Vec::new(),
        section: a.home.id(),
        save: head.address,
        lists,
        blocks: Vec::new(),
        identity_record: None,
        sections: None,
    };
    let (added, dropped) = (names(MAX_LISTED_BLOCKS + 5), names(MAX_LISTED_BLOCKS));
    let lists = super::super::sync::block_lists(signer, &head, &added, &dropped).unwrap();
    assert_eq!(lists.len(), 3);
    let sent = upload(lists);
    let found = read_lists(&sent, &head.signer);
    assert!(found == Ok((added, dropped)));
    // Another split or order of the same names.
    let part = |part, parts, added: &BTreeSet<Hash>, dropped: &BTreeSet<Hash>| {
        let list = BlockList {
            section: a.home.id(),
            save: head.address,
            part,
            parts,
            added: added.iter().copied().collect(),
            dropped: dropped.iter().copied().collect(),
        };
        seal(signer, &list).unwrap()
    };
    let (none, one, full) = (names(0), names(1), names(MAX_LISTED_BLOCKS));
    let short = vec![part(1, 2, &one, &none), part(2, 2, &none, &one)];
    refused("block list size", read_lists(&upload(short), &head.signer));
    let empty = vec![part(1, 2, &full, &none), part(2, 2, &none, &none)];
    refused("block list size", read_lists(&upload(empty), &head.signer));
    let late = vec![part(1, 2, &none, &full), part(2, 2, &one, &none)];
    refused(
        "added before dropped",
        read_lists(&upload(late), &head.signer),
    );
}

#[test]
fn a_save_that_is_refused_moves_no_point() {
    let (mut service, mut a, mut b, side) = with_side();
    let mut dishonest = service.clone();
    let sb = b.vault.open(side);
    for _ in 0..4 {
        b.vault.add(&sb, "rival");
    }
    dishonest.send_all(&mut b.vault).unwrap();
    let other = invite(&mut service, &mut a.vault, DevicePlace::Elsewhere);
    let mut c = joined(&service, &other, PASSWORD, &a.code);
    let sa = a.vault.open(side);
    a.vault.add(&sa, "true");
    a.vault.check(side).unwrap();
    service.send_all(&mut a.vault).unwrap();
    // The bookmark in the true home names the true save. The rival one beside it is longer.
    let mut heads = service.heads.clone();
    heads.insert(side, dishonest.heads[&side]);
    let block = |block| service.block(block).or_else(|_| dishonest.block(block));
    let taken = c.vault.take(&offer(&heads, &block), None).unwrap().value;
    let error = change_of(&taken, side).err();
    assert_eq!(error, Some(Error::DoesNotMatchLastSeen));
    let taken = service.give_to(&mut c.vault).unwrap();
    assert!(change_of(&taken, side).is_ok());
}

#[test]
fn a_version_erased_under_a_low_limit_stays_erased() {
    let (mut service, mut a, mut b) = pair();
    let (item, home) = (a.vault.add(&a.home, "secret"), a.home.id());
    let first = a.vault.current(&a.home, item)[0];
    service.send_all(&mut a.vault).unwrap();
    service.give_to(&mut b.vault).unwrap();
    b.vault.set(&b.home, item, "B").unwrap();
    for limit in [1, 50] {
        let pending = a.vault.prepare(&service.heads, |vault| {
            vault.change_history_limit(&Section(home, Part::Newest), limit)
        });
        service.finish(&mut a.vault, &pending.unwrap()).unwrap();
        if limit == 1 {
            for at in 0..3 {
                a.vault.set(&a.home, item, &at.to_string()).unwrap();
            }
            service.send_all(&mut a.vault).unwrap();
        }
    }
    let taken = service.give_to(&mut b.vault).unwrap();
    assert_eq!(change_of(&taken, home).unwrap().draft, DraftFate::Joined);
    let history = b.vault.history(&b.home, item).unwrap();
    assert!(history.erased.contains(&first));
}

#[test]
fn a_restored_backup_takes_the_changes_since_then() {
    let (mut service, mut mine) = (Service::default(), made());
    mine.vault.use_service();
    let item = mine.vault.add(&mine.home, "in the backup");
    service.send_all(&mut mine.vault).unwrap();
    let unsent = mine.vault.add(&mine.home, "unsent in the backup");
    let (good, again) = (mine.folder.path("backup"), mine.folder.path("again"));
    mine.vault.back_up(&good, by(PASSWORD)).unwrap();
    mine.vault.set(&mine.home, item, "later").unwrap();
    service.send_all(&mut mine.vault).unwrap();
    let pending = key_change(&mut mine.vault, &service).unwrap();
    service.finish(&mut mine.vault, &pending).unwrap();

    let restored = Backup::open(&good, by(PASSWORD)).unwrap().restore(&again);
    let known = restored.unwrap().remember;
    let (seen, unlock) = (LastSeen::Known(&known), by(PASSWORD));
    let done = Vault::unlock(&again, seen, unlock, AcceptedBy::Service);
    let mut vault = done.unwrap().value;
    // Only the code opens the new keys in a file that is no device copy.
    let code = || Unlock::Code(RecoveryCode::parse(&mine.code).unwrap());
    let taken = service.give_with(&mut vault, Some(code())).unwrap();
    let change = change_of(&taken, mine.home.id()).unwrap();
    assert_eq!(change.draft, DraftFate::Accepted);
    let home = vault.open(vault.home());
    assert_eq!(vault.secret(&home, item), Ok("later".into()));
    assert_eq!(
        vault.secret(&home, unsent),
        Ok("unsent in the backup".into())
    );
    assert!(vault.check_vault(None).unwrap().is_empty());
}
