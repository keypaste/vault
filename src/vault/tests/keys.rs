//! The ways in: factors, codes and new keys.
use super::*;
use crate::record::{RecoveryCode, open};
use crate::verify::accepts_kit_proof;

fn unlocked(path: &Path, unlock: Unlock<'_>) -> Result<Vault> {
    Vault::unlock(path, LastSeen::FirstUse, unlock, AcceptedBy::ThisFile).map(|done| done.value)
}

fn with_code(code: &str) -> Unlock<'_> {
    Unlock::Code(RecoveryCode::parse(code).unwrap())
}

fn identity_record(vault: &Vault) -> crate::record::IdentityRecord {
    vault.session.identity.body.clone()
}

#[test]
fn a_first_code_that_is_typed_wrongly_leaves_no_file() {
    let folder = Folder::new();
    let path = folder.path("a.vault");
    let new = NewVault::prepare();
    let typed = NewVault::prepare().code().print().text().to_owned();
    for wrong in [typed.as_str(), "", "not a code"] {
        assert!(!new.code().accepts(wrong));
        let refused = new.create(&path, wrong, &lock(PASSWORD)).err();
        assert_eq!(refused, Some(Error::DidNotOpen));
        assert!(!path.exists());
    }
    let right = new.code().print().text().to_lowercase();
    assert!(new.code().accepts(&right));
    let vault = new.create(&path, &right, &lock(PASSWORD)).unwrap().value;
    vault.lock().unwrap();
    assert!(unlocked(&path, with_code(&right)).is_ok());
    assert!(unlocked(&path, by(PASSWORD)).is_ok());
    assert_eq!(unlocked(&path, by("wrong")).err(), Some(Error::DidNotOpen));
    let again = new.create(&path, &right, &lock(PASSWORD)).err();
    assert_eq!(again, Some(Error::InvalidInput));
}

#[test]
fn a_new_code_counts_only_after_it_was_typed_back() {
    let mut mine = made();
    let item = mine.vault.add(&mine.home, "kept");
    let before = mine.vault.remembered();
    let (code, other) = (mine.vault.new_code(), mine.vault.new_code());
    let wrong = other.print();
    let typed = Some((&code, wrong.text()));
    let refused = mine.vault.change_keys(&lock(PASSWORD), typed).err();
    assert_eq!(refused, Some(Error::DidNotOpen));
    assert_eq!(mine.vault.remembered(), before);
    assert!(unlocked(&mine.path, with_code(&mine.code)).is_ok());

    let old_box = identity_record(&mine.vault).recovery_box;
    let printed = code.print();
    let typed = Some((&code, printed.text()));
    let done = mine.vault.change_keys(&lock("next"), typed).unwrap();
    assert!(done.value.is_empty() && !mine.vault.has(old_box));
    assert_eq!(mine.vault.secret(&mine.home, item), Ok("kept".into()));
    for (unlock, opens) in [
        (by(PASSWORD), false),
        (with_code(&mine.code), false),
        (by("next"), true),
        (with_code(printed.text()), true),
    ] {
        let found = unlocked(&mine.path, unlock).err();
        assert_eq!(found, (!opens).then_some(Error::DidNotOpen));
    }
}

#[test]
fn a_lost_password_and_a_lost_device_end_with_the_code() {
    let Mine {
        folder,
        path,
        mut vault,
        home,
        code,
    } = made();
    let item = vault.add(&home, "kept");
    let copy = folder.path("backup.vault");
    vault.back_up(&copy, by(PASSWORD)).unwrap();
    vault.lock().unwrap();
    fs::remove_file(&path).unwrap();

    // Only the backup and the printed code are left.
    let found = Backup::open(&copy, with_code(&code)).unwrap();
    let here = folder.path("new.vault");
    found.restore(&here).unwrap();
    let mut vault = unlocked(&here, with_code(&code)).unwrap();
    vault.change_keys(&lock("another"), None).unwrap();
    vault.lock().unwrap();
    let mut vault = unlocked(&here, by("another")).unwrap();
    let home = vault.open(vault.home());
    assert_eq!(vault.secret(&home, item), Ok("kept".into()));
    assert!(unlocked(&here, with_code(&code)).is_ok());
}

#[test]
fn a_hardware_key_answers_the_challenge_of_the_box() {
    let mine = made();
    let mut vault = mine.vault;
    let (challenge, answer) = (NewLock::new_challenge(), [6; 20]);
    let strong = Factors {
        hardware: Some(&answer),
        file: Some(b"invented key file"),
        ..factors(PASSWORD)
    };
    let mut lock = NewLock {
        factors: strong,
        challenge: None,
        ..lock(PASSWORD)
    };
    let refused = vault.change_keys(&lock, None).err();
    assert_eq!(refused, Some(Error::InvalidInput));
    lock.challenge = Some(challenge);
    vault.change_keys(&lock, None).unwrap();
    assert_eq!(Vault::challenge(&mine.path), Ok(challenge));
    assert!(unlocked(&mine.path, Unlock::Factors(strong)).is_ok());
    // Each missing factor gives the same failure.
    for weak in [
        Factors {
            file: None,
            ..strong
        },
        Factors {
            hardware: None,
            ..strong
        },
        Factors {
            password: None,
            ..strong
        },
    ] {
        let found = unlocked(&mine.path, Unlock::Factors(weak)).err();
        assert_eq!(found, Some(Error::DidNotOpen));
    }
}

#[test]
fn a_key_change_renews_each_section_and_refuses_the_older_file() {
    let mut mine = made();
    let side = mine.vault.side();
    let (one, two) = (
        mine.vault.add(&mine.home, "one"),
        mine.vault.add(&side, "two"),
    );
    let (older, old_keys) = (fs::read(&mine.path).unwrap(), identity_record(&mine.vault));
    let known = mine.vault.change_keys(&lock(PASSWORD), None).unwrap();
    assert!(known.value.is_empty());
    let now = identity_record(&mine.vault);
    assert!(!now.has_keys_of(&old_keys) && now.code == old_keys.code);
    for section in [side.id(), mine.home.id()] {
        let access = &mine.vault.head_of(section).access;
        assert_eq!(access.owner.entity, now.party());
        assert_eq!(mine.vault.warnings(section), Vec::new());
    }
    let (home, side) = (mine.vault.open(mine.home.id()), mine.vault.open(side.id()));
    assert_eq!(mine.vault.secret(&home, one), Ok("one".into()));
    assert_eq!(mine.vault.secret(&side, two), Ok("two".into()));
    let side = side.id();
    mine.vault.lock().unwrap();

    fs::write(&mine.path, older).unwrap();
    let seen = LastSeen::Known(&known.remember);
    let refused = Vault::unlock(&mine.path, seen, by(PASSWORD), AcceptedBy::ThisFile).err();
    assert_eq!(refused, Some(Error::DoesNotMatchLastSeen));
    assert!(unlocked(&mine.path, by(PASSWORD)).unwrap().open(side).id() == side);
}

#[test]
fn one_call_changes_both_boxes_of_a_person_and_names_the_one_that_is_not_done() {
    let (mut private, mut work) = (made(), made());
    let ids = [private.vault.identity(), work.vault.identity()];
    // Another process changed the work file, so this handle is out of date.
    let mut other = unlocked(&work.path, by(PASSWORD)).unwrap();
    other.change_keys(&lock(PASSWORD), None).unwrap();

    let next = lock("next");
    let both = vec![(&mut private.vault, next), (&mut work.vault, next)];
    let found = change_locks(both);
    assert_eq!([found[0].0, found[1].0], ids);
    assert!(found[0].1.as_ref().unwrap().value.is_empty());
    assert_eq!(found[1].1.as_ref().err(), Some(&Error::OutOfDate));
    assert!(unlocked(&private.path, by("next")).is_ok());
    assert!(unlocked(&work.path, by(PASSWORD)).is_ok());

    let found = change_locks(vec![(&mut other, next)]);
    assert!(found[0].1.is_ok());
    assert!(unlocked(&work.path, by("next")).is_ok());
    // Neither code opens the other identity.
    let crossed = unlocked(&work.path, with_code(&private.code)).err();
    assert_eq!(crossed, Some(Error::DidNotOpen));
}

#[test]
fn a_kit_proof_is_for_one_service_and_needs_the_present_code() {
    let mut mine = made();
    let (service, purpose, challenge) = ("sync.example", "recover", [8; 32]);
    let prove = |vault: &Vault, code: &str| vault.prove_code(code, service, purpose, challenge);
    let proof = prove(&mine.vault, &mine.code).unwrap();
    let record = identity_record(&mine.vault);
    let accepts = |service| accepts_kit_proof(&record, &proof, service, purpose, &challenge);
    assert_eq!(accepts(service), Ok(()));
    assert_eq!(accepts("false.example"), Err(Error::DidNotOpen));
    assert!(open::<crate::record::KitProof>(&proof).is_ok());
    let unnamed = mine.vault.prove_code(&mine.code, "", purpose, challenge);
    assert_eq!(unnamed, Err(Error::InvalidInput));

    let code = mine.vault.new_code();
    let printed = code.print();
    let refused = prove(&mine.vault, printed.text());
    assert_eq!(refused, Err(Error::DidNotOpen));
    let typed = Some((&code, printed.text()));
    mine.vault.change_keys(&lock(PASSWORD), typed).unwrap();
    assert!(prove(&mine.vault, printed.text()).is_ok());
    assert_eq!(prove(&mine.vault, &mine.code), Err(Error::DidNotOpen));
}

#[test]
fn a_section_that_is_not_done_is_read_only_until_the_owner_goes_back() {
    let mut mine = made();
    let side = mine.vault.side();
    let (id, item) = (side.id(), mine.vault.add(&side, "side"));
    let top = mine.vault.head_of(id).save.current_top;
    let good = mine.vault.spoil(top);
    assert!(mine.vault.open_section(id).is_err());
    let former = mine.vault.session.keyring.clone();
    let done = mine.vault.change_keys(&lock("next"), None).unwrap();
    assert_eq!(done.value, [id]);
    mine.vault.store.spoil(top, Some(&good));

    let known = done.remember;
    let mut vault = Vault::unlock(
        &mine.path,
        LastSeen::Known(&known),
        by("next"),
        AcceptedBy::ThisFile,
    )
    .unwrap()
    .value;
    assert_eq!(vault.warnings(id), [Warning::NotRenewed]);
    let side = vault.open(id);
    assert_eq!(vault.secret(&side, item), Ok("side".into()));
    assert_eq!(vault.set(&side, item, "x"), Err(Error::NotAllowed));
    assert_eq!(vault.check(id).err(), Some(Error::NotAllowed));
    let limit = vault.change_history_limit(&side, 5).err();
    assert_eq!(limit, Some(Error::NotAllowed));

    // A thief with the replaced keys signs a save after the change.
    let before = fs::read(&mine.path).unwrap();
    vault.forge(id, |change, open| {
        change.session.keyring = former;
        bare_save(change, open, |_| {})
    });
    let late = vault.open_section(id).err();
    assert!(matches!(late, Some(Error::Damaged(_))), "{late:?}");
    vault.lock().unwrap();
    fs::write(&mine.path, before).unwrap();

    let mut vault = Vault::unlock(
        &mine.path,
        LastSeen::Known(&known),
        by("next"),
        AcceptedBy::ThisFile,
    )
    .unwrap()
    .value;
    let newest = vault.kept_saves(id).unwrap().remove(0);
    vault.go_back(&newest, &[]).unwrap();
    assert_eq!(vault.warnings(id), Vec::new());
    let side = vault.open(id);
    vault.set(&side, item, "again").unwrap();
    assert_eq!(vault.secret(&side, item), Ok("again".into()));
}

#[test]
fn replaced_keys_cannot_use_a_section_that_was_not_done() {
    let mut mine = made();
    let side = mine.vault.side();
    let item = mine.vault.add(&side, "one");
    let known = mine.vault.remembered();
    let seen = LastSeen::Known(&known);
    let mut other = Vault::unlock(&mine.path, seen, by(PASSWORD), AcceptedBy::ThisFile)
        .unwrap()
        .value;

    // This save is newer than what the other process has noted.
    mine.vault.set(&side, item, "two").unwrap();
    let newest = mine.vault.head_of(side.id()).point();
    let good = mine
        .vault
        .spoil(mine.vault.head_of(side.id()).save.current_top);
    let done = other.change_keys(&lock("next"), None).unwrap();
    assert_eq!(done.value, [side.id()]);
    assert!(done.remember.sections.contains(&newest));
    let top = mine.vault.head_of(side.id()).save.current_top;
    other.store.spoil(top, Some(&good));

    // The section still has the save that this vault has seen, but the keys are replaced.
    assert_eq!(mine.vault.secret(&side, item), Err(Error::OutOfDate));
    assert_eq!(mine.vault.set_any(&side), Err(Error::OutOfDate));
    let seen = LastSeen::Known(&done.remember);
    let mut vault = Vault::unlock(&mine.path, seen, by("next"), AcceptedBy::ThisFile)
        .unwrap()
        .value;
    let side = vault.open(side.id());
    assert_eq!(vault.secret(&side, item), Ok("two".into()));
}

#[test]
fn a_first_look_after_a_key_change_notes_each_section_at_its_newest_save() {
    let mut mine = made();
    let side = mine.vault.side();
    let item = mine.vault.add(&side, "one");
    let known = mine.vault.remembered();
    mine.vault.set(&side, item, "two").unwrap();
    let top = mine.vault.head_of(side.id()).save.current_top;
    let good = mine.vault.spoil(top);
    mine.vault.change_keys(&lock("next"), None).unwrap();
    mine.vault.store.spoil(top, Some(&good));
    // Another device of the same file still has the value from before the last save.
    let unlock = |known: &Remembered| {
        Vault::unlock(
            &mine.path,
            LastSeen::Known(known),
            by("next"),
            AcceptedBy::ThisFile,
        )
        .unwrap()
    };
    let second = unlock(&known).remember;
    assert_eq!(second, mine.vault.remembered());
    assert!(unlock(&second).value.open_section(side.id()).is_ok());
}

#[test]
fn a_higher_cost_keeps_the_keys_and_needs_the_present_factors() {
    let mut mine = made();
    let before = mine.vault.remembered();
    let cost = Cost::new(4, 65_536).unwrap();
    let wrong = mine.vault.raise_cost(factors("wrong"), cost).err();
    assert_eq!(wrong, Some(Error::DidNotOpen));
    let done = mine.vault.raise_cost(factors(PASSWORD), cost).unwrap();
    assert_eq!(done.remember, before);
    let stored = mine.vault.store.read(|view| view.head(HeadName::UnlockBox));
    let stored = stored.unwrap().unwrap();
    assert_eq!(UnlockBox::read(&stored).unwrap().cost(), cost);
    let lower = Cost::new(3, 65_536).unwrap();
    let lower = mine.vault.raise_cost(factors(PASSWORD), lower).err();
    assert_eq!(lower, Some(Error::InvalidInput));
    assert!(unlocked(&mine.path, by(PASSWORD)).is_ok());
}

#[test]
fn a_code_of_another_vault_is_refused_before_anything_changes() {
    let (mut mine, other) = (made(), made());
    let before = mine.vault.remembered();
    for code in [&other.vault.new_code(), NewVault::prepare().code()] {
        let printed = code.print();
        let typed = Some((code, printed.text()));
        let refused = mine.vault.change_keys(&lock("next"), typed).err();
        assert_eq!(refused, Some(Error::DidNotOpen));
    }
    assert_eq!(mine.vault.remembered(), before);
    assert!(unlocked(&mine.path, with_code(&mine.code)).is_ok());
}
