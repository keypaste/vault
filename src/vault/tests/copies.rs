//! Backups, restored files and files of other people.
use super::*;

#[test]
fn a_backup_opens_elsewhere_and_restores_beside_the_newer_file() {
    let mut mine = made();
    let side = mine.vault.side();
    let item = mine.vault.add(&side, "old");
    let copy = mine.folder.path("backup.vault");
    let found = mine.vault.back_up(&copy, by(PASSWORD)).unwrap();
    assert!(found.blocks.is_empty() && found.sections.is_empty());
    mine.vault.set(&side, item, "new").unwrap();
    let known = mine.vault.change_keys(&lock("later"), None).unwrap();

    // As the own file, an older copy is refused.
    let seen = LastSeen::Known(&known.remember);
    let own = Vault::unlock(&copy, seen, by(PASSWORD), AcceptedBy::ThisFile).err();
    assert_eq!(own, Some(Error::DoesNotMatchLastSeen));

    let elsewhere = Folder::new();
    let moved = elsewhere.path("moved.vault");
    fs::rename(&copy, &moved).unwrap();
    assert_eq!(
        Backup::open(&moved, by("later")).err(),
        Some(Error::DidNotOpen)
    );
    let backup = Backup::open(&moved, by(PASSWORD)).unwrap();
    assert!(backup.has_older_keys(&known.remember));
    let mut older = backup.older(&known.remember);
    older.sort();
    let mut both = vec![side.id(), mine.home.id()];
    both.sort();
    assert_eq!(older, both);
    let taken = Backup::open(&moved, by(PASSWORD)).unwrap();
    let refused = taken.restore(&mine.path).err();
    assert_eq!(refused, Some(Error::InvalidInput));

    let here = elsewhere.path("restored.vault");
    let restored = backup.restore(&here).unwrap();
    let seen = LastSeen::Known(&restored.remember);
    let mut old = Vault::unlock(&here, seen, by(PASSWORD), AcceptedBy::ThisFile)
        .unwrap()
        .value;
    let old_side = old.open(side.id());
    assert_eq!(old.secret(&old_side, item), Ok("old".into()));
    assert_eq!(mine.vault.secret(&side, item), Ok("new".into()));
    old.set(&old_side, item, "goes on").unwrap();
}

#[test]
fn a_backup_that_does_not_open_leaves_no_file() {
    let mine = made();
    let copy = mine.folder.path("backup.vault");
    let wrong = mine.vault.back_up(&copy, by("wrong")).err();
    assert_eq!(wrong, Some(Error::DidNotOpen));
    assert!(!copy.exists());
    mine.vault.back_up(&copy, by(PASSWORD)).unwrap();
    let whole = fs::read(&copy).unwrap();
    let again = mine.vault.back_up(&copy, by(PASSWORD)).err();
    assert_eq!(again, Some(Error::InvalidInput));
    assert_eq!(fs::read(&copy).unwrap(), whole);
}

#[test]
fn a_backup_says_what_is_damaged_and_keeps_the_rest() {
    let mut mine = made();
    let side = mine.vault.side();
    let item = mine.vault.add(&mine.home, "good");
    mine.vault.add(&side, "side");
    let top = mine.vault.head_of(side.id()).save.current_top;
    mine.vault.spoil(top);
    let copy = mine.folder.path("backup.vault");
    let found = mine.vault.back_up(&copy, by(PASSWORD)).unwrap();
    assert_eq!(found.blocks, [top]);
    assert_eq!(found.sections, [(side.id(), Error::Missing)]);
    let mut vault = Vault::unlock(
        &copy,
        LastSeen::FirstUse,
        by(PASSWORD),
        AcceptedBy::ThisFile,
    )
    .unwrap()
    .value;
    let home = vault.open(mine.home.id());
    assert_eq!(vault.secret(&home, item), Ok("good".into()));
}

/// A copy of an example that the model made.
fn example(folder: &Folder, name: &str) -> PathBuf {
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("model/examples");
    let path = folder.path(name);
    fs::copy(examples.join(name), &path).unwrap();
    path
}

#[test]
fn a_member_leaves_a_shared_section_in_this_file_only() {
    let folder = Folder::new();
    let path = example(&folder, "member.vault");
    let unlock = || by("example password é");
    let opened = Vault::unlock(&path, LastSeen::FirstUse, unlock(), AcceptedBy::ThisFile).unwrap();
    let (known, mut vault) = (opened.remember, opened.value);
    let sections = vault.sections().unwrap();
    assert!(sections.iter().all(|one| one.state.is_ok()));
    let shared: Vec<_> = sections.iter().filter(|one| !one.is_home).collect();
    assert_eq!(shared.len(), 2);
    let (left, stays) = (shared[0].section, shared[1].section);
    let owner = vault.open_section(left).map(|_| vault.head_of(left));
    let owner = owner.unwrap().access.owner.entity.id;
    // The member edits in one section and only reads in the other.
    let mut saved: Vec<_> = shared
        .iter()
        .map(|one| {
            let section = vault.open(one.section);
            assert_eq!(vault.review(one.section).err(), Some(Error::NotAllowed));
            let limit = vault.change_history_limit(&section, 5).err();
            assert_eq!(limit, Some(Error::NotAllowed));
            vault.set_any(&section)
        })
        .collect();
    saved.sort_by_key(Result::is_err);
    assert_eq!(saved, [Ok(()), Err(Error::NotAllowed)]);
    let home = vault.home();
    assert_eq!(vault.leave(home).err(), Some(Error::NotAllowed));
    let done = vault.leave(left).unwrap();
    assert_eq!(done.value, MustTellOwner { owner });
    assert!(done.remember.sections.iter().all(|one| one.section != left));
    vault.lock().unwrap();

    // The remembered value from before does not call it lost.
    let mut vault = Vault::unlock(
        &path,
        LastSeen::Known(&known),
        unlock(),
        AcceptedBy::ThisFile,
    )
    .unwrap()
    .value;
    let now: Vec<_> = vault.sections().unwrap();
    assert!(
        now.iter()
            .all(|one| one.section != left && one.state.is_ok())
    );
    assert!(vault.open_section(stays).is_ok());

    // An own section cannot be left. New keys leave the shared one to its manager.
    let side = vault.side();
    assert_eq!(vault.leave(side.id()).err(), Some(Error::NotAllowed));
    let done = vault.change_keys(&lock("next"), None).unwrap();
    assert_eq!(done.value, [stays]);
    assert!(vault.open_section(stays).is_ok());
}

#[test]
fn every_command_works_on_a_vault_of_the_model() {
    let folder = Folder::new();
    let path = example(&folder, "many-items.vault");
    let password = by("example password é");
    let mut vault = Vault::unlock(&path, LastSeen::FirstUse, password, AcceptedBy::ThisFile)
        .unwrap()
        .value;
    let home = vault.open(vault.home());
    let count = vault.items(&home).unwrap().items.len();
    let item = vault.add(&home, "new");
    vault.set(&home, item, "newer").unwrap();
    vault.check(home.id()).unwrap();
    vault.clean_up().unwrap();
    assert!(
        vault
            .change_keys(&lock(PASSWORD), None)
            .unwrap()
            .value
            .is_empty()
    );
    let back = vault.kept_saves(home.id()).unwrap().remove(1);
    vault.go_back(&back, &[]).unwrap();
    let home = vault.open(home.id());
    assert_eq!(vault.secret(&home, item), Ok("newer".into()));
    assert_eq!(vault.items(&home).unwrap().items.len(), count + 1);
    let found = vault.check_vault(None).unwrap();
    assert!(found.is_empty(), "{found:?}");
    let copy = folder.path("backup.vault");
    vault.back_up(&copy, by(PASSWORD)).unwrap();
}

#[test]
fn two_copies_to_one_path_at_the_same_time_leave_the_good_one() {
    let mine = made();
    for round in 0..10 {
        let path = mine.folder.path(&format!("{round}.vault"));
        let start = std::sync::Barrier::new(2);
        let copy = || {
            let store = Store::open(&mine.path).unwrap();
            start.wait();
            super::super::copies::copy(&store, &path, None, |_| Ok(())).map(|_| ())
        };
        let found = std::thread::scope(|scope| {
            [scope.spawn(copy), scope.spawn(copy)].map(|one| one.join().unwrap())
        });
        let good = found.iter().filter(|one| one.is_ok()).count();
        assert_eq!(good, 1, "{found:?}");
        Store::open_import(&path).unwrap();
    }
}

#[test]
fn a_backup_gives_damaged_blocks_back() {
    let mut mine = made();
    let id = mine.home.id();
    let item = mine.vault.add(&mine.home, "good");
    let aged = mine.vault.add(&mine.home, "erased later");
    let unused = mine.vault.blocks_of(id, aged, None)[1];
    let copy = mine.folder.path("backup.vault");
    mine.vault.back_up(&copy, by(PASSWORD)).unwrap();
    let later = mine.vault.add(&mine.home, "later");
    for at in 0..11 {
        mine.vault.set(&mine.home, aged, &at.to_string()).unwrap();
    }
    mine.vault.check(id).unwrap();
    mine.vault.clean_up().unwrap();
    let damaged = [
        mine.vault.blocks_of(id, item, None)[1],
        mine.vault.blocks_of(id, later, None)[1],
    ];
    let lost = mine.vault.blocks_of(id, item, None)[0];
    for block in damaged {
        mine.vault.spoil(block);
    }
    mine.vault.store.spoil(lost, None);
    let backup = Backup::open(&copy, by(PASSWORD)).unwrap();
    assert_eq!(mine.vault.mend(&backup), Ok(2));
    assert!(mine.vault.has(damaged[0]) && !mine.vault.has(damaged[1]) && mine.vault.has(lost));
    // Cleanup removed this one on purpose.
    assert!(!mine.vault.has(unused));
    assert_eq!(mine.vault.mend(&backup), Ok(0));
}
