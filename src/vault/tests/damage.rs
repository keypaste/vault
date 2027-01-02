//! Damage in one place closes only what the format names for it.
use super::*;

#[test]
fn a_key_change_repairs_either_way_in() {
    let mine = made();
    let recovery = mine.vault.session.identity.body.recovery_box;
    mine.vault.spoil(recovery);
    let code = || Unlock::Code(crate::record::RecoveryCode::parse(&mine.code).unwrap());
    let open = |unlock| Vault::unlock(&mine.path, LastSeen::FirstUse, unlock, AcceptedBy::ThisFile);
    let fine = WaysIn {
        factors: Ok(()),
        code: Ok(()),
    };
    assert_eq!(open(code()).err(), Some(damaged(recovery)));
    let mut vault = open(by(PASSWORD)).unwrap().value;
    let ways = WaysIn {
        code: Err(damaged(recovery)),
        ..fine
    };
    assert_eq!(vault.ways_in(), ways);
    vault.change_keys(&lock(PASSWORD), None).unwrap();
    assert_eq!(vault.ways_in(), fine);

    let name = HeadName::UnlockBox;
    let bad = |writer: &crate::store::Writer<'_>| {
        writer.set_head(name, writer.head(name)?, Some(vec![0]))
    };
    vault.store.save(bad).unwrap();
    assert!(open(by(PASSWORD)).is_err());
    let mut vault = open(code()).unwrap().value;
    assert!(vault.ways_in().factors.is_err() && vault.ways_in().code.is_ok());
    vault.change_keys(&lock("next"), None).unwrap();
    assert_eq!(open(by("next")).unwrap().value.ways_in(), fine);
}

#[test]
fn a_damaged_bookmark_warns_and_the_next_save_writes_it_again() {
    let mut mine = made();
    let side = mine.vault.side();
    let item = mine.vault.add(&side, "one");
    let mark = Id::new(bookmark_id(&side.id())).unwrap();
    let [_, details] = mine.vault.blocks_of(mine.home.id(), mark, None);
    mine.vault.spoil(details);
    let open = || {
        Vault::unlock(
            &mine.path,
            LastSeen::FirstUse,
            by(PASSWORD),
            AcceptedBy::ThisFile,
        )
    };
    let mut vault = open().unwrap().value;
    let missing = [Warning::SectionsCanBeMissing];
    let state = |vault: &Vault| vault.sections[&vault.home()].warnings.clone();
    assert_eq!(state(&vault), missing);
    assert_eq!(vault.warnings(side.id()), [Warning::NotConfirmedByHome]);
    let side = vault.open(side.id());
    vault.set(&side, item, "two").unwrap();
    let mut vault = open().unwrap().value;
    assert_eq!(state(&vault), Vec::new());
    assert_eq!(vault.warnings(side.id()), Vec::new());
}

#[test]
fn damage_in_one_section_lets_the_others_change() {
    let mut mine = made();
    let side = mine.vault.side();
    let item = mine.vault.add(&mine.home, "one");
    let before = mine.vault.head_of(side.id()).save.clone();
    mine.vault.add(&side, "x");
    let newest = mine.vault.head_of(side.id());
    for block in [newest.save.current_top, newest.address] {
        let good = mine.vault.spoil(block);
        assert_eq!(
            mine.vault.open_section(side.id()).err(),
            Some(damaged(block))
        );
        mine.vault.set(&mine.home, item, "two").unwrap();
        mine.vault.check(mine.home.id()).unwrap();
        assert_eq!(mine.vault.clean_up().unwrap().waiting, [side.id()]);
        mine.vault.store.spoil(block, Some(&good));
    }
    // A damaged list still leaves the signed order, so the owner can go back.
    mine.vault.spoil(newest.save.current_top);
    let kept = mine.vault.kept_saves(side.id()).unwrap();
    assert_eq!(kept[0].fault, Some(damaged(newest.save.current_top)));
    assert!(kept[1].fault.is_none() && kept[1].point.revision == before.revision);
    mine.vault.go_back(&kept[1], &[]).unwrap();
    assert!(mine.vault.open_section(side.id()).is_ok());
}

#[test]
fn a_check_of_the_vault_finds_a_damaged_database() {
    let mine = made();
    assert!(mine.vault.check_vault(None).unwrap().is_empty());
    mine.vault.lock().unwrap();
    let mut bytes = fs::read(&mine.path).unwrap();
    // A page that no table uses damages nothing that an opening reads.
    bytes.extend_from_slice(&[0; 4_096]);
    let pages = u32::try_from(bytes.len() / 4_096).unwrap();
    bytes[28..32].copy_from_slice(&pages.to_be_bytes());
    fs::write(&mine.path, bytes).unwrap();
    let vault = Vault::unlock(
        &mine.path,
        LastSeen::FirstUse,
        by(PASSWORD),
        AcceptedBy::ThisFile,
    )
    .unwrap();
    let damaged = Some(Error::Damaged(Place::File));
    assert_eq!(vault.value.check_vault(None).err(), damaged);
    vault.value.lock().unwrap();
    assert_eq!(Backup::open(&mine.path, by(PASSWORD)).err(), damaged);
}
