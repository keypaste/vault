use super::{Conflict, Group, Keyring, Refresh, test_store};
use crate::{Result, recovery::STALE};

#[test]
fn record_restore_keeps_later_use_and_historical_reads_suspend_available_codes() -> Result<()> {
    let (_dir, store) = test_store();
    let mut keys = Keyring::new()?;
    let id = keys.add_group("Shared")?;
    let mut group = Group::new(&keys, &id)?;
    let login = group.vault_mut().create_record("Login")?;
    let owner = &login.owner;
    let set = group.codes_mut().issue(owner, &["one", "two", "three"])?;
    let codes = group.codes().inspect(owner)?.codes;
    let [first, second, third] = [0, 1, 2].map(|i| codes[i].id.to_owned());
    group.codes_mut().confirm_use(owner, &set, &first)?;
    let original = group.commit(&store)?;

    group.vault_mut().retitle(&login, "Renamed")?;
    group.codes_mut().confirm_use(owner, &set, &second)?;
    group.commit(&store)?;
    let mut reopened = Group::open(&keys, &id, &store)?;
    let current = reopened.vault().target(owner)?;
    let review = reopened.vault().review(&current, &login.current)?;
    reopened.vault_mut().restore(&review)?;
    reopened.commit(&store)?;

    let historical = Group::open_revision(&keys, &id, &store, &original.version)?;
    let old = historical.codes().inspect(owner)?;
    assert_eq!((old.used, old.unknown, old.available), (1, 2, 0));
    assert_eq!(
        historical.codes().select(owner, &set, &second),
        Err("code_unavailable")
    );

    let restored = Group::open(&keys, &id, &store)?;
    assert_eq!(
        restored.vault().record_by_title("Login")?.0.owner,
        login.owner
    );
    assert_eq!(restored.codes().inspect(owner)?.used, 2);
    assert_eq!(
        restored.codes().select(owner, &set, &second),
        Err("code_unavailable")
    );
    assert_eq!(restored.codes().select(owner, &set, &third)?, "three");
    Ok(())
}

#[test]
fn offline_use_conflicts_with_a_published_replacement_and_preserves_both_copies() -> Result<()> {
    let (_dir, store) = test_store();
    let mut keys = Keyring::new()?;
    let id = keys.add_group("Shared")?;
    let mut local = Group::new(&keys, &id)?;
    let owner = &local.vault_mut().create_record("Login")?.owner;
    let set = local.codes_mut().issue(owner, &["old"])?;
    let code = local.codes().inspect(owner)?.codes[0].id.to_owned();
    let base = local.commit(&store)?;
    let mut remote = Group::open(&keys, &id, &store)?;

    local.codes_mut().confirm_use(owner, &set, &code)?;
    let replacement = remote.codes_mut().replace(owner, &set, &["fresh"])?;
    assert_eq!(remote.commit(&store)?.changed_records, 0);
    assert_eq!(local.commit(&store).err(), Some(STALE));
    assert!(local.refresh(&store)? == Refresh::Conflicts(vec![Conflict::Codes]));
    assert_eq!(local.version(), Some(base.version.as_str()));
    let draft = local.codes().inspect(owner)?;
    assert_eq!(draft.id, set);
    assert_eq!(draft.used, 1);

    let published = Group::open(&keys, &id, &store)?;
    let fresh = published.codes().inspect(owner)?;
    assert_eq!(fresh.id, replacement);
    assert_eq!(
        published.codes().select(owner, &set, &code),
        Err("stale_code_set")
    );
    assert_eq!(
        published
            .codes()
            .select(owner, &replacement, fresh.codes[0].id)?,
        "fresh"
    );
    Ok(())
}

#[test]
fn rejecting_another_groups_login_preserves_pending_edits() -> Result<()> {
    let (_dir, store) = test_store();
    let mut keys = Keyring::new()?;
    let here = keys.add_group("Here")?;
    let there = keys.add_group("There")?;
    let mut group = Group::new(&keys, &here)?;
    let local = group.vault_mut().create_record("Mail")?;
    let foreign = Group::new(&keys, &there)?
        .vault_mut()
        .create_record("Other")?;
    let set = group.codes_mut().issue(&local.owner, &["one"])?;
    let code = group.codes().inspect(&local.owner)?.codes[0].id.to_owned();
    group.commit(&store)?;
    group.codes_mut().confirm_use(&local.owner, &set, &code)?;
    group.vault_mut().retitle(&local, "Renamed")?;
    assert_eq!(
        group.codes_mut().issue(&foreign.owner, &["two"]),
        Err("missing_login")
    );
    group.commit(&store)?;
    let opened = Group::open(&keys, &here, &store)?;
    assert_eq!(opened.codes().inspect(&local.owner)?.used, 1);
    assert_eq!(
        opened.vault().record_by_title("Renamed")?.0.owner,
        local.owner
    );
    Ok(())
}
