use super::*;
use crate::{INVALID, IO, recovery::STALE};
use std::{env, fs, path::Path, process::Command};

const STEP: &str = "VAULT_TEST_SAVED_COPY_STAGE";
const PASSWORD: &[u8] = b"synthetic-branches";

fn copy_at_rest(source: &Path, target: &Path) {
    for entry in fs::read_dir(source).unwrap() {
        let path = entry.unwrap().path();
        if matches!(
            path.extension().and_then(|s| s.to_str()),
            Some("object" | "head")
        ) {
            fs::copy(&path, target.join(path.file_name().unwrap())).unwrap();
        }
    }
}

// Each process starts from only the two directories, a test keyring and the pinned common ID.
fn child(step: &str) -> Result<()> {
    let keys = Keyring::open(Path::new("ring"), PASSWORD)?;
    let id = keys.groups().next().ok_or(INVALID)?.0;
    let source = DirectoryStore::open(&env::current_dir().map_err(|_| IO)?)?;
    let destination = DirectoryStore::open(Path::new(&env::var_os("VAULT_TEST_PEER").ok_or(IO)?))?;
    let common = env::var("VAULT_TEST_BASE").map_err(|_| IO)?;
    match step {
        "source" => {
            let mut local = Group::open_pinned(&keys, id, &source, &common)?;
            let target = local.vault().record_by_title("Payments")?.0;
            local.attach_external(&source, &target, "guide.txt", b"synthetic guide")?;
            local.vault_mut().retitle(&target, "Store payments")?;
            let mail = local.vault().record_by_title("Mail")?.0.owner;
            let codes = local.codes().inspect(&mail)?;
            let (set, code) = (codes.id.to_owned(), codes.codes[1].id.to_owned());
            local.codes_mut().mark_unknown(&mail, &set, &code)?;
            local.commit(&source)?;
        }
        "destination" => {
            let mut peer = Group::open_pinned(&keys, id, &destination, &common)?;
            let target = peer.vault().record_by_title("Mail")?.0;
            let set = peer.codes().inspect(&target.owner)?;
            let (set, code) = (set.id.to_owned(), set.codes[0].id.to_owned());
            peer.codes_mut().confirm_use(&target.owner, &set, &code)?;
            peer.vault_mut().retitle(&target, "Store mail")?;
            peer.commit(&destination)?;
        }
        "review" => {
            let mut local = Group::open(&keys, id, &source)?;
            let peer = Group::open(&keys, id, &destination)?;
            assert!(local.refresh(&destination) == Err(STALE));
            let SavedMerge::Merged(mut draft) =
                local.merge_saved(&source, &peer, &destination, &common)?
            else {
                return Err("unexpected_conflict");
            };
            assert_eq!(source.head(id)?.as_deref(), local.version());
            assert_eq!(destination.head(id)?.as_deref(), peer.version());
            let owner = draft.vault().record_by_title("Store payments")?.0.owner;
            let file = draft.external_files(&owner)?[0].id;
            assert!(draft.read_external(&destination, &owner, file).is_err());
            assert_eq!(
                draft.read_external(&source, &owner, file)?.as_slice(),
                b"synthetic guide"
            );
            let saved = draft.commit_from(&source, &destination)?;
            assert_eq!((saved.changed_records, saved.written_objects), (1, 5));
            assert_eq!(source.head(id)?.as_deref(), local.version());
            let earlier = Group::open_revision(&keys, id, &destination, peer.version().unwrap())?;
            assert!(earlier.vault().record_by_title("Payments").is_ok());
        }
        _ => return Err(INVALID),
    }
    Ok(())
}

#[test]
fn merge_two_persisted_branches_after_restart() -> Result<()> {
    if let Ok(step) = env::var(STEP) {
        return child(&step);
    }
    let (a, source) = test_store();
    let (b, destination) = test_store();
    let mut keys = Keyring::new()?;
    let id = keys.add_group("Shared")?;
    keys.save_as(&a.0.join("ring"), PASSWORD)?;
    let mut first = Group::new(&keys, &id)?;
    first.vault_mut().create_record("Payments")?;
    let mail = first.vault_mut().create_record("Mail")?;
    first
        .codes_mut()
        .issue(&mail.owner, &["example-a", "example-b"])?;
    let common = first.commit(&source)?.version;
    copy_at_rest(&a.0, &b.0);
    drop((keys, first));
    for step in ["source", "destination", "review"] {
        let status = Command::new(env::current_exe().map_err(|_| IO)?)
            .args([
                "--exact",
                "grouped::restart_tests::merge_two_persisted_branches_after_restart",
            ])
            .current_dir(&a.0)
            .env(STEP, step)
            .env("VAULT_TEST_PEER", &b.0)
            .env("VAULT_TEST_BASE", &common)
            .status()
            .map_err(|_| IO)?;
        assert!(status.success(), "child failed during {step}");
    }
    let keys = Keyring::open(&a.0.join("ring"), PASSWORD)?;
    let merged = Group::open(&keys, &id, &destination)?;
    let owner = merged.vault().record_by_title("Store payments")?.0.owner;
    let file = merged.external_files(&owner)?[0].id;
    assert_eq!(
        merged.read_external(&destination, &owner, file)?.as_slice(),
        b"synthetic guide"
    );
    assert_eq!(
        merged.vault().record_by_title("Store mail")?.0.owner,
        mail.owner
    );
    let reports = merged.codes().inspect(&mail.owner)?;
    assert_eq!(
        (reports.used, reports.unknown, reports.available),
        (1, 1, 0)
    );
    assert_eq!(
        Group::open(&keys, &id, &source)?
            .codes()
            .inspect(&mail.owner)?
            .used,
        0
    );
    Ok(())
}

#[test]
fn saved_conflicts_and_an_incorrect_common_version_preserve_both_heads() -> Result<()> {
    let (a, source) = test_store();
    let (b, destination) = test_store();
    let mut keys = Keyring::new()?;
    let id = keys.add_group("Shared")?;
    let mut left = Group::new(&keys, &id)?;
    let login = left.vault_mut().create_record("Account")?;
    let older = left.commit(&source)?.version;
    let set = left.codes_mut().issue(&login.owner, &["code"])?;
    let code = left.codes().inspect(&login.owner)?.codes[0].id.to_owned();
    let common = left.commit(&source)?.version;
    copy_at_rest(&a.0, &b.0);
    let mut right = Group::open(&keys, &id, &destination)?;
    for (group, store, title) in [
        (&mut left, &source, "First"),
        (&mut right, &destination, "Second"),
    ] {
        group.codes_mut().confirm_use(&login.owner, &set, &code)?;
        group.attach_external(store, &login, "guide", title.as_bytes())?;
        group.vault_mut().retitle(&login, title)?;
        group.commit(store)?;
    }
    for incorrect in [&older, left.version().unwrap(), right.version().unwrap()] {
        assert!(
            left.merge_saved(&source, &right, &destination, incorrect)
                .is_err()
        );
    }
    let SavedMerge::Conflicts(conflicts) =
        left.merge_saved(&source, &right, &destination, &common)?
    else {
        panic!("expected manual review");
    };
    assert!(conflicts.contains(&Conflict::Record(login.owner)));
    assert!(conflicts.contains(&Conflict::Files));
    assert!(conflicts.contains(&Conflict::Codes));
    assert_eq!(source.head(&id)?.as_deref(), left.version());
    assert_eq!(destination.head(&id)?.as_deref(), right.version());
    Ok(())
}

#[test]
fn missing_file_or_moved_destination_cannot_publish_a_reviewed_merge() -> Result<()> {
    let (a, source) = test_store();
    let (b, destination) = test_store();
    let mut keys = Keyring::new()?;
    let id = keys.add_group("Shared")?;
    let mut local = Group::new(&keys, &id)?;
    let account = local.vault_mut().create_record("Account")?;
    let common = local.commit(&source)?.version;
    copy_at_rest(&a.0, &b.0);
    let mut peer = Group::open(&keys, &id, &destination)?;
    let file = local.attach_external(&source, &account, "instructions", b"test")?;
    local.commit(&source)?;
    let SavedMerge::Merged(mut draft) = local.merge_saved(&source, &peer, &destination, &common)?
    else {
        panic!("expected a file-only draft");
    };
    let part =
        a.0.join(format!("{}.object", local.files.parts().next().unwrap()));
    let original = fs::read(&part).unwrap();
    fs::remove_file(&part).unwrap();
    assert!(draft.commit_from(&source, &destination).is_err());
    assert_eq!(destination.head(&id)?.as_deref(), Some(common.as_str()));
    assert_eq!(draft.pending_version(), None);
    fs::write(part, original).unwrap();
    peer.vault_mut().retitle(&account, "Changed")?;
    let advanced = peer.commit(&destination)?;
    assert_eq!(draft.commit_from(&source, &destination), Err(STALE));
    assert_eq!(
        destination.head(&id)?.as_deref(),
        Some(advanced.version.as_str())
    );
    let SavedMerge::Merged(mut reviewed) =
        local.merge_saved(&source, &peer, &destination, &common)?
    else {
        panic!("expected the fresh comparison to succeed");
    };
    let current = reviewed.vault().target(&account.owner)?;
    let second = reviewed.attach_external(&destination, &current, "local", b"already present")?;
    let change = reviewed.commit_from(&source, &destination)?;
    assert_eq!((change.changed_records, change.written_objects), (0, 3));
    let fresh = Group::open(&keys, &id, &destination)?;
    assert_eq!(
        fresh
            .read_external(&destination, &account.owner, &second)?
            .as_slice(),
        b"already present"
    );
    assert_eq!(
        fresh.vault().record_by_title("Changed")?.0.owner,
        account.owner
    );
    assert_eq!(
        fresh
            .read_external(&destination, &account.owner, &file)?
            .as_slice(),
        b"test"
    );
    Ok(())
}

#[test]
fn require_both_devices_to_adopt_a_merge_before_repeating_it() -> Result<()> {
    let (a, source) = test_store();
    let (b, target) = test_store();
    let mut keys = Keyring::new()?;
    let id = keys.add_group("Project")?;
    let mut laptop = Group::new(&keys, &id)?;
    let record = laptop.vault_mut().create_record("Note")?;
    let original = laptop.commit(&source)?.version;
    copy_at_rest(&a.0, &b.0);
    let file = laptop.attach_external(&source, &record, "first", b"first")?;
    laptop.commit(&source)?;
    let mut tablet = Group::open(&keys, &id, &target)?;
    assert_eq!(
        tablet.codes_mut().issue("missing", &["unused"]),
        Err("missing_login")
    );
    let SavedMerge::Merged(mut draft) = laptop.merge_saved(&source, &tablet, &target, &original)?
    else {
        panic!("unchanged tablet must be eligible");
    };
    let merged = draft.commit_from(&source, &target)?.version;
    let mut tablet = Group::open_pinned(&keys, &id, &target, &merged)?;
    tablet.detach_external(&record, &file)?;
    tablet.commit(&target)?;
    assert!(matches!(
        laptop.merge_saved(&source, &tablet, &target, &original),
        Err(STALE)
    ));
    assert!(matches!(
        tablet.merge_saved(&target, &laptop, &source, &original),
        Err(STALE)
    ));

    // Simulate a newly provisioned copy that adopted the reviewed merged version.
    let (c, adopted) = test_store();
    copy_at_rest(&b.0, &c.0);
    adopted.compare_exchange(&id, tablet.version(), &merged)?;
    let mut next = Group::open_pinned(&keys, &id, &adopted, &merged)?;
    next.vault_mut().retitle(&record, "Updated")?;
    assert!(matches!(
        next.merge_saved(&adopted, &tablet, &target, &merged),
        Err("unsaved_group")
    ));
    next.commit(&adopted)?;
    let SavedMerge::Merged(mut again) = next.merge_saved(&adopted, &tablet, &target, &merged)?
    else {
        panic!("expected to preserve the reviewed removal");
    };
    again.commit_from(&adopted, &target)?;
    let final_group = Group::open(&keys, &id, &target)?;
    assert!(final_group.external_files(&record.owner)?.is_empty());
    assert_eq!(
        final_group.vault().record_by_title("Updated")?.0.owner,
        record.owner
    );
    Ok(())
}
