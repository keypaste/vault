use crate::{
    scoped::{
        testing::{Memory, keys},
        *,
    },
    test_dir,
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};
use vault_base::STALE;
use vault_base::{INVALID, IO, Result, crypto};

#[derive(serde::Serialize, serde::Deserialize, Copy, Clone)]
struct Item {
    id: Id,
    password: Id,
    file: Id,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Saved {
    scope: Scope,
    personal: Vec<u8>,
    wrapped: Vec<u8>,
    signer: Vec<u8>,
    base: Checkpoint,
    left: Checkpoint,
    right: Checkpoint,
    first: Item,
    second: Item,
    edit: Item,
    deletion: Item,
}

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn factors() -> Factors<'static> {
    Factors::password(b"synthetic merge")
}

fn insert(group: &mut Group, store: &dyn Store, writer: &SigningKey, name: &str) -> Result<Item> {
    let mut row = Record::new(Search::new(name))?;
    let id = row.id();
    let password = row.add_field("Password", b"base")?;
    let file = group.attach(store, writer, &mut row, "report", b"base")?;
    group.put(store, writer, &row)?;
    Ok(Item { id, password, file })
}

fn change(
    group: &mut Group,
    store: &dyn Store,
    writer: &SigningKey,
    item: Item,
    name: &str,
) -> Result<Id> {
    let mut row = group.read(store, item.id)?;
    row.set_value(item.password, name.as_bytes())?;
    row.rename_field(item.password, name)?;
    group.replace_file(store, writer, &mut row, item.file, name.as_bytes())?;
    group.put(store, writer, &row)
}

fn fork(from: &Path, to: &Path) -> Result<DirectoryStore> {
    test_dir::create_test_dir(to);
    for entry in fs::read_dir(from).unwrap() {
        let file = entry.unwrap();
        if matches!(
            file.path().extension().and_then(|e| e.to_str()),
            Some("object" | "head")
        ) {
            fs::copy(file.path(), to.join(file.file_name())).unwrap();
        }
    }
    DirectoryStore::open(to)
}

fn save_two_offline_copies(dir: &Path) -> Result<()> {
    let (key, _, one) = keys()?;
    let two = SigningKey::generate()?;
    let writers = Writers::new(1, vec![one.writer(), two.writer()])?;
    let scope = key.scope();
    let left_path = dir.join("left");
    let right_path = dir.join("right");
    test_dir::create_test_dir(&left_path);
    let a = DirectoryStore::open(&left_path)?;
    let mut left = Group::new(key.clone(), writers.clone());
    let first = insert(&mut left, &a, &one, "first")?;
    let second = insert(&mut left, &a, &one, "second")?;
    let edit = insert(&mut left, &a, &one, "edit")?;
    let deletion = insert(&mut left, &a, &one, "deletion")?;
    let base = left.save(&a, &one)?;
    let b = fork(&left_path, &right_path)?;
    let mut right = Group::open(&b, key.clone(), writers, base)?;
    change(&mut left, &a, &one, first, "new first")?;
    change(&mut left, &a, &one, edit, "intermediate")?;
    left.save(&a, &one)?;
    change(&mut left, &a, &one, edit, "left version")?;
    change(&mut left, &a, &one, deletion, "still here")?;
    insert(&mut left, &a, &one, "added left")?;
    let left = left.save(&a, &one)?;
    change(&mut right, &b, &two, second, "new second")?;
    change(&mut right, &b, &two, edit, "right version")?;
    let mut trash = right.read(&b, deletion.id)?;
    let mut info = trash.metadata().clone();
    info.trash = Some(Trash {
        deleted_at: Some(1),
        original_folder: None,
    });
    trash.set_metadata(info)?;
    right.put(&b, &two, &trash)?;
    insert(&mut right, &b, &two, "added right")?;
    let right = right.save(&b, &two)?;
    let (personal_key, personal) = PersonalKey::create(scope.owner, scope.vault, &factors())?;
    let saved = Saved {
        scope,
        personal,
        wrapped: personal_key.wrap_group(&key)?,
        signer: personal_key.wrap_signer(&one)?,
        base,
        left,
        right,
        first,
        second,
        edit,
        deletion,
    };
    fs::write(dir.join("trusted"), serde_json::to_vec(&saved).unwrap()).unwrap();
    Ok(())
}

fn after_restart(dir: &Path) -> Result<()> {
    let saved: Saved = serde_json::from_slice(&fs::read(dir.join("trusted")).unwrap()).unwrap();
    let personal = PersonalKey::unlock(
        &saved.personal,
        saved.scope.owner,
        saved.scope.vault,
        &factors(),
    )?;
    let key = personal.open_group(&saved.wrapped, saved.scope)?;
    let signer = personal.open_signer(&saved.signer, saved.left.writer())?;
    drop(personal);
    let writers = Writers::new(1, vec![saved.left.writer(), saved.right.writer()])?;
    let mut expected = None;
    for (from, own, to, other) in [
        ("left", saved.left, "right", saved.right),
        ("right", saved.right, "left", saved.left),
    ] {
        let target = dir.join(format!("merged-{from}"));
        let store = fork(&dir.join(from), &target)?;
        let remote = DirectoryStore::open(&dir.join(to))?;
        let mut draft = Group::open(&store, key.clone(), writers.clone(), own)?;
        let competing = draft
            .merge_saved(&store, saved.base, &remote, other)?
            .conflicts;
        assert_eq!(competing.len(), 2);
        assert_eq!(store.head(&saved.scope.group.hex())?, Some(own.address()));
        let pin = draft.save(&store, &signer)?;
        assert_eq!(
            remote.head(&saved.scope.group.hex())?,
            Some(other.address())
        );
        drop((draft, store, remote));

        let store = DirectoryStore::open(&target)?;
        let mut joined = Group::open(&store, key.clone(), writers.clone(), pin)?;
        assert_eq!(joined.conflicts(&store)?, competing);
        if let Some(rows) = &expected {
            assert!(rows == &joined.rows);
        } else {
            expected = Some(joined.rows.clone());
        }
        assert_eq!(joined.len(), 6);
        assert_eq!(joined.records(&store, false)?.len(), 4);
        assert_eq!(
            joined
                .check_all(&store, |issue| panic!("{issue:?}"))?
                .issues,
            0
        );
        for (item, value) in [(saved.first, "new first"), (saved.second, "new second")] {
            let row = joined.read(&store, item.id)?;
            assert_eq!(row.value(item.password)?, value.as_bytes());
            assert_eq!(
                joined.read_file(&store, &row, item.file)?.as_slice(),
                value.as_bytes()
            );
        }
        for name in ["added left", "added right"] {
            assert_eq!(joined.search(&store, name)?.len(), 1);
        }
        for name in ["edit", "deletion"] {
            assert!(joined.search(&store, name)?.is_empty());
        }
        assert_eq!(
            joined
                .rotate(&store, &signer, writers.clone(), Disclosure::Current)
                .err(),
            Some(CONFLICT)
        );
        assert_eq!(
            reused_passwords(&[(&joined, &store)], |_, _, _| true),
            Err(CONFLICT)
        );
        #[cfg(feature = "keepass-exchange")]
        assert_eq!(
            exchange::Export::preview(&joined, &store).err(),
            Some(CONFLICT)
        );

        let mut decisions = vec![];
        for conflict in competing {
            let id = conflict.record;
            let item = if id == saved.edit.id {
                saved.edit
            } else {
                assert_eq!(id, saved.deletion.id);
                saved.deletion
            };
            assert_eq!(conflict.revisions.len(), 2);
            let first = conflict.revisions[0];
            assert_eq!(joined.read(&store, id).err(), Some(CONFLICT));
            assert_eq!(joined.current(&store, id), Err(CONFLICT));
            assert_eq!(
                joined.check_reference(
                    &store,
                    Reference {
                        group: saved.scope.group,
                        record: id,
                        field: Some(item.password)
                    }
                ),
                Err(CONFLICT)
            );
            assert_eq!(
                joined.with_value(&store, id, first, item.password, |_| ()),
                Err(CONFLICT)
            );
            let mut chosen = None;
            let mut authors = vec![];
            for &version in &conflict.revisions {
                let row = joined.read_version(&store, id, version)?;
                assert_eq!(joined.put(&store, &signer, &row), Err(CONFLICT));
                let writer = joined.author(&store, id, version)?;
                authors.push(writer);
                let by_right = writer == saved.right.writer();
                if by_right {
                    chosen = Some(version);
                }
                let value = match (id == saved.edit.id, by_right) {
                    (true, true) => "right version",
                    (true, false) => "left version",
                    (false, true) => "base",
                    (false, false) => "still here",
                };
                assert_eq!(
                    row.metadata().trash.is_some(),
                    id == saved.deletion.id && by_right
                );
                assert_eq!(row.value(item.password)?, value.as_bytes());
                assert_eq!(
                    joined.read_file(&store, &row, item.file)?.as_slice(),
                    value.as_bytes()
                );
            }
            assert!(
                authors.contains(&saved.left.writer()) && authors.contains(&saved.right.writer())
            );
            let mut incomplete = conflict.clone();
            incomplete.revisions.pop();
            assert_eq!(
                joined.resolve_conflict(&store, &signer, &incomplete, first),
                Err(STALE)
            );
            decisions.push((conflict, chosen.unwrap()));
        }
        for (conflict, choice) in decisions {
            let first = conflict.revisions[0];
            let id = conflict.record;
            joined.resolve_conflict(&store, &signer, &conflict, choice)?;
            assert_eq!(
                joined.resolve_conflict(&store, &signer, &conflict, first),
                Err(STALE)
            );
            let history = joined.history(&store, id)?;
            assert!(conflict.revisions.iter().all(|v| history.contains(v)));
        }
        let resolved = joined.save(&store, &signer)?;
        drop(joined);
        let final_copy = Group::open(&store, key.clone(), writers.clone(), resolved)?;
        assert!(final_copy.conflicts(&store)?.is_empty());
        let row = final_copy.read(&store, saved.edit.id)?;
        assert_eq!(row.value(saved.edit.password)?, b"right version");
        assert!(
            row.former_field_names(saved.edit.password)?
                .iter()
                .any(|s| s == "left version")
        );
        assert_eq!(final_copy.records(&store, true)?, vec![saved.deletion.id]);
        assert_eq!(final_copy.history(&store, saved.edit.id)?.len(), 4);
    }
    Ok(())
}

#[test]
fn both_orders_reopen_after_offline_changes() -> Result<()> {
    if let Some(path) = std::env::var_os("VAULT_TEST_JOIN") {
        return after_restart(Path::new(&path));
    }
    crypto::init()?;
    let dir = Scratch(std::env::temp_dir().join(format!("copies-{}", crypto::identifier())));
    test_dir::create_test_dir(&dir.0);
    save_two_offline_copies(&dir.0)?;
    let run = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "scoped::merge::tests::both_orders_reopen_after_offline_changes",
            "--test-threads=1",
        ])
        .env("VAULT_TEST_JOIN", &dir.0)
        .output()
        .unwrap();
    assert!(run.status.success(), "{run:?}");
    assert!(String::from_utf8_lossy(&run.stdout).contains("1 passed"));
    Ok(())
}

fn duplicate(source: &Memory) -> Memory {
    let store = Memory::default();
    *store.heads.borrow_mut() = source.heads.borrow().clone();
    *store.objects.borrow_mut() = source.objects.borrow().clone();
    store
}

#[test]
fn an_unpublished_page_cannot_complete_a_saved_peer() -> Result<()> {
    let (key, writers, signer) = keys()?;
    let source = Memory::default();
    let mut group = Group::new_paged(key.clone(), writers.clone());
    let base = group.save(&source, &signer)?;
    let local = duplicate(&source);
    insert(&mut group, &source, &signer, "added offline")?;
    let incoming = group.save(&source, &signer)?;
    source.reads.borrow_mut().clear();
    Group::open(&source, key.clone(), writers.clone(), incoming)?;
    let reads = source.reads.borrow();
    let [_, page] = reads.as_slice() else {
        panic!("expected one current page")
    };
    let dir = Scratch(std::env::temp_dir().join(format!("pending-{}", crypto::identifier())));
    test_dir::create_test_dir(&dir.0);
    let peer = FileStore::open(&dir.0.join("peer"))?;
    for (id, packet) in source.objects.borrow().iter() {
        if id != page {
            peer.put(id, packet)?;
        }
    }
    peer.compare_exchange(&group.scope().group.hex(), None, &incoming.address())?;
    peer.put(page, &source.objects.borrow()[page])?;
    let mut receiver = Group::open(&local, key, writers, base)?;
    assert_eq!(receiver.merge_saved(&local, base, &peer, incoming), Err(IO));
    assert!(!receiver.is_dirty());
    Ok(())
}

#[test]
fn same_tip_repairs_a_missing_file_durably_even_after_abandoned_staging() -> Result<()> {
    let (key, writers, signer) = keys()?;
    let peer = Memory::default();
    let mut original = Group::new_paged(key.clone(), writers.clone());
    let item = insert(&mut original, &peer, &signer, "with file")?;
    let base = original.save(&peer, &signer)?;
    let file = original.read(&peer, item.id)?.files()[0].ticket.parts()[0].hex();
    let dir = Scratch(std::env::temp_dir().join(format!("repair-{}", crypto::identifier())));
    test_dir::create_test_dir(&dir.0);
    let path = dir.0.join("copy");
    let saved = {
        let package = FileStore::open(&path)?;
        for (address, packet) in peer.objects.borrow().iter() {
            if *address != file {
                package.put(address, packet)?;
            }
        }
        package.compare_exchange(&key.scope().group.hex(), None, &base.address())?;
        assert_eq!(package.get(&file), Err(IO));
        package.put(&file, &peer.get(&file)?)?;
        assert_eq!(package.get_published(&file), Err(IO));
        let mut local = Group::open(&package, key.clone(), writers.clone(), base)?;
        local.merge_saved(&package, base, &peer, base)?;
        assert!(local.is_dirty());
        local.save(&package, &signer)?
    };
    drop(peer);
    let package = FileStore::open(&path)?;
    let local = Group::open(&package, key, writers, saved)?;
    let record = local.read(&package, item.id)?;
    assert_eq!(&**local.read_file(&package, &record, item.file)?, b"base");
    Ok(())
}

#[test]
fn equal_tips_must_retain_the_base_record_and_version() -> Result<()> {
    let original = Memory::default();
    let (key, writers, signer) = keys()?;
    let mut group = Group::new(key.clone(), writers.clone());
    let item = insert(&mut group, &original, &signer, "initial")?;
    let base = group.save(&original, &signer)?;

    let check = |edit: fn(&mut Group), expected| -> Result<()> {
        let store = duplicate(&original);
        let mut copy = Group::open(&store, key.clone(), writers.clone(), base)?;
        change(&mut copy, &store, &signer, item, "edited")?;
        edit(&mut copy);
        let tip = copy.save(&store, &signer)?;
        let peer = duplicate(&store);
        assert_eq!(copy.merge_saved(&store, base, &peer, tip), expected);
        assert!(!copy.is_dirty());
        assert_eq!(copy.checkpoint(), Some(tip));
        assert_eq!(store.heads, peer.heads);
        assert!(store.objects == peer.objects);
        Ok(())
    };
    check(|_| {}, Ok(MergeReport::default()))?;
    check(|copy| copy.rows[0].history.clear(), Err(INVALID))?;
    check(|copy| copy.rows.clear(), Err(INVALID))
}

#[test]
fn damaged_files_unrelated_histories_and_stale_heads_leave_the_receiver_intact() -> Result<()> {
    let store = Memory::default();
    let (key, writers, signer) = keys()?;
    let mut group = Group::new(key.clone(), writers.clone());
    let item = insert(&mut group, &store, &signer, "initial")?;
    let base = group.save(&store, &signer)?;
    let peer = duplicate(&store);
    let mut other = Group::open(&peer, key.clone(), writers.clone(), base)?;
    change(&mut other, &peer, &signer, item, "edited")?;
    let incoming = other.save(&peer, &signer)?;
    let file = other.read(&peer, item.id)?.files()[0].ticket.parts()[0].hex();
    let missing = peer.objects.borrow_mut().remove(&file).unwrap();
    assert_eq!(group.merge_saved(&store, base, &peer, base), Err(STALE));
    assert_eq!(group.merge_saved(&store, base, &peer, incoming), Err(IO));
    assert!(!group.is_dirty());
    assert_eq!(group.checkpoint(), Some(base));
    assert_eq!(group.read(&store, item.id)?.value(item.password)?, b"base");
    assert_eq!(store.head(&key.scope().group.hex())?, Some(base.address()));

    peer.put(&file, &missing)?;
    let unrelated = Memory::default();
    let mut different = Group::new(key.clone(), writers.clone());
    let unrelated_tip = different.save(&unrelated, &signer)?;
    assert_eq!(
        group.merge_saved(&store, base, &unrelated, unrelated_tip),
        Err("missing_common_ancestor")
    );
    assert!(
        group
            .merge_saved(&store, base, &peer, incoming)?
            .conflicts
            .is_empty()
    );
    assert_eq!(group.merge_saved(&store, base, &peer, incoming), Err(STALE));
    group.save(&store, &signer)?;
    drop(peer);
    assert_eq!(
        group.read(&store, item.id)?.value(item.password)?,
        b"edited"
    );
    assert_eq!(
        group.check_all(&store, |issue| panic!("{issue:?}"))?.issues,
        0
    );
    Ok(())
}

#[test]
fn stored_links_report_a_replacement_and_trashed_target_without_rebinding() -> Result<()> {
    let original = Memory::default();
    let (key, writers, signer) = keys()?;
    let mut group = Group::new(key.clone(), writers.clone());
    let target = insert(&mut group, &original, &signer, "linked")?;
    let gone = insert(&mut group, &original, &signer, "deleted")?;
    let base = group.save(&original, &signer)?;
    let left = duplicate(&original);
    let right = duplicate(&original);
    let mut links = Record::new(Search::new("saved configuration"))?;
    for (label, item) in [("endpoint", target), ("removed", gone)] {
        let field = links.add_field(label, b"")?;
        let mut info = FieldInfo::new(FieldType::Reference);
        info.reference = Some(Reference {
            group: key.scope().group,
            record: item.id,
            field: Some(item.password),
        });
        links.set_field_info(field, info)?;
    }
    let mut a = Group::open(&left, key.clone(), writers.clone(), base)?;
    a.put(&left, &signer, &links)?;
    let first = a.save(&left, &signer)?;
    assert!(a.review(&left)?.references.is_empty());
    let mut b = Group::open(&right, key.clone(), writers.clone(), base)?;
    let mut changed = b.read(&right, target.id)?;
    changed.remove_field(target.password)?;
    let fresh = changed.add_field("Password", b"different")?;
    assert_ne!(fresh, target.password);
    b.put(&right, &signer, &changed)?;
    let mut deleted = b.read(&right, gone.id)?;
    let mut meta = deleted.metadata().clone();
    meta.trash = Some(Trash {
        deleted_at: None,
        original_folder: None,
    });
    deleted.set_metadata(meta)?;
    b.put(&right, &signer, &deleted)?;
    let second = b.save(&right, &signer)?;
    let mut outcome = None;
    for (source, own, peer, other) in [
        (&left, first, &right, second),
        (&right, second, &left, first),
    ] {
        let store = duplicate(source);
        let mut receiver = Group::open(&store, key.clone(), writers.clone(), own)?;
        let report = receiver.merge_saved(&store, base, peer, other)?;
        assert!(report.conflicts.is_empty());
        assert_eq!(report.references.len(), 2);
        assert!(
            report
                .references
                .iter()
                .any(|i| i.target.field == Some(target.password) && i.reason == "broken_field")
        );
        assert!(
            report
                .references
                .iter()
                .any(|i| i.target.record == gone.id && i.reason == "record_in_trash")
        );
        let saved = receiver.save(&store, &signer)?;
        let fresh = Group::open(&store, key.clone(), writers.clone(), saved)?;
        let retained = fresh.read(&store, links.id())?;
        for broken in &report.references {
            let Link::Field(id) = broken.link else {
                panic!()
            };
            assert_eq!(retained.field_info(id)?.reference, Some(broken.target));
            assert_eq!(
                fresh.check_reference(&store, broken.target),
                Err(broken.reason)
            );
        }
        if let Some(other) = outcome {
            assert_eq!(report, other);
        }
        outcome = Some(report);
    }
    Ok(())
}

#[test]
fn ambiguous_ids_on_two_unchosen_tips_require_exact_consent() -> Result<()> {
    let original = Memory::default();
    let (key, writers, signer) = keys()?;
    let mut group = Group::new(key.clone(), writers.clone());
    let mut row = Record::new(Search::new("example"))?;
    let shared = row.add_field("shared", b"base")?;
    let reserved = row.add_field("reserved", b"base")?;
    group.put(&original, &signer, &row)?;
    let base = group.save(&original, &signer)?;
    let store = duplicate(&original);
    let mut chosen = group.read(&store, row.id())?;
    chosen.set_value(shared, b"chosen")?;
    let mut metadata = chosen.metadata().clone();
    metadata.retired_ids.push("reserved".to_owned());
    chosen.set_metadata(metadata)?;
    let choice = group.put(&store, &signer, &chosen)?;
    group.save(&store, &signer)?;

    for label in ["first", "second"] {
        let peer = duplicate(&original);
        let mut other = Group::open(&peer, key.clone(), writers.clone(), base)?;
        let mut prior = other.read(&peer, row.id())?;
        let distinct = prior.add_field(label, b"")?;
        let mixed = prior.add_field("mixed", b"")?;
        for (field, name) in [
            (distinct, "ambiguous"),
            (shared, "same"),
            (reserved, "reserved"),
            (mixed, "mixed"),
        ] {
            let mut info = FieldInfo::new(FieldType::Text);
            info.external_id = Some(name.to_owned());
            prior.set_field_info(field, info)?;
        }
        if label == "second" {
            prior.remove_field(mixed)?;
        }
        other.put(&peer, &signer, &prior)?;
        let incoming = other.save(&peer, &signer)?;
        group.merge_saved(&store, base, &peer, incoming)?;
        group.save(&store, &signer)?;
    }

    let review = group.conflicts(&store)?[0].clone();
    assert_eq!(review.revisions.len(), 3);
    assert_eq!(
        group.resolve_conflict(&store, &signer, &review, choice),
        Err("external_id_conflict")
    );
    for only in ["ambiguous", "mixed"] {
        assert_eq!(
            group.resolve_retiring(&store, &signer, &review, choice, &[only]),
            Err("external_id_conflict")
        );
    }
    for extra in ["ambiguous", "same", "reserved"] {
        let retire = ["ambiguous", "mixed", extra];
        assert_eq!(
            group.resolve_retiring(&store, &signer, &review, choice, &retire),
            Err(vault_base::INVALID)
        );
    }
    assert!(!group.is_dirty());
    group.resolve_retiring(&store, &signer, &review, choice, &["mixed", "ambiguous"])?;
    let pin = group.save(&store, &signer)?;
    let resolved = Group::open(&store, key, writers, pin)?;
    let row = resolved.read(&store, row.id())?;
    assert_eq!(row.value(shared)?, b"chosen");
    assert_eq!(
        row.metadata().retired_ids,
        ["reserved", "ambiguous", "mixed", "same"]
    );
    Ok(())
}

#[test]
fn full_rotation_keeps_unresolved_history_and_ambiguous_ids_require_retirement() -> Result<()> {
    let store = Memory::default();
    let (key, writers, signer) = keys()?;
    let mut group = Group::new(key.clone(), writers.clone());
    let item = insert(&mut group, &store, &signer, "example")?;
    let base = group.save(&store, &signer)?;
    let peer = duplicate(&store);
    let mut other = Group::open(&peer, key.clone(), writers.clone(), base)?;
    for (copy, source, name) in [(&mut group, &store, "first"), (&mut other, &peer, "second")] {
        let mut row = copy.read(source, item.id)?;
        let field = row.add_field(name, name.as_bytes())?;
        let mut info = FieldInfo::new(FieldType::Secret);
        info.external_id = Some("reserved".to_owned());
        row.set_field_info(field, info)?;
        copy.put(source, &signer, &row)?;
        copy.save(source, &signer)?;
    }
    group.merge_saved(&store, base, &peer, other.checkpoint().unwrap())?;
    let unresolved = group.save(&store, &signer)?;
    let archive = Archive::open(&store, key.clone(), writers.clone(), unresolved)?;
    let before = archive.conflicts()?[0].clone();
    assert_eq!(archive.versions(item.id)?.len(), 3);
    for revision in &before.revisions {
        archive.read(item.id, *revision)?;
    }
    let mut renewed = group.rotated(&store, &signer, writers.clone(), &signer, Disclosure::All)?;
    let fresh_key = renewed.key.clone();
    let pin = renewed.save(&store, &signer)?;
    drop(renewed);
    assert!(Group::open(&store, key, writers.clone(), pin).is_err());
    let renewed = Group::open(&store, fresh_key.clone(), writers.clone(), pin)?;
    let review = renewed.conflicts(&store)?[0].clone();
    assert_eq!(review.revisions.len(), 2);
    assert!(
        review
            .revisions
            .iter()
            .all(|id| !before.revisions.contains(id))
    );
    assert_eq!(renewed.history(&store, item.id)?.len(), 1);
    for &choice in &review.revisions {
        let local = duplicate(&store);
        let mut resolved = Group::open(&local, fresh_key.clone(), writers.clone(), pin)?;
        assert_eq!(
            resolved.resolve_conflict(&local, &signer, &review, choice),
            Err("external_id_conflict")
        );
        assert!(!resolved.is_dirty());
        let snapshot =
            resolved.resolve_retiring(&local, &signer, &review, choice, &["reserved"])?;
        resolved.save(&local, &signer)?;
        let row = resolved.read_version(&local, item.id, snapshot)?;
        assert_eq!(row.metadata().retired_ids, ["reserved"]);
        assert_eq!(
            row.imported_ids().collect::<Vec<_>>(),
            vec![("reserved", None)]
        );
        assert_eq!(resolved.history(&local, item.id)?.len(), 3);
        assert!(
            resolved
                .rotate(&local, &signer, writers.clone(), Disclosure::Current)
                .is_ok()
        );
    }
    Ok(())
}

#[test]
fn a_second_merge_can_reach_the_base_through_the_other_parent_after_rotation() -> Result<()> {
    let store = Memory::default();
    let (key, writers, signer) = keys()?;
    let mut group = Group::new(key, writers.clone());
    let first = insert(&mut group, &store, &signer, "one")?;
    let second = insert(&mut group, &store, &signer, "two")?;
    group.save(&store, &signer)?;
    let mut current = group.rotated(&store, &signer, writers.clone(), &signer, Disclosure::All)?;
    let start = current.save(&store, &signer)?;
    let remote = duplicate(&store);
    let mut b = Group::open(&remote, current.key.clone(), writers.clone(), start)?;
    change(&mut b, &remote, &signer, first, "common")?;
    let middle = b.save(&remote, &signer)?;
    let third = duplicate(&remote);
    let mut c = Group::open(&third, current.key.clone(), writers.clone(), middle)?;
    change(&mut c, &third, &signer, second, "from third")?;
    let c_tip = c.save(&third, &signer)?;
    change(&mut b, &remote, &signer, first, "from second")?;
    let b_tip = b.save(&remote, &signer)?;
    current.merge_saved(&store, start, &remote, b_tip)?;
    let saved = current.save(&store, &signer)?;
    let mut merged = Group::open(&store, current.key.clone(), writers, saved)?;
    assert!(
        merged
            .merge_saved(&store, middle, &third, c_tip)?
            .conflicts
            .is_empty()
    );
    let final_pin = merged.save(&store, &signer)?;
    assert_eq!(
        merged.read(&store, first.id)?.value(first.password)?,
        b"from second"
    );
    assert_eq!(
        merged.read(&store, second.id)?.value(second.password)?,
        b"from third"
    );
    merged.merge_saved(&store, middle, &third, c_tip)?;
    assert!(!merged.is_dirty());
    assert_eq!(merged.save(&store, &signer)?, final_pin);
    Ok(())
}
