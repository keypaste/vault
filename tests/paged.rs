#![cfg(feature = "scoped")]

#[path = "../examples/support/memory.rs"]
mod memory;

use memory::Memory;
use std::{fs, path::PathBuf};
use vault::{Result, recovery::STALE, scoped::*};

#[test]
fn long_history_survives_offline_conflict_resolution_edit_and_restore() -> Result<()> {
    check_long_history(Format::Scoped4)?;
    check_long_history(Format::Scoped5)?;
    check_long_history(Format::CompactLogin)?;
    #[cfg(vault_lab_zstd)]
    check_long_history(Format::CompactZstd)?;
    Ok(())
}

fn check_long_history(format: Format) -> Result<()> {
    let local = Memory::default();
    let key = GroupKey::generate(Id::random()?, Id::random()?)?;
    let one = SigningKey::generate()?;
    let two = SigningKey::generate()?;
    let writers = Writers::new(1, vec![one.writer(), two.writer()])?;
    let open = |store: &Memory, pin| Group::open(store, key.clone(), writers.clone(), pin);

    let mut draft = Group::with_format(key.clone(), writers.clone(), format);
    let mut search = Search::new("counter");
    search.usernames.push("user@example.test".into());
    let mut row = Record::new(search)?;
    let id = row.id();
    let username = row.add_field("UserName", b"user@example.test")?;
    let field = row.add_field("Password", b"first")?;
    let mut expected = vec![draft.put(&local, &one, &row)?];
    let edit = |group: &mut Group, store: &Memory, writer: &SigningKey, value: &[u8]| {
        let mut row = group.read(store, id)?;
        row.set_value(field, value)?;
        group.put(store, writer, &row)
    };
    for i in 1..=257u16 {
        let signer = if i % 3 == 0 { &two } else { &one };
        expected.push(edit(&mut draft, &local, signer, &i.to_le_bytes())?);
    }

    let target = Reference {
        group: key.scope().group,
        record: id,
        field: Some(field),
    };
    let mut source = Record::new(Search::new("link"))?;
    let link = source.add_field("counter", b"")?;
    let mut info = FieldInfo::new(FieldType::Reference);
    info.reference = Some(target);
    source.set_field_info(link, info)?;
    draft.put(&local, &one, &source)?;
    let capacity = draft.capacity(&local, id)?;
    let base = draft.save(&local, &one)?;
    drop(draft);

    let peer = local.clone();
    let offline = |store: &Memory, writer: &SigningKey, value: &[u8]| -> Result<_> {
        let mut copy = open(store, base)?;
        assert!(copy.is_paged());
        assert_eq!(copy.capacity(store, id)?, capacity);
        assert_eq!(copy.history(store, id)?, &expected[..257]);
        assert_eq!(copy.current(store, id)?, expected[257]);
        let revision = edit(&mut copy, store, writer, value)?;
        Ok((copy.save(store, writer)?, revision))
    };
    let (ours, left) = offline(&local, &one, b"left")?;
    let (theirs, right) = offline(&peer, &two, b"right")?;
    let mut group = open(&local, ours)?;
    let report = group.merge_saved(&local, base, &peer, theirs)?;
    let mut tips = vec![left, right];
    tips.sort_unstable();
    let reviewed = Conflict {
        record: id,
        revisions: tips,
    };
    assert_eq!(report.conflicts, std::slice::from_ref(&reviewed));
    assert_eq!(
        report.references,
        [ReferenceIssue {
            record: source.id(),
            link: Link::Field(link),
            target,
            reason: CONFLICT,
        }]
    );
    drop(peer);

    let reopen = |mut draft: Group| {
        let saved = draft.save(&local, &one)?;
        drop(draft);
        open(&local, saved)
    };
    let mut group = reopen(group)?;
    assert_eq!(group.review(&local)?, report);
    assert_eq!(group.history(&local, id)?, expected);
    assert_eq!(group.current(&local, id), Err(CONFLICT));
    assert_eq!(group.check_reference(&local, target), Err(CONFLICT));
    let incomplete = Conflict {
        record: id,
        revisions: vec![right],
    };
    assert_eq!(
        group.resolve_conflict(&local, &one, &incomplete, right),
        Err(STALE)
    );
    let resolution = group.resolve_conflict(&local, &one, &reviewed, right)?;
    expected.extend(reviewed.revisions);

    let mut group = reopen(group)?;
    assert_eq!(group.check_reference(&local, target)?, resolution);
    assert_eq!(group.read(&local, id)?.value(field)?, b"right");
    let edited = edit(&mut group, &local, &one, b"later")?;
    expected.push(resolution);
    let mut group = reopen(group)?;
    let restored = group.restore(&local, &one, id, edited, expected[0])?;
    expected.push(edited);

    let group = reopen(group)?;
    assert_eq!(group.review(&local)?, MergeReport::default());
    assert_eq!(group.history(&local, id)?, expected);
    assert_eq!(group.check_reference(&local, target)?, restored);
    let current = group.read(&local, id)?;
    assert_eq!(current.value(field)?, b"first");
    assert_eq!(current.value(username)?, b"user@example.test");
    assert!(current.search() == row.search());
    let inspection = group.check_all(&local, |issue| panic!("{issue:?}"))?;
    assert_eq!(inspection.revisions, expected.len() + 2);
    for (version, value) in [(left, "left"), (right, "right"), (edited, "later")] {
        assert_eq!(
            group.read_version(&local, id, version)?.value(field)?,
            value.as_bytes()
        );
    }
    assert_eq!(group.format(), format);
    assert_eq!(group.author(&local, id, right)?, two.writer());
    for position in [63, 64, 65, 126, 255, 256] {
        let writer = if position % 3 == 0 { &two } else { &one };
        assert_eq!(
            group.author(&local, id, expected[position])?,
            writer.writer()
        );
    }
    Ok(())
}

struct PrivateDir(PathBuf);

impl PrivateDir {
    fn new() -> Result<Self> {
        let path = std::env::temp_dir().join(format!("vault-paged-{}", Id::random()?.hex()));
        let builder = &mut fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path).unwrap();
        Ok(Self(path))
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn a_profile_conversion_reopens_both_file_versions_in_the_other_store() -> Result<()> {
    for from_file in [false, true] {
        let directory = PrivateDir::new()?;
        let package = PrivateDir::new()?;
        let path = package.0.join("sample.vault");
        let open = |as_file| -> Result<Box<dyn Store>> {
            if as_file {
                Ok(Box::new(FileStore::open(&path)?))
            } else {
                Ok(Box::new(DirectoryStore::open(&directory.0)?))
            }
        };
        let (owner, vault) = (Id::random()?, Id::random()?);
        let factors = Factors::password(b"sample transfer");
        let source = open(from_file)?;
        let (mut root, id) = OwnedVault::create(source.as_ref(), owner, vault, &factors)?;
        root.publish()?;
        let (writer, mut groups) = root.unlock(&factors, &[id])?;
        let mut row = Record::new(Search::new("Two attachments"))?;
        let record = row.id();
        let file = groups[0].attach(&root, &writer, &mut row, "picture", b"prior bytes")?;
        let first_file = row.attachments().next().unwrap().1;
        let first = groups[0].put(&root, &writer, &row)?;
        root.save(&mut groups[0], &writer)?;
        let mut row = groups[0].read(&root, record)?;
        let second_file = groups[0].replace_file(&root, &writer, &mut row, file, b"new bytes")?;
        let second = groups[0].put(&root, &writer, &row)?;
        let original = root.save(&mut groups[0], &writer)?;
        let mut replacements = std::collections::HashMap::new();
        let pin = {
            let target = open(!from_file)?;
            let journal = |prepared: Prepared| {
                assert_eq!(prepared.base, None);
                assert_eq!(prepared.namespace, vault);
                assert_eq!(source.head(&vault.hex())?, Some(original.address()));
                Ok(())
            };
            let mut staged = root.migrate_to_compact(target.as_ref(), &factors, |change| {
                replacements.insert(change.previous.version(), change.replacement.version());
                Ok(())
            })?;
            staged.journal(&journal);
            assert_eq!(target.head(&vault.hex())?, None);
            staged.publish()?
        };
        assert_eq!(replacements.len(), 2);
        drop((writer, groups, root));
        drop(source);
        for (as_file, pin, profile, before, after) in [
            (from_file, original, Format::Scoped3, first, second),
            (
                !from_file,
                pin,
                Format::CompactLogin,
                replacements[&first],
                replacements[&second],
            ),
        ] {
            let store = open(as_file)?;
            let root = OwnedVault::open(store.as_ref(), owner, vault, pin)?;
            let (_, groups) = root.unlock(&factors, &[id])?;
            let group = &groups[0];
            assert_eq!(group.format(), profile);
            assert_eq!(group.history(&root, record)?, [before]);
            assert_eq!(group.current(&root, record)?, after);
            for (revision, version, data) in [
                (before, first_file, b"prior bytes".as_slice()),
                (after, second_file, b"new bytes".as_slice()),
            ] {
                let row = group.read_version(&root, record, revision)?;
                assert_eq!(row.attachments().next().unwrap().1, version);
                assert_eq!(group.read_file(&root, &row, file)?.as_slice(), data);
                assert_eq!(group.file_author(&root, &row, file)?, original.writer());
            }
        }
    }
    Ok(())
}

#[test]
fn directory_and_file_copies_edit_and_restore_independently() -> Result<()> {
    let directory = PrivateDir::new()?;
    let package = PrivateDir::new()?;
    let path = package.0.join("sample.vault");
    let owner = Id::random()?;
    let vault = Id::random()?;
    let factors = Factors::password(b"public synthetic sample");
    let mut row = Record::new(Search::new("sample"))?;
    let id = row.id();
    let field = row.add_field("value", b"before")?;

    let (group, file, first, base) = {
        let store = DirectoryStore::open(&directory.0)?;
        let (mut root, group) = OwnedVault::create_paged(&store, owner, vault, &factors)?;
        root.publish()?;
        let (writer, mut groups) = root.unlock(&factors, &[group])?;
        let draft = &mut groups[0];
        let file = draft.attach(&root, &writer, &mut row, "sample", b"original file")?;
        let first = draft.put(&root, &writer, &row)?;
        let saved = root.save(draft, &writer)?;
        let copied = root.copy_to(&FileStore::open(&path)?, &factors)?;
        assert_eq!(copied, saved);
        (group, file, first, saved)
    };

    let change = |store: &dyn Store, value: &[u8]| -> Result<_> {
        let mut root = OwnedVault::open(store, owner, vault, base)?;
        let (writer, mut groups) = root.unlock(&factors, &[group])?;
        let draft = &mut groups[0];
        assert!(draft.is_paged());
        let mut row = draft.read(&root, id)?;
        row.set_value(field, value)?;
        draft.replace_file(&root, &writer, &mut row, file, value)?;
        let edit = draft.put(&root, &writer, &row)?;
        root.save(draft, &writer)?;
        let restored = draft.restore(&root, &writer, id, edit, first)?;
        Ok((root.save(draft, &writer)?, edit, restored))
    };
    let local = change(&DirectoryStore::open(&directory.0)?, b"directory")?;
    let portable = change(&FileStore::open(&path)?, b"package")?;
    assert_ne!(local.0, portable.0);

    let check = |store: &dyn Store, (pin, edit, restored), value: &[u8]| -> Result<()> {
        assert_eq!(
            OwnedVault::open(store, owner, vault, base).err(),
            Some(STALE)
        );
        let root = OwnedVault::open(store, owner, vault, pin)?;
        let (_, groups) = root.unlock(&factors, &[group])?;
        let view = &groups[0];
        assert!(view.is_paged());
        assert_eq!(view.current(&root, id)?, restored);
        assert_eq!(view.history(&root, id)?, [first, edit]);
        let current = view.read(&root, id)?;
        assert_eq!(current.value(field)?, b"before");
        assert_eq!(
            view.read_file(&root, &current, file)?.as_slice(),
            b"original file"
        );
        let past = view.read_version(&root, id, edit)?;
        assert_eq!(past.value(field)?, value);
        assert_eq!(view.read_file(&root, &past, file)?.as_slice(), value);
        Ok(())
    };
    check(&DirectoryStore::open(&directory.0)?, local, b"directory")?;
    let saved = FileStore::open(&path)?;
    check(&saved, portable, b"package")?;

    let exported = PrivateDir::new()?;
    let root = OwnedVault::open(&saved, owner, vault, portable.0)?;
    assert_eq!(
        root.copy_to(&DirectoryStore::open(&exported.0)?, &factors)?,
        portable.0
    );
    check(&DirectoryStore::open(&exported.0)?, portable, b"package")
}

#[test]
fn file_rotation_checks_the_staged_index_and_keeps_the_old_generation_explicit() -> Result<()> {
    let private = PrivateDir::new()?;
    let path = private.0.join("rotating.vault");
    let key = GroupKey::generate(Id::random()?, Id::random()?)?;
    let signer = SigningKey::generate()?;
    let writers = Writers::new(1, vec![signer.writer()])?;
    let scope = key.scope();
    let (personal, _) =
        PersonalKey::create(scope.owner, scope.vault, &Factors::password(b"sample only"))?;
    let row = Record::new(Search::new("original"))?;
    let id = row.id();
    let (first, prior, grant, next_scope, after) = {
        let file = FileStore::open(&path)?;
        let mut draft = Group::new_paged(key.clone(), writers.clone());
        let first = draft.put(&file, &signer, &row)?;
        let mut edited = draft.read(&file, id)?;
        edited.set_search(Search::new("later"))?;
        draft.put(&file, &signer, &edited)?;
        let prior = draft.save(&file, &signer)?;
        let mut rotation = draft.rotate(&file, &signer, writers.clone(), Disclosure::All)?;
        let grant = rotation.wrap_local(&personal)?;
        let next_scope = rotation.scope();
        let after = rotation.publish(&file, &signer, &personal, &grant)?;
        (first, prior, grant, next_scope, after)
    };
    let file = FileStore::open(&path)?;
    let new_key = personal.open_group(&grant, next_scope)?;
    let reopened = Group::open(&file, new_key, writers.clone(), after)?;
    assert!(reopened.is_paged());
    assert_eq!(reopened.search(&file, "later")?, [id]);
    let history = reopened.history(&file, id)?;
    assert_eq!(history.len(), 1);
    assert_ne!(history[0], first);
    assert_eq!(
        reopened.read_version(&file, id, history[0])?.search().title,
        "original"
    );
    let archive = Archive::open(&file, key, writers, prior)?;
    assert_eq!(archive.read(id, first)?.search().title, "original");
    Ok(())
}

#[test]
fn cbor_rotation_preserves_conflicts_history_and_shared_file_contents() -> Result<()> {
    check_rotation(Format::CborRecords)?;
    check_rotation(Format::Scoped5)?;
    check_rotation(Format::CompactLogin)?;
    #[cfg(vault_lab_zstd)]
    check_rotation(Format::CompactZstd)?;
    Ok(())
}

fn check_rotation(format: Format) -> Result<()> {
    let local = Memory::default();
    let owner = Id::random()?;
    let vault = Id::random()?;
    let old = Factors::password(b"original synthetic factors");
    let new = Factors::password(b"new synthetic factors");
    let (mut root, group) = OwnedVault::create_with_format(&local, owner, vault, &old, format)?;
    root.publish()?;
    let another = root.add_group(&old)?;
    let (writer, mut drafts) = root.unlock(&old, &[group])?;
    let mut search = Search::new("conflicted");
    search.usernames.push("user@example.test".into());
    let mut row = Record::new(search)?;
    let id = row.id();
    let user = row.add_field("UserName", b"user@example.test")?;
    let field = row.add_field("Password", b"base")?;
    drafts[0].put(&root, &writer, &row)?;
    let mut row = drafts[0].read(&root, id)?;
    let payload = vec![7; 1024 * 1024 + 1];
    let file = drafts[0].attach(&root, &writer, &mut row, "two parts", &payload)?;
    drafts[0].put(&root, &writer, &row)?;
    let base = root.save(&mut drafts[0], &writer)?;
    let peer = local.clone();
    let mut remote = OwnedVault::open(&peer, owner, vault, base)?;
    for (branch, value) in [(&mut root, b"left".as_slice()), (&mut remote, b"right")] {
        let (writer, mut groups) = branch.unlock(&old, &[group])?;
        let mut row = groups[0].read(branch, id)?;
        row.set_value(field, value)?;
        groups[0].put(branch, &writer, &row)?;
        branch.save(&mut groups[0], &writer)?;
    }
    root.merge_saved(&old, base, &remote)?;
    let after = root.change_password(&old, &new)?;
    let reopened = OwnedVault::open(&local, owner, vault, after)?;
    assert!(reopened.has_cbor_records());
    assert_eq!(reopened.format(), format);
    assert!(reopened.unlock(&old, &[group]).is_err());
    let backup = Memory::default();
    let pin = reopened.copy_to(&backup, &new)?;
    let restored = OwnedVault::open(&backup, owner, vault, pin)?;
    let (_, groups) = restored.unlock(&new, &[group, another])?;
    assert!(groups.iter().all(Group::has_cbor_records));
    assert_eq!(restored.format(), format);
    assert!(groups.iter().all(|group| group.format() == format));
    let view = &groups[0];
    assert_eq!(view.current(&restored, id), Err(CONFLICT));
    let history = view.history(&restored, id)?;
    assert_eq!(history.len(), 2);
    let login = view.read_version(&restored, id, history[0])?;
    assert_eq!(login.value(user)?, b"user@example.test");
    assert_eq!(login.value(field)?, b"base");
    assert_eq!(login.attachments().count(), 0);
    let first = view.read_version(&restored, id, history[1])?;
    assert_eq!(first.value(field)?, b"base");
    let original_file = first.attachments().next().unwrap().1;
    let conflicts = view.conflicts(&restored)?;
    assert_eq!(conflicts.len(), 1);
    let mut values = Vec::new();
    for revision in &conflicts[0].revisions {
        let branch = view.read_version(&restored, id, *revision)?;
        values.push(branch.value(field)?.to_vec());
        assert_eq!(branch.attachments().next().unwrap().1, original_file);
        assert_eq!(&*view.read_file(&restored, &branch, file)?, &payload);
    }
    values.sort();
    assert_eq!(values, [b"left".as_slice(), b"right"]);
    Ok(())
}
