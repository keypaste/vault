#![cfg(feature = "scoped")]

#[path = "../examples/support/memory.rs"]
mod memory;

use memory::Memory;
use std::{fs, path::PathBuf};
use vault::{Result, recovery::STALE, scoped::*};

#[test]
fn long_history_survives_offline_conflict_resolution_edit_and_restore() -> Result<()> {
    let local = Memory::default();
    let key = GroupKey::generate(Id::random()?, Id::random()?)?;
    let one = SigningKey::generate()?;
    let two = SigningKey::generate()?;
    let writers = Writers::new(1, vec![one.writer(), two.writer()])?;
    let open = |store: &Memory, pin| Group::open(store, key.clone(), writers.clone(), pin);

    let mut draft = Group::new_paged(key.clone(), writers.clone());
    let mut row = Record::new(Search::new("counter"))?;
    let id = row.id();
    let field = row.add_field("value", b"first")?;
    let mut expected = vec![draft.put(&local, &one, &row)?];
    let edit = |group: &mut Group, store: &Memory, writer: &SigningKey, value: &[u8]| {
        let mut row = group.read(store, id)?;
        row.set_value(field, value)?;
        group.put(store, writer, &row)
    };
    for i in 1..=257u16 {
        expected.push(edit(&mut draft, &local, &one, &i.to_le_bytes())?);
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
    let base = draft.save(&local, &one)?;
    drop(draft);

    let peer = local.clone();
    let offline = |store: &Memory, writer: &SigningKey, value: &[u8]| -> Result<_> {
        let mut copy = open(store, base)?;
        assert!(copy.is_paged());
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
    assert_eq!(group.read(&local, id)?.value(field)?, b"first");
    let inspection = group.check_all(&local, |issue| panic!("{issue:?}"))?;
    assert_eq!(inspection.revisions, expected.len() + 2);
    for (version, value) in [(left, "left"), (right, "right"), (edited, "later")] {
        assert_eq!(
            group.read_version(&local, id, version)?.value(field)?,
            value.as_bytes()
        );
    }
    assert_eq!(group.author(&local, id, right)?, two.writer());
    Ok(())
}

struct PrivateDir(PathBuf);

impl PrivateDir {
    fn new() -> Result<Self> {
        let path = std::env::temp_dir().join(format!("vault-paged-{}", Id::random()?.hex()));
        let mut builder = fs::DirBuilder::new();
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
