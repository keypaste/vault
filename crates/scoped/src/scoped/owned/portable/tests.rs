use super::*;
use crate::{
    scoped::{
        DirectoryStore, Hardware, Id, ItemKind, Metadata, Record, Search, Trash, testing::Memory,
    },
    test_dir,
};
use std::{cell::Cell, collections::HashSet, fs, path::PathBuf};
use vault_base::IO;
use zeroize::Zeroizing;

struct Directory(PathBuf);

impl Drop for Directory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[derive(Default)]
struct Token(Cell<usize>);

impl Hardware for Token {
    fn respond(&self, _: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
        self.0.set(self.0.get() + 1);
        Ok(Zeroizing::new(vec![0x53; 32]))
    }
}

#[test]
fn a_private_copy_reopens_from_the_pin_and_factors_alone() -> Result<()> {
    let owner = Id::random()?;
    let vault = Id::random()?;
    let path = std::env::temp_dir().join(format!("vault-copy-{}", Id::random()?.hex()));
    test_dir::create_test_dir(&path);
    let dir = Directory(path);
    let token = Token::default();
    let factors = Factors {
        password: Some(b"synthetic sample"),
        key_file: Some(b"synthetic second factor"),
        hardware: Some(&token),
    };
    let pin = {
        let source = Memory::default();
        let (mut root, first) = OwnedVault::create(&source, owner, vault, &factors)?;
        root.publish()?;
        let second = root.add_group(&factors)?;
        // Both empty indexes and every enrollment catalog will be superseded.
        let mut obsolete = source
            .objects
            .borrow()
            .keys()
            .cloned()
            .collect::<HashSet<_>>();
        let (writer, mut groups) = root.unlock(&factors, &[first, second])?;
        let mut row = Record::new(Search::new("sample"))?;
        let field = row.add_field("field", b"before")?;
        let file = groups[0].attach(&root, &writer, &mut row, "file", b"old file")?;
        groups[0].put(&root, &writer, &row)?;
        let mut row = groups[0].read(&root, row.id())?;
        row.set_value(field, b"after")?;
        groups[0].replace_file(&root, &writer, &mut row, file, b"new file")?;
        groups[0].put(&root, &writer, &row)?;
        obsolete.insert(root.save(&mut groups[0], &writer)?.address());

        let mut deleted = Record::new(Search::new("deleted"))?;
        let mut meta = Metadata::new(ItemKind::SecureNote);
        meta.trash = Some(Trash {
            deleted_at: Some(13),
            original_folder: None,
        });
        deleted.set_metadata(meta)?;
        groups[1].attach(&root, &writer, &mut deleted, "note", b"in trash")?;
        groups[1].put(&root, &writer, &deleted)?;
        let saved = root.save(&mut groups[1], &writer)?;
        let mut expected = source.objects.borrow().clone();
        expected.retain(|id, _| !obsolete.contains(id));
        let draft = Record::new(Search::new("unsaved"))?;
        groups[0].put(&root, &writer, &draft)?;

        let destination = DirectoryStore::open(&dir.0)?;
        let before = token.0.get();
        assert_eq!(root.copy_to(&destination, &factors)?, saved);
        assert_eq!(root.copy_to(&destination, &factors), Err(STALE));
        assert_eq!(token.0.get(), before + 1);
        for entry in fs::read_dir(&dir.0).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|ext| ext == "object") {
                let name = path.file_stem().unwrap().to_str().unwrap();
                assert_eq!(fs::read(&path).unwrap(), expected.remove(name).unwrap());
            } else if path.extension().is_some_and(|ext| ext == "head") {
                assert_eq!(path.file_stem().unwrap().to_str().unwrap(), vault.hex());
            }
        }
        assert!(expected.is_empty());
        saved
    };

    let store = DirectoryStore::open(&dir.0)?;
    let root = OwnedVault::open(&store, owner, vault, pin)?;
    let ids = root.groups().map(|scope| scope.group).collect::<Vec<_>>();
    assert_eq!(ids.len(), 2);
    let (_, groups) = root.unlock(&factors, &ids)?;
    let (live, trash) = if groups[0].records(&root, false)?.is_empty() {
        (&groups[1], &groups[0])
    } else {
        (&groups[0], &groups[1])
    };
    let id = live.records(&root, false)?[0];
    let prior = live.history(&root, id)?;
    assert_eq!(prior.len(), 1);
    for (revision, value, contents) in [
        (prior[0], &b"before"[..], b"old file"),
        (live.current(&root, id)?, &b"after"[..], b"new file"),
    ] {
        let row = live.read_version(&root, id, revision)?;
        let field = row.fields().next().unwrap().0;
        let file = row.attachments().next().unwrap().0;
        assert_eq!(row.value(field)?, value);
        assert_eq!(live.read_file(&root, &row, file)?.as_slice(), contents);
    }
    let row = trash.read(&root, trash.records(&root, true)?[0])?;
    let file = row.attachments().next().unwrap().0;
    assert_eq!(trash.read_file(&root, &row, file)?.as_slice(), b"in trash");
    Ok(())
}

enum Fault<'a> {
    Corrupt(&'a str),
    Refuse(&'a str),
    RemoveSourceHead(&'a Memory, &'a str),
    LostReply,
}

struct Target<'a> {
    memory: Memory,
    fault: Fault<'a>,
}

impl Store for Target<'_> {
    fn get(&self, object: &str) -> Result<Vec<u8>> {
        self.memory.get(object)
    }

    fn put(&self, object: &str, bytes: &[u8]) -> Result<()> {
        assert!(!self.memory.objects.borrow().contains_key(object));
        if matches!(self.fault, Fault::Refuse(id) if object == id) {
            return Err(IO);
        }
        self.memory.put(object, bytes)?;
        match self.fault {
            Fault::Corrupt(id) if object == id => {
                self.memory.objects.borrow_mut().get_mut(id).unwrap()[0] ^= 1;
            }
            Fault::RemoveSourceHead(source, id) if object == id => {
                source.heads.borrow_mut().clear();
            }
            _ => {}
        }
        Ok(())
    }

    fn head(&self, id: &str) -> Result<Option<String>> {
        self.memory.head(id)
    }

    fn compare_exchange(&self, id: &str, expected: Option<&str>, next: &str) -> Result<()> {
        assert_eq!(expected, None);
        self.memory.compare_exchange(id, expected, next)?;
        if matches!(self.fault, Fault::LostReply) {
            return Err(COMMIT_UNCERTAIN);
        }
        Ok(())
    }
}

#[test]
fn damage_and_interruption_cannot_publish_a_partial_vault() -> Result<()> {
    let source = Memory::default();
    let owner = Id::random()?;
    let vault = Id::random()?;
    let factors = Factors::password(b"synthetic password");
    let (mut root, group) = OwnedVault::create(&source, owner, vault, &factors)?;
    let empty = Memory::default();
    assert_eq!(root.copy_to(&empty, &factors), Err("unpublished_vault"));
    let initial = root.publish()?;
    let old = OwnedVault::open(&source, owner, vault, initial)?;
    let (writer, mut groups) = root.unlock(&factors, &[group])?;
    let group = &mut groups[0];
    let mut row = Record::new(Search::new("sample"))?;
    group.attach(&root, &writer, &mut row, "shared", b"same file")?;
    group.put(&root, &writer, &row)?;
    let mut row = group.read(&root, row.id())?;
    row.add_field("field", b"new value")?;
    group.put(&root, &writer, &row)?;
    let pin = root.save(group, &writer)?;
    let catalog = pin.address();
    let file = row.files()[0].ticket.parts()[0].hex();
    let history = group.entry(row.id())?.history[0].parts()[0].hex();

    assert_eq!(old.copy_to(&empty, &factors), Err(STALE));
    assert!(root.copy_to(&empty, &Factors::password(b"wrong")).is_err());
    let packet = source.get(&catalog)?;
    source.objects.borrow_mut().get_mut(&catalog).unwrap()[12] ^= 1;
    assert_eq!(root.copy_to(&empty, &factors), Err(INVALID));
    assert!(empty.objects.borrow().is_empty());
    source.put(&catalog, &packet)?;

    for object in [&history, &file] {
        let bytes = source.objects.borrow_mut().remove(object).unwrap();
        let destination = Memory::default();
        assert_eq!(root.copy_to(&destination, &factors), Err(IO));
        assert!(destination.heads.borrow().is_empty());
        assert!(!destination.objects.borrow().contains_key(&catalog));
        source.put(object, &bytes)?;
    }

    for (fault, error) in [
        (Fault::Corrupt(&file), INVALID),
        (Fault::Refuse(&catalog), IO),
        (Fault::Corrupt(&catalog), INVALID),
        (Fault::RemoveSourceHead(&source, &catalog), STALE),
    ] {
        let target = Target {
            memory: Memory::default(),
            fault,
        };
        assert_eq!(root.copy_to(&target, &factors), Err(error));
        assert!(target.memory.heads.borrow().is_empty());
    }
    source.compare_exchange(&vault.hex(), None, &catalog)?;

    let refused = Memory::default();
    assert_eq!(
        root.copy_with(&refused, &factors, None, |prepared| {
            assert_eq!(prepared.observed(&refused)?, None);
            assert_eq!(prepared.candidate, pin);
            assert_eq!(prepared.base, None);
            Err("declined")
        }),
        Err("declined")
    );
    assert!(refused.heads.borrow().is_empty());
    let stale = Memory::default();
    assert_eq!(
        root.copy_with(&stale, &factors, None, |_| {
            source.compare_exchange(&vault.hex(), Some(&catalog), &initial.address())
        }),
        Err(STALE)
    );
    assert!(stale.heads.borrow().is_empty());
    source.compare_exchange(&vault.hex(), Some(&initial.address()), &catalog)?;

    let target = Target {
        memory: Memory::default(),
        fault: Fault::LostReply,
    };
    assert_eq!(root.copy_to(&target, &factors), Err(COMMIT_UNCERTAIN));
    let recovered = OwnedVault::open(&target, owner, vault, pin)?;
    let (_, groups) = recovered.unlock(&factors, &[group.scope().group])?;
    assert_eq!(groups[0].check_all(&recovered, |_| {})?.issues, 0);
    assert_eq!(root.checkpoint(), Some(pin));
    assert_eq!(root.pending(), None);
    Ok(())
}

#[test]
fn moved_replicas_merge_after_both_original_stores_are_gone() -> Result<()> {
    let owner = Id::random()?;
    let vault = Id::random()?;
    let factors = Factors::password(b"synthetic password");
    let dir = Directory(std::env::temp_dir().join(format!("vault-replicas-{}", vault.hex())));
    test_dir::create_test_dir(&dir.0);
    let saved = dir.0.join("saved");
    let moved = dir.0.join("moved");
    test_dir::create_test_dir(&saved);

    let (base, shared, added, id, file, original, (here, first), (there, second)) = {
        let left = Memory::default();
        let right = Memory::default();
        let (mut local, shared) = OwnedVault::create_paged(&left, owner, vault, &factors)?;
        local.publish()?;
        let (writer, mut groups) = local.unlock(&factors, &[shared])?;
        let mut row = Record::new(Search::new("sample"))?;
        let id = row.id();
        let file = groups[0].attach(&local, &writer, &mut row, "file", b"original")?;
        let original = groups[0].put(&local, &writer, &row)?;
        let base = local.save(&mut groups[0], &writer)?;
        assert_eq!(local.copy_replica_to(&right, &factors, base)?, base);
        let mut peer = OwnedVault::open(&right, owner, vault, base)?;
        let added = peer.add_group(&factors)?;

        let export = |root: &mut OwnedVault<'_>, side: &str| -> Result<(Checkpoint, Id)> {
            let (writer, mut groups) = root.unlock(&factors, &[shared])?;
            let group = &mut groups[0];
            let mut row = group.read(root, id)?;
            row.add_field("branch", side.as_bytes())?;
            group.put(root, &writer, &row)?;
            let intermediate = root.save(group, &writer)?;
            let parent = group.checkpoint().unwrap();
            let mut row = group.read(root, id)?;
            group.replace_file(root, &writer, &mut row, file, side.as_bytes())?;
            let revision = group.put(root, &writer, &row)?;
            let tip = root.save(group, &writer)?;

            let path = saved.join(side);
            test_dir::create_test_dir(&path);
            let destination = DirectoryStore::open(&path)?;
            assert_eq!(root.copy_replica_to(&destination, &factors, base)?, tip);
            destination.get(&base.address())?;
            destination.get(&parent.address())?;
            assert_eq!(destination.get(&intermediate.address()), Err(IO));
            Ok((tip, revision))
        };
        let here = export(&mut local, "left")?;
        let there = export(&mut peer, "right")?;
        (base, shared, added, id, file, original, here, there)
    };

    fs::rename(saved, &moved).unwrap();
    let left = DirectoryStore::open(&moved.join("left"))?;
    let right = DirectoryStore::open(&moved.join("right"))?;
    let mut local = OwnedVault::open(&left, owner, vault, here)?;
    let peer = OwnedVault::open(&right, owner, vault, there)?;
    let merged = local.merge_saved(&factors, base, &peer)?;
    assert_eq!(peer.current()?, there);
    let previous = left.backup(&vault.hex())?.unwrap();
    let historical = OwnedVault::open(&previous, owner, vault, here)?;
    assert_eq!(
        historical.copy_replica_to(&Memory::default(), &factors, base),
        Err(STALE)
    );
    let reopened = OwnedVault::open(&left, owner, vault, merged.checkpoint)?;
    let (_, groups) = reopened.unlock(&factors, &[shared, added])?;
    assert!(groups[1].is_empty());
    let group = &groups[0];
    let mut tips = [first, second];
    tips.sort_unstable();
    assert_eq!(group.conflicts(&reopened)?[0].revisions, tips);
    let inspection = group.check_all(&reopened, |_| {})?;
    assert_eq!(
        (inspection.revisions, inspection.files, inspection.issues),
        (5, 5, 0)
    );
    for (revision, bytes) in [
        (original, &b"original"[..]),
        (first, b"left"),
        (second, b"right"),
    ] {
        let row = group.read_version(&reopened, id, revision)?;
        assert_eq!(group.read_file(&reopened, &row, file)?.as_slice(), bytes);
    }
    Ok(())
}

#[test]
fn an_unusable_replica_base_or_missing_content_cannot_publish() -> Result<()> {
    let source = Memory::default();
    let owner = Id::random()?;
    let vault = Id::random()?;
    let token = Token::default();
    let factors = Factors {
        hardware: Some(&token),
        ..Factors::password(b"synthetic password")
    };
    let (mut root, shared) = OwnedVault::create(&source, owner, vault, &factors)?;
    let base = root.publish()?;
    let stale = OwnedVault::open(&source, owner, vault, base)?;
    let (writer, mut groups) = root.unlock(&factors, &[shared])?;
    let group = &mut groups[0];
    let mut row = Record::new(Search::new("sample"))?;
    let file = group.attach(&root, &writer, &mut row, "file", b"old")?;
    let old_file = row.files()[0].ticket.parts()[0].hex();
    group.put(&root, &writer, &row)?;
    // A signed sibling with identical rows still lies outside the saved path.
    let mut sibling = root.catalog.clone();
    sibling.grants[0].checkpoint = group.prepare_update(&root, &writer)?;
    let unrelated = sibling.stage(&source, &writer)?;
    root.save(group, &writer)?;
    let intermediate = group.checkpoint().unwrap().address();
    let mut row = group.read(&root, row.id())?;
    group.replace_file(&root, &writer, &mut row, file, b"new")?;
    group.put(&root, &writer, &row)?;
    let current = root.save(group, &writer)?;

    let destination = Memory::default();
    let before = token.0.get();
    let mut altered = stale.catalog.clone();
    altered.grants[0].wrapped.0[0] ^= 1;
    let changed = altered.stage(&source, &writer)?;
    let mut missing = stale.catalog.clone();
    missing.grants[0].scope.group = Id::random()?;
    let absent = missing.stage(&source, &writer)?;
    let mut rotated = stale.catalog.clone();
    rotated.grants[0].scope.generation += 1;
    let generation = rotated.stage(&source, &writer)?;
    let wrong_writer = Checkpoint::from_parts(base.digest(), [0; 32]);
    assert_eq!(
        stale.copy_replica_to(&destination, &factors, base),
        Err(STALE)
    );
    for invalid in [changed, absent, generation, wrong_writer] {
        assert_eq!(
            root.copy_replica_to(&destination, &factors, invalid),
            Err(INVALID)
        );
    }
    assert_eq!(token.0.get(), before);
    assert!(destination.objects.borrow().is_empty());
    assert_eq!(
        root.copy_replica_to(&destination, &factors, unrelated),
        Err("missing_common_ancestor")
    );
    assert!(destination.heads.borrow().is_empty());
    for missing in [base.address(), intermediate, old_file] {
        let bytes = source.objects.borrow_mut().remove(&missing).unwrap();
        let destination = Memory::default();
        assert!(root.copy_replica_to(&destination, &factors, base).is_err());
        assert!(destination.heads.borrow().is_empty());
        source.put(&missing, &bytes)?;
    }
    assert_eq!(root.current()?, current);
    Ok(())
}

#[test]
fn conversion_is_an_explicit_new_lineage_and_retains_proofs_files_and_recovery() -> Result<()> {
    let owner = Id::random()?;
    let vault = Id::random()?;
    let factors = Factors::password(b"synthetic migration");
    let source = Memory::default();
    let (mut legacy, id) = OwnedVault::create(&source, owner, vault, &factors)?;
    legacy.publish()?;
    let extra = legacy.add_group(&factors)?;
    let (signer, mut groups) = legacy.unlock(&factors, &[id])?;
    let group = &mut groups[0];
    assert!(!group.is_paged());
    let mut row = Record::new(Search::new("profile change"))?;
    let record = row.id();
    let field = row.add_field("field", b"one")?;
    let file = group.attach(&legacy, &signer, &mut row, "sample", b"earlier")?;
    let first = group.put(&legacy, &signer, &row)?;
    let mut row = group.read(&legacy, record)?;
    let part = row.files()[0].ticket.parts()[0].hex();
    group.replace_file(&legacy, &signer, &mut row, file, b"current")?;
    row.set_value(field, b"two")?;
    let second = group.put(&legacy, &signer, &row)?;
    let saved = legacy.save(group, &signer)?;
    let previous = group.checkpoint().unwrap();
    let dir = Directory(std::env::temp_dir().join(format!("upgrade-{}", Id::random()?.hex())));
    test_dir::create_test_dir(&dir.0);
    let package = crate::scoped::FileStore::open(&dir.0.join("incomplete"))?;
    for (id, packet) in source.objects.borrow().iter() {
        if *id != previous.address() {
            package.put(id, packet)?;
        }
    }
    package.compare_exchange(&vault.hex(), None, &saved.address())?;
    package.put(&previous.address(), &source.get(&previous.address())?)?;
    let incomplete = OwnedVault::open(&package, owner, vault, saved)?;
    let destination = Memory::default();
    assert_eq!(
        incomplete.migrate_to_paged(&destination, &factors).err(),
        Some(IO)
    );
    assert_eq!(destination.head(&vault.hex())?, None);
    assert_eq!(
        legacy.migrate_to_paged(&source, &factors).err(),
        Some(STALE)
    );

    let broken = Memory::default();
    let missing = source.objects.borrow_mut().remove(&part).unwrap();
    assert_eq!(legacy.migrate_to_paged(&broken, &factors).err(), Some(IO));
    assert_eq!(broken.head(&vault.hex())?, None);
    source.put(&part, &missing)?;

    let converted = Memory::default();
    let mut staged = legacy.migrate_to_paged(&converted, &factors)?;
    assert_eq!(
        staged.migrate_to_paged(&broken, &factors).err(),
        Some("unpublished_vault")
    );
    assert_eq!(converted.head(&vault.hex())?, None);
    assert_eq!(converted.get(&previous.address()), Err(IO));
    assert_eq!(converted.get(&saved.address()), Err(IO));
    staged.journal(&|_| Err("journal_failed"));
    assert_eq!(staged.publish(), Err("journal_failed"));
    assert_eq!(converted.head(&vault.hex())?, None);
    staged.journal(&|_| Ok(()));
    let pin = staged.publish()?;
    assert_ne!(saved, pin);
    let mut root = OwnedVault::open(&converted, owner, vault, pin)?;
    assert!(root.is_paged());
    assert!(root.groups().eq(legacy.groups()));
    assert_eq!(root.merge_saved(&factors, saved, &legacy), Err(INVALID));
    assert_eq!(
        root.migrate_to_paged(&broken, &factors).err(),
        Some(INVALID)
    );
    let (_, groups) = root.unlock(&factors, &[id, extra])?;
    assert!(groups.iter().all(|g| g.is_paged()));
    let view = &groups[0];
    assert_eq!(view.current(&root, record)?, second);
    assert_eq!(view.history(&root, record)?, [first]);
    assert_eq!(view.author(&root, record, first)?, signer.writer());
    for (version, data) in [(first, b"earlier"), (second, b"current")] {
        let old = view.read_version(&root, record, version)?;
        assert_eq!(view.read_file(&root, &old, file)?.as_slice(), data);
    }

    let replacement = Factors::password(b"synthetic replacement");
    let renewed = root.change_password(&factors, &replacement)?;
    let renewed = OwnedVault::open(&converted, owner, vault, renewed)?;
    assert!(renewed.unlock(&factors, &[id]).is_err());
    let (_, groups) = renewed.unlock(&replacement, &[id, extra])?;
    let group = &groups[0];
    assert!(group.is_paged());
    let versions = group.history(&renewed, record)?;
    assert_eq!(versions.len(), 1);
    let prior = group.read_version(&renewed, record, versions[0])?;
    assert_eq!(prior.value(field)?, b"one");
    assert_eq!(
        group.read_file(&renewed, &prior, file)?.as_slice(),
        b"earlier"
    );
    assert_eq!(group.read(&renewed, record)?.value(field)?, b"two");
    let original = OwnedVault::open(&source, owner, vault, saved)?;
    assert!(!original.is_paged());
    let (_, groups) = original.unlock(&factors, &[id])?;
    assert_eq!(groups[0].history(&original, record)?, [first]);
    Ok(())
}
