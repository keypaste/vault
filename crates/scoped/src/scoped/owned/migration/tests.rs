use super::*;
use crate::scoped::{
    CONFLICT, FieldInfo, FieldType, Id, ItemKind, Metadata, Record, Reference, Search, Trash,
    testing::Memory,
};
use std::collections::HashMap;
use vault_base::IO;

fn login() -> Result<(Record, Id)> {
    let mut search = Search::new("Registry");
    search.usernames.push("builder".into());
    let mut row = Record::new(search)?;
    row.add_field("UserName", b"builder")?;
    let password = row.add_field("Password", &[0, 255])?;
    Ok((row, password))
}

#[test]
fn earlier_profiles_keep_every_value_and_only_changed_encodings_get_new_tickets() -> Result<()> {
    for profile in [
        Format::Scoped3,
        Format::Scoped4,
        Format::CborRecords,
        Format::Scoped5,
    ] {
        let (owner, vault) = (Id::random()?, Id::random()?);
        let factors = Factors::password(b"synthetic migration");
        let source = Memory::default();
        let (mut root, id) =
            OwnedVault::create_with_format(&source, owner, vault, &factors, profile)?;
        root.publish()?;
        let extra = root.add_group(&factors)?;
        let (signer, mut groups) = root.unlock(&factors, &[id])?;
        let group = &mut groups[0];
        let (row, field) = login()?;
        let record = row.id();
        let first = group.put(&root, &signer, &row)?;
        let mut row = group.read(&root, record)?;
        row.set_metadata(Metadata::new(ItemKind::Login))?;
        row.set_field_info(field, FieldInfo::new(FieldType::Secret))?;
        let second = group.put(&root, &signer, &row)?;
        let mut row = group.read(&root, record)?;
        row.rename_field(field, "Registry token")?;
        let file = group.attach(&root, &signer, &mut row, "sample", b"file contents")?;
        let current = group.put(&root, &signer, &row)?;
        let original_file = row.files()[0].ticket.clone();
        let mut deleted = Record::new(Search::new("Removed note"))?;
        let mut metadata = Metadata::new(ItemKind::SecureNote);
        metadata.trash = Some(Trash {
            deleted_at: Some(8),
            original_folder: None,
        });
        deleted.set_metadata(metadata)?;
        let removed = group.put(&root, &signer, &deleted)?;
        let saved = root.save(group, &signer)?;
        let all_bytes = source.objects.borrow().clone();

        let dest = Memory::default();
        let mut changed = HashMap::new();
        let mut draft = root.migrate_to_compact(&dest, &factors, |pair| {
            assert_eq!(pair.source, pair.destination);
            assert_eq!(pair.source, group.scope());
            assert_eq!(pair.previous.kind(), ObjectKind::Record);
            assert_eq!(pair.record, pair.previous.id());
            assert_eq!(pair.record, pair.replacement.id());
            assert_eq!(pair.previous.verify_author(pair.source)?, saved.writer());
            assert_eq!(
                pair.replacement.verify_author(pair.destination)?,
                saved.writer()
            );
            assert_ne!(pair.previous.version(), pair.replacement.version());
            assert!(
                changed
                    .insert(pair.previous.version(), pair.replacement.version())
                    .is_none()
            );
            Ok(())
        })?;
        assert!(dest.heads.borrow().is_empty());
        assert_eq!(changed.len(), if root.has_cbor_records() { 2 } else { 4 });
        assert_eq!(draft.format(), Format::CompactLogin);
        assert!(draft.groups().eq(root.groups()));
        draft.journal(&|_| Err(IO));
        assert_eq!(draft.publish(), Err(IO));
        assert!(dest.heads.borrow().is_empty());
        draft.journal(&|_| Ok(()));
        let pin = draft.publish()?;
        drop(draft);
        assert_ne!(pin, saved);
        assert_eq!(dest.get(&saved.address()), Err(IO));
        assert_eq!(source.head(&vault.hex())?, Some(saved.address()));
        assert_eq!(*source.objects.borrow(), all_bytes);

        let mut migrated = OwnedVault::open(&dest, owner, vault, pin)?;
        assert_eq!(migrated.merge_saved(&factors, saved, &root), Err(INVALID));
        assert_eq!(
            migrated
                .migrate_to_compact(&source, &factors, |_| Ok(()))
                .err(),
            Some(INVALID)
        );
        let (writer, mut converted) = migrated.unlock(&factors, &[id, extra])?;
        assert_eq!(writer.writer(), signer.writer());
        assert!(converted[1].is_empty());
        let new = &mut converted[0];
        let mapped = |v| changed.get(&v).copied().unwrap_or(v);
        assert_eq!(
            new.history(&migrated, record)?,
            [changed[&first], changed[&second]]
        );
        assert_eq!(new.records(&migrated, true)?, [deleted.id()]);
        assert_eq!(new.current(&migrated, deleted.id())?, mapped(removed));
        let target = Reference {
            group: id,
            record,
            field: Some(field),
        };
        assert_eq!(new.check_reference(&migrated, target)?, mapped(current));
        for version in [first, second, current] {
            let before = group.read_version(&root, record, version)?;
            let after = new.read_version(&migrated, record, mapped(version))?;
            assert!(before.contents() == after.contents());
        }
        let now = new.read(&migrated, record)?;
        assert!(now.files()[0].ticket == original_file);
        assert_eq!(
            new.read_file(&migrated, &now, file)?.as_slice(),
            b"file contents"
        );
        if root.has_cbor_records() {
            assert!(new.entry(record)?.current == group.entry(record)?.current);
        }
        let restored = new.restore(&migrated, &writer, record, mapped(current), changed[&first])?;
        migrated.save(new, &writer)?;
        assert_eq!(new.check_reference(&migrated, target)?, restored);
        assert_eq!(new.read(&migrated, record)?.value(field)?, &[0, 255]);
    }
    Ok(())
}

#[test]
fn a_compact_copy_preserves_long_history_and_unresolved_alternatives() -> Result<()> {
    let (owner, vault) = (Id::random()?, Id::random()?);
    let factors = Factors::password(b"synthetic branches");
    let (source, other, dest) = (Memory::default(), Memory::default(), Memory::default());
    let (mut root, id) =
        OwnedVault::create_with_format(&source, owner, vault, &factors, Format::Scoped5)?;
    root.publish()?;
    let (writer, mut groups) = root.unlock(&factors, &[id])?;
    let (row, field) = login()?;
    let record = row.id();
    let mut history = vec![groups[0].put(&root, &writer, &row)?];
    for n in 1..=257u16 {
        let mut next = groups[0].read(&root, record)?;
        next.set_value(field, &n.to_be_bytes())?;
        history.push(groups[0].put(&root, &writer, &next)?);
    }
    let base = root.save(&mut groups[0], &writer)?;
    root.copy_to(&other, &factors)?;
    let mut peer = OwnedVault::open(&other, owner, vault, base)?;
    let mut tips = vec![];
    for (branch, value) in [(&mut root, b"A"), (&mut peer, b"B")] {
        let (writer, mut groups) = branch.unlock(&factors, &[id])?;
        let mut edit = groups[0].read(branch, record)?;
        edit.set_value(field, value)?;
        tips.push((groups[0].put(branch, &writer, &edit)?, *value));
        branch.save(&mut groups[0], &writer)?;
    }
    let accepted = root.merge_saved(&factors, base, &peer)?.checkpoint;
    let mut changed = HashMap::new();
    let pin = root
        .migrate_to_compact(&dest, &factors, |pair| {
            changed.insert(pair.previous.version(), pair.replacement.version());
            Ok(())
        })?
        .publish()?;
    assert_eq!(root.checkpoint(), Some(accepted));
    let mut fresh = OwnedVault::open(&dest, owner, vault, pin)?;
    let (signer, mut groups) = fresh.unlock(&factors, &[id])?;
    let new = &mut groups[0];
    assert_eq!(new.current(&fresh, record), Err(CONFLICT));
    assert_eq!(
        new.history(&fresh, record)?,
        history.iter().map(|v| changed[v]).collect::<Vec<_>>()
    );
    let conflict = new.conflicts(&fresh)?.pop().unwrap();
    assert_eq!(conflict.revisions.len(), 2);
    let chosen = changed[&tips[0].0];
    for (tip, value) in tips {
        let id = changed[&tip];
        assert!(conflict.revisions.contains(&id));
        assert_eq!(new.read_version(&fresh, record, id)?.value(field)?, &value);
    }
    let resolved = new.resolve_conflict(&fresh, &signer, &conflict, chosen)?;
    let saved = fresh.save(new, &signer)?;
    drop((fresh, groups, signer));

    let reopened = OwnedVault::open(&dest, owner, vault, saved)?;
    let (_, groups) = reopened.unlock(&factors, &[id])?;
    let group = &groups[0];
    assert_eq!(group.current(&reopened, record)?, resolved);
    assert_eq!(group.read(&reopened, record)?.value(field)?, b"A");
    let mut expected: Vec<_> = history.iter().map(|v| changed[v]).collect();
    expected.extend(conflict.revisions);
    assert_eq!(group.history(&reopened, record)?, expected);
    let report = group.check_all(&reopened, |issue| panic!("{}", issue.reason))?;
    assert_eq!((report.issues, report.revisions), (0, expected.len() + 1));
    Ok(())
}

#[test]
fn an_incomplete_or_declined_conversion_never_publishes_a_partial_destination() -> Result<()> {
    let factors = Factors::password(b"synthetic refusal");
    let source = Memory::default();
    let (mut root, id) = OwnedVault::create(&source, Id::random()?, Id::random()?, &factors)?;
    root.publish()?;
    let (signer, mut groups) = root.unlock(&factors, &[id])?;
    let (mut row, _) = login()?;
    groups[0].attach(&root, &signer, &mut row, "sample", b"data")?;
    groups[0].put(&root, &signer, &row)?;
    let saved = root.save(&mut groups[0], &signer)?;
    let dest = Memory::default();
    assert_eq!(
        root.migrate_to_compact(&source, &factors, |_| Ok(())).err(),
        Some(STALE)
    );
    assert_eq!(
        root.migrate_to_compact(&dest, &factors, |_| Err("declined"))
            .err(),
        Some("declined")
    );
    assert!(dest.heads.borrow().is_empty());
    let address = row.files()[0].ticket.parts()[0].hex();
    let bytes = source.objects.borrow_mut().remove(&address).unwrap();
    assert_eq!(
        root.migrate_to_compact(&dest, &factors, |_| Ok(())).err(),
        Some(IO)
    );
    source.put(&address, &bytes)?;
    assert_eq!(root.current()?, saved);
    assert!(dest.heads.borrow().is_empty());
    Ok(())
}
