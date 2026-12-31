use super::{
    testing::{Memory, keys},
    *,
};
use vault_base::STALE;
use vault_base::{IO, Result};

#[test]
fn exact_history_and_files_are_separate_from_current_secrets() -> Result<()> {
    let store = Memory::default();
    let (key, writers, writer) = keys()?;
    let mut draft = Group::new(key.clone(), writers.clone());
    let mut item = Record::new(Search::new("Synthetic"))?;
    let id = item.id();
    let field = item.add_field("Password", b"older secret")?;
    let file = draft.attach(&store, &writer, &mut item, "sample.dat", b"old attachment")?;
    let first = draft.put(&store, &writer, &item)?;
    draft.save(&store, &writer)?;
    let mut next = draft.read(&store, id)?;
    next.set_value(field, b"new secret")?;
    draft.replace_file(&store, &writer, &mut next, file, b"latest attachment")?;
    let current = draft.put(&store, &writer, &next)?;
    assert_eq!(
        draft.with_value(&store, id, current, field, |_| ()).err(),
        Some(STALE)
    );
    let pin = draft.save(&store, &writer)?;
    drop((draft, item, next));
    store.reads.borrow_mut().clear();
    let mut group = Group::open(&store, key, writers, pin)?;
    assert_eq!(group.history(&store, id)?, vec![first]);
    assert_eq!(store.reads.borrow().len(), 1);
    store.reads.borrow_mut().clear();
    assert!(group.with_value(&store, id, current, field, |b| b == b"new secret")?);
    assert_eq!(store.reads.borrow().len(), 1);
    assert_eq!(
        group.with_value(&store, id, first, field, |_| ()).err(),
        Some(STALE)
    );
    let old = group.read_version(&store, id, first)?;
    assert_eq!(old.value(field)?, b"older secret");
    assert_eq!(store.reads.borrow().len(), 2);
    assert_eq!(
        group.read_file(&store, &old, file)?.as_slice(),
        b"old attachment"
    );
    assert_eq!(store.reads.borrow().len(), 3);
    assert_eq!(group.put(&store, &writer, &old), Err(STALE));
    let restored = group.restore(&store, &writer, id, current, first)?;
    assert_ne!(restored, first);
    assert_ne!(restored, current);
    assert_eq!(
        group.restore(&store, &writer, id, current, first),
        Err(STALE)
    );
    group.save(&store, &writer)?;
    assert_eq!(group.history(&store, id)?, vec![first, current]);
    let now = group.read(&store, id)?;
    assert_eq!(now.value(field)?, b"older secret");
    assert_eq!(
        group.read_file(&store, &now, file)?.as_slice(),
        b"old attachment"
    );
    Ok(())
}

#[test]
fn isolated_damage_is_discovered_on_read_or_by_a_separate_check() -> Result<()> {
    let store = Memory::default();
    let (key, writers, writer) = keys()?;
    let mut group = Group::new(key.clone(), writers.clone());
    let broken = Record::new(Search::new("Missing record"))?;
    let missing = group.put(&store, &writer, &broken)?;
    let mut good = Record::new(Search::new("Other login"))?;
    let value = good.add_field("label", b"synthetic")?;
    let file = group.attach(&store, &writer, &mut good, "a.bin", b"1234")?;
    let live = group.put(&store, &writer, &good)?;
    let pin = group.save(&store, &writer)?;
    let address = group.entry(broken.id())?.current.parts()[0].hex();
    let part = good.files()[0].ticket.parts()[0].hex();
    store.objects.borrow_mut().remove(&address);
    store.objects.borrow_mut().remove(&part);
    drop(group);
    let reopened = Group::open(&store, key, writers, pin)?;
    assert_eq!(reopened.read(&store, broken.id()).err(), Some(IO));
    let row = reopened.read(&store, good.id())?;
    assert_eq!(row.value(value)?, b"synthetic");
    assert_eq!(reopened.read_file(&store, &row, file).err(), Some(IO));
    let mut issues = vec![];
    let counts = reopened.check_all(&store, |i| issues.push(i))?;
    assert_eq!(
        counts,
        Inspection {
            records: 2,
            revisions: 2,
            files: 1,
            issues: 2
        }
    );
    assert!(issues.contains(&Issue {
        record: broken.id(),
        revision: missing,
        file: None,
        reason: IO
    }));
    assert!(issues.contains(&Issue {
        record: good.id(),
        revision: live,
        file: Some(file),
        reason: IO
    }));
    Ok(())
}

#[test]
fn failed_publication_and_cross_group_files_leave_the_prior_state() -> Result<()> {
    let store = Memory::default();
    let (key, writers, writer) = keys()?;
    let other = GroupKey::generate(key.scope().owner, key.scope().vault)?;
    let mut sibling = Group::new(other, writers.clone());
    let mut group = Group::new(key, writers);
    let first = group.save(&store, &writer)?;
    let mut item = Record::new(Search::new("Synthetic"))?;
    let file = group.attach(&store, &writer, &mut item, "display", b"content")?;
    assert!(sibling.put(&store, &writer, &item).is_err());
    assert!(sibling.is_empty());
    assert!(
        group
            .attach(&store, &writer, &mut item, "display", b"other")
            .is_err()
    );
    assert_eq!(group.read_file(&store, &item, file)?.as_slice(), b"content");
    let part = item.files()[0].ticket.parts()[0].hex();
    group.put(&store, &writer, &item)?;
    store.objects.borrow_mut().remove(&part);
    assert_eq!(group.save(&store, &writer).err(), Some(IO));
    assert_eq!(
        store.head(&group.scope().group.hex())?,
        Some(first.address())
    );
    Ok(())
}

#[test]
fn damaged_historical_file_stops_restore_without_changing_the_current_record() -> Result<()> {
    let (key, writers, writer) = keys()?;
    let store = Memory::default();
    let mut group = Group::new(key, writers);
    let mut row = Record::new(Search::new("Historical file"))?;
    let id = row.id();
    let file = group.attach(&store, &writer, &mut row, "unchanged-name", b"old bytes")?;
    let address = row.files()[0].ticket.parts()[0].hex();
    let original = group.put(&store, &writer, &row)?;
    let mut edited = group.read(&store, id)?;
    edited.detach(file)?;
    let live = group.put(&store, &writer, &edited)?;
    let accepted = group.save(&store, &writer)?;
    let removed = store.objects.borrow_mut().remove(&address).unwrap();
    assert_eq!(group.restore(&store, &writer, id, live, original), Err(IO));
    assert!(!group.is_dirty());
    assert_eq!(group.checkpoint(), Some(accepted));
    let still_current = group.read(&store, id)?;
    assert_eq!(still_current.revision(), Some(live));
    assert_eq!(still_current.attachments().count(), 0);
    store.put(&address, &removed)?;
    group.restore(&store, &writer, id, live, original)?;
    store.objects.borrow_mut().remove(&address);
    assert_eq!(group.save(&store, &writer), Err(IO));
    assert_eq!(
        store.head(&group.scope().group.hex())?,
        Some(accepted.address())
    );
    Ok(())
}

#[test]
fn an_earlier_revision_without_the_file_list_still_reads() -> Result<()> {
    let id = Id::random()?;
    let body = serde_json::json!({"id":id, "search":Search::new("original"), "fields":[]});
    let row = wire::decode(
        format::Bodies::Json,
        zeroize::Zeroizing::new(serde_json::to_vec(&body).unwrap()),
        id,
        Id::random()?,
    )?;
    assert_eq!(row.attachments().count(), 0);
    Ok(())
}
