use super::{
    testing::{Memory, keys},
    *,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use vault_base::STALE;
use vault_base::{INVALID, IO, Result};

#[test]
fn only_the_selected_group_index_and_matching_record_are_fetched() -> Result<()> {
    let store = Memory::default();
    let (key, writers, signer) = keys()?;
    let mut group = Group::new(key.clone(), writers.clone());
    let other = GroupKey::generate(key.scope().owner, key.scope().vault)?;
    let mut private = Group::new(other, writers.clone());
    private.put(
        &store,
        &signer,
        &Record::new(Search::new("Private notebook"))?,
    )?;
    private.save(&store, &signer)?;

    let mut search = Search::new("Synthetic login");
    search.sites.push("one.test".into());
    search.usernames.push("Example user".into());
    search.tags.push("Development".into());
    search.places.push("Builds".into());
    let mut row = Record::new(search)?;
    let value = b"test-only-not-in-the-index";
    let field = row.add_field("secret-label", value)?;
    group.put(&store, &signer, &row)?;
    group.put(&store, &signer, &Record::new(Search::new("Other example"))?)?;
    let pin = group.save(&store, &signer)?;
    let wire = store.get(&pin.address())?;
    let text = key.open_update(&signer.writer(), &wire)?;
    let clear = std::str::from_utf8(&text).unwrap();
    for term in [
        "Private notebook",
        &private.scope().group.hex(),
        "secret-label",
        "test-only-not-in-the-index",
        &STANDARD.encode(value),
        &field.hex(),
    ] {
        assert!(!clear.contains(term));
    }
    assert!(!wire.windows(9).any(|v| v == b"Synthetic"));
    drop(group);
    store.reads.borrow_mut().clear();
    let group = Group::open(&store, key, writers, pin)?;
    for term in [
        "Synthetic login",
        "one.test",
        "Example user",
        "Development",
        "Builds",
    ] {
        assert_eq!(group.search(&store, term)?, vec![row.id()]);
    }
    assert!(group.search(&store, "Private notebook")?.is_empty());
    assert_eq!(*store.reads.borrow(), vec![pin.address()]);
    assert_eq!(group.read(&store, row.id())?.value(field)?, value);
    assert_eq!(
        *store.reads.borrow(),
        vec![
            pin.address(),
            group.entry(row.id())?.current.parts()[0].hex()
        ]
    );
    Ok(())
}

#[test]
fn replay_alteration_and_unapproved_writer_are_refused() -> Result<()> {
    let store = Memory::default();
    let (key, writers, signer) = keys()?;
    let mut group = Group::new(key.clone(), writers.clone());
    let first = group.save(&store, &signer)?;
    let reopen = |pin| Group::open(&store, key.clone(), writers.clone(), pin);
    let mut stale = reopen(first)?;
    let row = Record::new(Search::new("synthetic"))?;
    group.put(&store, &signer, &row)?;
    assert!(group.save(&store, &SigningKey::generate()?).is_err());
    assert_eq!(group.checkpoint(), Some(first));
    let second = group.save(&store, &signer)?;
    assert_eq!(reopen(first).err(), Some(STALE));
    assert_eq!(stale.search(&store, "synthetic").err(), Some(STALE));
    assert_eq!(stale.save(&store, &signer).err(), Some(STALE));
    let changed = Writers::new(2, vec![signer.writer()])?;
    assert!(Group::open(&store, key.clone(), changed, second).is_err());
    store
        .heads
        .borrow_mut()
        .insert(key.scope().group.hex(), first.address());
    assert_eq!(reopen(second).err(), Some(STALE));
    store
        .heads
        .borrow_mut()
        .insert(key.scope().group.hex(), second.address());
    store
        .objects
        .borrow_mut()
        .get_mut(&second.address())
        .unwrap()[35] ^= 1;
    assert_eq!(reopen(second).err(), Some(INVALID));
    Ok(())
}

#[test]
fn a_missing_staged_record_cannot_be_published_and_a_stale_edit_cannot_replace_it() -> Result<()> {
    let store = Memory::default();
    let (key, writers, signer) = keys()?;
    let mut group = Group::new(key, writers);
    let row = Record::new(Search::new("Before"))?;
    group.put(&store, &signer, &row)?;
    assert_eq!(group.save(&Memory::default(), &signer).err(), Some(IO));
    assert!(store.head(&group.scope().group.hex())?.is_none());
    let first = group.save(&store, &signer)?;
    let mut earlier = group.read(&store, row.id())?;
    let mut changed = group.read(&store, row.id())?;
    changed.set_search(Search::new("After"))?;
    group.put(&store, &signer, &changed)?;
    earlier.set_search(Search::new("Stale"))?;
    assert_eq!(group.put(&store, &signer, &earlier).err(), Some(STALE));
    let addr = group.entry(row.id())?.current.parts()[0].hex();
    let withheld = store.objects.borrow_mut().remove(&addr).unwrap();
    assert_eq!(group.save(&store, &signer).err(), Some(IO));
    assert_eq!(
        store.head(&group.scope().group.hex())?,
        Some(first.address())
    );
    store.put(&addr, &withheld)?;
    group.save(&store, &signer)?;
    assert_eq!(group.search(&store, "After")?, vec![row.id()]);
    assert!(group.search(&store, "Before")?.is_empty());
    Ok(())
}

#[test]
fn a_later_publisher_cannot_change_who_signed_a_record_or_file_version() -> Result<()> {
    let store = Memory::default();
    let (key, _, first) = keys()?;
    let second = SigningKey::generate()?;
    let outsider = SigningKey::generate()?;
    let writers = Writers::new(1, vec![first.writer(), second.writer()])?;
    let mut group = Group::new(key.clone(), writers.clone());
    let mut row = Record::new(Search::new("Synthetic revisions"))?;
    assert!(group.put(&store, &outsider, &row).is_err());
    assert!(
        group
            .attach(&store, &outsider, &mut row, "demo", b"denied")
            .is_err()
    );
    assert!(store.objects.borrow().is_empty());
    let file = group.attach(&store, &first, &mut row, "demo", b"first")?;
    let id = row.id();
    let previous = group.put(&store, &first, &row)?;
    let mut changed = group.read(&store, id)?;
    group.replace_file(&store, &second, &mut changed, file, b"second")?;
    let replaced = group.put(&store, &second, &changed)?;
    let mut changed = group.read(&store, id)?;
    changed.set_search(Search::new("Renamed"))?;
    let latest = group.put(&store, &first, &changed)?;
    let pin = group.save(&store, &second)?;
    drop(group);
    let group = Group::open(&store, key, writers, pin)?;
    for (version, writer, file_writer) in [
        (previous, first.writer(), first.writer()),
        (replaced, second.writer(), second.writer()),
        (latest, first.writer(), second.writer()),
    ] {
        store.reads.borrow_mut().clear();
        assert_eq!(group.author(&store, id, version)?, writer);
        assert!(store.reads.borrow().is_empty());
        let row = group.read_version(&store, id, version)?;
        assert_eq!(group.file_author(&store, &row, file)?, file_writer);
        assert_eq!(store.reads.borrow().len(), 1);
    }
    Ok(())
}

#[test]
fn a_new_revision_rechecks_the_writers_of_retained_file_tickets() -> Result<()> {
    let store = Memory::default();
    let (key, writers, signer) = keys()?;
    let mut group = Group::new(key.clone(), writers);
    let mut row = Record::new(Search::new("Synthetic file"))?;
    let file = group.attach(&store, &signer, &mut row, "report", b"example")?;
    group.put(&store, &signer, &row)?;
    group.save(&store, &signer)?;
    let mut read = group.read(&store, row.id())?;
    let outsider = SigningKey::generate()?;
    read.files_mut()[0].ticket =
        key.stage_version(&store, &outsider, ObjectKind::File, file, b"other")?;
    assert_eq!(group.put(&store, &signer, &read), Err("writer_not_trusted"));
    assert!(!group.is_dirty());
    Ok(())
}
