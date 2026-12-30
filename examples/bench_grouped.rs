//! Synthetic subprocess for tools/measure_grouped.py. Use a fresh private test directory.
use std::{cell::Cell, env, path::Path, time::Instant};
use vault::{
    Edit, INVALID, Result, Vault,
    grouped::{DirectoryStore, Group, Keyring, Refresh, Store},
};

#[path = "grouped_support/fixture.rs"]
mod fixture;
use fixture::{NEW, PASSWORD, old, populate, select};

fn title(index: usize) -> String {
    format!("Login {index:04}")
}

fn create(dir: &Path, count: usize) -> Result<()> {
    let mut keys = Keyring::new()?;
    let id = keys.add_group("Example")?;
    let mut group = Group::new(&keys, &id)?;
    populate(&mut group, 1..=count)?;
    keys.save_as(&dir.join("keys"), PASSWORD)?;
    group.vault().save_as(&dir.join("source"), PASSWORD)?;
    let first = group.commit(&DirectoryStore::open(&dir.join("objects"))?)?;
    assert_eq!(first.changed_records, count);
    Ok(())
}

fn edit(group: &mut Group, count: usize) -> Result<()> {
    let (target, field) = select(group.vault(), count, &old(count))?;
    group.vault_mut().edit(&target, &field, Edit::Rotate(NEW))
}

// Check identities, retained history and unchanged records outside the timed command.
fn verify(source: &Vault, result: &Vault, count: usize) -> Result<()> {
    assert_eq!(source.id(), result.id());
    for index in 1..count {
        let value = old(index);
        assert!(select(source, index, &value)? == select(result, index, &value)?);
    }
    let (before, field) = select(source, count, &old(count))?;
    let (after, current) = select(result, count, NEW)?;
    assert_eq!(field, current);
    assert_eq!(before.owner, after.owner);
    assert_ne!(before.current, after.current);
    let prior = result.historical(&after, &before.current)?;
    assert_eq!(prior.field_value(&field)?.expose(), old(count));
    Ok(())
}

struct Downloads<'a> {
    store: &'a DirectoryStore,
    bytes: Cell<usize>,
    objects: Cell<usize>,
}
impl Store for Downloads<'_> {
    fn get(&self, id: &str) -> Result<Vec<u8>> {
        let data = self.store.get(id)?;
        self.bytes.set(self.bytes.get() + data.len());
        self.objects.set(self.objects.get() + 1);
        Ok(data)
    }
    fn head(&self, group: &str) -> Result<Option<String>> {
        self.store.head(group)
    }
    fn put(&self, _: &str, _: &[u8]) -> Result<()> {
        Err("unexpected_upload")
    }
    fn compare_exchange(&self, _: &str, _: Option<&str>, _: &str) -> Result<()> {
        Err("unexpected_publish")
    }
}

// The first, middle and last published snapshots must remain independently readable.
fn retain(
    keys: &Keyring,
    store: &DirectoryStore,
    mut group: Group,
    count: usize,
    edits: usize,
) -> Result<()> {
    let mut value = old(count);
    let mut checkpoints = vec![(group.version().ok_or(INVALID)?.to_owned(), value.clone())];
    for step in 1..=edits {
        let (target, field) = select(group.vault(), count, &value)?;
        value = format!("synthetic-rotation-{step:09}");
        group
            .vault_mut()
            .edit(&target, &field, Edit::Rotate(&value))?;
        let saved = group.commit(store)?;
        assert_eq!(saved.written_objects, 2);
        if step == edits || step == edits / 2 {
            checkpoints.push((saved.version, value.clone()));
        }
    }
    for (version, expected) in checkpoints {
        let historical = Group::open_revision(keys, group.id(), store, &version)?;
        select(historical.vault(), count, &expected)?;
    }
    Ok(())
}

fn main() -> Result<()> {
    let mut args = env::args().skip(1);
    let task = args.next().ok_or(INVALID)?;
    let folder = args.next().ok_or(INVALID)?;
    let dir = Path::new(&folder);
    let count: usize = args.next().ok_or(INVALID)?.parse().map_err(|_| INVALID)?;
    let edits = if task == "retain" {
        let n: usize = args.next().ok_or(INVALID)?.parse().map_err(|_| INVALID)?;
        if !(1..=256).contains(&n) {
            return Err(INVALID);
        }
        n
    } else {
        0
    };
    if !(1..=4096).contains(&count) || args.next().is_some() {
        return Err(INVALID);
    }
    let source = || Vault::open(&dir.join("source"), PASSWORD);
    match task.as_str() {
        "create" => return create(dir, count),
        "read-v1" => {
            select(&source()?, count, &old(count))?;
            return Ok(());
        }
        "edit-v1" => {
            let mut draft = source()?;
            let (target, field) = select(&draft, count, &old(count))?;
            draft.edit(&target, &field, Edit::Rotate(NEW))?;
            return draft.save_as(&dir.join("edited"), PASSWORD);
        }
        "verify-v1" => {
            return verify(
                &source()?,
                &Vault::open(&dir.join("edited"), PASSWORD)?,
                count,
            );
        }
        _ => (),
    }
    let keys = Keyring::open(&dir.join("keys"), PASSWORD)?;
    let id = keys.groups().next().ok_or(INVALID)?.0;
    let store = DirectoryStore::open(&dir.join("objects"))?;
    let start = Instant::now();
    let mut group = Group::open(&keys, id, &store)?;
    match task.as_str() {
        "retain" => return retain(&keys, &store, group, count, edits),
        "read-group" => {
            select(group.vault(), count, &old(count))?;
            println!("{}", start.elapsed().as_nanos());
        }
        "edit-group" => {
            edit(&mut group, count)?;
            let result = group.commit(&store)?;
            assert_eq!((result.changed_records, result.written_objects), (1, 2));
            println!("{}", result.written_bytes);
        }
        "verify-group" => verify(&source()?, group.vault(), count)?,
        "sync" => {
            let mut other = Group::open(&keys, id, &store)?;
            let meter = Downloads {
                store: &store,
                bytes: Cell::new(0),
                objects: Cell::new(0),
            };
            let start = Instant::now();
            edit(&mut group, count)?;
            let result = group.commit(&store)?;
            let save = start.elapsed();
            let start = Instant::now();
            assert!(other.refresh(&meter)? == Refresh::Updated);
            let refresh = start.elapsed();
            assert_eq!(other.version(), group.version());
            assert_eq!(meter.objects.get(), 2);
            assert_eq!(meter.bytes.get(), result.written_bytes);
            verify(&source()?, other.vault(), count)?;
            println!(
                "{} {} {}",
                save.as_nanos(),
                refresh.as_nanos(),
                meter.bytes.get()
            );
        }
        _ => return Err(INVALID),
    }
    Ok(())
}
