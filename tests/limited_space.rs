//! On a disposable 1 MiB volume, fail a partial file upload and a prepared publication.
#![cfg(feature = "scoped")]

use std::{
    cell::{Cell, RefCell},
    fs::{self, File},
    io::{ErrorKind, Write},
    path::Path,
};
use vault::{IO, Result, scoped::*};

// The file has no remaining name. Dropping its handle returns space to the test volume.
fn reserve(volume: &Path, leave: u64) -> File {
    let path = volume.join("reservation");
    let mut file = File::create_new(&path).unwrap();
    fs::remove_file(path).unwrap();
    let error = file.write_all(&vec![0x55; 1024 * 1024]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::StorageFull);
    let used = file.metadata().unwrap().len();
    assert!(used > leave);
    file.set_len(used - leave).unwrap();
    file
}

fn exercise<S: Store>(
    volume: &Path,
    open: impl Fn() -> Result<S>,
    backup: impl for<'a> Fn(&'a S, &str) -> Result<Option<Backup<'a>>>,
) -> Result<()> {
    let (owner, vault) = (Id::random()?, Id::random()?);
    let factors = Factors::password(b"synthetic storage test");
    let store = open()?;
    let (mut root, id) =
        OwnedVault::create_with_format(&store, owner, vault, &factors, Format::CompactLogin)?;
    let empty = root.publish()?;
    let (writer, mut groups) = root.unlock(&factors, &[id])?;
    let group = &mut groups[0];
    let mut search = Search::new("Example");
    search.usernames.push("reader".into());
    let mut row = Record::new(search)?;
    row.add_field("UserName", b"reader")?;
    let field = row.add_field("Password", b"before")?;
    let first = group.put(&root, &writer, &row)?;
    let base = root.save(group, &writer)?;

    let mut edit = group.read(&root, row.id())?;
    edit.set_value(field, b"after")?;
    let data = vec![0x81; 32 * 1024];
    let partial = reserve(volume, 4096);
    assert_eq!(
        group.attach(&root, &writer, &mut edit, "test.bin", &data),
        Err(IO)
    );
    assert!(edit.attachments().next().is_none());
    assert_eq!(group.current(&root, row.id())?, first);
    drop(partial);
    let file = group.attach(&root, &writer, &mut edit, "test.bin", &data)?;
    let second = group.put(&root, &writer, &edit)?;

    // Exhaust storage after staging, just before the new head can become visible.
    let hold = RefCell::new(None);
    let proposal = Cell::new(None);
    let journal = |pair: Prepared| {
        assert_eq!(pair.base, Some(base));
        if proposal.replace(Some(pair)).is_none() {
            hold.replace(Some(reserve(volume, 0)));
        }
        Ok(())
    };
    root.journal(&journal);
    assert_eq!(root.save(group, &writer), Err(IO));
    assert!(hold.borrow().is_some());
    assert!(group.is_dirty());
    assert_eq!(root.pending(), None);
    assert_eq!(root.checkpoint(), Some(base));
    {
        let disk = open()?;
        assert_eq!(proposal.get().unwrap().observed(&disk)?, Some(base));
        let predecessor = backup(&disk, &vault.hex())?.ok_or(IO)?;
        OwnedVault::open(&predecessor, owner, vault, empty)?;
        let prior = OwnedVault::open(&disk, owner, vault, base)?;
        let (_, old) = prior.unlock(&factors, &[id])?;
        let original = old[0].read(&prior, row.id())?;
        assert_eq!(original.value(field)?, b"before");
        assert!(original.attachments().next().is_none());
    }
    drop(hold.take());
    let saved = root.save(group, &writer)?;
    assert_eq!(proposal.get().unwrap().candidate, saved);
    drop((groups, writer, root));
    drop(store);

    let disk = open()?;
    let predecessor = backup(&disk, &vault.hex())?.ok_or(IO)?;
    let prior = OwnedVault::open(&predecessor, owner, vault, base)?;
    let (_, old) = prior.unlock(&factors, &[id])?;
    assert_eq!(old[0].current(&prior, row.id())?, first);
    let reopened = OwnedVault::open(&disk, owner, vault, saved)?;
    let (_, groups) = reopened.unlock(&factors, &[id])?;
    let group = &groups[0];
    assert_eq!(group.format(), Format::CompactLogin);
    assert_eq!(group.current(&reopened, row.id())?, second);
    assert_eq!(group.history(&reopened, row.id())?, [first]);
    assert_eq!(
        group
            .read_version(&reopened, row.id(), first)?
            .value(field)?,
        b"before"
    );
    let current = group.read(&reopened, row.id())?;
    assert_eq!(current.value(field)?, b"after");
    assert_eq!(group.read_file(&reopened, &current, file)?.as_slice(), data);
    Ok(())
}

// With no earlier backup, its first publication consumes the last available page.
fn fail_directory_head(volume: &Path, path: &Path) -> Result<()> {
    let (owner, vault) = (Id::random()?, Id::random()?);
    let factors = Factors::password(b"synthetic first backup test");
    let store = DirectoryStore::open(path)?;
    let (mut root, _) =
        OwnedVault::create_with_format(&store, owner, vault, &factors, Format::CompactLogin)?;
    let base = root.publish()?;
    assert!(store.backup(&vault.hex())?.is_none());
    let hold = RefCell::new(None);
    let journal = |pair: Prepared| {
        assert_eq!(pair.base, Some(base));
        hold.replace(Some(reserve(volume, 4096)));
        Ok(())
    };
    root.journal(&journal);
    assert_eq!(root.add_group(&factors), Err(IO));
    assert!(hold.borrow().is_some());
    assert_eq!(root.pending(), None);
    assert_eq!(root.checkpoint(), Some(base));
    let disk = DirectoryStore::open(path)?;
    let backup = disk.backup(&vault.hex())?.ok_or(IO)?;
    for source in [&disk as &dyn Store, &backup] {
        let prior = OwnedVault::open(source, owner, vault, base)?;
        assert_eq!(prior.groups().count(), 1);
    }
    drop(hold.take());
    let mut reopened = OwnedVault::open(&disk, owner, vault, base)?;
    let added = reopened.add_group(&factors)?;
    let next = OwnedVault::open(&store, owner, vault, reopened.checkpoint().unwrap())?;
    assert_eq!(next.groups().count(), 2);
    next.unlock(&factors, &[added])?;
    Ok(())
}

#[test]
#[ignore = "requires the dedicated 1 MiB Linux volume in the desktop workflow"]
fn capacity_failure_keeps_the_prior_head_and_allows_retry() -> Result<()> {
    let path = std::env::var_os("VAULT_TEST_VOLUME").unwrap();
    let volume = Path::new(&path);
    let path = volume.join("directory");
    fail_directory_head(volume, &path)?;
    exercise(
        volume,
        || DirectoryStore::open(&path),
        DirectoryStore::backup,
    )?;
    exercise(
        volume,
        || FileStore::open(&volume.join("test.vlt")),
        |store, id| store.backup(id),
    )
}
