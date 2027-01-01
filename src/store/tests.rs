use super::*;
use crate::testing::Folder;
use std::fs;
use std::path::PathBuf;

const SECTION: HeadName = HeadName::Section(Hash([7; 32]));

fn value(byte: u8) -> Option<Vec<u8>> {
    Some(vec![byte; 32])
}

fn change(data: &[u8], expected: Option<Vec<u8>>, next: Option<Vec<u8>>) -> Change {
    let mut change = Change::default();
    change.add_block(data.to_vec()).unwrap();
    change.set_head(SECTION, expected, next).unwrap();
    change
}

fn nothing(_: &View<'_>) -> Result<()> {
    Ok(())
}

fn created(path: &Path) -> Store {
    let first = change(b"first", None, value(1));
    Store::create(path, &first, nothing).unwrap().0
}

fn head(store: &Store) -> Option<Vec<u8>> {
    store.read(|view| view.head(SECTION)).unwrap()
}

/// Changes a closed file with plain SQLite.
fn alter(path: &Path, sql: &str) {
    let connection = Connection::open(path).unwrap();
    connection.execute_batch(sql).unwrap();
}

fn beside(path: &Path, ending: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(ending);
    name.into()
}

#[test]
fn a_save_is_there_after_the_file_is_closed() {
    let folder = Folder::new();
    let path = folder.path("a.vault");
    let mut store = created(&path);
    let second = sha256(&[b"second"]);
    let next = change(b"second", value(1), value(2));
    let seen = store.save(&next, |view| view.block(second)).unwrap();
    assert_eq!(seen, b"second");
    store.close().unwrap();
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);

    for store in [Store::open(&path), Store::open_import(&path)] {
        let store = store.unwrap();
        assert_eq!(head(&store), value(2));
        store
            .read(|view| {
                assert_eq!(view.head_names()?, [SECTION].into());
                assert_eq!(view.addresses()?, [sha256(&[b"first"]), second].into());
                assert_eq!(view.block(second)?, b"second");
                assert_eq!(view.block(Hash([0; 32])), Err(Error::Missing));
                assert_eq!(view.head(HeadName::Identity)?, None);
                Ok(())
            })
            .unwrap();
    }
}

#[test]
fn the_file_has_the_settings_of_the_format() {
    let folder = Folder::new();
    let store = created(&folder.path("a.vault"));
    for (name, expected) in [
        ("application_id", APPLICATION_ID),
        ("user_version", 2),
        ("page_size", 4_096),
        ("synchronous", 3),
        ("fullfsync", 1),
        ("secure_delete", 1),
        ("cell_size_check", 1),
        ("temp_store", 2),
        ("mmap_size", 0),
        ("trusted_schema", 0),
    ] {
        let found: i64 = store
            .connection
            .pragma_query_value(None, name, |row| row.get(0))
            .unwrap();
        assert_eq!(found, expected, "{name}");
    }
    for forbidden in [
        "ATTACH ':memory:' AS other",
        "PRAGMA writable_schema = ON; DELETE FROM sqlite_schema",
    ] {
        assert!(store.connection.execute_batch(forbidden).is_err());
    }
}

#[test]
fn a_refused_save_changes_nothing() {
    let folder = Folder::new();
    let mut store = created(&folder.path("a.vault"));
    for expected in [None, value(9)] {
        let late = change(b"late", expected, value(2));
        assert_eq!(store.save(&late, nothing), Err(Error::OutOfDate));
    }
    let refused = store.save(&change(b"bad", value(1), value(2)), |view| {
        assert_eq!(view.head(SECTION)?, value(2));
        Err::<(), _>(Error::Clash)
    });
    assert_eq!(refused, Err(Error::Clash));
    assert_eq!(head(&store), value(1));
    let addresses = store.read(|view| view.addresses()).unwrap();
    assert_eq!(addresses, [sha256(&[b"first"])].into());
}

#[test]
fn a_save_can_remove_heads_and_blocks_and_leaves_no_trace_of_them() {
    let folder = Folder::new();
    let path = folder.path("a.vault");
    let mut store = created(&path);
    let old = [0xa5; 20_000];
    store
        .save(&change(&old, value(1), value(0xb6)), nothing)
        .unwrap();
    let mut change = Change::default();
    change.remove_block(sha256(&[&old]));
    change.set_head(SECTION, value(0xb6), None).unwrap();
    store.save(&change, nothing).unwrap();
    assert_eq!(head(&store), None);
    store.close().unwrap();
    let bytes = fs::read(&path).unwrap();
    for trace in [[0xa5; 16], [0xb6; 16]] {
        assert!(!bytes.windows(16).any(|part| part == trace));
    }
}

#[test]
fn a_block_that_is_removed_and_added_stays() {
    let folder = Folder::new();
    let mut store = created(&folder.path("a.vault"));
    let mut change = change(b"first", value(1), value(2));
    change.remove_block(sha256(&[b"first"]));
    store.save(&change, nothing).unwrap();
    assert!(store.read(|view| view.block(sha256(&[b"first"]))).is_ok());
}

#[test]
fn limits_hold_before_anything_is_written() {
    let mut change = Change::default();
    assert_eq!(change.add_block(Vec::new()), Err(Error::InvalidInput));
    assert_eq!(
        change.add_block(vec![0; MAX_BLOCK + 1]),
        Err(Error::TooLarge)
    );
    for (name, length) in [
        (HeadName::Identity, 31),
        (HeadName::UnlockBox, MAX_UNLOCK_BOX + 1),
        (HeadName::Votes(Hash([1; 32])), 0),
    ] {
        let refused = change.set_head(name, None, Some(vec![0; length]));
        assert_eq!(refused, Err(Error::InvalidInput));
    }

    let folder = Folder::new();
    let mut store = created(&folder.path("a.vault"));
    let largest = vec![3; MAX_BLOCK];
    let next = self::change(&largest, value(1), value(2));
    store.save(&next, nothing).unwrap();
    let found = store.read(|view| view.block(sha256(&[&largest])));
    assert_eq!(found.unwrap(), largest);
}

#[test]
fn damage_names_its_place_and_a_good_copy_repairs_it() {
    let folder = Folder::new();
    let path = folder.path("a.vault");
    created(&path).close().unwrap();
    let address = sha256(&[b"first"]);
    for data in ["x'00'", "x''", "zeroblob(2097153)", "zeroblob(4000000)"] {
        alter(&path, &format!("UPDATE block SET data = {data}"));
        let mut store = Store::open(&path).unwrap();
        let found = store.read(|view| view.block(address));
        assert_eq!(found, Err(Error::Damaged(Place::Block(address))), "{data}");
        assert_eq!(head(&store), value(1));
        store
            .save(&change(b"first", value(1), value(1)), nothing)
            .unwrap();
        assert!(store.read(|view| view.block(address)).is_ok());
    }

    alter(&path, "UPDATE head SET value = zeroblob(4000000)");
    let store = Store::open(&path).unwrap();
    let found = store.read(|view| view.head(SECTION));
    assert_eq!(found, Err(Error::Damaged(Place::Head(SECTION))));
    store.close().unwrap();
    for name in [
        "x'51'",
        "x''",
        "x'5300'",
        "zeroblob(33)",
        "zeroblob(4000000)",
    ] {
        alter(&path, &format!("UPDATE head SET name = {name}"));
        let store = Store::open(&path).unwrap();
        let found = store.read(|view| view.head_names());
        assert!(matches!(found, Err(Error::Damaged(_))), "{name}");
    }
}

#[test]
fn a_damaged_head_can_be_replaced() {
    let folder = Folder::new();
    let path = folder.path("a.vault");
    created(&path).close().unwrap();
    alter(&path, "UPDATE head SET value = x'00'");
    let mut store = Store::open(&path).unwrap();
    assert_eq!(head(&store), Some(vec![0]));
    store
        .save(&change(b"second", Some(vec![0]), value(2)), nothing)
        .unwrap();
    assert_eq!(head(&store), value(2));
}

#[test]
fn another_database_is_not_a_vault() {
    let damaged = Error::Damaged(Place::File);
    for (sql, expected) in [
        ("PRAGMA application_id = 1", damaged),
        ("PRAGMA user_version = 1", damaged),
        ("PRAGMA user_version = 3", Error::NeedsNewerApp),
        ("PRAGMA page_size = 8192; VACUUM", damaged),
        ("CREATE TABLE more (a)", damaged),
        ("CREATE INDEX more ON head (value)", damaged),
        ("CREATE VIEW more AS SELECT 1", damaged),
        (
            "CREATE TRIGGER more AFTER INSERT ON block BEGIN DELETE FROM head; END",
            damaged,
        ),
        ("DROP TABLE head", damaged),
        (
            "ALTER TABLE head RENAME TO old;
             CREATE TABLE head (name BLOB NOT NULL PRIMARY KEY, value BLOB NOT NULL);
             DROP TABLE old",
            damaged,
        ),
        ("PRAGMA journal_mode = WAL", damaged),
    ] {
        let folder = Folder::new();
        let path = folder.path("a.vault");
        created(&path).close().unwrap();
        alter(&path, sql);
        assert_eq!(Store::open(&path).err(), Some(expected), "{sql}");
        let imported = Store::open_import(&path).err();
        if sql.contains("WAL") {
            assert!(imported.is_some());
        } else {
            assert_eq!(imported, Some(expected), "{sql}");
        }
    }
}

#[test]
fn an_open_file_is_checked_again_for_each_use() {
    let folder = Folder::new();
    let path = folder.path("a.vault");
    let mut store = created(&path);
    alter(&path, "PRAGMA user_version = 3");
    assert_eq!(store.read(nothing), Err(Error::NeedsNewerApp));
    let late = change(b"late", value(1), value(2));
    assert_eq!(store.save(&late, nothing), Err(Error::NeedsNewerApp));
}

#[test]
fn bytes_that_are_not_a_database_are_refused() {
    let folder = Folder::new();
    let path = folder.path("a.vault");
    assert_eq!(Store::open(&path).err(), Some(Error::Missing));
    created(&path).close().unwrap();
    let whole = fs::read(&path).unwrap();
    for bytes in [
        &[] as &[u8],
        b"text",
        &[9; 5_000],
        &whole[..100],
        &whole[..4_096],
    ] {
        fs::write(&path, bytes).unwrap();
        for store in [Store::open(&path), Store::open_import(&path)] {
            assert_eq!(store.err(), Some(Error::Damaged(Place::File)));
        }
    }
}

// The free page list and the indexes are damaged without any effect on the other checks.
#[test]
fn an_import_needs_a_whole_database() {
    let folder = Folder::new();
    let path = folder.path("a.vault");
    created(&path).close().unwrap();
    let mut bytes = fs::read(&path).unwrap();
    bytes.extend_from_slice(&[0; 4_096]);
    let pages = u32::try_from(bytes.len() / 4_096).unwrap();
    bytes[28..32].copy_from_slice(&pages.to_be_bytes());
    fs::write(&path, bytes).unwrap();
    let found = Store::open_import(&path).err();
    assert_eq!(found, Some(Error::Damaged(Place::File)));
}

#[test]
fn a_new_vault_never_replaces_a_file() {
    let folder = Folder::new();
    let path = folder.path("a.vault");
    let again = || Store::create(&path, &change(b"new", None, value(2)), nothing).err();
    created(&path).close().unwrap();
    let vault = fs::read(&path).unwrap();
    for bytes in [vault.as_slice(), b"text", &[9; 5_000]] {
        fs::write(&path, bytes).unwrap();
        assert_eq!(again(), Some(Error::InvalidInput));
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }
    fs::write(&path, b"").unwrap();
    assert_eq!(again(), None);
}

#[test]
fn a_failed_first_save_leaves_an_empty_file_at_most() {
    let folder = Folder::new();
    let path = folder.path("a.vault");
    let first = change(b"first", None, value(1));
    let refused = Store::create(&path, &first, |_| Err::<(), _>(Error::Clash)).err();
    assert_eq!(refused, Some(Error::Clash));
    assert_eq!(fs::read(&path).unwrap(), b"");
    assert!(Store::create(&path, &first, nothing).is_ok());
}

#[test]
fn side_files_are_refused() {
    let folder = Folder::new();
    let path = folder.path("a.vault");
    created(&path).close().unwrap();
    for (ending, own_file_opens) in [("-wal", false), ("-shm", false), ("-journal", true)] {
        let side = beside(&path, ending);
        fs::write(&side, b"").unwrap();
        let imported = Store::open_import(&path).err();
        assert_eq!(imported, Some(Error::Damaged(Place::File)));
        assert_eq!(Store::open(&path).is_ok(), own_file_opens, "{ending}");
        let _ = fs::remove_file(side);
    }
}

#[cfg(unix)]
#[test]
fn links_are_refused() {
    let folder = Folder::new();
    let (path, link) = (folder.path("a.vault"), folder.path("b.vault"));
    created(&path).close().unwrap();
    std::os::unix::fs::symlink(&path, &link).unwrap();
    let refused = Some(Error::InvalidInput);
    assert_eq!(Store::open(&link).err(), refused);
    assert_eq!(Store::open_import(&link).err(), refused);
    fs::remove_file(&link).unwrap();
    fs::hard_link(&path, &link).unwrap();
    assert_eq!(Store::open(&path).err(), refused);
}

#[test]
fn an_import_cannot_be_changed() {
    let folder = Folder::new();
    let path = folder.path("a.vault");
    created(&path).close().unwrap();
    let mut store = Store::open_import(&path).unwrap();
    let next = change(b"next", value(1), value(2));
    assert_eq!(store.save(&next, nothing), Err(Error::Storage));
    assert_eq!(head(&store), value(1));
}

#[test]
fn a_save_that_a_reader_stops_is_not_saved() {
    let folder = Folder::new();
    let path = folder.path("a.vault");
    let mut store = created(&path);
    store.connection.busy_timeout(Duration::ZERO).unwrap();
    let reader = Store::open(&path).unwrap();
    let next = change(b"next", value(1), value(2));
    let found = reader.read(|view| {
        view.head(SECTION)?;
        Ok(store.save(&next, nothing))
    });
    assert_eq!(found, Ok(Err(Error::Storage)));
    assert_eq!(head(&store), value(1));
    assert_eq!(store.save(&next, nothing), Ok(()));
}

// A journal that cannot be deleted leaves the save open until the next start.
#[cfg(unix)]
#[test]
fn an_uncertain_commit_is_maybe_saved() {
    use std::os::unix::fs::PermissionsExt;
    let folder = Folder::new();
    let path = folder.path("a.vault");
    let mut store = created(&path);
    let allow = |mode| fs::set_permissions(&folder, fs::Permissions::from_mode(mode)).unwrap();
    let next = change(b"next", value(1), value(2));
    let found = store.save(&next, |_| {
        allow(0o500);
        Ok(())
    });
    allow(0o700);
    assert_eq!(found, Err(Error::MaybeSaved));
    drop(store);
    let store = Store::open(&path).unwrap();
    assert_eq!(head(&store), value(1));
}
