#![allow(clippy::arithmetic_side_effects)]
use super::*;
use crate::testing::Folder;
use std::fs;
use std::path::PathBuf;

const SECTION: HeadName = HeadName::Section(Hash([7; 32]));

fn value(byte: u8) -> Option<Vec<u8>> {
    Some(vec![byte; 32])
}

fn change(
    data: &[u8],
    expected: Option<Vec<u8>>,
    next: Option<Vec<u8>>,
) -> impl Fn(&Writer<'_>) -> Result<()> {
    move |writer| {
        writer.add_block(data)?;
        writer.set_head(SECTION, expected.clone(), next.clone())
    }
}

fn nothing(_: &View<'_>) -> Result<()> {
    Ok(())
}

fn created(path: &Path) -> Store {
    let first = change(b"first", None, value(1));
    Store::create(path, first).unwrap().0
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
    let seen = store
        .save(|writer| {
            next(writer)?;
            writer.block(second)
        })
        .unwrap();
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
        assert_eq!(store.save(&late), Err(Error::OutOfDate));
    }
    let refused = store.save(|writer| {
        change(b"bad", value(1), value(2))(writer)?;
        assert_eq!(writer.head(SECTION)?, value(2));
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
    store.save(change(&old, value(1), value(0xb6))).unwrap();
    store
        .save(|writer| {
            writer.remove_block(sha256(&[&old]))?;
            writer.set_head(SECTION, value(0xb6), None)
        })
        .unwrap();
    assert_eq!(head(&store), None);
    store.close().unwrap();
    let bytes = fs::read(&path).unwrap();
    for trace in [[0xa5; 16], [0xb6; 16]] {
        assert!(!bytes.windows(16).any(|part| part == trace));
    }
}

#[test]
fn limits_hold_before_anything_is_written() {
    let folder = Folder::new();
    let mut store = created(&folder.path("a.vault"));
    store
        .save(|writer| {
            assert_eq!(writer.add_block(&[]), Err(Error::InvalidInput));
            let large = writer.add_block(&vec![0; MAX_BLOCK + 1]);
            assert_eq!(large, Err(Error::TooLarge));
            for (name, length) in [
                (HeadName::Identity, 31),
                (HeadName::UnlockBox, MAX_UNLOCK_BOX + 1),
                (HeadName::Votes(Hash([1; 32])), 0),
            ] {
                let refused = writer.set_head(name, None, Some(vec![0; length]));
                assert_eq!(refused, Err(Error::InvalidInput));
            }
            Ok(())
        })
        .unwrap();

    let largest = vec![3; MAX_BLOCK];
    let next = change(&largest, value(1), value(2));
    store.save(&next).unwrap();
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
        store.save(change(b"first", value(1), value(1))).unwrap();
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
        let found = Store::open(&path).err();
        assert!(matches!(found, Some(Error::Damaged(_))), "{name}");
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
        .save(change(b"second", Some(vec![0]), value(2)))
        .unwrap();
    assert_eq!(head(&store), value(2));
}

#[test]
fn another_database_is_not_a_vault() {
    let damaged = Error::Damaged(Place::File);
    for (sql, expected) in [
        ("PRAGMA application_id = 1", damaged),
        (
            "PRAGMA application_id = 1; PRAGMA user_version = 3",
            damaged,
        ),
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
    assert_eq!(store.save(&late), Err(Error::NeedsNewerApp));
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

#[test]
fn an_unknown_head_name_refuses_the_file() {
    let folder = Folder::new();
    let path = folder.path("a.vault");
    let mut store = created(&path);
    alter(&path, "INSERT INTO head VALUES (x'51', x'01')");
    let damaged = Error::Damaged(Place::HeadName);
    assert_eq!(store.read(nothing), Err(damaged));
    let next = change(b"next", value(1), value(2));
    assert_eq!(store.save(&next), Err(damaged));
    store.close().unwrap();
    assert_eq!(Store::open(&path).err(), Some(damaged));
    assert_eq!(Store::open_import(&path).err(), Some(damaged));
}

/// An inner page of a table. The last child has the greatest row IDs.
fn branch(children: &[u32], page: usize) -> Vec<u8> {
    let start = if page == 1 { 100 } else { 0 };
    let mut bytes = vec![0; 4_096];
    let (last, others) = children.split_last().unwrap();
    let content = 4_096 - 5 * others.len();
    bytes[start] = 5;
    bytes[start + 3..start + 5].copy_from_slice(&(others.len() as u16).to_be_bytes());
    bytes[start + 5..start + 7].copy_from_slice(&(content as u16).to_be_bytes());
    bytes[start + 8..start + 12].copy_from_slice(&last.to_be_bytes());
    for (at, child) in others.iter().enumerate() {
        let (cell, pointer) = (content + 5 * at, start + 12 + 2 * at);
        bytes[pointer..pointer + 2].copy_from_slice(&(cell as u16).to_be_bytes());
        bytes[cell..cell + 4].copy_from_slice(&child.to_be_bytes());
        bytes[cell + 4] = 9;
    }
    bytes
}

/// Adds six levels above the rows of a table. Each level has 500 ways to the next one, so
/// walking them all would never end.
fn with_many_ways(mut bytes: Vec<u8>, root: usize, leaves: [Vec<u8>; 2]) -> Vec<u8> {
    let real = u32::try_from(bytes.len() / 4_096).unwrap() + 1;
    let repeated = real + 1;
    bytes.extend(leaves.concat());
    for level in 0..6 {
        bytes.extend(branch(&[repeated + level; 500], 2));
    }
    let start = (root - 1) * 4_096;
    let header = if root == 1 { 100 } else { 0 };
    let page = branch(&[real, repeated + 6], root);
    bytes[start + header..start + 4_096].copy_from_slice(&page[header..]);
    let pages = u32::try_from(bytes.len() / 4_096).unwrap();
    bytes[28..32].copy_from_slice(&pages.to_be_bytes());
    bytes
}

#[test]
fn pages_that_lead_to_the_same_rows_do_not_keep_an_opening_busy() {
    let folder = Folder::new();
    let path = folder.path("a.vault");
    created(&path).close().unwrap();
    let whole = fs::read(&path).unwrap();
    let started = std::time::Instant::now();
    let damaged = Some(Error::Damaged(Place::File));

    // The schema: its real rows, then only the row of one index, which SQLite accepts again.
    let mut rows = whole[..4_096].to_vec();
    rows[..16].copy_from_slice(&whole[100..116]);
    rows[16..116].fill(0);
    let mut one = rows.clone();
    one[3..5].copy_from_slice(&1_u16.to_be_bytes());
    one[8..10].copy_from_slice(&rows[10..12]);
    let schema = with_many_ways(whole.clone(), 1, [rows, one]);
    fs::write(&path, schema).unwrap();
    assert_eq!(Store::open(&path).err(), damaged);
    assert_eq!(Store::open_import(&path).err(), damaged);

    // The blocks: the integrity check of an import visits each page once.
    let blocks = whole[4_096..8_192].to_vec();
    let blocks = with_many_ways(whole, 2, [blocks.clone(), blocks]);
    fs::write(&path, blocks).unwrap();
    assert_eq!(Store::open_import(&path).err(), damaged);
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn a_repeated_address_is_damage() {
    let folder = Folder::new();
    let path = folder.path("a.vault");
    let mut store = created(&path);
    let next = change(b"second", value(1), value(2));
    store.save(&next).unwrap();
    store.close().unwrap();
    // The index of the blocks is page 3. Both of its rows become the first one.
    let mut bytes = fs::read(&path).unwrap();
    assert_eq!(bytes[8_192..8_197], [10, 0, 0, 0, 2]);
    bytes.copy_within(8_200..8_202, 8_202);
    fs::write(&path, bytes).unwrap();
    let found = Store::open(&path).unwrap().read(|view| view.addresses());
    assert_eq!(found, Err(Error::Damaged(Place::File)));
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
    let again = || Store::create(&path, change(b"new", None, value(2))).err();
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
    let refused = Store::create(&path, |writer| {
        first(writer)?;
        Err::<(), _>(Error::Clash)
    })
    .err();
    assert_eq!(refused, Some(Error::Clash));
    assert_eq!(fs::read(&path).unwrap(), b"");
    assert!(Store::create(&path, &first).is_ok());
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
    assert_eq!(store.save(&next), Err(Error::Storage));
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
    // More than SQLite keeps in memory, so it also tries to write before the end.
    let large = |writer: &Writer<'_>| {
        for byte in 0..4 {
            writer.add_block(&vec![byte; MAX_BLOCK])?;
        }
        next(writer)
    };
    let found = reader.read(|view| {
        view.head(SECTION)?;
        Ok([store.save(&next), store.save(large)])
    });
    assert_eq!(found, Ok([Err(Error::Busy); 2]));
    assert_eq!(head(&store), value(1));
    assert_eq!(store.save(&next), Ok(()));
}

#[test]
fn a_file_that_another_save_holds_is_busy() {
    let folder = Folder::new();
    let path = folder.path("a.vault");
    let (mut store, mut other) = (created(&path), Store::open(&path).unwrap());
    other.connection.busy_timeout(Duration::ZERO).unwrap();
    let next = change(b"next", value(1), value(2));
    let found = store.save(|writer| {
        next(writer)?;
        Ok(other.save(&next))
    });
    assert_eq!(found, Ok(Err(Error::Busy)));
    assert_eq!(other.save(&next), Err(Error::OutOfDate));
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
    let found = store.save(|writer| {
        next(writer)?;
        allow(0o500);
        Ok(())
    });
    allow(0o700);
    assert_eq!(found, Err(Error::MaybeSaved));
    drop(store);
    let store = Store::open(&path).unwrap();
    assert_eq!(head(&store), value(1));
}
