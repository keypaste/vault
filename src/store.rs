//! The SQLite file. It stores blocks and heads and understands neither.
use crate::contract::{Error, Hash, HeadName, MAX_BLOCK, MAX_UNLOCK_BOX, Place, Result, Source};
use crate::crypto::sha256;
use crate::platform::{self, Beside};
use rusqlite::config::DbConfig;
use rusqlite::limits::Limit;
use rusqlite::{
    Connection, ErrorCode, OpenFlags, OptionalExtension, Transaction, TransactionBehavior,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

#[cfg(test)]
mod tests;

const APPLICATION_ID: i64 = 0x4B50_5632;
const USER_VERSION: i64 = 2;
const PAGE_SIZE: i64 = 4_096;
const ROW_LIMIT: i32 = 3 << 20;
/// Far more than the schema needs. In a hostile one, many pages can lead to the same rows.
const SCHEMA_STEPS: i32 = 1_000;
const WAIT_FOR_OTHERS: Duration = Duration::from_secs(5);
const BLOCK_TABLE: &str =
    "CREATE TABLE block (hash BLOB NOT NULL UNIQUE, data BLOB NOT NULL) STRICT";
const HEAD_TABLE: &str =
    "CREATE TABLE head (name BLOB NOT NULL PRIMARY KEY, value BLOB NOT NULL) STRICT";

impl HeadName {
    fn bytes(self) -> Vec<u8> {
        let (letter, hash) = match self {
            Self::Identity => return b"P".to_vec(),
            Self::UnlockBox => return b"U".to_vec(),
            Self::Owner(vault) => (b'O', vault),
            Self::Section(section) => (b'S', section),
            Self::Draft(section) => (b'D', section),
            Self::Votes(record) => (b'N', record),
        };
        [&[letter], hash.0.as_slice()].concat()
    }

    fn read(bytes: &[u8]) -> Option<Self> {
        let (letter, rest) = bytes.split_first()?;
        if rest.is_empty() {
            return match letter {
                b'P' => Some(Self::Identity),
                b'U' => Some(Self::UnlockBox),
                _ => None,
            };
        }
        let hash = Hash(rest.try_into().ok()?);
        match letter {
            b'O' => Some(Self::Owner(hash)),
            b'S' => Some(Self::Section(hash)),
            b'D' => Some(Self::Draft(hash)),
            b'N' => Some(Self::Votes(hash)),
            _ => None,
        }
    }

    fn accepts(self, value: &[u8]) -> bool {
        match self {
            Self::UnlockBox => (1..=MAX_UNLOCK_BOX).contains(&value.len()),
            Self::Votes(_) => (1..=MAX_BLOCK).contains(&value.len()),
            _ => value.len() == 32,
        }
    }
}

fn failure(error: &rusqlite::Error, place: Place) -> Error {
    use rusqlite::Error as Sql;
    match error {
        Sql::InvalidColumnType(..) => Error::Damaged(place),
        _ => match error.sqlite_error_code() {
            Some(
                ErrorCode::DatabaseCorrupt
                | ErrorCode::NotADatabase
                | ErrorCode::TooBig
                | ErrorCode::OperationInterrupted,
            ) => Error::Damaged(place),
            _ => Error::Storage,
        },
    }
}

fn in_file(error: rusqlite::Error) -> Error {
    failure(&error, Place::File)
}

struct HeadChange {
    expected: Option<Vec<u8>>,
    value: Option<Vec<u8>>,
}

/// What one save writes.
#[derive(Default)]
pub struct Change {
    blocks: BTreeMap<Hash, Vec<u8>>,
    removed: Vec<Hash>,
    heads: BTreeMap<HeadName, HeadChange>,
}

impl Change {
    pub fn add_block(&mut self, data: Vec<u8>) -> Result<Hash> {
        if data.is_empty() {
            return Err(Error::InvalidInput);
        }
        if data.len() > MAX_BLOCK {
            return Err(Error::TooLarge);
        }
        let address = sha256(&[&data]);
        self.blocks.insert(address, data);
        Ok(address)
    }

    pub fn remove_block(&mut self, address: Hash) {
        self.removed.push(address);
    }

    /// The save happens only if the head still has the expected value. `None` is no head.
    pub fn set_head(
        &mut self,
        name: HeadName,
        expected: Option<Vec<u8>>,
        value: Option<Vec<u8>>,
    ) -> Result<()> {
        if value.as_ref().is_some_and(|value| !name.accepts(value)) {
            return Err(Error::InvalidInput);
        }
        self.heads.insert(name, HeadChange { expected, value });
        Ok(())
    }
}

/// One unchanging state of the file.
pub struct View<'a> {
    connection: &'a Connection,
}

impl<'a> View<'a> {
    /// Another program can change the file at any time, so each view checks it again.
    fn new(connection: &'a Connection) -> Result<Self> {
        let number = |name: &str| {
            connection
                .pragma_query_value(None, name, |row| row.get::<_, i64>(0))
                .map_err(in_file)
        };
        if number("application_id")? != APPLICATION_ID {
            return Err(Error::Damaged(Place::File));
        }
        let version = number("user_version")?;
        if version > USER_VERSION {
            return Err(Error::NeedsNewerApp);
        }
        let journal: String = connection
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .map_err(in_file)?;
        if version != USER_VERSION
            || number("page_size")? != PAGE_SIZE
            || journal != "delete"
            || !has_exact_schema(connection).map_err(in_file)?
        {
            return Err(Error::Damaged(Place::File));
        }
        let view = Self { connection };
        view.head_names()?;
        Ok(view)
    }

    pub fn head_names(&self) -> Result<BTreeSet<HeadName>> {
        let mut statement = self
            .connection
            .prepare("SELECT name FROM head")
            .map_err(in_file)?;
        let mut rows = statement.query([]).map_err(in_file)?;
        let mut names = BTreeSet::new();
        while let Some(row) = rows.next().map_err(in_file)? {
            let name = row
                .get_ref(0)
                .map_err(in_file)?
                .as_blob()
                .ok()
                .and_then(HeadName::read)
                .ok_or(Error::Damaged(Place::HeadName))?;
            if !names.insert(name) {
                return Err(Error::Damaged(Place::HeadName));
            }
        }
        Ok(names)
    }

    /// The value as it is stored. A wrong length damages only what the head names.
    pub fn head(&self, name: HeadName) -> Result<Option<Vec<u8>>> {
        self.connection
            .query_row(
                "SELECT value FROM head WHERE name = ?1",
                [name.bytes()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| failure(&error, Place::Head(name)))
    }

    pub fn block(&self, address: Hash) -> Result<Vec<u8>> {
        let data: Vec<u8> = self
            .connection
            .query_row(
                "SELECT data FROM block WHERE hash = ?1",
                [address.0],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| failure(&error, Place::Block(address)))?
            .ok_or(Error::Missing)?;
        if !(1..=MAX_BLOCK).contains(&data.len()) || sha256(&[&data]) != address {
            return Err(Error::Damaged(Place::Block(address)));
        }
        Ok(data)
    }

    /// The addresses of all stored blocks.
    pub fn addresses(&self) -> Result<BTreeSet<Hash>> {
        let mut statement = self
            .connection
            .prepare("SELECT hash FROM block")
            .map_err(in_file)?;
        let mut rows = statement.query([]).map_err(in_file)?;
        let mut addresses = BTreeSet::new();
        while let Some(row) = rows.next().map_err(in_file)? {
            // A repeated address shows pages that lead back to the same rows, possibly endlessly.
            if !addresses.insert(row.get(0).map(Hash).map_err(in_file)?) {
                return Err(Error::Damaged(Place::File));
            }
        }
        Ok(addresses)
    }
}

impl Source for View<'_> {
    fn block(&self, address: Hash) -> Result<Vec<u8>> {
        self.block(address)
    }

    fn head(&self, name: HeadName) -> Result<Option<Vec<u8>>> {
        self.head(name)
    }
}

fn has_exact_schema(connection: &Connection) -> rusqlite::Result<bool> {
    type Row = (String, String, String, Option<String>);
    let mut statement =
        connection.prepare("SELECT type, name, tbl_name, sql FROM sqlite_schema LIMIT 5")?;
    let rows = statement.query_map([], |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
    })?;
    let mut found = rows.collect::<rusqlite::Result<Vec<Row>>>()?;
    found.sort();
    let row = |kind: &str, name: &str, table: &str, sql: Option<&str>| {
        (kind.into(), name.into(), table.into(), sql.map(Into::into))
    };
    Ok(found
        == [
            row("index", "sqlite_autoindex_block_1", "block", None),
            row("index", "sqlite_autoindex_head_1", "head", None),
            row("table", "block", "block", Some(BLOCK_TABLE)),
            row("table", "head", "head", Some(HEAD_TABLE)),
        ])
}

/// An open vault file.
pub struct Store {
    connection: Connection,
}

impl Store {
    /// Makes the file with its first save. An existing file is refused unless it is empty.
    ///
    /// A failure can leave an empty file, which a later call accepts.
    pub fn create<T>(
        path: &Path,
        change: &Change,
        verify: impl FnOnce(&View<'_>) -> Result<T>,
    ) -> Result<(Self, T)> {
        let path = platform::local_path(path)?;
        platform::create_empty(&path)?;
        let mut store = Self::connect(&path, Beside::Journal, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let value = store.save_after(change, verify, |connection| {
            let has_objects: bool = connection
                .query_row("SELECT EXISTS (SELECT 1 FROM sqlite_schema)", [], |row| {
                    row.get(0)
                })
                .map_err(in_file)?;
            if has_objects {
                return Err(Error::InvalidInput);
            }
            connection
                .execute_batch(&format!(
                    "PRAGMA application_id = {APPLICATION_ID};
                     PRAGMA user_version = {USER_VERSION};
                     {BLOCK_TABLE};
                     {HEAD_TABLE};"
                ))
                .map_err(in_file)
        })?;
        Ok((store, value))
    }

    /// Opens this device's own file. An interrupted save is undone first.
    pub fn open(path: &Path) -> Result<Self> {
        let path = platform::local_path(path)?;
        let mut store = Self::connect(&path, Beside::Journal, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        store.read(|_| Ok(()))?;
        store.remove_unused_journal(&path)?;
        Ok(store)
    }

    // A save that stopped before its journal was complete leaves one that SQLite ignores.
    fn remove_unused_journal(&mut self, path: &Path) -> Result<()> {
        if !platform::has_side_file(path, Beside::Nothing) {
            return Ok(());
        }
        // The lock undoes a save that stopped. No other process can then own a journal.
        let lock = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(in_file)?;
        platform::remove_journal(path)?;
        lock.rollback().map_err(in_file)
    }

    /// Opens a file from elsewhere for reading only. It must be whole and closed.
    pub fn open_import(path: &Path) -> Result<Self> {
        let path = platform::local_path(path)?;
        let store = Self::connect(&path, Beside::Nothing, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        store.read(|view| {
            let report: String = view
                .connection
                .query_row("PRAGMA integrity_check(1)", [], |row| row.get(0))
                .map_err(in_file)?;
            if report == "ok" {
                Ok(())
            } else {
                Err(Error::Damaged(Place::File))
            }
        })?;
        Ok(store)
    }

    fn connect(path: &Path, beside: Beside, access: OpenFlags) -> Result<Self> {
        platform::single_file(path)?;
        if platform::has_side_file(path, beside) {
            return Err(Error::Damaged(Place::File));
        }
        let flags = access | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let mut connection = Connection::open_with_flags(path, flags).map_err(in_file)?;
        // The first settings load the schema.
        connection
            .progress_handler(SCHEMA_STEPS, Some(|| true))
            .and_then(|()| configure(&connection))
            .and_then(|()| connection.progress_handler(0, None::<fn() -> bool>))
            .map_err(in_file)?;
        Ok(Self { connection })
    }

    /// Gives one unchanging state. A long read delays the saves of other processes.
    pub fn read<T>(&self, read: impl FnOnce(&View<'_>) -> Result<T>) -> Result<T> {
        let transaction = self.connection.unchecked_transaction().map_err(in_file)?;
        read(&View::new(&transaction)?)
    }

    /// Writes the whole change or nothing. `verify` sees the new state before it counts.
    ///
    /// After `MaybeSaved`, open the file again and compare its heads.
    pub fn save<T>(
        &mut self,
        change: &Change,
        verify: impl FnOnce(&View<'_>) -> Result<T>,
    ) -> Result<T> {
        self.save_after(change, verify, |_| Ok(()))
    }

    fn save_after<T>(
        &mut self,
        change: &Change,
        verify: impl FnOnce(&View<'_>) -> Result<T>,
        prepare: impl FnOnce(&Connection) -> Result<()>,
    ) -> Result<T> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(in_file)?;
        prepare(&transaction)?;
        let value = write(&transaction, change, verify)?;
        if transaction.commit().is_ok() {
            return Ok(value);
        }
        Err(if self.still_has_old_heads(change) {
            Error::Storage
        } else {
            Error::MaybeSaved
        })
    }

    // A save changes all its heads or none, so one old value proves that nothing was saved.
    fn still_has_old_heads(&self, change: &Change) -> bool {
        let found = self.read(|view| {
            for (name, head) in &change.heads {
                if head.expected != head.value {
                    return Ok(view.head(*name)? == head.expected);
                }
            }
            Ok(false)
        });
        found == Ok(true)
    }

    pub fn close(self) -> Result<()> {
        self.connection.close().map_err(|(_, error)| in_file(error))
    }
}

fn configure(connection: &Connection) -> rusqlite::Result<()> {
    connection.busy_timeout(WAIT_FOR_OTHERS)?;
    for (setting, value) in [
        (DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true),
        (DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false),
    ] {
        connection.set_db_config(setting, value)?;
    }
    connection.set_limit(Limit::SQLITE_LIMIT_LENGTH, ROW_LIMIT)?;
    connection.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)?;
    connection.execute_batch(&format!(
        "PRAGMA page_size = {PAGE_SIZE};
         PRAGMA synchronous = EXTRA;
         PRAGMA fullfsync = ON;
         PRAGMA secure_delete = ON;
         PRAGMA cell_size_check = ON;
         PRAGMA temp_store = MEMORY;
         PRAGMA mmap_size = 0;"
    ))
}

fn write<T>(
    transaction: &Transaction<'_>,
    change: &Change,
    verify: impl FnOnce(&View<'_>) -> Result<T>,
) -> Result<T> {
    let view = View::new(transaction)?;
    for (name, head) in &change.heads {
        if view.head(*name)? != head.expected {
            return Err(Error::OutOfDate);
        }
    }
    let execute = |sql: &str, values: &[&[u8]]| {
        transaction
            .execute(sql, rusqlite::params_from_iter(values))
            .map_err(in_file)
    };
    for address in &change.removed {
        execute("DELETE FROM block WHERE hash = ?1", &[&address.0])?;
    }
    for (address, data) in &change.blocks {
        // A good copy replaces a damaged one under the same address.
        if view.block(*address).is_err() {
            execute(
                "INSERT OR REPLACE INTO block VALUES (?1, ?2)",
                &[&address.0, data],
            )?;
            view.block(*address)?;
        }
    }
    for (name, head) in &change.heads {
        match &head.value {
            Some(value) => execute(
                "INSERT OR REPLACE INTO head VALUES (?1, ?2)",
                &[&name.bytes(), value],
            )?,
            None => execute("DELETE FROM head WHERE name = ?1", &[&name.bytes()])?,
        };
    }
    verify(&view)
}
