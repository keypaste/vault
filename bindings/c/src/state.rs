//! Per-handle state never exposes a raw Rust pointer or a decrypted group.
#[cfg(test)]
mod recovery;

use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex, TryLockError},
};
use vault_base::{COMMIT_UNCERTAIN, INVALID, Result, STALE, UNSUPPORTED};
use vault_scoped::scoped::{
    Checkpoint, DirectoryStore, Factors, FieldType, FileStore, Group, Id, LOCKED, OwnedVault,
    Prepared, Record, Reference, SigningKey, Store,
};

pub(super) const MAX_BYTES: u32 = 8 * 1024 * 1024;
pub(super) const BUSY: &str = "handle_busy";
pub(super) const DIRTY: &str = "unsaved_edit";
pub(super) const JOURNAL: &str = "journal_refused";
const MAX_OPEN: usize = 128;
type Slot = Arc<Mutex<Option<Opened>>>;

struct Registry {
    next: u64,
    slots: BTreeMap<u64, Slot>,
}
static HANDLES: Mutex<Registry> = Mutex::new(Registry {
    next: 0,
    slots: BTreeMap::new(),
});
// Only one password derivation at a time through this small in-process interface.
static OPENING: Mutex<()> = Mutex::new(());

pub(super) enum Storage {
    Directory,
    File,
}

pub(super) struct Opened {
    store: Box<dyn Store + Send>,
    prefix: [u8; 48],
    owner: Id,
    vault: Id,
    pin: Checkpoint,
    group: Group,
    signer: SigningKey,
    uncertain: bool,
}

pub(super) fn pin_bytes(pin: Checkpoint) -> [u8; 64] {
    let mut out = [0; 64];
    out[..32].copy_from_slice(&pin.digest());
    out[32..].copy_from_slice(&pin.writer());
    out
}

fn id(slice: &[u8]) -> Result<Id> {
    Id::from_bytes(slice.try_into().map_err(|_| INVALID)?)
}

fn require_literal(row: &Record, field: Id) -> Result<()> {
    if row.metadata().trash.is_some() {
        return Err("record_in_trash");
    }
    if row.field_info(field)?.kind == FieldType::Reference {
        return Err(INVALID);
    }
    Ok(())
}

pub(super) fn open(
    storage: Storage,
    path: &Path,
    scope: &[u8; 112],
    password: &[u8],
) -> Result<u64> {
    let _opening = match OPENING.try_lock() {
        Ok(guard) => guard,
        Err(TryLockError::WouldBlock) => return Err(BUSY),
        // This gate only bounds memory. It protects no mutable data.
        Err(TryLockError::Poisoned(e)) => e.into_inner(),
    };
    if password.is_empty() || !path.is_absolute() {
        return Err(INVALID);
    }
    let owner = id(&scope[..16])?;
    let vault = id(&scope[16..32])?;
    let selected = id(&scope[32..48])?;
    let pin = Checkpoint::from_parts(
        scope[48..80].try_into().map_err(|_| INVALID)?,
        scope[80..].try_into().map_err(|_| INVALID)?,
    );
    let store: Box<dyn Store + Send> = match storage {
        Storage::Directory => Box::new(DirectoryStore::open(path)?),
        Storage::File => Box::new(FileStore::open(path)?),
    };
    if store.confirmed_head(&vault.hex())? != Some(pin.address()) {
        return Err(STALE);
    }
    let root = OwnedVault::open(store.as_ref(), owner, vault, pin)?;
    if !root.groups().any(|s| s.group == selected) {
        return Err(LOCKED);
    }
    let (signer, mut groups) = root.unlock(&Factors::password(password), &[selected])?;
    let group = groups.pop().ok_or(LOCKED)?;
    let prefix = scope[..48].try_into().map_err(|_| INVALID)?;
    let state = Opened {
        store,
        prefix,
        owner,
        vault,
        pin,
        group,
        signer,
        uncertain: false,
    };
    let mut registry = HANDLES.lock().map_err(|_| "internal")?;
    if registry.slots.len() >= MAX_OPEN {
        return Err(UNSUPPORTED);
    }
    let handle = registry.next.checked_add(1).ok_or(UNSUPPORTED)?;
    registry.next = handle;
    registry
        .slots
        .insert(handle, Arc::new(Mutex::new(Some(state))));
    Ok(handle)
}

fn slot(handle: u64) -> Result<Slot> {
    HANDLES
        .lock()
        .map_err(|_| "internal")?
        .slots
        .get(&handle)
        .cloned()
        .ok_or(LOCKED)
}

pub(super) fn access<T>(
    handle: u64,
    use_handle: impl FnOnce(&mut Opened) -> Result<T>,
) -> Result<T> {
    let slot = slot(handle)?;
    let mut guard = slot.try_lock().map_err(|e| match e {
        TryLockError::WouldBlock => BUSY,
        TryLockError::Poisoned(_) => "internal",
    })?;
    let state = guard.as_mut().ok_or(LOCKED)?;
    if state.uncertain {
        return Err(COMMIT_UNCERTAIN);
    }
    use_handle(state)
}

pub(super) fn lock(handle: u64) -> Result<()> {
    let slot = slot(handle)?;
    let mut guard = match slot.try_lock() {
        Ok(g) => g,
        Err(TryLockError::WouldBlock) => return Err(BUSY),
        Err(TryLockError::Poisoned(e)) => e.into_inner(),
    };
    let state = guard.take().ok_or(LOCKED)?;
    HANDLES
        .lock()
        .map_err(|_| "internal")?
        .slots
        .remove(&handle);
    drop(state);
    Ok(())
}

impl Opened {
    fn root(&self) -> Result<OwnedVault<'_>> {
        if self.group.is_dirty() {
            return Err(DIRTY);
        }
        OwnedVault::open(self.store.as_ref(), self.owner, self.vault, self.pin)
    }

    fn locator(&self, record: Id, revision: Id, field: Id) -> [u8; 96] {
        let mut selection = [0; 96];
        selection[..48].copy_from_slice(&self.prefix);
        selection[48..64].copy_from_slice(record.bytes());
        selection[64..80].copy_from_slice(revision.bytes());
        selection[80..].copy_from_slice(field.bytes());
        selection
    }

    pub(super) fn find(&self, term: &str, label: &str) -> Result<[u8; 96]> {
        let root = self.root()?;
        let results = self.group.search(&root, term)?;
        let record = match results.as_slice() {
            [] => return Err("missing_record"),
            [value] => *value,
            _ => return Err("ambiguous"),
        };
        let row = self.group.read(&root, record)?;
        let field = row
            .fields()
            .find(|(_, name)| *name == label)
            .ok_or("broken_field")?
            .0;
        require_literal(&row, field)?;
        Ok(self.locator(record, row.revision().ok_or(STALE)?, field))
    }

    fn ids(&self, selection: &[u8; 96]) -> Result<(Id, Id, Id)> {
        if selection[..48] != self.prefix {
            return Err(STALE);
        }
        let record = id(&selection[48..64])?;
        let revision = id(&selection[64..80])?;
        let field = id(&selection[80..])?;
        Ok((record, revision, field))
    }

    pub(super) fn refresh(&self, selection: &[u8; 96]) -> Result<[u8; 96]> {
        let root = self.root()?;
        let (record, _, field) = self.ids(selection)?;
        // Check the record here so the body opens only once for the literal field check.
        let target = Reference {
            group: self.group.scope().group,
            record,
            field: None,
        };
        let revision = self.group.check_reference(&root, target)?;
        require_literal(&self.group.read(&root, record)?, field)?;
        Ok(self.locator(record, revision, field))
    }

    fn selected(&self, selection: &[u8; 96]) -> Result<(Record, Id)> {
        let root = self.root()?;
        let (record, revision, field) = self.ids(selection)?;
        if self.group.current(&root, record)? != revision {
            return Err(STALE);
        }
        let row = self.group.read(&root, record)?;
        require_literal(&row, field)?;
        Ok((row, field))
    }

    pub(super) fn read(&self, selection: &[u8; 96], output: &mut [u8]) -> Result<u32> {
        let (row, field) = self.selected(selection)?;
        let value = row.value(field)?;
        if output.len() >= value.len() {
            output[..value.len()].copy_from_slice(value);
        }
        u32::try_from(value.len()).map_err(|_| UNSUPPORTED)
    }

    pub(super) fn edit(&mut self, selection: &[u8; 96], value: &[u8]) -> Result<[u8; 96]> {
        let (mut row, field) = self.selected(selection)?;
        row.set_value(field, value)?;
        let root = OwnedVault::open(self.store.as_ref(), self.owner, self.vault, self.pin)?;
        let revision = self.group.put(&root, &self.signer, &row)?;
        Ok(self.locator(row.id(), revision, field))
    }

    pub(super) fn save(&mut self, journal: impl Fn(Prepared) -> Result<()>) -> Result<Checkpoint> {
        let mut root = OwnedVault::open(self.store.as_ref(), self.owner, self.vault, self.pin)?;
        root.journal(&journal);
        match root.save(&mut self.group, &self.signer) {
            Ok(pin) => {
                self.pin = pin;
                Ok(pin)
            }
            Err(reason) => {
                self.uncertain = reason == COMMIT_UNCERTAIN;
                Err(reason)
            }
        }
    }
}
