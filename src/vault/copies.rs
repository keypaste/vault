//! Copies of a whole file: back up and restore. Neither replaces a file.
use super::change::Change;
use super::{Done, Vault, stored_hash};
use crate::contract::{Error, Hash, HeadName, Result, SectionId, ensure};
use crate::platform;
use crate::record::Keyring;
use crate::store::{Store, View, Writer};
use crate::verify::{LastSeen, OpenFile, Reader, Remembered, Unlock};
use std::path::Path;

/// What a copy left out or cannot open. The same is wrong in the file that it came from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotCopied {
    pub blocks: Vec<Hash>,
    pub sections: Vec<(SectionId, Error)>,
}

impl Vault {
    /// Writes a closed copy to a new path and opens it again with these factors or this code.
    pub fn back_up(&self, destination: &Path, unlock: Unlock<'_>) -> Result<NotCopied> {
        // The heads and the keys are those that this vault has seen.
        self.look(|_, _| Ok(()))?;
        let known = self.remembered();
        // Without this device, a copy opens only if its box has no wrap for the device.
        let is_open = self.factor_box.is_some();
        ensure(
            is_open,
            Error::NotAllowed,
            "unlock with the factors to back up",
        )?;
        let unlock = match unlock {
            Unlock::Device(_, factors) => Unlock::Factors(factors),
            other => other,
        };
        let factor_box = self.factor_box.as_deref();
        copy(&self.store, destination, factor_box, |view| {
            let reader = Reader::new(view);
            let found = OpenFile::open(&reader, LastSeen::Known(&known), unlock)?;
            sections_that_fail(view, &found.file)
        })
        .map(|(blocks, sections)| NotCopied { blocks, sections })
    }
}

impl Vault {
    /// Takes the good copy of each damaged or missing block from a backup, and returns how many.
    /// Then open the sections again. The address proves that the copy is the same block.
    pub fn mend(&mut self, backup: &Backup) -> Result<usize> {
        backup.store.read(|good| {
            let block = |address| match good.block(address) {
                Err(Error::Damaged(_)) => Err(Error::Missing),
                found => found,
            };
            let votes = |record| good.head(HeadName::Votes(record))?.ok_or(Error::Missing);
            self.exchange(&block, &votes, |change| {
                for address in change.writer.addresses()? {
                    match change.reader.source.block(address) {
                        Ok(_) | Err(Error::Missing | Error::Damaged(_)) => {}
                        Err(error) => return Err(error),
                    }
                }
                change.take_boxes()?;
                for section in change.section_names()? {
                    change.mend_section(section)?;
                }
                Ok(change.writer.added().len())
            })
        })
    }
}

impl Change<'_> {
    /// Asks for each block that the kept and the unsent saves of a section need.
    fn mend_section(&self, section: SectionId) -> Result<()> {
        let mend = || {
            let stored = |name| stored_hash(&**self.writer, name);
            let save = stored(HeadName::Section(section))?.ok_or(Error::Missing)?;
            let vault = self.reader.vault_of(section)?;
            let accepted = self.reader.line(vault, section, save)?;
            self.take_blocks(None, &accepted, accepted.head()?.retention_point())?;
            if let Some(draft) = stored(HeadName::Draft(section))? {
                let (unsent, start) = self.reader.unsent(&accepted, draft)?;
                self.take_blocks(None, &unsent, start)?;
            }
            Ok(())
        };
        match mend() {
            Err(error @ (Error::Storage | Error::Busy)) => Err(error),
            // Nobody can say what a section needs whose signed records do not open.
            Ok(()) | Err(_) => Ok(()),
        }
    }
}

/// A backup that opened. Nothing is restored yet.
pub struct Backup {
    store: Store,
    keyring: Keyring,
    points: Remembered,
}

impl Backup {
    /// Opens a backup with the password or code of its time. It must be whole and closed.
    pub fn open(path: &Path, unlock: Unlock<'_>) -> Result<Self> {
        let store = Store::open_import(path)?;
        let (keyring, points) = store.read(|view| {
            let reader = Reader::new(view);
            let found = OpenFile::open(&reader, LastSeen::FirstUse, unlock)?;
            let points = found.remember(view.head_names()?)?;
            Ok((found.keyring.clone(), points))
        })?;
        Ok(Self {
            store,
            keyring,
            points,
        })
    }

    /// The sections that are older here than the caller remembers, or are not here.
    pub fn older(&self, known: &Remembered) -> Vec<SectionId> {
        let is_older = |section: &SectionId, revision: u64| {
            let mut here = self.points.sections.iter();
            here.find(|point| point.section == *section)
                .is_none_or(|point| point.revision < revision)
        };
        let known = known.sections.iter();
        known
            .filter(|point| is_older(&point.section, point.revision))
            .map(|point| point.section)
            .collect()
    }

    /// True if the identity has other keys now, so an exposed key can open this backup.
    pub fn has_older_keys(&self, known: &Remembered) -> bool {
        self.points.identity_record != known.identity_record
    }

    /// Writes a separate file, which opens with the password or code of the backup. Changes in it
    /// and in the present file cannot be joined.
    pub fn restore(self, destination: &Path) -> Result<Done<NotCopied>> {
        let (blocks, sections) = copy(&self.store, destination, None, |view| {
            let reader = Reader::new(view);
            let found = OpenFile::with_keyring(&reader, &self.points, self.keyring)?;
            sections_that_fail(view, &found)
        })?;
        Ok(Done {
            value: NotCopied { blocks, sections },
            remember: self.points,
        })
    }
}

/// Copies each good block and each head, checks the new database and opens it with `verify`.
///
/// A copy that fails leaves no file. Only the call that makes the file can remove it.
pub(super) fn copy<T>(
    source: &Store,
    destination: &Path,
    factor_box: Option<&[u8]>,
    verify: impl FnOnce(&View<'_>) -> Result<T>,
) -> Result<(Vec<Hash>, T)> {
    let destination = platform::local_path(destination)?;
    platform::create_new(&destination)?;
    let write = || {
        let (store, missing) = Store::create(&destination, |writer| {
            source.read(|view| write_all(view, writer, factor_box))
        })?;
        store.close()?;
        let value = Store::open_import(&destination)?.read(verify)?;
        Ok((missing, value))
    };
    write().inspect_err(|_| {
        let _ = platform::remove_file(&destination);
    })
}

/// Returns the blocks that are damaged in the source. `factor_box` replaces the unlock box.
fn write_all(view: &View<'_>, writer: &Writer<'_>, factor_box: Option<&[u8]>) -> Result<Vec<Hash>> {
    let mut damaged = Vec::new();
    for address in view.addresses()? {
        match view.block(address) {
            Ok(block) => {
                writer.add_block(&block)?;
            }
            Err(Error::Storage) => return Err(Error::Storage),
            Err(_) => damaged.push(address),
        }
    }
    for name in view.head_names()? {
        let value = match factor_box {
            Some(factor_box) if name == HeadName::UnlockBox => Some(factor_box.to_vec()),
            _ => view.head(name)?,
        };
        writer.set_head(name, None, value)?;
    }
    Ok(damaged)
}

fn sections_that_fail(view: &View<'_>, file: &OpenFile<'_>) -> Result<Vec<(SectionId, Error)>> {
    let stored = view
        .head_names()?
        .into_iter()
        .filter_map(|name| match name {
            HeadName::Section(section) => Some(section),
            _ => None,
        });
    let home = file.home().section;
    let all = std::iter::once(home).chain(file.sections(stored));
    let fault = |section| Some((section, file.section(section).contents.err()?));
    let found: Vec<_> = all.filter_map(fault).collect();
    match found.iter().find(|(_, error)| *error == Error::Storage) {
        Some(_) => Err(Error::Storage),
        None => Ok(found),
    }
}
