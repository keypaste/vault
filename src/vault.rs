//! The commands of a vault. This is the interface for an app.
//!
//! A [`Vault`] is an unlocked file, and a [`Section`] is the right to use one section of it. Each
//! command that can move the points of the file returns them in [`Done`]. The caller keeps them
//! outside the file, so that the next opening notices an older copy. If the file can be open twice,
//! store what [`Vault::joined`] makes of the stored value.
//!
//! Each save since the last owner check makes an opening slower and the file larger. So look at
//! [`SectionState::saves_since_check`], and from time to time check and clean up: [`Vault::review`],
//! [`Vault::sign_check`], [`Vault::clean_up`].
use crate::contract::{Error, Hash, HeadName, Id, Result, SectionId, Source, VersionId, ensure};
use crate::item::{Field, Item, Summary};
use crate::store::{Store, View};
use crate::tree::{CurrentRow, Path as ListPath, Version};
use crate::verify::{Contents, Head, Line, OpenFile, OpenSection, Reader, Session};
use crate::wire::UnlockBox;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

mod change;
mod copies;
mod edit;
mod keys;
mod repair;
#[cfg(test)]
mod tests;

pub use crate::verify::{
    Audit, GivenUp, LastSeen, Remembered, SectionPoint, Undone, Unlock, Warning,
};
pub use copies::{Backup, NotCopied};
pub use edit::{Edit, MustTellOwner};
pub use keys::{NewCode, NewLock, NewVault, change_locks};
pub use repair::{Cleaned, KeptSave, Loss, PartsLost, Review, SectionFaults};

/// A result with the points that the caller must keep outside the file.
#[must_use = "keep `remember` outside the file"]
#[derive(Debug)]
pub struct Done<T> {
    pub value: T,
    pub remember: Remembered,
}

/// An unlocked vault file. A drop locks it and wipes its keys.
pub struct Vault {
    store: Store,
    session: Arc<Session>,
    sections: BTreeMap<SectionId, Arc<Open>>,
    ways_in: WaysIn,
}

/// Why a way into the file is closed, if it is. A key change repairs both.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WaysIn {
    pub factors: Result<()>,
    pub code: Result<()>,
}

/// An open section. Only [`Vault::open_section`] makes one.
#[derive(Debug)]
pub struct Section(SectionId);

impl Section {
    pub fn id(&self) -> SectionId {
        self.0
    }
}

/// The state of a section that the person has seen.
#[derive(Clone)]
struct Open {
    line: Line,
    shown: Arc<Head>,
    /// The save that the file names. Only a newer app understands it if the line ends before it.
    newest: Hash,
    fault: Option<Error>,
    warnings: Vec<Warning>,
}

impl Open {
    fn new(section: &OpenSection<'_>, newest: Hash) -> Result<Self> {
        let fault = section.contents.as_ref().err().copied();
        let line = section.line.clone();
        let line = line.ok_or(fault.unwrap_or(Error::Missing))?;
        let shown = match &section.contents {
            Ok(contents) => contents.head.clone(),
            Err(_) => line.head()?.clone(),
        };
        Ok(Self {
            line,
            shown,
            newest,
            fault,
            warnings: section.warnings.clone(),
        })
    }

    fn has(&self, warning: Warning) -> bool {
        self.warnings.contains(&warning)
    }

    /// A section that is not renewed, or not fully understood, can only be read.
    fn may_change(&self) -> Result<()> {
        ensure(
            !self.has(Warning::NeedsNewerApp),
            Error::NeedsNewerApp,
            "newer save",
        )?;
        let is_frozen =
            self.has(Warning::NotRenewed) || self.has(Warning::DoesNotFollowTheSaveBefore);
        ensure(!is_frozen, Error::NotAllowed, "an owner must go back")?;
        self.fault.map_or(Ok(()), Err)
    }

    /// Requires that this identity decides about the section.
    fn is_owned_by(&self, session: &Session) -> Result<()> {
        let owners = &self.line.head()?.access.owner.owners;
        let is_owner = owners.contains(&session.identity.body.party());
        ensure(is_owner, Error::NotAllowed, "another owner")
    }
}

/// What the list of sections shows.
#[derive(Clone, Debug)]
pub struct ListedSection {
    pub section: SectionId,
    pub is_home: bool,
    /// The newest save, or why its signed records do not open.
    pub state: Result<SectionState>,
}

#[derive(Clone, Debug)]
pub struct SectionState {
    pub point: SectionPoint,
    /// The revision of the last owner check, or zero.
    pub last_check: u64,
    pub warnings: Vec<Warning>,
}

impl SectionState {
    /// The saves that an opening compares. A check and cleanup bring it back to zero.
    pub fn saves_since_check(&self) -> u64 {
        self.point.revision.saturating_sub(self.last_check)
    }

    pub fn is_checked(&self) -> bool {
        self.last_check == self.point.revision
    }
}

/// What a list shows. It holds no secret.
pub struct ItemList {
    pub items: Vec<ListedItem>,
    /// The parts of the list that are damaged. Nobody can name their items.
    pub damaged: Vec<(ListPath, Error)>,
}

pub struct ListedItem {
    pub id: Id,
    pub versions: Vec<ListedVersion>,
}

pub struct ListedVersion {
    pub id: VersionId,
    /// `None` is a deletion.
    pub summary: Option<Result<Summary>>,
}

impl ListedItem {
    pub fn is_deleted(&self) -> bool {
        self.versions.iter().all(|one| one.summary.is_none())
    }

    /// Edits that did not know of each other. Someone must choose.
    pub fn is_clash(&self) -> bool {
        self.versions.len() > 1 && !self.is_deleted()
    }
}

/// The versions of one item, each with a flag for a deletion.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Versions {
    pub current: Vec<(VersionId, bool)>,
    /// Newest first.
    pub earlier: Vec<(VersionId, bool)>,
    /// Newest first. Their content is gone.
    pub erased: Vec<VersionId>,
}

/// How a section compares with a point that a person or device kept.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Seen {
    Same,
    Extended,
}

impl Vault {
    /// The bytes that a hardware key must answer. Nothing opens.
    pub fn challenge(path: &Path) -> Result<[u8; 32]> {
        Store::open(path)?.read(|view| {
            let stored = view.head(HeadName::UnlockBox)?.ok_or(Error::Missing)?;
            Ok(*UnlockBox::read(&stored)?.challenge())
        })
    }

    /// Opens the file of this device. Home opens with it, and every other section stays closed.
    pub fn unlock(path: &Path, last_seen: LastSeen<'_>, unlock: Unlock<'_>) -> Result<Done<Self>> {
        let store = Store::open(path)?;
        let (session, home, ways_in) = store.read(|view| {
            let reader = Reader::new(view);
            let found = OpenFile::open(&reader, last_seen, unlock)?;
            let place = found.home();
            let mut session = Session::clone(&found.session());
            let names = view.head_names()?;
            let is_new = |name: &HeadName| match name {
                HeadName::Owner(vault) => found.owners.get(vault).is_none_or(
                    |seen| !matches!(view.head(*name), Ok(Some(stored)) if stored == seen.0),
                ),
                _ => false,
            };
            // After a new owner record is remembered, each section must be at its newest point.
            if names.iter().any(is_new) {
                let known = found.remember(names)?;
                session.owners = known.owners.into_iter().collect();
                let points = known.sections.into_iter();
                session.points = points.map(|point| (point.section, point)).collect();
            }
            let newest = section_head(view, place.section)?;
            let home = newest.and_then(|newest| Open::new(&found.home, newest).ok());
            if let Some(home) = &home {
                session.note(home.line.head()?.point());
            }
            let ways_in = WaysIn {
                factors: found.unlock_box,
                code: found.recovery_box,
            };
            Ok((session, home.map(|home| (place.section, home)), ways_in))
        })?;
        let remember = session.remembered();
        let vault = Self {
            store,
            session: Arc::new(session),
            sections: home
                .into_iter()
                .map(|(id, home)| (id, home.into()))
                .collect(),
            ways_in,
        };
        Ok(Done {
            value: vault,
            remember,
        })
    }

    /// Wipes the keys and closes the file.
    pub fn lock(self) -> Result<()> {
        let Self { store, session, .. } = self;
        drop(session);
        store.close()
    }

    pub fn identity(&self) -> crate::contract::IdentityId {
        self.session.identity.body.id
    }

    pub fn home(&self) -> SectionId {
        self.session.home().section
    }

    pub fn ways_in(&self) -> WaysIn {
        self.ways_in
    }

    /// The points of the file as this vault knows them.
    pub fn remembered(&self) -> Remembered {
        self.session.remembered()
    }

    /// The value to keep in place of the stored one. Another handle or process can have stored a
    /// later point than this vault knows, so a plain overwrite can accept an older file again.
    ///
    /// Read the stored value, join and write the result as one step that no other process enters.
    /// After an error, keep the stored value.
    pub fn joined(&self, stored: &Remembered) -> Result<Remembered> {
        let in_memory = |section, points: [&SectionPoint; 2]| {
            let line = self.sections.get(&section).map(|open| &open.line);
            line.is_some_and(|line| points.iter().all(|point| line.has(point)))
        };
        self.look(|_, file| file.joined(stored, &in_memory))
    }

    /// Every section that the file should have. Nothing of their content opens.
    pub fn sections(&self) -> Result<Vec<ListedSection>> {
        self.look(|view, file| {
            let home = self.home();
            let stored = view
                .head_names()?
                .into_iter()
                .filter_map(|name| match name {
                    HeadName::Section(section) => Some(section),
                    _ => None,
                });
            let sections = std::iter::once(home).chain(file.sections(stored));
            let state = |section| {
                let (line, warnings) = file.signed_line(section)?;
                let head = line.head()?;
                Ok(SectionState {
                    point: head.point(),
                    last_check: head.last_check,
                    warnings,
                })
            };
            Ok(sections
                .map(|section| ListedSection {
                    section,
                    is_home: section == home,
                    state: state(section),
                })
                .collect())
        })
    }

    /// Opens one section and compares its saves. Warnings say what is wrong without closing it.
    pub fn open_section(&mut self, section: SectionId) -> Result<Done<(Section, Vec<Warning>)>> {
        let open = self.load(section)?;
        open.fault.map_or(Ok(()), Err)?;
        Ok(self.done((Section(section), open.warnings.clone())))
    }

    /// Reads the state of a section again. Repairs need it also if the content does not open.
    fn load(&mut self, section: SectionId) -> Result<Arc<Open>> {
        let open = self.look(|view, file| {
            let newest = section_head(view, section)?.ok_or(Error::Missing)?;
            Open::new(&file.section(section), newest).map(Arc::new)
        })?;
        Arc::make_mut(&mut self.session).note(open.line.head()?.point());
        self.sections.insert(section, open.clone());
        Ok(open)
    }

    /// Locks one section. Nothing of it can be read until it is opened again.
    pub fn close_section(&mut self, section: Section) {
        if section.0 != self.home() {
            self.sections.remove(&section.0);
        }
    }

    fn done<T>(&self, value: T) -> Done<T> {
        Done {
            value,
            remember: self.session.remembered(),
        }
    }

    /// Reads the file in one unchanging state with the identity record that was unlocked.
    fn look<T>(&self, look: impl FnOnce(&View<'_>, &OpenFile<'_>) -> Result<T>) -> Result<T> {
        self.store.read(|view| {
            let stored = view.head(HeadName::Identity)?;
            let is_same = stored.as_deref() == Some(self.session.address.bytes());
            ensure(is_same, Error::OutOfDate, "keys changed")?;
            let reader = Reader::new(view);
            look(view, &OpenFile::resume(&reader, self.session.clone()))
        })
    }

    /// Reads the save that the person has seen. A later save of another process is refused.
    fn read<T>(
        &self,
        section: &Section,
        read: impl FnOnce(&Contents<'_>) -> Result<T>,
    ) -> Result<T> {
        let open = self.sections.get(&section.0).ok_or(Error::Locked)?;
        self.look(|view, file| {
            let is_same = section_head(view, section.0)? == Some(open.newest);
            ensure(is_same, Error::OutOfDate, "section changed")?;
            read(&file.contents_of(&open.shown)?)
        })
    }

    /// The names of the items, and of their fields. No secret opens.
    pub fn items(&self, section: &Section) -> Result<ItemList> {
        self.read(section, |contents| {
            let rows = contents.rows();
            let show = |row: CurrentRow| {
                let version = |version: &Version| ListedVersion {
                    id: version.id,
                    summary: version
                        .content
                        .as_ref()
                        .map(|_| contents.summary(&row.item, version)),
                };
                ListedItem {
                    id: row.item,
                    versions: row.versions.iter().map(version).collect(),
                }
            };
            Ok(ItemList {
                items: rows.rows.into_iter().map(show).collect(),
                damaged: rows.faults,
            })
        })
    }

    /// Opens one field. Without a version, the item must have only one.
    pub fn value(
        &self,
        section: &Section,
        item: Id,
        version: Option<VersionId>,
        field: Id,
    ) -> Result<Field> {
        let found = self.item(section, item, version)?;
        let mut fields = found.details.fields.into_iter();
        fields.find(|found| found.id == field).ok_or(Error::Missing)
    }

    /// Opens one whole version, for a form that changes it. Files stay closed.
    pub fn item(&self, section: &Section, item: Id, version: Option<VersionId>) -> Result<Item> {
        self.read(section, |contents| {
            contents.item(&item, &version_of(contents, &item, version)?)
        })
    }

    /// Gives a file piece by piece. Other saves of the file wait until the last piece.
    pub fn read_file(
        &self,
        section: &Section,
        item: Id,
        version: Option<VersionId>,
        file: Id,
        take: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        self.read(section, |contents| {
            let found = contents.item(&item, &version_of(contents, &item, version)?)?;
            let mut files = found.details.files.iter();
            let file = files.find(|found| found.id == file);
            contents.read_file(file.ok_or(Error::Missing)?, take)
        })
    }

    /// The versions of an item. [`Vault::item`] and [`Vault::value`] open an earlier one too.
    pub fn history(&self, section: &Section, item: Id) -> Result<Versions> {
        let list = |versions: &[Version]| {
            let all = versions.iter();
            all.map(|one| (one.id, one.content.is_none())).collect()
        };
        self.read(section, |contents| {
            let row = contents.row(&item)?.ok_or(Error::Missing)?;
            let history = contents.history(&item)?;
            Ok(Versions {
                current: list(&row.versions),
                earlier: list(&history.earlier),
                erased: history.erased,
            })
        })
    }

    /// Requires that the open section is at this point or extends it.
    pub fn compare(&self, section: &Section, seen: &SectionPoint) -> Result<Seen> {
        let open = self.sections.get(&section.0).ok_or(Error::Locked)?;
        let head = open.line.head()?;
        let is_reached = seen.revision <= head.save.revision;
        ensure(is_reached, Error::OlderThanLastSeen, "older than last seen")?;
        ensure(
            open.line.has(seen),
            Error::DoesNotMatchLastSeen,
            "does not match last seen",
        )?;
        Ok(if *seen == head.point() {
            Seen::Same
        } else {
            Seen::Extended
        })
    }
}

fn section_head(source: &dyn Source, section: SectionId) -> Result<Option<Hash>> {
    let name = HeadName::Section(section);
    let damaged = Error::Damaged(crate::contract::Place::Head(name));
    let value = source.head(name)?;
    value
        .map(|value| value.try_into().map(Hash).map_err(|_| damaged))
        .transpose()
}

/// The version that the caller names, or the only current one.
fn version_of(contents: &Contents<'_>, item: &Id, version: Option<VersionId>) -> Result<Version> {
    let row = contents.row(item)?.ok_or(Error::Missing)?;
    let Some(version) = version else {
        ensure(!row.is_clash(), Error::Clash, "more than one version")?;
        return row.versions.into_iter().next().ok_or(Error::Missing);
    };
    let is_it = |one: &Version| one.id == version;
    if let Some(found) = row.versions.into_iter().find(is_it) {
        return Ok(found);
    }
    let earlier = contents.history(item)?.earlier;
    earlier.into_iter().find(is_it).ok_or(Error::Missing)
}
