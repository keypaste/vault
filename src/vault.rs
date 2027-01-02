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
//!
//! With an ordering service, edits are drafts until the service accepts them: see
//! [`Vault::use_service`], [`Vault::give`], [`Vault::accepted`] and [`Vault::take`]. A command that
//! changes keys or access needs [`Vault::prepare`] then.
//!
//! People share a section through an [`Invitation`]: [`Vault::invite_member`],
//! [`Vault::accept_invitation`] and [`Vault::add_member`]. An organization starts with
//! [`Vault::create_organization`], and its owners change with a [`Proposal`].
use crate::contract::{Error, Hash, HeadName, Id, Result, SectionId, Source, VersionId, ensure};
use crate::item::{Field, Item, Summary};
use crate::store::{Store, View};
use crate::tree::{CurrentRow, Path as ListPath, Version};
use crate::verify::{Bookmarks, Contents, Head, Line, OpenFile, OpenSection, Reader, Session};
use crate::wire::UnlockBox;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

mod change;
mod copies;
mod devices;
mod edit;
mod invite;
mod join;
mod keys;
mod owners;
mod repair;
mod share;
mod sync;
#[cfg(test)]
mod tests;

pub use crate::verify::{
    AccessChange, Audit, GivenUp, LastSeen, Remembered, Rights, SectionPoint, Undone, Unlock,
    Warning,
};
pub use copies::{Backup, NotCopied};
pub use devices::{DevicePlace, NewDevice};
pub use edit::{Edit, MustTellOwner};
pub use invite::{Fetch, Invitation};
pub use keys::{NewCode, NewLock, NewVault, change_locks};
pub use owners::{OwnerChange, Proposal, ProposedOwners};
pub use repair::{Cleaned, KeptSave, Loss, PartsLost, Review, SectionFaults};
pub use share::{MemberAccess, WhoHasAccess};
pub use sync::{
    Changes, DraftFate, Given, Pending, SectionChange, ServiceHeads, Taken, TakenSection, Upload,
};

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
    /// The unlock box without the wrap for this device, if this unlock could open it.
    factor_box: Option<Vec<u8>>,
    /// A save is a draft until the ordering service accepts it.
    syncs: bool,
    /// Moves whose destination is not accepted yet.
    moves: Vec<sync::Move>,
    rehearsal: Option<sync::Rehearsal>,
}

/// Who chooses the next save of a section. The file does not say this, so the app keeps it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcceptedBy {
    /// This file alone. In a file that works with a service, see [`Vault::draft_again`].
    ThisFile,
    /// The ordering service. Until then, a save is a draft.
    Service,
}

/// Why a way into the file is closed, if it is. A key change repairs both.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WaysIn {
    pub factors: Result<()>,
    pub code: Result<()>,
}

/// An open section. Only [`Vault::open_section`] and [`Vault::open_refused`] make one.
#[derive(Debug)]
pub struct Section(SectionId, Part);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Part {
    Newest,
    /// The draft that could not be joined. It can only be read.
    Refused,
}

impl Section {
    pub fn id(&self) -> SectionId {
        self.0
    }

    fn to_change(&self) -> Result<SectionId> {
        ensure(self.1 == Part::Newest, Error::NotAllowed, "refused draft")?;
        Ok(self.0)
    }
}

/// The state of a section that the person has seen.
#[derive(Clone)]
struct Open {
    /// The accepted saves, then the unsent ones.
    line: Line,
    shown: Arc<Head>,
    /// The accepted save that the file names. Only a newer app understands it if the line ends
    /// before it.
    newest: Hash,
    /// The last unsent save that the file names.
    draft: Option<Hash>,
    /// That save, if it does not follow the accepted one, or why it does not open.
    refused: Option<Result<Arc<Head>>>,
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
            draft: None,
            refused: None,
            fault,
            warnings: section.warnings.clone(),
        })
    }

    /// Reads the present state of a section, with the unsent saves on it.
    fn of(source: &dyn Source, file: &OpenFile<'_>, section: SectionId) -> Result<Self> {
        let newest = section_head(source, section)?.ok_or(Error::Missing)?;
        let mut open = Self::new(&file.section(section), newest)?;
        open.add_draft(source, file)?;
        Ok(open)
    }

    fn add_draft(&mut self, source: &dyn Source, file: &OpenFile<'_>) -> Result<()> {
        self.draft = stored_hash(source, HeadName::Draft(self.line.section))?;
        let Some(newest) = self.draft else {
            return Ok(());
        };
        match file.draft(&self.line, newest) {
            Ok(draft) if draft.start == self.line.head()?.save.revision => {
                self.line = draft.line;
                self.shown = draft.shown;
            }
            Ok(draft) => self.refused = Some(draft.line.head().cloned()),
            Err(Error::Storage) => return Err(Error::Storage),
            Err(error) => self.refused = Some(Err(error)),
        }
        Ok(())
    }

    /// The newest accepted save that this app understands.
    fn accepted(&self) -> Result<&Arc<Head>> {
        let at = self.line.revision_of(self.newest);
        match at.and_then(|revision| self.line.at(revision)) {
            Some(head) => Ok(head),
            None => self.line.head(),
        }
    }

    /// The same section without its unsent saves.
    fn without_draft(&self) -> Result<Self> {
        let accepted = self.accepted()?.clone();
        let is_live = self.draft.is_some() && self.refused.is_none();
        Ok(Self {
            line: self.line.until(accepted.save.revision),
            shown: if is_live {
                accepted
            } else {
                self.shown.clone()
            },
            draft: None,
            refused: None,
            ..self.clone()
        })
    }

    fn has(&self, warning: Warning) -> bool {
        self.warnings.contains(&warning)
    }

    /// A section that is not renewed, or not fully understood, can only be read. A refused draft
    /// has the only place for unsent saves.
    fn may_change(&self) -> Result<()> {
        ensure(
            self.refused.is_none(),
            Error::NotAllowed,
            "settle the draft",
        )?;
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
    /// This one lists the other sections of an organization. Only its owners open it.
    pub is_first_section: bool,
    /// The newest save, or why its signed records do not open.
    pub state: Result<SectionState>,
}

#[derive(Clone, Debug)]
pub struct SectionState {
    pub point: SectionPoint,
    /// The revision of the last owner check, or zero. In the first section of an organization,
    /// it is the earliest last check of all owners.
    pub last_check: u64,
    /// True if nothing changed after that check.
    pub is_checked: bool,
    pub warnings: Vec<Warning>,
    /// The file has saves that the ordering service has not accepted.
    pub has_draft: bool,
}

impl SectionState {
    /// The saves that an opening compares. A check and cleanup bring it back to zero.
    pub fn saves_since_check(&self) -> u64 {
        self.point.revision.saturating_sub(self.last_check)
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
    ///
    /// An identity with devices always works with the service, whatever `accepted_by` says.
    pub fn unlock(
        path: &Path,
        last_seen: LastSeen<'_>,
        unlock: Unlock<'_>,
        accepted_by: AcceptedBy,
    ) -> Result<Done<Self>> {
        let store = Store::open(path)?;
        let (session, home, ways_in, factor_box, syncs) = store.read(|view| {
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
            let mut home = newest.and_then(|newest| Open::new(&found.home, newest).ok());
            if let Some(home) = &mut home {
                session.note(home.line.head()?.point());
                home.add_draft(view, &found.file)?;
                if let (Some(_), Ok(contents)) = (home.draft, found.contents_of(&home.shown)) {
                    session.bookmarks = Bookmarks::of(&contents);
                }
            }
            let ways_in = WaysIn {
                factors: found.unlock_box,
                code: found.recovery_box,
            };
            let has_draft = |name: &HeadName| matches!(name, HeadName::Draft(_));
            let syncs = accepted_by == AcceptedBy::Service
                || !session.identity.body.devices.is_empty()
                || view.head_names()?.iter().any(has_draft);
            let home = home.map(|home| (place.section, home));
            Ok((session, home, ways_in, found.factor_box, syncs))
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
            factor_box,
            syncs,
            moves: Vec::new(),
            rehearsal: None,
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
                    last_check: head.last_full_check(),
                    is_checked: line.is_checked(),
                    warnings,
                    has_draft: view.head(HeadName::Draft(section))?.is_some(),
                })
            };
            Ok(sections
                .map(|section| ListedSection {
                    section,
                    is_home: section == home,
                    is_first_section: file.is_first_section(section),
                    state: state(section),
                })
                .collect())
        })
    }

    /// Opens one section and compares its saves. Warnings say what is wrong without closing it.
    pub fn open_section(&mut self, section: SectionId) -> Result<Done<(Section, Vec<Warning>)>> {
        let open = self.load(section)?;
        open.fault.map_or(Ok(()), Err)?;
        Ok(self.done((Section(section, Part::Newest), open.warnings.clone())))
    }

    /// Reads the state of a section again. Repairs need it also if the content does not open.
    fn load(&mut self, section: SectionId) -> Result<Arc<Open>> {
        let mut open = self.look(|view, file| Open::of(view, file, section))?;
        if self.rehearsal.is_some() {
            open = open.without_draft()?;
        }
        let open = Arc::new(open);
        Arc::make_mut(&mut self.session).note(open.accepted()?.point());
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
            let heads = (
                section_head(view, section.0)?,
                stored_hash(view, HeadName::Draft(section.0))?,
            );
            let is_same = heads == (Some(open.newest), open.draft);
            ensure(is_same, Error::OutOfDate, "section changed")?;
            let head = match section.1 {
                Part::Newest => &open.shown,
                Part::Refused => open
                    .refused
                    .as_ref()
                    .ok_or(Error::Missing)?
                    .as_ref()
                    .map_err(|error| *error)?,
            };
            read(&file.contents_of(head)?)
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

    /// Requires that the accepted saves of the open section are at this point or extend it.
    pub fn compare(&self, section: &Section, seen: &SectionPoint) -> Result<Seen> {
        let open = self.sections.get(&section.0).ok_or(Error::Locked)?;
        let head = open.accepted()?;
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
    stored_hash(source, HeadName::Section(section))
}

fn stored_hash(source: &dyn Source, name: HeadName) -> Result<Option<Hash>> {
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
