//! Opens a vault file. Damage in one place closes only what the format names for it.
use super::{Contents, Head, Line, Losses, Owner, Reader, follow, organization_keyring};
use crate::contract::{
    Error, Hash, HeadName, Id, IdentityId, Place, Result, SectionId, VaultId, ensure, need,
};
use crate::crypto::{Key, sha256};
use crate::item::{Bookmark, ItemKind, bookmark_id};
use crate::record::{
    Home, IdentityRecord, Keyring, RecoveryCode, Signed, open_delivery, open_recovery_box,
};
use crate::tree::Version;
use crate::wire::{Factors, LEAST_WRAP, UnlockBox, array, decode, encode, hash, list, write_list};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Deref;
use std::rc::Rc;
use std::sync::Arc;

/// What opens the keyring.
pub enum Unlock<'a> {
    /// Needs only the unlock box.
    Factors(Factors<'a>),
    /// A device copy also needs the key of the device.
    Device(&'a Key, Factors<'a>),
    /// Needs only the recovery box.
    Code(RecoveryCode),
}

/// The accepted save of a section.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SectionPoint {
    pub section: SectionId,
    pub revision: u64,
    pub save: Hash,
}

/// What the caller keeps outside the file, to notice an older copy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Remembered {
    pub identity_record: Hash,
    /// Each vault with its newest owner record, in increasing order.
    pub owners: Vec<(VaultId, Hash)>,
    /// In increasing order.
    pub sections: Vec<SectionPoint>,
}

impl Remembered {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let found = decode(bytes, |value| {
            array(value, 3)?;
            Ok(Self {
                identity_record: hash(value)?,
                owners: list(value, |row| {
                    array(row, 2)?;
                    Ok((hash(row)?, hash(row)?))
                })?,
                sections: list(value, |row| {
                    array(row, 3)?;
                    Ok(SectionPoint {
                        section: hash(row)?,
                        revision: row.uint()?,
                        save: hash(row)?,
                    })
                })?,
            })
        })?;
        let in_order = found.owners.is_sorted_by(|a, b| a.0 < b.0)
            && found.sections.is_sorted_by(|a, b| a.section < b.section);
        need(in_order, "remembered order")?;
        Ok(found)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(|value| {
            value.array(3)?;
            value.bytes(&self.identity_record.0)?;
            write_list(value, &self.owners, |value, (vault, record)| {
                value.array(2)?;
                value.bytes(&vault.0)?;
                value.bytes(&record.0)
            })?;
            write_list(value, &self.sections, |value, point| {
                value.array(3)?;
                value.bytes(&point.section.0)?;
                value.uint(point.revision)?;
                value.bytes(&point.save.0)
            })
        })
    }
}

/// The last known state, or the decision of a person to do without it.
pub enum LastSeen<'a> {
    Known(&'a Remembered),
    FirstUse,
}

/// What is wrong without closing anything.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Warning {
    /// Shows the last save that this app understands. The section cannot change.
    NeedsNewerApp,
    /// Only an owner's renewal can change the section.
    NotRenewed,
    NotConfirmedByHome,
    /// The first section of the organization names a save that is not here. First take changes. If
    /// this stays, an owner wrote a false bookmark or the service hides saves. The next save here
    /// corrects it. [`Vault::bookmark_signer`](crate::vault::Vault::bookmark_signer) says who
    /// wrote it.
    BookmarkDoesNotMatch,
    /// The list names earlier keys of this identity. They still work here until a manager or an
    /// owner lists the newest identity record.
    EarlierKeysListed,
    /// Shows an earlier save. The section cannot change until an owner goes back.
    DoesNotFollowTheSaveBefore,
    CannotBeCompared,
    /// Damage in home can hide a bookmark.
    SectionsCanBeMissing,
}

/// A section, as far as it opens.
pub struct OpenSection<'a> {
    /// The signed saves. Going back starts here, also if the content does not open.
    pub line: Option<Line>,
    pub contents: Result<Contents<'a>>,
    pub warnings: Vec<Warning>,
    /// What each save since the retention point took away, by its revision, newest first. Only
    /// this list shows what a return gave up.
    pub losses: Vec<(u64, Losses)>,
}

impl OpenSection<'_> {
    fn refused(error: Error) -> Self {
        Self {
            line: None,
            contents: Err(error),
            warnings: Vec::new(),
            losses: Vec::new(),
        }
    }
}

/// What stays of an unlocked file between two reads, with its keyring.
#[derive(Clone)]
pub struct Session {
    pub(crate) address: Hash,
    pub identity: Arc<Signed<IdentityRecord>>,
    pub keyring: Keyring,
    pub(crate) owners: BTreeMap<VaultId, Hash>,
    pub(crate) points: BTreeMap<SectionId, SectionPoint>,
    pub(crate) bookmarks: Bookmarks,
    /// Sections with every block that their kept saves need, as far as this unlock has seen.
    pub(crate) whole: BTreeSet<SectionId>,
}

impl Session {
    /// The session of an identity whose first record is not stored yet.
    pub(crate) fn first(ring: &Keyring, record: IdentityRecord, owner: Hash) -> Self {
        Self {
            address: owner,
            keyring: ring.clone(),
            owners: BTreeMap::from([(record.home.vault, owner)]),
            points: BTreeMap::new(),
            bookmarks: Bookmarks::default(),
            whole: BTreeSet::new(),
            identity: Arc::new(Signed {
                signer: record.signing,
                body: record,
            }),
        }
    }

    pub(crate) fn home(&self) -> Home {
        self.identity.body.home
    }

    /// What the caller must keep outside the file.
    pub(crate) fn remembered(&self) -> Remembered {
        Remembered {
            identity_record: self.address,
            owners: self.owners.iter().map(|(a, b)| (*a, *b)).collect(),
            sections: self.points.values().copied().collect(),
        }
    }

    /// Notes what passed. What the earlier value knows better stays.
    pub(crate) fn note(&mut self, point: SectionPoint) {
        let seen = self.points.entry(point.section).or_insert(point);
        // The earlier value can name a save that only a newer app understands.
        if seen.revision < point.revision {
            *seen = point;
        }
    }
}

/// An unlocked file in one state. Each section opens only on request.
pub struct OpenFile<'a> {
    reader: &'a Reader<'a>,
    session: Arc<Session>,
    /// A section whose bookmark can name a save that is only on its way here.
    late: Option<SectionId>,
    /// The first section that was opened last, because all sections of a vault ask for it.
    directory: RefCell<Option<(SectionId, Rc<Contents<'a>>)>>,
}

/// What the first look at a file gives.
pub struct Unlocked<'a> {
    pub file: OpenFile<'a>,
    pub home: OpenSection<'a>,
    /// Why this way in is closed, if it is.
    pub unlock_box: Result<()>,
    pub recovery_box: Result<()>,
    /// The unlock box without the wrap of a device, if this way in opens it.
    pub(crate) factor_box: Option<Vec<u8>>,
}

/// Unsent saves of this device.
pub(crate) struct Draft {
    /// The accepted saves through the start, then the unsent ones.
    pub line: Line,
    /// The revision of the accepted save on which they started.
    pub start: u64,
    pub shown: Arc<Head>,
}

impl Deref for OpenFile<'_> {
    type Target = Session;

    fn deref(&self) -> &Session {
        &self.session
    }
}

impl<'a> Deref for Unlocked<'a> {
    type Target = OpenFile<'a>;

    fn deref(&self) -> &OpenFile<'a> {
        &self.file
    }
}

impl<'a> OpenFile<'a> {
    pub fn open(
        reader: &'a Reader<'a>,
        last_seen: LastSeen<'_>,
        unlock: Unlock<'_>,
    ) -> Result<Unlocked<'a>> {
        let mut factor_box = None;
        let mut opened = Self::open_with(reader, last_seen, |identity| {
            let (keyring, found) = unlock_keyring(reader, identity, unlock)?;
            factor_box = found;
            Ok(keyring)
        })?;
        opened.factor_box = factor_box;
        Ok(opened)
    }

    /// As `open`, for a caller that has unlocked another copy of this file.
    pub(crate) fn with_keyring(
        reader: &'a Reader<'a>,
        last_seen: &Remembered,
        keyring: Keyring,
    ) -> Result<Unlocked<'a>> {
        Self::open_with(reader, LastSeen::Known(last_seen), |identity| {
            identity.check_keyring(&keyring).map(|()| keyring)
        })
    }

    fn open_with(
        reader: &'a Reader<'a>,
        last_seen: LastSeen<'_>,
        keyring: impl FnOnce(&IdentityRecord) -> Result<Keyring>,
    ) -> Result<Unlocked<'a>> {
        let address = head(reader, HeadName::Identity)?;
        let identity = reader
            .identity(address)
            .map_err(|error| error.stored_at(Place::Block(address)))?;
        let (owners, points) = match last_seen {
            LastSeen::FirstUse => Default::default(),
            LastSeen::Known(known) => {
                let continues = reader.identity_continues(address, known.identity_record)?;
                matches_last_seen(continues, "identity does not match last seen")?;
                let sections = known.sections.iter();
                (
                    known.owners.iter().copied().collect(),
                    sections.map(|point| (point.section, *point)).collect(),
                )
            }
        };
        let keyring = keyring(&identity.body)?;
        let (unlock_box, recovery_box) = (
            unlock_box(reader, &identity.body),
            recovery_box(reader, &identity.body),
        );
        let mut file = Self::resume(
            reader,
            Arc::new(Session {
                address,
                identity,
                keyring,
                owners,
                points,
                bookmarks: Bookmarks::default(),
                whole: BTreeSet::new(),
            }),
        );
        let home = file.home();
        let owner = file.owner(home.vault)?;
        let same_keys = owner.entity == file.identity.body.party();
        need(
            same_keys && !owner.is_organization,
            "vault keys differ from identity keys",
        )
        .map_err(|error| error.at(Place::Block(owner.address)))?;
        let mut home = file.section(home.section);
        if let Ok(contents) = &home.contents {
            let found = Bookmarks::of(contents);
            if found.is_incomplete {
                home.warnings.push(Warning::SectionsCanBeMissing);
            }
            Arc::make_mut(&mut file.session).bookmarks = found;
        }
        Ok(Unlocked {
            file,
            home,
            unlock_box,
            recovery_box,
            factor_box: None,
        })
    }

    /// Why each way into the file is closed, if it is: the factors, then the code.
    pub(crate) fn ways_in(&self) -> (Result<()>, Result<()>) {
        let record = &self.identity.body;
        (
            unlock_box(self.reader, record),
            recovery_box(self.reader, record),
        )
    }

    /// Checks unsent saves and compares each with the one before it.
    pub(crate) fn draft(&self, accepted: &Line, newest: Hash) -> Result<Draft> {
        let (line, start) = self
            .reader
            .unsent(accepted, newest)
            .map_err(|error| error.stored_at(Place::Block(newest)))?;
        let ring = self.holder(line.head()?)?;
        let shown = follow(self.reader, &line, &ring, start)?.shown;
        Ok(Draft { line, start, shown })
    }

    /// The same file again, in the state that the reader gives.
    pub fn resume(reader: &'a Reader<'a>, session: Arc<Session>) -> Self {
        Self {
            reader,
            session,
            late: None,
            directory: RefCell::default(),
        }
    }

    /// As `resume`, without the bookmarks of one section.
    pub(crate) fn without_bookmarks(self, section: SectionId) -> Self {
        Self {
            late: Some(section),
            ..self
        }
    }

    pub fn session(&self) -> Arc<Session> {
        self.session.clone()
    }

    /// The newest owner record of a vault. It must continue the one that was seen last.
    pub(crate) fn owner(&self, vault: VaultId) -> Result<Arc<Owner>> {
        let newest = head(self.reader, HeadName::Owner(vault))?;
        let owner = self
            .reader
            .owner(vault, newest)
            .map_err(|error| error.stored_at(Place::Block(newest)))?;
        let continues = self
            .owners
            .get(&vault)
            .is_none_or(|seen| owner.follows(*seen));
        matches_last_seen(continues, "owner does not match last seen")?;
        Ok(owner)
    }

    /// The other sections that this file should have. `stored` are those of its heads.
    ///
    /// A deleted bookmark says that the owner gave a section up.
    pub fn sections(&self, stored: impl IntoIterator<Item = SectionId>) -> BTreeSet<SectionId> {
        let seen = self.points.keys().copied();
        let seen = seen.filter(|section| !self.is_given_up(section));
        let mut sections: BTreeSet<_> = seen.chain(stored).collect();
        sections.extend(self.bookmarks.by_section.keys());
        let first = sections.iter().filter(|one| self.is_first_section(**one));
        let first: Vec<_> = first.copied().collect();
        for contents in first.into_iter().filter_map(|one| self.directory(one)) {
            let listed = Bookmarks::of(&contents).by_section.into_keys();
            sections.extend(listed.filter(|section| !self.is_given_up(section)));
        }
        sections.remove(&self.home().section);
        sections
    }

    pub(crate) fn is_given_up(&self, section: &SectionId) -> bool {
        Id::new(bookmark_id(section)).is_ok_and(|item| self.bookmarks.deleted.contains(&item))
    }

    /// Opens one section. No other section is read, except the first one of its organization.
    pub fn section(&self, section: SectionId) -> OpenSection<'a> {
        let (line, mut warnings) = match self.signed_line(section) {
            Ok(found) => found,
            Err(error) => return OpenSection::refused(error),
        };
        let mut losses = Vec::new();
        let contents = self.contents(&line, &mut warnings, &mut losses);
        OpenSection {
            line: Some(line),
            contents,
            warnings,
            losses,
        }
    }

    /// Checks the signed saves, and the points that are remembered or bookmarked.
    pub(crate) fn signed_line(&self, section: SectionId) -> Result<(Line, Vec<Warning>)> {
        let newest = head(self.reader, HeadName::Section(section))?;
        self.line_to(section, newest)
            .map_err(|error| error.at(Place::Block(newest)))
    }

    fn line_to(&self, section: SectionId, newest: Hash) -> Result<(Line, Vec<Warning>)> {
        let home = self.home();
        let is_home = home.section == section;
        let vault = if is_home {
            home.vault
        } else {
            self.reader.vault_of(section)?
        };
        let owner = self.owner(vault)?;
        let chain = self.reader.save_chain(newest)?;
        let (line, is_newer) = self.reader.known_line(vault, section, &chain)?;
        let point = self.points.get(&section);
        if let Some(point) = point {
            reached(&chain, point.revision, point.save)?;
        }
        let known = line.head()?;
        let named = known.access.owner.address;
        need(owner.follows(named), "section of another owner record")?;
        let is_old = named != owner.address;
        if is_old && self.owners.get(&vault) == Some(&owner.address) {
            // Old keys can still sign. Nothing new may use them after this owner record was seen.
            let is_late = known.save.revision > point.map_or(0, |point| point.revision);
            ensure(!is_late || !is_newer, Error::NeedsNewerApp, "newer record")?;
            need(!is_late, "save under an old owner record")?;
        }
        let other_identity = is_home
            && known.access.identity != Some(self.address)
            && self.identity.body.previous.is_some();
        let mut warnings = Vec::new();
        if is_newer {
            warnings.push(Warning::NeedsNewerApp);
        } else if is_old || other_identity {
            warnings.push(Warning::NotRenewed);
        }
        if is_home {
            self.reader.check_home_keys(&line)?;
            return Ok((line, warnings));
        }
        // In a section that is not renewed, no keys work.
        if !is_old && self.lists_earlier_keys(known) {
            warnings.push(Warning::EarlierKeysListed);
        }
        if self.late == Some(section) {
            return Ok((line, warnings));
        }
        let (own, listed) = self.bookmarks_of(known)?;
        for bookmark in &own {
            need(bookmark.vault == vault, "bookmark of another vault")?;
            reached(&chain, bookmark.revision, bookmark.save)?;
        }
        if own.is_empty() && listed.is_empty() {
            warnings.push(Warning::NotConfirmedByHome);
        }
        // Another owner can have written this one, and that must not close the section.
        let is_here = |one: &Bookmark| one.vault == vault && is_at(&chain, one.revision, &one.save);
        if !listed.iter().all(is_here) {
            warnings.push(Warning::BookmarkDoesNotMatch);
        }
        Ok((line, warnings))
    }

    /// What home says about a section, and what the first section says for an owner.
    pub(crate) fn bookmarks_of(&self, head: &Head) -> Result<(Vec<Bookmark>, Vec<Bookmark>)> {
        let (access, section) = (&head.access, head.save.section);
        let bookmarks = self.bookmarks.by_section.get(&section).cloned();
        let own = access.names(&self.keyring.id);
        let is_owner = self
            .owner(access.owner.vault)?
            .is_owned_by(&self.keyring.id);
        let can_know = own || is_owner || bookmarks.is_none();
        need(can_know, "bookmark of another identity")?;
        let is_listed = (!own || is_owner) && !access.list.is_first_section;
        let listed = if is_listed {
            self.organization_bookmarks(access.owner.vault, section)
        } else {
            Vec::new()
        };
        Ok((bookmarks.unwrap_or_default(), listed))
    }

    /// Who wrote the present bookmark of a section in the first section. `None` if that save is
    /// not kept any more.
    pub(crate) fn bookmark_signer(&self, section: SectionId) -> Result<Option<IdentityId>> {
        let vault = self.reader.vault_of(section)?;
        let first = self.first_section(vault).ok_or(Error::Missing)?;
        let (line, _) = self.signed_line(first)?;
        let item = Id::new(bookmark_id(&section))?;
        let current = |head: &Arc<Head>| -> Result<_> {
            let row = self.contents_of(head)?.row(&item)?;
            Ok(row.map(|row| row.versions))
        };
        let newest = current(line.head()?)?.ok_or(Error::Missing)?;
        let (mut signer, first) = (None, line.head()?.retention_point());
        for save in line.saves().iter().rev() {
            if save.save.revision < first {
                return Ok(None);
            }
            if current(save)?.as_ref() != Some(&newest) {
                break;
            }
            signer = Some(save.signer_id());
        }
        Ok(signer)
    }

    pub(crate) fn lists_earlier_keys(&self, head: &Head) -> bool {
        let listed = head.access.party_of(&self.keyring.id);
        listed.is_some_and(|party| *party != self.identity.body.party())
    }

    /// Compares the saves and opens the one to show.
    fn contents(
        &self,
        line: &Line,
        warnings: &mut Vec<Warning>,
        losses: &mut Vec<(u64, Losses)>,
    ) -> Result<Contents<'a>> {
        let head = line.head()?;
        let is_home = self.home().section == line.section;
        let is_alone = head.access.members.is_empty();
        need(!is_home || is_alone, "home has members")
            .map_err(|error| error.at(Place::Block(head.access.address)))?;
        let ring = self.holder(head)?;
        let contents = Contents::open(self.reader, head, &ring)?;
        let found = follow(self.reader, line, &ring, 0)?;
        *losses = found.losses;
        if found.shown.address != head.address {
            warnings.push(Warning::DoesNotFollowTheSaveBefore);
            return Contents::open(self.reader, &found.shown, &ring);
        }
        if found.not_compared.is_some() {
            warnings.push(Warning::CannotBeCompared);
        }
        Ok(contents)
    }

    /// Opens the lists of a save that passed.
    pub(crate) fn contents_of(&self, head: &Arc<Head>) -> Result<Contents<'a>> {
        Contents::open(self.reader, head, &self.holder(head)?)
    }

    /// The keyring that opens a section. An individual owner also holds the organization's, which
    /// opens more than an own row: each save, always with history. The first section is open only
    /// to the own row of each owner.
    pub fn holder(&self, head: &Head) -> Result<Keyring> {
        let access = &head.access;
        let has_row = access.names(&self.keyring.id);
        if has_row && (!access.owner.is_organization || access.list.is_first_section) {
            return Ok(self.keyring.clone());
        }
        let is_first = access.list.is_first_section;
        ensure(!is_first, Error::NotAllowed, "no copy")?;
        let owner = self.owner(access.owner.vault)?;
        let open = |owner: &Owner| organization_keyring(self.reader, owner, &self.keyring);
        match open(&owner) {
            Ok(ring) => Ok(ring),
            Err(Error::Storage) => Err(Error::Storage),
            Err(_) if has_row => Ok(self.keyring.clone()),
            // A section that is not renewed needs only the earlier keys.
            Err(error) if owner.address == access.owner.address => Err(error),
            Err(error) => open(&access.owner).map_err(|_| error),
        }
    }

    /// What the first section of an organization says about another of its sections.
    fn organization_bookmarks(&self, vault: VaultId, section: SectionId) -> Vec<Bookmark> {
        let first = self.first_section(vault);
        let Some(contents) = first.and_then(|first| self.directory(first)) else {
            return Vec::new();
        };
        let item = Id::new(bookmark_id(&section));
        let row = item.and_then(|item| contents.row(&item)).ok().flatten();
        let versions = row.map(|row| (row.item, row.versions));
        let (item, versions) = match versions {
            Some(found) => found,
            None => return Vec::new(),
        };
        let bookmark = |version: &Version| contents.item(&item, version).ok()?.bookmark();
        versions.iter().filter_map(bookmark).collect()
    }

    fn directory(&self, first: SectionId) -> Option<Rc<Contents<'a>>> {
        if let Some((section, contents)) = &*self.directory.borrow()
            && *section == first
        {
            return Some(contents.clone());
        }
        let contents = Rc::new(self.section(first).contents.ok()?);
        *self.directory.borrow_mut() = Some((first, contents.clone()));
        Some(contents)
    }

    /// The first section of an organization, if this file knows it.
    pub(crate) fn first_section(&self, vault: VaultId) -> Option<SectionId> {
        let known = self.bookmarks.by_section.keys().chain(self.points.keys());
        let mut known = known.filter(|section| !self.is_given_up(section)).copied();
        known.find(|section| {
            self.is_first_section(*section) && self.reader.vault_of(*section) == Ok(vault)
        })
    }

    pub(crate) fn is_first_section(&self, section: SectionId) -> bool {
        let list = self.reader.source.block(section);
        list.and_then(|list| crate::record::open::<crate::record::AccessList>(&list))
            .is_ok_and(|list| list.body.is_first_section)
    }

    /// What the caller must keep outside the file. `heads` are all heads of the file.
    ///
    /// Only what passed replaces an earlier value. What is refused, damaged or missing keeps it,
    /// so the next opening finds the same fault. A section that home gave up is left out.
    pub fn remember(&self, heads: impl IntoIterator<Item = HeadName>) -> Result<Remembered> {
        let mut session = Session::clone(&self.session);
        session
            .points
            .retain(|section, _| !self.is_given_up(section));
        for name in heads {
            let passed = match name {
                HeadName::Owner(vault) => self.owner(vault).map(|owner| {
                    session.owners.insert(vault, owner.address);
                }),
                HeadName::Section(section) => self
                    .accepted_point(section)
                    .map(|point| session.note(point)),
                _ => Ok(()),
            };
            if passed == Err(Error::Storage) {
                return Err(Error::Storage);
            }
        }
        Ok(session.remembered())
    }

    /// The later of the stored and the own point of each section, if the saves of the file prove
    /// that it follows the other one. Otherwise the stored one stays.
    ///
    /// `is_known` says that both points are in saves that passed before.
    pub(crate) fn joined(
        &self,
        stored: &Remembered,
        is_known: &dyn Fn(SectionId, [&SectionPoint; 2]) -> bool,
    ) -> Result<Remembered> {
        let continues = self
            .reader
            .identity_continues(self.address, stored.identity_record)?;
        matches_last_seen(continues, "identity does not match last seen")?;
        let mut session = Session::clone(&self.session);
        for (vault, record) in &stored.owners {
            let follows = match self.owners.get(vault) {
                Some(own) => self.reader.owner(*vault, *own)?.follows(*record),
                None => false,
            };
            if !follows {
                session.owners.insert(*vault, *record);
            }
        }
        for point in &stored.sections {
            let section = point.section;
            let Some(own) = self.points.get(&section) else {
                if !self.is_given_up(&section) {
                    session.points.insert(section, *point);
                }
                continue;
            };
            let passes = own == point
                || is_known(section, [own, point])
                || match self.signed_line(section) {
                    Ok((line, _)) => line.has(own) && line.has(point),
                    Err(Error::Storage) => return Err(Error::Storage),
                    Err(_) => false,
                };
            if !passes || point.revision > own.revision {
                session.points.insert(section, *point);
            }
        }
        Ok(session.remembered())
    }

    fn accepted_point(&self, section: SectionId) -> Result<SectionPoint> {
        let (line, _) = self.signed_line(section)?;
        Ok(line.head()?.point())
    }
}

/// The bookmarks in home.
#[derive(Clone, Default)]
pub(crate) struct Bookmarks {
    pub by_section: BTreeMap<SectionId, Vec<Bookmark>>,
    /// Items whose current versions are all deletions.
    pub deleted: BTreeSet<Id>,
    /// Damage in home can hide a bookmark.
    pub is_incomplete: bool,
}

impl Bookmarks {
    /// Opens each summary, and the details of each bookmark.
    pub fn of(home: &Contents<'_>) -> Self {
        let rows = home.rows();
        let mut found = Self {
            is_incomplete: !rows.faults.is_empty(),
            ..Self::default()
        };
        for row in rows.rows {
            if row.is_deleted() {
                found.deleted.insert(row.item);
            }
            for version in row
                .versions
                .iter()
                .filter(|version| version.content.is_some())
            {
                let bookmark = home.summary(&row.item, version).and_then(|summary| {
                    if summary.kind != ItemKind::Bookmark {
                        return Ok(None);
                    }
                    Ok(home.item(&row.item, version)?.bookmark())
                });
                match bookmark {
                    Ok(Some(bookmark)) => {
                        let section = found.by_section.entry(bookmark.section);
                        section.or_default().push(bookmark);
                    }
                    Ok(None) | Err(Error::NeedsNewerApp) => {}
                    Err(_) => found.is_incomplete = true,
                }
            }
        }
        found
    }
}

fn head(reader: &Reader<'_>, name: HeadName) -> Result<Hash> {
    let value = reader.source.head(name)?.ok_or(Error::Missing)?;
    value
        .try_into()
        .map(Hash)
        .map_err(|_| Error::Damaged(Place::Head(name)))
}

fn matches_last_seen(holds: bool, reason: &'static str) -> Result<()> {
    ensure(holds, Error::DoesNotMatchLastSeen, reason)
}

/// Requires a save at its revision. `chain` is newest first.
fn reached(chain: &[Hash], revision: u64, save: Hash) -> Result<()> {
    let is_older = revision <= chain.len() as u64;
    ensure(is_older, Error::OlderThanLastSeen, "older than last seen")?;
    matches_last_seen(is_at(chain, revision, &save), "does not match last seen")
}

/// True if this save has this revision. `chain` is newest first.
pub(crate) fn is_at(chain: &[Hash], revision: u64, save: &Hash) -> bool {
    let at = (chain.len() as u64).checked_sub(revision);
    let at = at.and_then(|at| usize::try_from(at).ok());
    at.and_then(|at| chain.get(at)) == Some(save)
}

fn unlock_keyring(
    reader: &Reader<'_>,
    identity: &IdentityRecord,
    unlock: Unlock<'_>,
) -> Result<(Keyring, Option<Vec<u8>>)> {
    let place = match unlock {
        Unlock::Code(_) => Place::Block(identity.recovery_box),
        _ => Place::Head(HeadName::UnlockBox),
    };
    let stored = || stored_box(reader);
    open_keyring(reader, identity, unlock, &stored).map_err(|error| error.at(place))
}

/// Opens the keyring of this record, with the unlock box that is in `stored`, or that `stored`
/// delivers to a device. It also gives that box without the wrap of the device.
pub(crate) fn open_keyring(
    reader: &Reader<'_>,
    identity: &IdentityRecord,
    unlock: Unlock<'_>,
    stored: &dyn Fn() -> Result<Vec<u8>>,
) -> Result<(Keyring, Option<Vec<u8>>)> {
    let open = |unlock_box: Vec<u8>, factors: &Factors<'_>| -> Result<_> {
        let keyring = Keyring::decode(UnlockBox::read(&unlock_box)?.open(factors)?.bytes())?;
        Ok((keyring, Some(unlock_box)))
    };
    let (keyring, unlock_box) = match unlock {
        Unlock::Factors(factors) => open(stored()?, &factors),
        Unlock::Device(key, factors) => {
            let delivery = stored()?;
            need(is_delivery(identity, &delivery), "device delivery")?;
            let unlock_box = open_delivery(key, &identity.id, &delivery)?;
            open(unlock_box.into_public(), &factors)
        }
        Unlock::Code(code) => {
            let id: &IdentityId = &identity.id;
            let sealed = reader.source.block(identity.recovery_box)?;
            let keyring = open_recovery_box(&code, id, &identity.code, &sealed)?;
            let is_plain = |stored: &Vec<u8>| UnlockBox::read(stored).is_ok();
            Ok((keyring, stored().ok().filter(is_plain)))
        }
    }?;
    identity.check_keyring(&keyring)?;
    Ok((keyring, unlock_box))
}

fn stored_box(reader: &Reader<'_>) -> Result<Vec<u8>> {
    reader
        .source
        .head(HeadName::UnlockBox)?
        .ok_or(Error::Missing)
}

fn is_delivery(identity: &IdentityRecord, stored: &[u8]) -> bool {
    let address = sha256(&[stored]);
    identity
        .devices
        .iter()
        .any(|device| device.delivery == address)
}

/// Says if the unlock box can be tried. Nobody can tell more without the factors.
fn unlock_box(reader: &Reader<'_>, identity: &IdentityRecord) -> Result<()> {
    let bytes = stored_box(reader)?;
    if is_delivery(identity, &bytes) {
        return Ok(());
    }
    UnlockBox::read(&bytes)
        .map(|_| ())
        .map_err(|error| error.at(Place::Head(HeadName::UnlockBox)))
}

fn recovery_box(reader: &Reader<'_>, identity: &IdentityRecord) -> Result<()> {
    let sealed = reader.source.block(identity.recovery_box)?;
    let is_newer = sealed.first().is_some_and(|method| *method > 1);
    ensure(!is_newer, Error::NeedsNewerApp, "wrap method")?;
    need(sealed.len() >= LEAST_WRAP, "recovery box length")
        .map_err(|error| error.at(Place::Block(identity.recovery_box)))
}
