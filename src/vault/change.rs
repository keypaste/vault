//! One change of a file: what it writes, and the check of each new save before it counts.
use super::{Done, Open, Vault};
use crate::contract::{Error, Hash, HeadName, Id, PIECE, Result, SectionId, VersionId, ensure};
use crate::crypto::{self, Key, SecretBytes};
use crate::item::{FileRecord, History, Item};
use crate::record::{AccessList, MemberRow, Record, Save, SectionKeys, seal, seal_copy};
use crate::store::Writer;
use crate::tree::{
    Content, CurrentRow, Edge, HistoryRow, ObjectKind, OpenNode, Pointer, Top, Version,
    seal_object, seal_top, update,
};
use crate::verify::{
    Comparison, Contents, Head, OpenFile, Reader, Session, Warning, compare, open_keys,
};
use std::collections::BTreeMap;
use std::sync::Arc;

/// The roots of the current list and the history.
pub(super) type Roots = (Option<Edge>, Option<Edge>);

/// Gives the next piece of a file, each with the full length except the last.
pub(super) type NextPiece<'p> = dyn FnMut() -> Result<Option<SecretBytes>> + 'p;

pub(super) struct Change<'a> {
    pub writer: &'a Writer<'a>,
    pub reader: &'a Reader<'a>,
    pub session: Session,
    pub(super) order: Order,
    /// The new unlock box without the wrap for this device, after a key change.
    pub factor_box: Option<Vec<u8>>,
    pub(super) before: &'a BTreeMap<SectionId, Arc<Open>>,
    /// The new state of each section. `None` is a section that left the file.
    pub(super) after: BTreeMap<SectionId, Option<Arc<Open>>>,
}

/// Who chooses the next save of a section.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Order {
    File,
    /// The ordering service. Until then a save is a draft.
    Service,
    /// As `File`, but nothing stays. The service gets the result first.
    Rehearsal,
}

impl Vault {
    /// Makes one change whole or not at all. What the person has seen must still be there.
    pub(super) fn change<T>(
        &mut self,
        work: impl FnOnce(&mut Change<'_>) -> Result<T>,
    ) -> Result<Done<T>> {
        let order = self.order();
        let (session, before, rehearsal) = (&self.session, &self.sections, &self.rehearsal);
        let work = |writer: &Writer<'_>| {
            writer.expect_head(HeadName::Identity, Some(session.address.bytes()))?;
            let reader = Reader::new(&**writer);
            let mut change = Change::new(writer, &reader, Session::clone(session), before, order);
            let value = work(&mut change)?;
            let rehearsed = rehearsal.as_ref().map(|wanted| change.rehearsed(wanted));
            Ok((value, rehearsed.transpose()?, change.finish()))
        };
        let (value, rehearsed, after) = match order {
            Order::Rehearsal => self.store.rehearse(work),
            _ => self.store.save(work),
        }?;
        if let (Some(rehearsal), Some(rehearsed)) = (&mut self.rehearsal, rehearsed) {
            rehearsal.found = Some(rehearsed);
        }
        self.adopt(after);
        Ok(self.done(value))
    }

    fn order(&self) -> Order {
        match (&self.rehearsal, self.syncs) {
            (Some(_), _) => Order::Rehearsal,
            (None, true) => Order::Service,
            (None, false) => Order::File,
        }
    }

    /// Takes over the state after a change that the file has kept.
    pub(super) fn adopt(&mut self, after: After) {
        let After {
            session,
            factor_box,
            sections,
        } = after;
        self.factor_box = factor_box.or(self.factor_box.take());
        self.syncs |= !session.identity.body.devices.is_empty();
        self.session = Arc::new(session);
        for (section, open) in sections {
            match open {
                Some(open) => self.sections.insert(section, open),
                None => self.sections.remove(&section),
            };
        }
    }
}

/// What a change leaves for the vault.
pub(super) struct After {
    session: Session,
    factor_box: Option<Vec<u8>>,
    sections: BTreeMap<SectionId, Option<Arc<Open>>>,
}

/// New rows of one section, before they are in its lists.
#[derive(Default)]
pub(super) struct NewRows {
    pub current: Vec<CurrentRow>,
    pub past: Vec<HistoryRow>,
}

/// A change of one item inside a save.
pub(super) struct ItemChange<'e> {
    pub item: Id,
    /// The current versions that the person has seen, or `None` if the engine decides.
    pub reviewed: Option<&'e [VersionId]>,
    /// `None` deletes the item.
    pub content: Option<Item>,
}

impl<'a> Change<'a> {
    pub fn new(
        writer: &'a Writer<'a>,
        reader: &'a Reader<'a>,
        session: Session,
        before: &'a BTreeMap<SectionId, Arc<Open>>,
        order: Order,
    ) -> Self {
        Self {
            writer,
            reader,
            session,
            order,
            factor_box: None,
            before,
            after: BTreeMap::new(),
        }
    }

    pub fn finish(self) -> After {
        After {
            session: self.session,
            factor_box: self.factor_box,
            sections: self.after,
        }
    }

    /// A draft never changes keys or access, because two such changes cannot be joined.
    pub fn may_change_access(&self) -> Result<()> {
        let can_be_final = self.order != Order::Service;
        ensure(
            can_be_final,
            Error::NotAllowed,
            "prepare this for the service",
        )
    }

    pub fn file(&self) -> OpenFile<'a> {
        OpenFile::resume(self.reader, Arc::new(self.session.clone()))
    }

    /// The state that the person has seen, if the file still has it.
    pub fn seen(&self, section: SectionId) -> Result<Arc<Open>> {
        let open = match self.after.get(&section) {
            Some(open) => open.as_ref(),
            None => self.before.get(&section),
        };
        let open = open.ok_or(Error::Locked)?;
        self.writer
            .expect_head(HeadName::Section(section), Some(open.newest.bytes()))?;
        if self.order != Order::Rehearsal {
            let draft = open.draft.as_ref().map(Hash::bytes);
            self.writer.expect_head(HeadName::Draft(section), draft)?;
        }
        Ok(open.clone())
    }

    /// Reads a section as an opening does.
    pub fn look(&self, section: SectionId) -> Result<Open> {
        let open = Open::of(&**self.writer, &self.file(), section)?;
        match self.order {
            Order::Rehearsal => open.without_draft(),
            _ => Ok(open),
        }
    }

    pub fn note(&mut self, section: SectionId, open: Option<Open>) {
        self.after.insert(section, open.map(Arc::new));
    }

    pub fn contents(&self, head: &Arc<Head>) -> Result<Contents<'a>> {
        self.file().contents_of(head)
    }

    pub fn sealed(&self, section: &SectionId, kind: ObjectKind, content: &[u8]) -> Result<Pointer> {
        let (block, pointer) = seal_object(section, kind, content)?;
        self.writer.add_block(&block)?;
        Ok(pointer)
    }

    pub fn signed<T: Record>(&self, seed: &Key, record: &T) -> Result<Hash> {
        self.writer.add_block(&seal(seed, record)?)
    }

    /// Stores a version with this content. The list shows exactly the fields that it has.
    pub fn version(
        &self,
        section: &SectionId,
        item: Id,
        step: u64,
        content: Option<Item>,
    ) -> Result<Version> {
        self.stored_version(section, item, new_version_id(step)?, content)
    }

    /// Stores the content of a version that has its ID already.
    pub fn stored_version(
        &self,
        section: &SectionId,
        item: Id,
        id: VersionId,
        content: Option<Item>,
    ) -> Result<Version> {
        let Some(mut content) = content else {
            return Ok(Version { id, content: None });
        };
        content.set_version(item, id);
        let (summary, details) = content.encode()?;
        Ok(Version {
            id,
            content: Some(Content {
                summary: self.sealed(section, ObjectKind::Summary, summary.bytes())?,
                details: self.sealed(section, ObjectKind::Details, details.bytes())?,
            }),
        })
    }

    /// Stores a file piece by piece. Only the record of its pieces stays in memory.
    pub fn store_file(
        &self,
        section: &SectionId,
        id: Id,
        next: &mut NextPiece<'_>,
    ) -> Result<Pointer> {
        let mut record = FileRecord {
            id,
            size: 0,
            pieces: Vec::new(),
        };
        while let Some(piece) = next()? {
            record.grow(piece.bytes().len())?;
            record
                .pieces
                .push(self.sealed(section, ObjectKind::Piece, piece.bytes())?);
            if piece.bytes().len() < PIECE {
                break;
            }
        }
        self.sealed(section, ObjectKind::File, record.encode()?.bytes())
    }

    /// Saves item changes in an open section. It returns the new version of each item.
    pub fn save_items(
        &mut self,
        section: SectionId,
        changes: Vec<ItemChange<'_>>,
    ) -> Result<Vec<(Id, VersionId)>> {
        let open = self.seen(section)?;
        open.may_change()?;
        let head = open.line.head()?;
        let contents = self.contents(head)?;
        let (rows, written) = self.new_rows(&contents, changes)?;
        self.save_rows(&open, &contents, rows, &written)?;
        Ok(written
            .into_iter()
            .map(|(item, version)| (item, version.id))
            .collect())
    }

    /// Makes the rows of these changes. It also gives each version that they write.
    pub fn new_rows(
        &self,
        contents: &Contents<'_>,
        changes: Vec<ItemChange<'_>>,
    ) -> Result<(NewRows, Vec<(Id, Version)>)> {
        let (mut rows, mut written) = (NewRows::default(), Vec::new());
        for change in changes {
            let (row, past) = self.replaced(contents, change)?;
            let versions = row.versions.iter();
            written.extend(versions.map(|version| (row.item, version.clone())));
            rows.current.push(row);
            rows.past.extend(past);
        }
        Ok((rows, written))
    }

    /// Signs a save with these rows in the present lists.
    pub fn save_rows(
        &mut self,
        open: &Arc<Open>,
        contents: &Contents<'_>,
        rows: NewRows,
        written: &[(Id, Version)],
    ) -> Result<()> {
        let (head, section) = (open.line.head()?, open.line.section);
        let open_node = |kind, pointer: &Pointer| contents.object(kind, pointer);
        let roots = self.lists(&section, &contents.roots(), rows, &open_node)?;
        let keys = open_keys(self.reader, head, &self.file().holder(head)?)?;
        let save = self.save_record(Some(head), section, head.save.list, &keys, &roots)?;
        self.accept(section, Some(open), save, written)
    }

    fn replaced(
        &self,
        contents: &Contents<'_>,
        change: ItemChange<'_>,
    ) -> Result<(CurrentRow, Option<HistoryRow>)> {
        let (section, item) = (contents.head.save.section, change.item);
        let Some(row) = contents.row(&item)? else {
            let is_new = change.reviewed.is_none_or(<[VersionId]>::is_empty);
            ensure(is_new, Error::Missing, "no such item")?;
            let versions = vec![self.version(&section, item, 1, change.content)?];
            return Ok((CurrentRow { item, versions }, None));
        };
        if let Some(reviewed) = change.reviewed {
            let current = row.versions.iter().map(|version| version.id);
            let has_all = current.len() == reviewed.len() && current.eq(reviewed.iter().copied());
            ensure(has_all, Error::Clash, "another version is current")?;
        }
        for version in row
            .versions
            .iter()
            .filter(|version| version.content.is_some())
        {
            // A new version repairs a damaged one, but it must not hide what a newer app wrote.
            if let Err(error @ (Error::NeedsNewerApp | Error::Storage)) =
                contents.item(&item, version)
            {
                return Err(error);
            }
        }
        let history = contents.history(&item)?;
        let step = next_step(&row.versions, &history)?;
        let versions = vec![self.version(&section, item, step, change.content)?];
        let history = history.after(&row.versions, contents.head.access.list.history_limit);
        let seal = |kind, bytes: &[u8]| self.sealed(&section, kind, bytes);
        Ok((
            CurrentRow { item, versions },
            Some(history.write(item, &seal)?),
        ))
    }

    /// Puts rows into lists. `open` opens the nodes that are there.
    pub fn lists(
        &self,
        section: &SectionId,
        roots: &Roots,
        rows: NewRows,
        open: &OpenNode<'_>,
    ) -> Result<Roots> {
        let seal = |kind, bytes: &[u8]| self.sealed(section, kind, bytes);
        Ok((
            update(&roots.0, rows.current, open, &seal)?,
            update(&roots.1, rows.past, open, &seal)?,
        ))
    }

    /// Signs a save with these lists.
    fn save_record(
        &self,
        before: Option<&Arc<Head>>,
        section: SectionId,
        list: Hash,
        keys: &SectionKeys,
        roots: &Roots,
    ) -> Result<Hash> {
        let history = keys.history.as_ref().ok_or(Error::NotAllowed)?;
        let top = |top, key: &Key, root| {
            self.writer
                .add_block(&seal_top(top, key, &section, &list, root)?)
        };
        let save = Save {
            section,
            revision: next_revision(before)?,
            previous: before.map(|head| head.address),
            list,
            current_top: top(Top::Current, &keys.current, &roots.0)?,
            history_top: top(Top::History, history, &roots.1)?,
            is_check: false,
        };
        self.signed(&self.session.keyring.current.signing, &save)
    }

    /// Writes the next list of a section with new keys, and its first save. This also renews it.
    pub fn new_list(
        &mut self,
        open: &Arc<Open>,
        roots: &Roots,
        next: NextList,
        written: &[(Id, Version)],
    ) -> Result<()> {
        self.may_change_access()?;
        let head = open.line.head()?;
        let old = &head.access;
        let is_mine = old.owner.entity.id == self.session.identity.body.id;
        ensure(is_mine, Error::NotAllowed, "another owner")?;
        let section = open.line.section;
        let record = self.session.address;
        let is_unnamed = section == self.session.home().section
            && old.identity != Some(record)
            && self.session.identity.body.previous.is_some();
        let list = AccessList {
            vault: open.line.vault,
            owner_record: self.file().owner(open.line.vault)?.address,
            previous_list: Some(old.address),
            previous_save: Some(head.address),
            salt: crypto::random(),
            owner_copy: Vec::new(),
            members: Vec::new(),
            receipt: is_unnamed.then_some(record),
            is_first_section: false,
            source: next.source,
            history_limit: next.history_limit.unwrap_or(old.list.history_limit),
        };
        let (list, keys) = self.signed_list(list, Some(head))?;
        let save = self.save_record(Some(head), section, list, &keys, roots)?;
        self.accept(section, Some(open), save, written)
    }

    /// Writes the first list and save of a section of this vault.
    pub fn first_list(&mut self, vault: Hash, owner_record: Hash) -> Result<SectionId> {
        let list = AccessList {
            vault,
            owner_record,
            previous_list: None,
            previous_save: None,
            salt: crypto::random(),
            owner_copy: Vec::new(),
            members: Vec::new(),
            receipt: None,
            is_first_section: false,
            source: None,
            history_limit: FIRST_HISTORY_LIMIT,
        };
        let (list, keys) = self.signed_list(list, None)?;
        let save = self.save_record(None, list, list, &keys, &(None, None))?;
        self.accept(list, None, save, &[])?;
        Ok(list)
    }

    /// Locks new section keys for the owner and for each member of the list before.
    fn signed_list(
        &self,
        mut list: AccessList,
        before: Option<&Arc<Head>>,
    ) -> Result<(Hash, SectionKeys)> {
        let keys = SectionKeys {
            current: Key::random(),
            history: Some(Key::random()),
        };
        let me = self.session.keyring.party();
        list.owner_copy = seal_copy(&me.opening, &list.vault, &list.salt, &me.id, &keys)?;
        for member in before.iter().flat_map(|head| &head.access.members) {
            let party = &member.party;
            let keys = SectionKeys {
                current: keys.current.clone(),
                history: keys.history.clone().filter(|_| member.history),
            };
            let copy = seal_copy(&party.opening, &list.vault, &list.salt, &party.id, &keys)?;
            list.members.push(MemberRow {
                identity_record: member.identity_record,
                role: member.role,
                history: member.history,
                copy: self.writer.add_block(&copy)?,
            });
        }
        let address = self.signed(&self.session.keyring.current.signing, &list)?;
        Ok((address, keys))
    }

    /// Signs that the owner has opened everything.
    pub fn sign_check(&mut self, open: &Arc<Open>) -> Result<()> {
        let head = open.line.head()?;
        let save = Save {
            revision: next_revision(Some(head))?,
            previous: Some(head.address),
            is_check: true,
            ..head.save.clone()
        };
        let save = self.signed(&self.session.keyring.current.signing, &save)?;
        self.accept(open.line.section, Some(open), save, &[])
    }

    /// Checks a new save as any reader does, and opens what it wrote. Then the file names it.
    fn accept(
        &mut self,
        section: SectionId,
        before: Option<&Arc<Open>>,
        save: Hash,
        written: &[(Id, Version)],
    ) -> Result<()> {
        let file = self.file();
        let line = match before {
            None => self.reader.line(self.session.home().vault, section, save)?,
            Some(open) => {
                let owner = file.owner(open.line.vault)?;
                self.reader.extend(&open.line, save, owner.address)?
            }
        };
        let head = line.head()?.clone();
        if let Some((base, is_return)) = line.base(&head) {
            let ring = file.holder(&head)?;
            let found = compare(self.reader, base, &head, is_return, &ring)?;
            let follows = matches!(found, Comparison::Follows(_));
            ensure(follows, Error::InvalidInput, "does not follow")?;
        }
        let contents = file.contents_of(&head)?;
        for (item, version) in written {
            if version.content.is_some() {
                contents.item(item, version)?;
            }
        }
        let value = |save: Hash| save.0.to_vec();
        // Nobody else can know a section before its first save, so that save needs no order.
        let draft_on = before.filter(|_| self.order == Order::Service);
        let (name, expected) = match draft_on {
            Some(open) => (HeadName::Draft(section), open.draft),
            None => (HeadName::Section(section), before.map(|open| open.newest)),
        };
        self.writer
            .set_head(name, expected.map(value), Some(value(save)))?;
        if draft_on.is_none() {
            self.session.note(head.point());
        }
        let mut warnings = before.map_or(Vec::new(), |open| open.warnings.clone());
        warnings.retain(|warning| *warning != Warning::NotRenewed);
        let open = Open {
            line,
            shown: head,
            newest: draft_on.map_or(save, |open| open.newest),
            draft: draft_on.map(|_| save),
            refused: None,
            fault: None,
            warnings,
        };
        self.note(section, Some(open));
        Ok(())
    }
}

pub(super) const FIRST_HISTORY_LIMIT: u64 = 10;

/// What a new list changes.
#[derive(Default)]
pub(super) struct NextList {
    pub source: Option<Hash>,
    pub history_limit: Option<u64>,
}

fn next_revision(before: Option<&Arc<Head>>) -> Result<u64> {
    let last = before.map_or(0, |head| head.save.revision);
    last.checked_add(1).ok_or(Error::TooLarge)
}

/// One more than the largest step that the item ever had.
pub(super) fn next_step(current: &[Version], history: &History) -> Result<u64> {
    let all = current
        .iter()
        .chain(&history.earlier)
        .map(|version| &version.id);
    let last = all.chain(&history.erased).map(VersionId::step).max();
    last.unwrap_or(0).checked_add(1).ok_or(Error::TooLarge)
}

fn new_version_id(step: u64) -> Result<VersionId> {
    let random: [u8; 16] = crypto::random();
    let mut id = [0; 24];
    let (front, back) = id.split_at_mut(8);
    front.copy_from_slice(&step.to_be_bytes());
    back.copy_from_slice(&random);
    VersionId::new(id)
}
