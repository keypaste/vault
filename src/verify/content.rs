//! What a holder can open in one save.
use super::{Head, Reader};
use crate::contract::{Error, Hash, Id, Place, Result, ensure, need};
use crate::crypto::SecretBytes;
use crate::item::{FileName, FileRecord, History, Item, Summary};
use crate::record::{Keyring, SectionKeys, open_copy};
use crate::tree::{
    self, Content, CurrentRow, Edge, HistoryRow, Listing, ObjectKind, Path, Pointer, Top, Version,
    hides, lookup, open_object, walk,
};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Opens the holder's own copy of the section keys.
pub fn open_keys(reader: &Reader<'_>, head: &Head, ring: &Keyring) -> Result<SectionKeys> {
    if let Some((list, holder, keys)) = &*reader.opened.borrow()
        && (*list, *holder) == (head.access.address, ring.id)
    {
        return Ok(keys.clone());
    }
    let keys = open_own_copy(reader, head, ring)?;
    *reader.opened.borrow_mut() = Some((head.access.address, ring.id, keys.clone()));
    Ok(keys)
}

fn open_own_copy(reader: &Reader<'_>, head: &Head, ring: &Keyring) -> Result<SectionKeys> {
    let (access, list) = (&head.access, &head.access.list);
    let entity = &access.owner.entity;
    if entity.id == ring.id {
        let pair = ring.pair(&entity.signing, &entity.opening)?;
        return open_copy(&pair.opening, list, &ring.id, true, &list.owner_copy)
            .map_err(|error| error.at(Place::Block(access.address)));
    }
    let member = access.member(&ring.id);
    ensure(member.is_some(), Error::NotAllowed, "no copy")?;
    let member = member.ok_or(Error::NotAllowed)?;
    let pair = ring.pair(&member.party.signing, &member.party.opening)?;
    let copy = reader.source.block(member.copy)?;
    open_copy(&pair.opening, list, &ring.id, member.history, &copy)
        .map_err(|error| error.at(Place::Block(member.copy)))
}

/// The lists of one save. Nothing else is open yet.
pub struct Contents<'a> {
    reader: &'a Reader<'a>,
    pub head: Arc<Head>,
    pub(super) current: Option<Edge>,
    /// `None` if the holder has no history key.
    pub(super) past: Option<Option<Edge>>,
}

impl<'a> Contents<'a> {
    pub fn open(reader: &'a Reader<'a>, head: &Arc<Head>, ring: &Keyring) -> Result<Self> {
        let keys = open_keys(reader, head, ring)?;
        let save = &head.save;
        let top = |top, key, address: Hash| {
            let locked = reader.source.block(address)?;
            tree::open_top(top, key, &save.section, &save.list, &locked)
                .map_err(|error| error.at(Place::Block(address)))
        };
        let history = keys.history.as_ref();
        Ok(Self {
            reader,
            head: head.clone(),
            current: top(Top::Current, &keys.current, save.current_top)?,
            past: history
                .map(|key| top(Top::History, key, save.history_top))
                .transpose()?,
        })
    }

    /// The roots of the current list and the history.
    pub(crate) fn roots(&self) -> (Option<Edge>, Option<Edge>) {
        (self.current.clone(), self.past.clone().flatten())
    }

    /// How many items the list says it has, with deletions.
    pub(crate) fn count(&self) -> u64 {
        self.current.as_ref().map_or(0, |root| root.count.into())
    }

    pub(crate) fn object(&self, kind: ObjectKind, pointer: &Pointer) -> Result<SecretBytes> {
        let block = self.reader.source.block(pointer.address)?;
        open_object(&self.head.save.section, kind, &pointer.key, &block)
            .map_err(|error| error.at(Place::Block(pointer.address)))
    }

    /// Every item, and the parts of the list that are damaged.
    pub fn rows(&self) -> Listing<CurrentRow> {
        walk(&self.current, &|kind, pointer| self.object(kind, pointer))
    }

    pub fn row(&self, item: &Id) -> Result<Option<CurrentRow>> {
        lookup(&self.current, item, &|kind, pointer| {
            self.object(kind, pointer)
        })
    }

    /// Opens what a list shows of one version, without its secret part.
    pub fn summary(&self, item: &Id, version: &Version) -> Result<Summary> {
        let content = content(version)?;
        let bytes = self.object(ObjectKind::Summary, &content.summary)?;
        Summary::decode(bytes.bytes(), item, &version.id)
            .map_err(|error| error.at(Place::Block(content.summary.address)))
    }

    /// Opens one version. Files stay closed.
    pub fn item(&self, item: &Id, version: &Version) -> Result<Item> {
        let content = content(version)?;
        let summary = self.object(ObjectKind::Summary, &content.summary)?;
        let details = self.object(ObjectKind::Details, &content.details)?;
        Item::decode(summary.bytes(), details.bytes(), item, &version.id).map_err(|error| {
            let summary = Summary::decode(summary.bytes(), item, &version.id);
            let pointer = match summary {
                Err(Error::Damaged(_)) => &content.summary,
                _ => &content.details,
            };
            error.at(Place::Block(pointer.address))
        })
    }

    pub fn history(&self, item: &Id) -> Result<History> {
        let past = self.past.as_ref();
        ensure(past.is_some(), Error::NotAllowed, "history locked")?;
        let open = |kind, pointer: &Pointer| self.object(kind, pointer);
        match lookup::<HistoryRow>(past.unwrap_or(&None), item, &open)? {
            Some(row) => History::read(item, &row.first_page, self.row(item)?.as_ref(), &open),
            None => Ok(History::default()),
        }
    }

    /// The histories of the whole list, for a command that needs most of them.
    pub(crate) fn histories(&self) -> Result<Histories<'_, 'a>> {
        let past = self.past.as_ref().ok_or(Error::NotAllowed)?;
        let found = walk::<HistoryRow>(past, &|kind, pointer| self.object(kind, pointer));
        let by_item = found.rows.into_iter().map(|row| (row.item, row.first_page));
        Ok(Histories {
            contents: self,
            first_pages: by_item.collect(),
            faults: found.faults,
        })
    }

    pub fn file_record(&self, file: &FileName) -> Result<FileRecord> {
        let bytes = self.object(ObjectKind::File, &file.file)?;
        FileRecord::decode(bytes.bytes(), &file.id)
            .map_err(|error| error.at(Place::Block(file.file.address)))
    }

    pub(crate) fn piece(&self, pointer: &Pointer, length: u64) -> Result<SecretBytes> {
        let piece = self.object(ObjectKind::Piece, pointer)?;
        need(piece.bytes().len() as u64 == length, "piece")
            .map_err(|error| error.at(Place::Block(pointer.address)))?;
        Ok(piece)
    }

    /// Gives a file piece by piece, so a large one never fills the memory.
    pub fn read_file(
        &self,
        file: &FileName,
        mut take: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let record = self.file_record(file)?;
        for (pointer, length) in record.lengths() {
            take(self.piece(pointer, length)?.bytes())?;
        }
        Ok(())
    }
}

/// Where each history starts. Its pages open only on request.
pub(crate) struct Histories<'c, 'a> {
    contents: &'c Contents<'a>,
    first_pages: BTreeMap<Id, Pointer>,
    faults: Vec<(Path, Error)>,
}

impl Histories<'_, '_> {
    /// As [`Contents::history`] for an item with this current row.
    pub fn of(&self, row: &CurrentRow) -> Result<History> {
        if let Some((_, error)) = hides(&self.faults, &row.item) {
            return Err(*error);
        }
        let Some(first) = self.first_pages.get(&row.item) else {
            return Ok(History::default());
        };
        let open = |kind, pointer: &Pointer| self.contents.object(kind, pointer);
        History::read(&row.item, first, Some(row), &open)
    }
}

fn content(version: &Version) -> Result<&Content> {
    version.content.as_ref().ok_or(Error::Missing)
}
