//! The ordinary changes of a section: save, move, create, leave and the history limit.
use super::change::{Change, ItemChange, NextList, Order};
use super::sync::Move;
use super::{Done, Open, Section, ServiceHeads, Vault};
use crate::contract::{
    Error, HeadName, Id, IdentityId, MAX_HISTORY_LIMIT, PIECE, Result, SectionId, VersionId, ensure,
};
use crate::crypto::{self, SecretBytes};
use crate::item::{Bookmark, FileName, Item, ItemKind};
use crate::tree::Pointer;
use crate::verify::{Bookmarks, Contents, Warning};
use std::collections::BTreeSet;
use std::io::{ErrorKind, Read};
use std::sync::Arc;

/// One change of an item, with the versions that the person has seen.
pub struct Edit<'s> {
    item: Id,
    reviewed: Vec<VersionId>,
    content: Option<Item>,
    files: Vec<(String, &'s mut dyn Read)>,
}

impl<'s> Edit<'s> {
    /// A new item. Its ID is that of the content.
    pub fn add(content: Item) -> Self {
        Self::replace(content.summary.item, Vec::new(), content)
    }

    /// Replaces exactly these current versions. For a clash, name every one of them.
    pub fn replace(item: Id, reviewed: Vec<VersionId>, content: Item) -> Self {
        Self {
            item,
            reviewed,
            content: Some(content),
            files: Vec::new(),
        }
    }

    /// Deletes an item. Its history keeps the earlier values up to the limit.
    pub fn delete(item: Id, reviewed: Vec<VersionId>) -> Self {
        Self {
            item,
            reviewed,
            content: None,
            files: Vec::new(),
        }
    }

    /// Adds a file. The save reads it piece by piece. Files that the content names stay.
    pub fn with_file(mut self, name: &str, source: &'s mut dyn Read) -> Self {
        self.files.push((name.to_owned(), source));
        self
    }
}

/// The member left only in this file. Nobody else knows it until the app tells the owner.
#[must_use = "tell the owner"]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MustTellOwner {
    pub owner: IdentityId,
}

impl Vault {
    /// Saves all edits or none. It gives the new version of each item in order.
    pub fn save(
        &mut self,
        section: &Section,
        edits: Vec<Edit<'_>>,
    ) -> Result<Done<Vec<(Id, VersionId)>>> {
        let section = section.to_change()?;
        self.change(|change| change.save_edits(section, edits))
    }

    /// Moves an item with its files. The source section keeps the old value in its history.
    ///
    /// The new item has its own ID and keys. Its folder and project stay behind, because their
    /// IDs mean nothing in another section.
    ///
    /// With a service, the source keeps the item until the destination is accepted. If this vault
    /// is locked before that, both stay.
    pub fn move_item(
        &mut self,
        source: &Section,
        item: Id,
        version: VersionId,
        destination: &Section,
    ) -> Result<Done<Id>> {
        let (source, destination) = (source.to_change()?, destination.to_change()?);
        ensure(source != destination, Error::InvalidInput, "same section")?;
        let moves = |one: &Move| (one.source, one.item) == (source, item);
        let is_moving = self.moves.iter().any(moves);
        ensure(!is_moving, Error::NotAllowed, "this item moves already")?;
        let syncs = self.syncs;
        let done = self.change(|change| {
            let from = change.seen(source)?;
            from.may_change()?;
            change.seen(destination)?;
            let contents = change.contents(from.line.head()?)?;
            let row = contents.row(&item)?.ok_or(Error::Missing)?;
            let [only] = row.versions.as_slice() else {
                return Err(Error::Clash);
            };
            let mut content = contents.item(&item, only)?;
            change.refuse_bookmark(source, item, Some(&content))?;
            for file in &mut content.details.files {
                file.file = change.copy_file(&contents, file, &destination)?;
            }
            content.summary.folder = None;
            content.summary.project = None;
            content.details.previous_folder = None;
            let moved = Id::new(crypto::random())?;
            let one = |item, reviewed, content| {
                vec![ItemChange {
                    item,
                    reviewed,
                    content,
                }]
            };
            change.save_items(destination, one(moved, None, Some(content)))?;
            if syncs {
                return Ok(moved);
            }
            change.save_items(source, one(item, Some(&[version]), None))?;
            change.confirm(destination, false)?;
            change.confirm(source, false)?;
            Ok(moved)
        })?;
        if syncs {
            self.moves.push(Move {
                source,
                item,
                version,
                destination,
                moved: done.value,
            });
        }
        Ok(done)
    }

    /// Makes an empty section and its bookmark in home. With a service, home gets the bookmark
    /// when the section is accepted.
    pub fn create_section(&mut self) -> Result<Done<SectionId>> {
        self.change(|change| {
            let home = change.session.home();
            change.seen(home.section)?.may_change()?;
            let section = change.first_list(home.vault, false)?;
            change.confirm_new(section)?;
            Ok(section)
        })
    }

    /// Sets how many earlier versions each item keeps. Only the owner can do this.
    pub fn change_history_limit(&mut self, section: &Section, limit: u64) -> Result<Done<()>> {
        let is_valid = (1..=MAX_HISTORY_LIMIT).contains(&limit);
        ensure(is_valid, Error::InvalidInput, "history limit")?;
        self.change(|change| {
            let open = change.seen(section.to_change()?)?;
            open.may_change()?;
            let roots = change.contents(open.line.head()?)?.roots();
            let next = NextList {
                history_limit: Some(limit),
                ..NextList::default()
            };
            change.new_list(&open, &roots, next, &[])?;
            change.confirm(section.0, false)
        })
    }

    /// Removes a section of another owner from this file only. The member stays listed there.
    pub fn leave(&mut self, section: SectionId) -> Result<Done<MustTellOwner>> {
        let open = self.load(section)?;
        let owner = open.line.head()?.access.owner.entity.id;
        let is_shared = owner != self.identity();
        ensure(is_shared, Error::NotAllowed, "own section")?;
        self.change(|change| {
            change.seen(section)?;
            change.drop_section(section)?;
            Ok(MustTellOwner { owner })
        })
    }
}

impl Change<'_> {
    pub fn save_edits(
        &mut self,
        section: SectionId,
        edits: Vec<Edit<'_>>,
    ) -> Result<Vec<(Id, VersionId)>> {
        self.seen(section)?;
        let different: BTreeSet<_> = edits.iter().map(|edit| edit.item).collect();
        let is_valid = !edits.is_empty() && different.len() == edits.len();
        ensure(is_valid, Error::InvalidInput, "one edit for each item")?;
        for edit in &edits {
            self.refuse_bookmark(section, edit.item, edit.content.as_ref())?;
        }
        let (mut items, mut reviewed) = (Vec::new(), Vec::new());
        for Edit {
            item,
            reviewed: seen,
            mut content,
            files,
        } in edits
        {
            if let Some(content) = &mut content {
                self.add_files(&section, content, files)?;
            }
            items.push((item, content));
            reviewed.push(seen);
        }
        let changes = items.into_iter().zip(&reviewed);
        let changes = changes.map(|((item, content), reviewed)| ItemChange {
            item,
            reviewed: Some(reviewed),
            content,
        });
        let saved = self.save_items(section, changes.collect())?;
        self.confirm(section, false)?;
        Ok(saved)
    }

    /// Stores a file again in another place of this vault file, piece by piece.
    pub fn copy_file(
        &self,
        contents: &Contents<'_>,
        file: &FileName,
        destination: &SectionId,
    ) -> Result<Pointer> {
        let record = contents.file_record(file)?;
        let mut pieces = record.lengths();
        let mut next = || {
            let next = pieces.next();
            next.map(|(piece, length)| contents.piece(piece, length))
                .transpose()
        };
        self.store_file(destination, file.id, &mut next)
    }

    /// Only the engine writes bookmarks. A false one could hide a section.
    fn refuse_bookmark(&self, section: SectionId, item: Id, content: Option<&Item>) -> Result<()> {
        let by_kind = content.is_some_and(|content| content.summary.kind == ItemKind::Bookmark);
        let is_one = |section| Bookmark::item(section) == Ok(item);
        let known = &self.session.bookmarks.by_section;
        let is_directory =
            section == self.session.home().section || self.file().is_first_section(section);
        let is_known = is_directory && known.keys().chain(self.session.points.keys()).any(is_one);
        ensure(!by_kind && !is_known, Error::NotAllowed, "bookmark")
    }

    /// Stores new files and requires that each named one opens here.
    fn add_files(
        &self,
        section: &SectionId,
        content: &mut Item,
        files: Vec<(String, &mut dyn Read)>,
    ) -> Result<()> {
        if !content.details.files.is_empty() {
            let open = self.seen(*section)?;
            let contents = self.contents(&open.shown)?;
            for file in &content.details.files {
                let found = contents.file_record(file);
                found.map_err(|error| match error {
                    Error::Damaged(_) | Error::Missing => Error::InvalidInput,
                    other => other,
                })?;
            }
        }
        for (name, source) in files {
            let id = Id::new(crypto::random())?;
            let mut next = || next_piece(source);
            let file = self.store_file(section, id, &mut next)?;
            content.details.files.push(FileName { id, name, file });
        }
        Ok(())
    }

    /// Writes the bookmark of a section after its save, if home has none, a check raises it or the
    /// one in the first section is false.
    ///
    /// If home cannot take it, the section keeps its warning.
    ///
    /// With a service, this waits until the service accepts the section.
    pub fn confirm(&mut self, section: SectionId, is_check: bool) -> Result<()> {
        if self.order != Order::File {
            return Ok(());
        }
        let is_false = self.seen(section)?.has(Warning::BookmarkDoesNotMatch);
        self.confirm_accepted(section, is_check || is_false)
    }

    /// `raises` writes the bookmark also if there is one.
    pub fn confirm_accepted(&mut self, section: SectionId, raises: bool) -> Result<()> {
        if section == self.session.home().section {
            return Ok(());
        }
        let open = self.seen(section)?;
        for directory in self.directories(&open)? {
            let is_listed = self.is_listed(directory, section);
            if is_listed == Ok(true) && !raises {
                continue;
            }
            if self.write_bookmark(section, directory) == Err(Error::Storage) {
                return Err(Error::Storage);
            }
        }
        Ok(())
    }

    /// Writes the bookmark of a section that this change made. With a service, it waits until the
    /// service accepts the section.
    pub fn confirm_new(&mut self, section: SectionId) -> Result<()> {
        let mut open = Open::clone(&*self.seen(section)?);
        if self.order == Order::File {
            for directory in self.directories(&open)? {
                self.write_bookmark(section, directory)?;
            }
        } else {
            open.warnings.push(Warning::NotConfirmedByHome);
            self.note(section, Some(open));
        }
        Ok(())
    }

    /// The sections that list this one: home if it has an own copy, and for an owner the first
    /// section of the organization.
    fn directories(&self, open: &Open) -> Result<Vec<SectionId>> {
        let (home, me) = (self.session.home(), self.session.identity.body.id);
        let access = &open.line.head()?.access;
        let mut found = Vec::new();
        if access.names(&me) {
            found.push(home.section);
        }
        if access.owner.is_organization
            && access.owner.is_owned_by(&me)
            && !access.list.is_first_section
        {
            found.extend(self.file().first_section(open.line.vault));
        }
        Ok(found)
    }

    fn is_listed(&mut self, directory: SectionId, section: SectionId) -> Result<bool> {
        if directory == self.session.home().section {
            return Ok(self.session.bookmarks.by_section.contains_key(&section));
        }
        let open = self.seen_or_loaded(directory)?;
        let row = self.contents(open.line.head()?)?;
        let row = row.row(&Bookmark::item(&section)?)?;
        Ok(row.is_some_and(|row| !row.is_deleted()))
    }

    /// As `seen`, for a section that this vault has not opened yet.
    fn seen_or_loaded(&mut self, section: SectionId) -> Result<Arc<Open>> {
        match self.seen(section) {
            Err(Error::Locked) => self.reload(section),
            found => found,
        }
    }

    pub fn write_bookmark(&mut self, section: SectionId, directory: SectionId) -> Result<()> {
        let home = self.session.home().section;
        let open = self.seen(section)?;
        let point = open.accepted()?.point();
        let bookmark = Bookmark {
            vault: open.line.vault,
            section,
            revision: point.revision,
            save: point.save,
        };
        let item = Bookmark::item(&section)?;
        let before = self.seen_or_loaded(directory)?;
        before.may_change()?;
        let contents = self.contents(before.line.head()?)?;
        let change = self.bookmark_change(&contents, &bookmark)?;
        self.save_items(directory, vec![change])?;
        if directory == home {
            let bookmarks = &mut self.session.bookmarks;
            bookmarks.by_section.insert(section, vec![bookmark]);
            bookmarks.deleted.remove(&item);
        }
        let mut open = Open::clone(&*self.seen(section)?);
        open.warnings.retain(|warning| match warning {
            Warning::NotConfirmedByHome => false,
            Warning::BookmarkDoesNotMatch => directory == home,
            _ => true,
        });
        self.note(section, Some(open));
        Ok(())
    }

    /// The accepted save of each section in the file.
    pub fn accepted_saves(&self) -> Result<ServiceHeads> {
        let names = self.section_names()?.into_iter();
        let saves = names.map(|section| {
            let save = super::section_head(&**self.writer, section)?;
            Ok((section, save.ok_or(Error::Missing)?))
        });
        saves.collect()
    }

    /// Gives a bookmark in the first section the accepted save, if it names one that is not here. A
    /// section that is not renewed keeps it, because its last save can still be on its way.
    pub fn correct_bookmark(&self, content: &mut Item) -> Result<()> {
        let Some(section) = content.bookmark().map(|one| one.section) else {
            return Ok(());
        };
        let (line, warnings) = match self.file().signed_line(section) {
            Ok(found) => found,
            Err(Error::Storage) => return Err(Error::Storage),
            Err(_) => return Ok(()),
        };
        let is_open = [Warning::NotRenewed, Warning::NeedsNewerApp]
            .iter()
            .all(|one| !warnings.contains(one));
        if is_open && warnings.contains(&Warning::BookmarkDoesNotMatch) {
            let point = line.head()?.point();
            let bookmark = Bookmark {
                vault: line.vault,
                section,
                revision: point.revision,
                save: point.save,
            };
            content.details.imported = bookmark.values();
        }
        Ok(())
    }

    /// The changes of a list of sections that raise each bookmark of its vault to these saves. So
    /// every device can tell them from later ones under replaced keys.
    pub fn bookmarks_at(
        &self,
        contents: &Contents<'_>,
        saves: &ServiceHeads,
    ) -> Result<Vec<ItemChange<'static>>> {
        let directory = contents.head.save.section;
        let listed = Bookmarks::of(contents).by_section;
        let mut changes = Vec::new();
        for (section, newest) in saves.iter().filter(|(one, _)| **one != directory) {
            let stored = super::section_head(&**self.writer, *section)?;
            if stored.is_none() && self.file().is_given_up(section) {
                continue;
            }
            if stored.is_some()
                && self.reader.vault_of(*section)? != contents.head.access.owner.vault
            {
                continue;
            }
            ensure(
                stored == Some(*newest),
                Error::OutOfDate,
                "take this section first",
            )?;
            let bookmark = Bookmark {
                vault: contents.head.access.owner.vault,
                section: *section,
                revision: self.reader.save_chain(*newest)?.len() as u64,
                save: *newest,
            };
            if listed.get(section).is_none_or(|known| *known != [bookmark]) {
                changes.push(self.bookmark_change(contents, &bookmark)?);
            }
        }
        Ok(changes)
    }

    /// The change of a list of sections that gives a section this bookmark.
    pub fn bookmark_change(
        &self,
        contents: &Contents<'_>,
        bookmark: &Bookmark,
    ) -> Result<ItemChange<'static>> {
        let item = Bookmark::item(&bookmark.section)?;
        let row = contents.row(&item)?;
        let versions = row.iter().flat_map(|row| &row.versions);
        let mut known = versions.filter_map(|version| contents.item(&item, version).ok());
        // What the person added to the bookmark, such as a title, stays.
        let mut content = match known.next() {
            Some(known) => known,
            None => Item::new(ItemKind::Bookmark)?,
        };
        content.details.imported = bookmark.values();
        Ok(ItemChange {
            item,
            reviewed: None,
            content: Some(content),
        })
    }

    /// As `drop_section`, and takes the section off the list of its organization.
    pub fn give_up_section(&mut self, section: SectionId) -> Result<()> {
        let vault = self.reader.vault_of(section);
        let owner = vault.and_then(|vault| self.file().owner(vault));
        let me = self.session.keyring.id;
        let owner = owner.ok().filter(|owner| owner.party(&me).is_some());
        if let Some(first) = owner.and_then(|owner| self.file().first_section(owner.vault)) {
            self.seen_or_loaded(first)?;
            let deletion = ItemChange {
                item: Bookmark::item(&section)?,
                reviewed: None,
                content: None,
            };
            self.save_items(first, vec![deletion])?;
        }
        self.drop_section(section)
    }

    /// Deletes the bookmark in home and the heads of a section. The deletion is signed, so nobody takes
    /// the section for a lost one.
    pub fn drop_section(&mut self, section: SectionId) -> Result<()> {
        let home = self.session.home().section;
        let item = Bookmark::item(&section)?;
        let change = ItemChange {
            item,
            reviewed: None,
            content: None,
        };
        self.save_items(home, vec![change])?;
        for name in [HeadName::Section(section), HeadName::Draft(section)] {
            let stored = self.writer.head(name)?;
            if stored.is_some() {
                self.writer.set_head(name, stored, None)?;
            }
        }
        self.session.bookmarks.by_section.remove(&section);
        self.session.bookmarks.deleted.insert(item);
        self.session.points.remove(&section);
        self.note(section, None);
        Ok(())
    }

    pub fn reload(&mut self, section: SectionId) -> Result<Arc<Open>> {
        let open = self.look(section)?;
        self.note(section, Some(open.clone()));
        Ok(Arc::new(open))
    }
}

/// Reads one whole piece, or the rest. `None` is the end.
fn next_piece(source: &mut dyn Read) -> Result<Option<SecretBytes>> {
    let mut read = 0;
    let piece = SecretBytes::filled(PIECE, |bytes| {
        while let Some(rest) = bytes.get_mut(read..).filter(|rest| !rest.is_empty()) {
            match source.read(rest) {
                Ok(0) => break,
                Ok(more) => read = read.saturating_add(more),
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(_) => return Err(Error::Storage),
            }
        }
        Ok(())
    })?;
    let piece = piece.bytes().get(..read).ok_or(Error::Storage)?;
    Ok((read > 0).then(|| SecretBytes::new(piece.to_vec())))
}
