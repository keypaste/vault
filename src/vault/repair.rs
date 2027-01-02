//! Owner checks, going back, giving up, cleanup and the check of a whole file.
use super::change::{Change, NewRows, NextList, next_step};
use super::share::grants_without;
use super::{Done, Open, Vault, section_head};
use crate::contract::{
    Error, Hash, HeadName, Id, IdentityId, Result, SectionId, VersionId, ensure,
};
use crate::item::{History, Item, ItemKind};
use crate::record::Keyring;
use crate::tree::{CurrentRow, ObjectKind, Pointer, Version, hides};
use crate::verify::{
    Audit, Bookmarks, Contents, Fault, Head, Heads, Reader, SectionPoint, Undone, Visit, Warning,
    audit, check_own_copy, faults, removable, undone,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// What a check confirms. Show it to the owner, then give it to [`Vault::sign_check`].
#[derive(Debug)]
pub struct Review {
    section: SectionId,
    newest: Hash,
    audit: Audit,
}

impl Review {
    pub fn audit(&self) -> &Audit {
        &self.audit
    }
}

/// A save that the owner can go back to.
#[derive(Clone, Debug)]
pub struct KeptSave {
    pub point: SectionPoint,
    pub signer: IdentityId,
    pub is_check: bool,
    /// Why its lists do not open, if they do not.
    pub fault: Option<Error>,
    newest: Hash,
}

/// What giving up drops. Show it to the owner, then give it to [`Vault::give_up`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Loss {
    /// None of its kept saves opens, or it is refused.
    Section {
        section: SectionId,
        reason: Error,
    },
    Parts(PartsLost),
}

/// The parts of one section that no kept save can give back.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PartsLost {
    pub section: SectionId,
    /// Items that no kept save names, or `None` if nobody can count them.
    pub unnamed: Option<u64>,
    /// Items that get an earlier content.
    pub older: Vec<Id>,
    /// Items without any content that opens.
    pub lost: Vec<Id>,
    /// Items that lose their history.
    pub histories: Vec<Id>,
    /// Earlier versions that do not open.
    pub versions: Vec<(Id, VersionId)>,
    /// Revisions of earlier saves with a damaged list.
    pub damaged_saves: Vec<u64>,
}

/// What cleanup did. The listed sections keep their blocks until an owner repairs them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Cleaned {
    pub deleted: usize,
    pub waiting: Vec<SectionId>,
}

/// Everything that is wrong in one section.
#[derive(Clone, Debug)]
pub struct SectionFaults {
    pub section: SectionId,
    pub warnings: Vec<Warning>,
    pub faults: Vec<Fault>,
}

impl Vault {
    /// Opens everything since the last check. An error names a place that a check needs.
    pub fn review(&mut self, section: SectionId) -> Result<Review> {
        let open = self.load(section)?;
        open.may_change()?;
        open.is_owned_by(&self.session)?;
        let audit = self.look(|view, file| {
            self.still_at(section_head(view, section)?, &open)?;
            let reader = Reader::new(view);
            let head = open.line.head()?;
            let owner = &head.access.owner;
            if owner.is_organization {
                // A check says also that this owner can renew every section.
                check_own_copy(&reader, owner, &self.session.keyring)?;
            }
            audit(&reader, &open.line, &file.holder(head)?)
        })?;
        Ok(Review {
            section,
            newest: open.newest,
            audit,
        })
    }

    /// Gives a section new keys under the newest owner record. An owner uses it on a section that
    /// is not renewed, and a manager after a change of the own keys. Any other member waits for
    /// one of them, see [`Vault::list_new_keys`].
    pub fn renew(&mut self, section: SectionId) -> Result<Done<()>> {
        self.load(section)?;
        self.change(|change| change.renew(section))
    }

    fn still_at(&self, stored: Option<Hash>, open: &Open) -> Result<()> {
        ensure(
            stored == Some(open.newest),
            Error::OutOfDate,
            "section changed",
        )
    }

    /// Signs that the owner has opened everything and knows what the review lists.
    pub fn sign_check(&mut self, review: Review) -> Result<Done<()>> {
        self.change(|change| {
            let open = change.seen(review.section)?;
            let same = open.newest == review.newest;
            ensure(same, Error::OutOfDate, "section changed")?;
            change.sign_check(&open)?;
            change.confirm(review.section, true)
        })
    }

    /// The saves that an owner can go back to, newest first.
    pub fn kept_saves(&mut self, section: SectionId) -> Result<Vec<KeptSave>> {
        let open = self.load(section)?.without_draft()?;
        let first = open.line.head()?.retention_point();
        self.look(|_, file| {
            let saves = open.line.saves().iter().rev();
            let kept = saves.take_while(|save| save.save.revision >= first);
            Ok(kept
                .map(|save| KeptSave {
                    point: save.point(),
                    signer: save.signer_id(),
                    is_check: save.save.is_check,
                    fault: file.contents_of(save).err(),
                    newest: open.newest,
                })
                .collect())
        })
    }

    /// Saves the content of an earlier save again, with new keys and without these members. It
    /// lists each undone save.
    pub fn go_back(
        &mut self,
        source: &KeptSave,
        remove: &[IdentityId],
    ) -> Result<Done<Vec<Undone>>> {
        let section = source.point.section;
        self.load(section)?;
        self.change(|change| {
            let open = change.seen(section)?;
            let same = open.newest == source.newest;
            ensure(same, Error::OutOfDate, "section changed")?;
            let save = open.line.at(source.point.revision);
            let save = save.filter(|save| save.point() == source.point);
            change.go_back(&open, save.ok_or(Error::Missing)?, remove)
        })
    }

    /// What giving up a damaged section or part would drop, or `None` if everything opens.
    ///
    /// Nothing is written. First look for a good copy in a backup, see [`Vault::mend`]. A value
    /// that only an undone save still has counts as lost. To use it, go back to that save.
    pub fn loss(&mut self, section: SectionId) -> Result<Option<Loss>> {
        let home = self.home();
        let is_known = self.sections()?.iter().any(|one| one.section == section);
        ensure(is_known, Error::Missing, "no such section")?;
        let open = self.load(section).and_then(|open| open.without_draft());
        self.look(|view, file| {
            let reader = Reader::new(view);
            let contents = |head: &Arc<Head>| Contents::open(&reader, head, &file.holder(head)?);
            let is_fixed = section == home || file.is_first_section(section);
            Ok(salvage(section, is_fixed, open.as_ref(), &contents)?.0)
        })
    }

    /// Drops exactly the loss that the owner was shown, and keeps everything that opens.
    pub fn give_up(&mut self, shown: &Loss) -> Result<Done<()>> {
        let section = match shown {
            Loss::Section { section, .. } => *section,
            Loss::Parts(parts) => parts.section,
        };
        let home = self.home();
        let loaded = self.load(section);
        self.change(|change| {
            let open = match &loaded {
                Ok(_) => Ok(Arc::new(change.seen(section)?.without_draft()?)),
                Err(error) => Err(*error),
            };
            let contents = |head: &Arc<Head>| change.contents(head);
            let is_fixed = section == home || change.file().is_first_section(section);
            let (loss, found) = salvage(section, is_fixed, open.as_deref(), &contents)?;
            let same = loss.as_ref() == Some(shown);
            ensure(same, Error::OutOfDate, "loss not shown")?;
            match (shown, open) {
                (Loss::Parts(_), Ok(open)) => change.rebuild(&open, found),
                _ => change.give_up_section(section),
            }
        })
    }

    /// Deletes every block that no section, record or kept save needs. A section waits if it is
    /// damaged, missing or older than the last seen save.
    pub fn clean_up(&mut self) -> Result<Cleaned> {
        let cleaned = self.change(|change| {
            let keyrings = change.keyrings()?;
            let mut heads = Heads::new();
            for name in change.writer.head_names()? {
                heads.extend(change.writer.head(name)?.map(|value| (name, value)));
            }
            let stored = change.writer.addresses()?;
            let lost = change.lost_sections()?;
            let (gone, kept) = removable(change.reader, &heads, &keyrings, &stored, lost)?;
            for block in &gone {
                change.writer.remove_block(*block)?;
            }
            let waiting = kept.waiting.into_iter().filter_map(|name| match name {
                HeadName::Section(section) | HeadName::Draft(section) => Some(section),
                _ => None,
            });
            Ok(Cleaned {
                deleted: gone.len(),
                waiting: waiting.collect::<BTreeSet<_>>().into_iter().collect(),
            })
        })?;
        Ok(cleaned.value)
    }

    /// Checks the database, then opens every kept value and file. Without a list of sections it
    /// takes all of them. Only what has a fault or warning is in the result.
    pub fn check_vault(&self, sections: Option<&[SectionId]>) -> Result<Vec<SectionFaults>> {
        self.store.check_integrity()?;
        let all: Vec<_> = self
            .sections()?
            .into_iter()
            .map(|one| one.section)
            .collect();
        let reader_faults = |section: SectionId| {
            self.look(|view, file| {
                let found = file.section(section);
                let reader = Reader::new(view);
                let mut all = Vec::new();
                if let Some(line) = &found.line {
                    let ring = file.holder(line.head()?)?;
                    all = faults(&reader, line, &ring)?;
                }
                if let Some(error) = found.contents.as_ref().err().copied() {
                    let whole = Fault {
                        revision: None,
                        value: None,
                        error,
                    };
                    if all.iter().all(|fault| fault.error != error) {
                        all.push(whole);
                    }
                }
                Ok(SectionFaults {
                    section,
                    warnings: found.warnings,
                    faults: all,
                })
            })
        };
        let found = sections
            .unwrap_or(&all)
            .iter()
            .map(|one| reader_faults(*one));
        let found = found.collect::<Result<Vec<_>>>()?;
        let is_bad = |one: &SectionFaults| !one.warnings.is_empty() || !one.faults.is_empty();
        Ok(found.into_iter().filter(is_bad).collect())
    }
}

/// The rows that a return writes, and each version that they name.
#[derive(Default)]
struct Rewritten {
    rows: NewRows,
    written: Vec<(Id, Version)>,
}

/// The content that a return gives an item: each current version, `None` for a deletion.
type Bodies = Vec<Option<Item>>;

impl Change<'_> {
    /// Expected sections without an acceptable newest save. What they need can still be here.
    fn lost_sections(&mut self) -> Result<BTreeSet<HeadName>> {
        let home = self.session.home().section;
        // Another process can have made or given up a section since this vault read home.
        if let Ok(contents) = self.file().section(home).contents {
            self.session.bookmarks = Bookmarks::of(&contents);
        }
        let file = self.file();
        let mut lost = BTreeSet::new();
        for section in std::iter::once(home).chain(file.sections(self.section_names()?)) {
            match file.signed_line(section) {
                Ok(_) => {}
                Err(Error::Storage) => return Err(Error::Storage),
                Err(_) => {
                    lost.insert(HeadName::Section(section));
                }
            }
        }
        Ok(lost)
    }

    /// The own keys, and those of each organization that this identity owns.
    fn keyrings(&self) -> Result<Vec<Keyring>> {
        let mut all = vec![self.session.keyring.clone()];
        for name in self.writer.head_names()? {
            let HeadName::Owner(vault) = name else {
                continue;
            };
            let owner = self.file().owner(vault);
            let found = owner.and_then(|owner| self.entity_keyring(&owner));
            match found {
                Ok(ring) if all.iter().all(|one| one.id != ring.id) => all.push(ring),
                Err(Error::Storage) => return Err(Error::Storage),
                _ => {}
            }
        }
        Ok(all)
    }

    fn go_back(
        &mut self,
        open: &Arc<Open>,
        source: &Arc<Head>,
        remove: &[IdentityId],
    ) -> Result<Vec<Undone>> {
        let is_known = !open.has(Warning::NeedsNewerApp);
        ensure(is_known, Error::NeedsNewerApp, "newer save")?;
        let (head, section) = (open.line.head()?, open.line.section);
        let contents = self.contents(source)?;
        let has_bookmarks =
            section == self.session.home().section || head.access.list.is_first_section;
        let mut kept = if has_bookmarks {
            self.bookmarks_since(open, source)?
        } else {
            BTreeMap::new()
        };
        let limit = head.access.list.history_limit;
        let histories = contents.histories()?;
        let mut again = Rewritten::default();
        for row in contents.rows().whole()? {
            let item = row.item;
            let bodies = row.versions.iter().map(|version| {
                let content = version.content.as_ref();
                content.map(|_| contents.item(&item, version)).transpose()
            });
            let mut bodies = bodies.collect::<Result<Bodies>>()?;
            if let Some(newer) = kept.remove(&item) {
                let was_bookmark = bodies.iter().flatten().any(is_bookmark);
                // A section that was given up stays given up.
                if was_bookmark || newer.iter().any(Option::is_some) {
                    bodies = newer;
                }
            }
            if head.access.list.is_first_section {
                for content in bodies.iter_mut().flatten() {
                    self.correct_bookmark(content)?;
                }
            }
            let history = histories.of(&row)?;
            let step = next_step(&row.versions, &history)?;
            let history = history.after(&row.versions, limit);
            self.write_again(&section, item, step, bodies, Some(history), &mut again)?;
        }
        for (item, mut bodies) in kept {
            if head.access.list.is_first_section {
                for content in bodies.iter_mut().flatten() {
                    self.correct_bookmark(content)?;
                }
            }
            if bodies.iter().any(Option::is_some) {
                self.write_again(&section, item, 1, bodies, None, &mut again)?;
            }
        }
        let undone = {
            let ring = self.file().holder(head)?;
            let end = head.save.revision.saturating_add(1);
            undone(self.reader, &open.line, source, end, &ring)
        };
        self.return_to(open, source.address, again, remove)?;
        Ok(undone)
    }

    /// Writes the current versions of one item as new ones.
    fn write_again(
        &self,
        section: &SectionId,
        item: Id,
        step: u64,
        bodies: Bodies,
        history: Option<History>,
        again: &mut Rewritten,
    ) -> Result<()> {
        let versions = bodies.into_iter();
        let versions = versions.map(|body| self.version(section, item, step, body));
        let mut versions = versions.collect::<Result<Vec<_>>>()?;
        versions.sort_by_key(|version| version.id);
        again
            .written
            .extend(versions.iter().map(|version| (item, version.clone())));
        again.rows.current.push(CurrentRow { item, versions });
        if let Some(history) = history {
            let seal = |kind: ObjectKind, bytes: &[u8]| self.sealed(section, kind, bytes);
            again.rows.past.push(history.write(item, &seal)?);
        }
        Ok(())
    }

    /// Writes these rows under a new list that goes back to a save. This also renews the section.
    fn return_to(
        &mut self,
        open: &Arc<Open>,
        source: Hash,
        again: Rewritten,
        remove: &[IdentityId],
    ) -> Result<()> {
        let section = open.line.section;
        let nothing = |_, _: &Pointer| Err(Error::Missing);
        let roots = self.lists(&section, &(None, None), again.rows, &nothing)?;
        let next = NextList {
            source: Some(source),
            grants: if remove.is_empty() {
                None
            } else {
                Some(grants_without(&open.line.head()?.access, remove)?)
            },
            ..NextList::default()
        };
        self.new_list(open, &roots, next, &again.written)?;
        let after = self.reload(section)?;
        if section == self.session.home().section {
            self.session.bookmarks = Bookmarks::of(&self.contents(after.line.head()?)?);
        }
        self.confirm(section, false)
    }

    /// For each bookmark, its value in the newest save that opens it. An item that is only
    /// deletions is noted too.
    fn bookmarks_since(&self, open: &Open, source: &Arc<Head>) -> Result<BTreeMap<Id, Bodies>> {
        let mut kept = BTreeMap::new();
        let later = open.line.saves().iter().rev();
        for save in later.take_while(|save| save.save.revision > source.save.revision) {
            let contents = match self.contents(save) {
                Ok(contents) => contents,
                Err(Error::Storage) => return Err(Error::Storage),
                Err(_) => continue,
            };
            let rows = contents.rows();
            let mut is_whole = rows.faults.is_empty();
            for row in rows.rows {
                if kept.contains_key(&row.item) {
                    continue;
                }
                match bookmark_bodies(&contents, &row) {
                    Ok(Some(bodies)) => {
                        kept.insert(row.item, bodies);
                    }
                    Ok(None) => {}
                    Err(Error::Storage) => return Err(Error::Storage),
                    Err(_) => is_whole = false,
                }
            }
            if is_whole {
                break;
            }
        }
        Ok(kept)
    }

    /// Writes what the salvage found as a return to the newest save, which need not open.
    fn rebuild(&mut self, open: &Arc<Open>, salvage: Salvage<'_>) -> Result<()> {
        let (head, section) = (open.line.head()?, open.line.section);
        let limit = head.access.list.history_limit;
        let mut again = Rewritten::default();
        for (item, found) in salvage.items {
            let opens = |version: &Version| !found.gone.contains(&version.id);
            let replaced: Vec<_> = found
                .retired
                .iter()
                .filter(|one| opens(one))
                .cloned()
                .collect();
            let retired: BTreeSet<_> = found.retired.iter().map(|version| version.id).collect();
            let mut history = found.history.unwrap_or_default();
            let step = next_step(&found.retired, &history)?;
            history
                .earlier
                .retain(|one| opens(one) && !retired.contains(&one.id));
            let history = history.after(&replaced, limit);
            let bodies = match found.content {
                None => vec![None],
                Some((save, versions)) => {
                    let contents = salvage.saves.get(save).ok_or(Error::Missing)?;
                    let body = |version: &Version| {
                        let content = version.content.as_ref();
                        content.map(|_| contents.item(&item, version)).transpose()
                    };
                    versions.iter().map(body).collect::<Result<Bodies>>()?
                }
            };
            self.write_again(&section, item, step, bodies, Some(history), &mut again)?;
        }
        self.return_to(open, head.address, again, &[])
    }
}

fn is_bookmark(item: &Item) -> bool {
    item.summary.kind == ItemKind::Bookmark
}

/// The versions of a bookmark or of a deleted item, and `None` for any other item.
fn bookmark_bodies(contents: &Contents<'_>, row: &CurrentRow) -> Result<Option<Bodies>> {
    if row.is_deleted() {
        return Ok(Some(vec![None]));
    }
    let mut bodies = Vec::new();
    for version in &row.versions {
        if version.content.is_none() {
            return Ok(None);
        }
        if contents.summary(&row.item, version)?.kind != ItemKind::Bookmark {
            return Ok(None);
        }
        bodies.push(Some(contents.item(&row.item, version)?));
    }
    Ok(Some(bodies))
}

/// What the kept saves still give.
#[derive(Default)]
struct Salvage<'a> {
    /// The saves that open, newest first.
    saves: Vec<Contents<'a>>,
    items: BTreeMap<Id, Found>,
}

/// The best content of one item.
#[derive(Default)]
struct Found {
    /// The newest versions that were current. They go to history.
    retired: Vec<Version>,
    /// The save and the versions to write again, or `None` if only a deletion is left.
    content: Option<(usize, Vec<Version>)>,
    is_in_newest: bool,
    /// True if the newest save gives the content without any loss.
    is_whole: bool,
    history: Option<History>,
    /// Versions that do not open.
    gone: BTreeSet<VersionId>,
}

/// Takes each item from the newest kept save that opens it. It writes nothing.
///
/// A save that a return undid gives only bookmarks, as the return itself does. So giving up never
/// brings an undone value back. `is_fixed` is true for home and a first section, which list others
/// and cannot go as a whole.
fn salvage<'a>(
    section: SectionId,
    is_fixed: bool,
    open: std::result::Result<&Open, &Error>,
    open_save: &dyn Fn(&Arc<Head>) -> Result<Contents<'a>>,
) -> Result<(Option<Loss>, Salvage<'a>)> {
    let whole = |reason| match reason {
        // Without a readable order of saves, only a backup helps here.
        error if is_fixed => Err(error),
        Error::NeedsNewerApp | Error::Storage | Error::OutOfDate => Err(reason),
        _ => Ok((Some(Loss::Section { section, reason }), Salvage::default())),
    };
    let open = match open {
        Ok(open) => open,
        Err(error) => return whole(*error),
    };
    let is_known = !open.has(Warning::NeedsNewerApp);
    ensure(is_known, Error::NeedsNewerApp, "newer save")?;
    let nothing = PartsLost {
        section,
        unnamed: Some(0),
        older: Vec::new(),
        lost: Vec::new(),
        histories: Vec::new(),
        versions: Vec::new(),
        damaged_saves: Vec::new(),
    };
    let mut lost = PartsLost {
        unnamed: None,
        ..nothing.clone()
    };
    let (mut found, mut visit) = (Salvage::default(), Visit::default());
    let head = open.line.head()?;
    let first = head.retention_point();
    let saves = open.line.saves().iter().rev();
    // The next save on the way from the newest one to its base, and so on.
    let mut next = head;
    let mut damaged_parts = Vec::<Vec<_>>::new();
    for save in saves.take_while(|save| save.save.revision >= first) {
        let is_newest = save.address == head.address;
        let is_undone = save.address != next.address;
        let source = next;
        if !is_undone {
            next = open.line.base(save).map_or(next, |(base, _)| base);
        }
        let contents = match open_save(save) {
            Ok(contents) => contents,
            Err(error @ (Error::NeedsNewerApp | Error::Storage)) => return Err(error),
            Err(_) => {
                lost.damaged_saves
                    .extend((!is_newest).then_some(save.save.revision));
                continue;
            }
        };
        if visit.each(&contents, &mut |_, _, _, _| Ok(())).is_err() && !is_newest {
            lost.damaged_saves.push(save.save.revision);
        }
        if is_newest {
            lost.unnamed = Some(contents.count());
        }
        let at = found.saves.len();
        let (listing, histories) = (contents.rows(), contents.histories()?);
        for row in listing.rows {
            let item = row.item;
            // An item that a whole part of a later list does not have is not there any more.
            let can_be_there = damaged_parts
                .iter()
                .all(|faults| hides(faults, &item).is_some());
            let is_used = found.items.contains_key(&item) || can_be_there;
            if !is_used
                || (is_undone && !(is_fixed && was_bookmark(&contents, &row, source, open_save)?))
            {
                continue;
            }
            let known = found.items.entry(item).or_insert_with(|| Found {
                retired: row.versions.clone(),
                is_in_newest: is_newest,
                ..Found::default()
            });
            if known.content.is_none() {
                let opens = what_opens(&mut visit, &contents, &item, &row.versions)?;
                known.is_whole = is_newest && opens.len() == row.versions.len();
                known.content = (!opens.is_empty()).then_some((at, opens));
            }
            if known.history.is_none() && !is_undone {
                match histories.of(&row) {
                    Err(Error::Storage) => return Err(Error::Storage),
                    Err(_) => {}
                    Ok(mut history) => {
                        history.earlier.extend(row.versions);
                        known.history = Some(history);
                        lost.histories
                            .extend((known.is_in_newest && !is_newest).then_some(item));
                    }
                }
            }
        }
        if !is_undone {
            damaged_parts.push(listing.faults);
        }
        found.saves.push(contents);
    }
    let Some(any) = found.saves.first() else {
        let reason = open.fault.unwrap_or(Error::Missing);
        return if is_fixed {
            Ok((Some(Loss::Parts(lost)), found))
        } else {
            whole(reason)
        };
    };
    for (item, known) in &mut found.items {
        if known.history.is_none() {
            lost.histories.push(*item);
        }
        let history = known.history.get_or_insert_default();
        let retired: BTreeSet<_> = known.retired.iter().map(|version| version.id).collect();
        for version in history.earlier.iter().chain(&known.retired) {
            match visit.version(any, item, version) {
                Ok(()) | Err(Error::NeedsNewerApp) => {}
                Err(Error::Storage) => return Err(Error::Storage),
                Err(_) => {
                    known.gone.insert(version.id);
                }
            }
        }
        let gone = known.gone.difference(&retired);
        lost.versions.extend(gone.map(|version| (*item, *version)));
        if known.content.is_none() {
            for version in history.earlier.iter().filter(|one| one.content.is_some()) {
                let opens = what_opens(&mut visit, any, item, std::slice::from_ref(version))?;
                if !opens.is_empty() {
                    known.content = Some((0, opens));
                    break;
                }
            }
        }
        if known.content.is_none() {
            lost.lost.push(*item);
        } else if !known.is_whole {
            lost.older.push(*item);
        }
    }
    let named = found.items.len() as u64;
    lost.unnamed = lost.unnamed.map(|count| count.saturating_sub(named));
    lost.histories.sort();
    Ok(((lost != nothing).then_some(Loss::Parts(lost)), found))
}

/// True if an undone save changed a bookmark here. A deletion counts if the save that the owner
/// went back to has the bookmark.
fn was_bookmark<'a>(
    undone: &Contents<'_>,
    row: &CurrentRow,
    source: &Arc<Head>,
    open_save: &dyn Fn(&Arc<Head>) -> Result<Contents<'a>>,
) -> Result<bool> {
    let found = if row.is_deleted() {
        open_save(source).and_then(|source| {
            let row = source.row(&row.item)?;
            let bodies = row.map(|row| bookmark_bodies(&source, &row)).transpose()?;
            Ok(bodies.flatten().is_some())
        })
    } else {
        bookmark_bodies(undone, row).map(|bodies| bodies.is_some())
    };
    match found {
        Err(Error::Storage) => Err(Error::Storage),
        found => Ok(found.unwrap_or(false)),
    }
}

fn what_opens(
    visit: &mut Visit,
    contents: &Contents<'_>,
    item: &Id,
    versions: &[Version],
) -> Result<Vec<Version>> {
    let mut found = Vec::new();
    for version in versions {
        match visit.version(contents, item, version) {
            Ok(()) => found.push(version.clone()),
            Err(error @ (Error::NeedsNewerApp | Error::Storage)) => return Err(error),
            Err(_) => {}
        }
    }
    Ok(found)
}
