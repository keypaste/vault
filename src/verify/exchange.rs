//! What goes between devices: the blocks of each save, and unsent saves beside accepted ones.
use super::{Access, Contents, Head, Line, Reader};
use crate::contract::{Error, Hash, IdentityId, Place, Result, ensure, need};
use crate::item::History;
use crate::record::{Keyring, Role, SigningPublic};
use crate::tree::{CurrentRow, HistoryRow, Pointer, Version, changes};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Decides if something that does not open stops the work.
pub(crate) type OnFault<'f> = dyn FnMut(Error) -> Result<()> + 'f;

impl Access {
    /// Everyone who may write here, with the present key.
    fn writers(&self) -> impl Iterator<Item = (IdentityId, SigningPublic)> {
        let members = self.members.iter();
        let editors = members.filter(|member| member.role >= Role::Editor);
        let editors = editors.map(|member| &*member.party);
        let people = self.owner.owners.iter().chain(editors);
        people.map(|party| (party.id, party.signing))
    }
}

impl Reader<'_> {
    /// The unsent saves that end here, on the accepted saves before them. It also gives the
    /// revision of the accepted save on which they started.
    pub(crate) fn unsent(&self, accepted: &Line, newest: Hash) -> Result<(Line, u64)> {
        let mut next = Some(newest);
        while let Some(address) = next {
            if let Some(start) = accepted.revision_of(address) {
                return Ok((self.successors(&accepted.until(start), newest)?, start));
            }
            let save = crate::record::open::<crate::record::Save>(&self.source.block(address)?)?;
            next = save.body.previous;
        }
        need(false, "draft of another chain")?;
        Err(Error::Missing)
    }

    /// Requires that each signer of an unsent save may still write, with the same key, in every
    /// list since its start. Only `me` can join own work under a replaced key.
    pub(crate) fn check_draft(
        &self,
        accepted: &Line,
        draft: &Line,
        start: u64,
        me: &IdentityId,
    ) -> Result<()> {
        let list = draft.at(start).ok_or(Error::Missing)?.access.address;
        let mut signers = BTreeSet::new();
        for save in draft
            .saves()
            .iter()
            .filter(|save| save.save.revision > start)
        {
            need(save.access.address == list, "access is not an edit")?;
            if !save.save.is_check {
                signers.insert((save.signer_id(), save.signer));
            }
        }
        let later = accepted.saves().iter();
        let mut lists: Vec<_> = later
            .filter(|save| save.save.revision > start)
            .map(|save| &save.access)
            .collect();
        lists.dedup_by_key(|access| access.address);
        for access in lists {
            let writers: BTreeSet<_> = access.writers().collect();
            for signer in &signers {
                let stays = writers.iter().any(|(id, _)| *id == signer.0);
                ensure(stays, Error::NotAllowed, "revoked draft")?;
                let same_key = writers.contains(signer) || signer.0 == *me;
                ensure(same_key, Error::NotAllowed, "draft under a replaced key")?;
            }
        }
        Ok(())
    }

    /// Every block that a save needs and an earlier one did not, with its signed records.
    ///
    /// `fault` decides about each part that does not open. What is behind it stays unknown.
    pub(crate) fn new_blocks(
        &self,
        before: Option<&Arc<Head>>,
        save: &Arc<Head>,
        ring: &Keyring,
        fault: &mut OnFault<'_>,
    ) -> Result<BTreeSet<Hash>> {
        let mut blocks = BTreeSet::from([save.address]);
        let old_access = before.map(|before| &before.access);
        if old_access.is_none_or(|old| old.address != save.access.address) {
            blocks.extend(self.named_by(&save.access)?);
            if let Some(old) = old_access {
                let known = self.named_by(old)?;
                blocks.retain(|block| !known.contains(block));
            }
        }
        let mut needed = BTreeSet::from([save.save.current_top, save.save.history_top]);
        if let Err(error) = self.new_content(before, save, ring, &mut needed, fault) {
            fault(error)?;
        }
        if let Some(before) = before {
            needed.remove(&before.save.current_top);
            needed.remove(&before.save.history_top);
        }
        blocks.append(&mut needed);
        Ok(blocks)
    }

    fn named_by(&self, access: &Access) -> Result<BTreeSet<Hash>> {
        let mut blocks = self.access_blocks(access)?;
        blocks.extend(access.members.iter().map(|member| member.copy));
        if let Some(record) = access.identity {
            blocks.extend(self.identity_blocks(record)?);
        }
        blocks.extend(self.owner_blocks(access.owner.vault, access.owner.address)?);
        if access.list.is_first_section {
            blocks.extend(access.owner.rows.iter().map(|row| row.key_copy));
        }
        Ok(blocks)
    }

    fn new_content(
        &self,
        before: Option<&Arc<Head>>,
        save: &Arc<Head>,
        ring: &Keyring,
        needed: &mut BTreeSet<Hash>,
        fault: &mut OnFault<'_>,
    ) -> Result<()> {
        let new = Contents::open(self, save, ring)?;
        // If the earlier save does not open, everything counts as new.
        let old = before.and_then(|before| Contents::open(self, before, ring).ok());
        let nodes: [RefCell<BTreeSet<Hash>>; 2] = Default::default();
        let [old_nodes, new_nodes] = &nodes;
        let open_old = |kind, pointer: &Pointer| {
            old_nodes.borrow_mut().insert(pointer.address);
            old.as_ref().ok_or(Error::Missing)?.object(kind, pointer)
        };
        let open_new = |kind, pointer: &Pointer| {
            new_nodes.borrow_mut().insert(pointer.address);
            let object = new.object(kind, pointer);
            object.map_err(|error| match error {
                Error::Missing => Error::Damaged(Place::Block(pointer.address)),
                other => other,
            })
        };
        let (old_roots, new_roots) = (
            old.as_ref().map(Contents::roots).unwrap_or_default(),
            new.roots(),
        );
        let rows = changes::<CurrentRow>(&old_roots.0, &new_roots.0, &open_old, &open_new)?;
        let past = changes::<HistoryRow>(&old_roots.1, &new_roots.1, &open_old, &open_new)?;
        let item = |(before, after): &(Option<HistoryRow>, Option<HistoryRow>)| {
            after.as_ref().or(before.as_ref()).map(|row| row.item)
        };
        let past: BTreeMap<_, _> = past
            .into_iter()
            .filter_map(|change| Some((item(&change)?, change)))
            .collect();
        let mut changed: BTreeMap<_, _> = rows
            .into_iter()
            .filter_map(|(before, after)| Some((after.as_ref()?.item, (before, after))))
            .collect();
        for item in past
            .keys()
            .filter(|item| !changed.contains_key(item))
            .copied()
            .collect::<Vec<_>>()
        {
            let old_row = old.as_ref().map(|old| old.row(&item)).transpose()?;
            changed.insert(item, (old_row.flatten(), new.row(&item)?));
        }
        for (item, (old_row, row)) in changed {
            let history = |row: Option<&HistoryRow>, current: Option<&CurrentRow>, open| match row {
                Some(row) => History::read(&item, &row.first_page, current, open),
                None => Ok(History::default()),
            };
            let (old_past, new_past) = match past.get(&item) {
                Some((before, after)) => (
                    history(before.as_ref(), old_row.as_ref(), &open_old)?,
                    match history(after.as_ref(), row.as_ref(), &open_new) {
                        Ok(history) => history,
                        Err(error) => {
                            fault(error)?;
                            History::default()
                        }
                    },
                ),
                None => Default::default(),
            };
            let old_versions: Vec<_> = versions(old_row.as_ref(), &old_past).collect();
            let known: BTreeSet<_> = old_versions.iter().copied().flat_map(objects).collect();
            let mut known_files = None;
            for version in versions(row.as_ref(), &new_past) {
                if objects(version).iter().all(|block| known.contains(block)) {
                    continue;
                }
                needed.extend(objects(version));
                let content = match new.item(&item, version) {
                    Ok(content) => content,
                    Err(error) => {
                        fault(error)?;
                        continue;
                    }
                };
                for file in &content.details.files {
                    let known_files = known_files.get_or_insert_with(|| {
                        let old = old.iter();
                        let all = old.flat_map(|old| {
                            old_versions
                                .iter()
                                .filter_map(|one| old.item(&item, one).ok())
                        });
                        let files = all.flat_map(|one| one.details.files);
                        files.map(|file| file.file.address).collect::<BTreeSet<_>>()
                    });
                    if known_files.contains(&file.file.address) {
                        continue;
                    }
                    needed.insert(file.file.address);
                    match new.file_record(file) {
                        Ok(record) => {
                            needed.extend(record.pieces.iter().map(|piece| piece.address));
                        }
                        Err(error) => fault(error)?,
                    }
                }
            }
        }
        let [old_nodes, new_nodes] = nodes.map(RefCell::into_inner);
        needed.extend(new_nodes.difference(&old_nodes));
        Ok(())
    }
}

fn versions<'a>(
    row: Option<&'a CurrentRow>,
    history: &'a History,
) -> impl Iterator<Item = &'a Version> {
    let current = row.into_iter().flat_map(|row| &row.versions);
    let all = current.chain(&history.earlier);
    all.filter(|version| version.content.is_some())
}

fn objects(version: &Version) -> Vec<Hash> {
    let content = version.content.iter();
    content
        .flat_map(|content| [content.summary.address, content.details.address])
        .collect()
}
