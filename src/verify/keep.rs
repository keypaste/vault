//! What a file must keep, and what cleanup can remove.
use super::{Access, Contents, Head, Line, Reader};
use crate::contract::{
    Error, Hash, HeadName, Id, Place, Result, SectionId, VaultId, VersionId, ensure,
};
use crate::crypto::sha256;
use crate::item::{FileName, History};
use crate::record::{AccessList, Keyring, Target, open};
use crate::tree::{CurrentRow, HistoryRow, ObjectKind, Pointer, Version, walk};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// The heads of a file.
pub type Heads = BTreeMap<HeadName, Vec<u8>>;

/// What is kept for certain.
#[derive(Debug)]
pub struct KeepSet {
    pub blocks: BTreeSet<Hash>,
    /// Heads whose needs are hidden by damage or by content of a newer app.
    pub waiting: BTreeSet<HeadName>,
}

fn address(value: &[u8]) -> Result<Hash> {
    value.try_into().map(Hash).map_err(|_| Error::Missing)
}

/// Works out what each head needs, each on its own.
pub fn keep_set(reader: &Reader<'_>, heads: &Heads, rings: &[Keyring]) -> Result<KeepSet> {
    let newest = address(heads.get(&HeadName::Identity).ok_or(Error::Missing)?)?;
    let record = reader.identity(newest)?;
    let mut kept = KeepSet {
        blocks: reader.identity_blocks(newest)?,
        waiting: BTreeSet::new(),
    };
    kept.blocks.insert(record.body.recovery_box);
    let devices = record.body.devices.iter();
    kept.blocks.extend(devices.map(|device| device.delivery));
    for (name, value) in heads {
        let needed = match name {
            HeadName::Owner(vault) => address(value).and_then(|record| {
                let mut blocks = reader.owner_blocks(*vault, record)?;
                let owner = reader.owner(*vault, record)?;
                blocks.extend(owner.rows.iter().map(|row| row.key_copy));
                Ok(blocks)
            }),
            HeadName::Section(section) => address(value).and_then(|save| {
                let (line, rings) = reader.held_line(*section, save, rings)?;
                let first = line.head()?.retention_point();
                reader.line_blocks(&line, &rings, first)
            }),
            HeadName::Draft(section) => address(value).and_then(|save| {
                let accepted = heads
                    .get(&HeadName::Section(*section))
                    .ok_or(Error::Missing)?;
                let accepted = reader.save_chain(address(accepted)?)?;
                let (line, rings) = reader.held_line(*section, save, rings)?;
                // Joining needs the save on which the draft started.
                let started = |head: &&Arc<Head>| accepted.contains(&head.address);
                let first = line.saves().iter().rev().find(started);
                reader.line_blocks(&line, &rings, first.map_or(1, |head| head.save.revision))
            }),
            HeadName::Identity | HeadName::UnlockBox | HeadName::Votes(_) => continue,
        };
        match needed {
            Ok(blocks) => kept.blocks.extend(blocks),
            Err(Error::Storage) => return Err(Error::Storage),
            Err(_) => {
                kept.waiting.insert(*name);
            }
        }
    }
    Ok(kept)
}

/// The stored blocks that cleanup can remove.
///
/// If a head waits, nobody can tell which blocks it needs. Then only blocks go that really open
/// as content of an earlier save of another section. `lost` names heads that are missing or
/// refused. They wait too.
pub fn removable(
    reader: &Reader<'_>,
    heads: &Heads,
    rings: &[Keyring],
    stored: &BTreeSet<Hash>,
    lost: BTreeSet<HeadName>,
) -> Result<(BTreeSet<Hash>, KeepSet)> {
    let mut kept = keep_set(reader, heads, rings)?;
    kept.waiting.extend(lost);
    let mut gone = stored.clone();
    if !kept.waiting.is_empty() {
        let mut earlier = BTreeSet::new();
        for (name, value) in heads {
            let HeadName::Section(section) = name else {
                continue;
            };
            let waits = [*name, HeadName::Draft(*section)];
            if waits.iter().all(|name| !kept.waiting.contains(name)) {
                let (line, rings) = reader.held_line(*section, address(value)?, rings)?;
                earlier.extend(reader.earlier_blocks(&line, &rings)?);
            }
        }
        gone.retain(|block| earlier.contains(block));
    }
    gone.retain(|block| !kept.blocks.contains(block));
    Ok((gone, kept))
}

impl Reader<'_> {
    /// The vault of a section. The first access list has the address that is the section ID.
    pub(crate) fn vault_of(&self, section: SectionId) -> Result<VaultId> {
        let list = open::<AccessList>(&self.source.block(section)?)
            .map_err(|error| error.at(Place::Block(section)))?;
        Ok(list.body.vault)
    }

    /// The saves of a section and every keyring that its head names.
    fn held_line<'r>(
        &self,
        section: SectionId,
        save: Hash,
        rings: &'r [Keyring],
    ) -> Result<(Line, Vec<&'r Keyring>)> {
        let line = self.line(self.vault_of(section)?, section, save)?;
        let access = &line.head()?.access;
        // Each owner opens the first section with the own copy, from the save that lists it on.
        let is_entity = |ring: &Keyring| ring.id == access.owner.entity.id;
        let can_open = |ring: &Keyring| {
            access.names(&ring.id) && !(access.list.is_first_section && is_entity(ring))
        };
        let named = rings.iter().filter(|ring| can_open(ring));
        let named: Vec<_> = named.collect();
        ensure(!named.is_empty(), Error::NotAllowed, "no copy")?;
        Ok((line, named))
    }

    /// Every record of an identity with its receipts.
    pub(crate) fn identity_blocks(&self, newest: Hash) -> Result<BTreeSet<Hash>> {
        let chain = self.identity_chain(newest)?;
        let mut blocks: BTreeSet<_> = chain.iter().copied().collect();
        for address in chain {
            blocks.extend(self.identity_record(address)?.body.device_receipt);
        }
        Ok(blocks)
    }

    /// Every owner record with its receipts and the identity records that these name.
    pub(super) fn owner_blocks(&self, vault: VaultId, newest: Hash) -> Result<BTreeSet<Hash>> {
        let mut blocks = BTreeSet::new();
        for address in self.owner(vault, newest)?.chain() {
            blocks.insert(address);
            let owner = self.owner(vault, address)?;
            for row in &owner.rows {
                blocks.extend(self.identity_blocks(row.identity_record)?);
            }
            if let Some(receipt) = owner.receipt {
                blocks.extend(self.receipt_blocks(receipt)?);
            }
        }
        Ok(blocks)
    }

    fn receipt_blocks(&self, address: Hash) -> Result<BTreeSet<Hash>> {
        let receipt = self.receipt(address)?;
        let mut blocks = self.identity_blocks(receipt.terms.issuer)?;
        blocks.insert(address);
        if let Target::IdentityRecord(target) = receipt.terms.target {
            blocks.extend(self.identity_blocks(target)?);
        }
        Ok(blocks)
    }

    pub(super) fn access_blocks(&self, access: &Access) -> Result<BTreeSet<Hash>> {
        let mut blocks = BTreeSet::from([access.address]);
        for member in &access.members {
            blocks.extend(self.identity_blocks(member.identity_record)?);
        }
        match access.list.receipt {
            Some(record) if access.identity == Some(record) => {
                blocks.extend(self.identity_blocks(record)?);
            }
            Some(receipt) => blocks.extend(self.receipt_blocks(receipt)?),
            None => {}
        }
        Ok(blocks)
    }

    /// The signed records of a whole section, and everything that the saves from a revision on
    /// reach with any of these keyrings.
    pub(crate) fn line_blocks(
        &self,
        line: &Line,
        rings: &[&Keyring],
        first: u64,
    ) -> Result<BTreeSet<Hash>> {
        let head = line.head()?;
        let mut blocks = self.owner_blocks(line.vault, head.access.owner.address)?;
        let mut last_list = None;
        for save in line.saves() {
            blocks.insert(save.address);
            if last_list != Some(save.access.address) {
                blocks.extend(self.access_blocks(&save.access)?);
                last_list = Some(save.access.address);
            }
        }
        blocks.extend(self.content_blocks(line, rings, first)?);
        Ok(blocks)
    }

    /// Everything unsigned that the saves from a revision on reach with any of these keyrings.
    pub(crate) fn content_blocks(
        &self,
        line: &Line,
        rings: &[&Keyring],
        first: u64,
    ) -> Result<BTreeSet<Hash>> {
        let (mut blocks, mut visit) = (BTreeSet::new(), Visit::default());
        let saves = line.saves().iter();
        for save in saves.filter(|save| save.save.revision >= first) {
            for ring in rings {
                if !save.access.names(&ring.id) {
                    continue;
                }
                blocks.extend([save.save.current_top, save.save.history_top]);
                blocks.extend(save.access.members.iter().map(|member| member.copy));
                if save.access.list.is_first_section {
                    blocks.extend(save.access.owner.rows.iter().map(|row| row.key_copy));
                }
                visit.everything(&Contents::open(self, save, ring)?)?;
            }
        }
        blocks.append(visit.named.get_mut());
        Ok(blocks)
    }

    /// What really opens in the saves before the retention point.
    fn earlier_blocks(&self, line: &Line, rings: &[&Keyring]) -> Result<BTreeSet<Hash>> {
        let first = line.head()?.retention_point();
        let mut visit = Visit::default();
        let saves = line.saves().iter();
        let held = saves.flat_map(|save| rings.iter().map(move |ring| (save, ring)));
        for (save, ring) in held.filter(|(save, _)| save.save.revision < first) {
            if !save.access.names(&ring.id) {
                continue;
            }
            if let Ok(contents) = Contents::open(self, save, ring) {
                let opened = visit.opened.get_mut();
                opened.insert(save.save.current_top);
                opened.extend(contents.past.as_ref().map(|_| save.save.history_top));
                visit.what_opens(&contents);
            }
        }
        Ok(visit.opened.into_inner())
    }
}

/// Opens everything of some saves, each version and piece once.
#[derive(Default)]
pub(crate) struct Visit {
    /// Addresses that the content names, also of blocks that do not open.
    named: RefCell<BTreeSet<Hash>>,
    opened: RefCell<BTreeSet<Hash>>,
    versions: BTreeMap<Hash, Option<Error>>,
    pieces: BTreeMap<Hash, Option<Error>>,
}

impl Visit {
    fn open(
        &self,
        contents: &Contents<'_>,
        kind: ObjectKind,
        pointer: &Pointer,
    ) -> Result<crate::crypto::SecretBytes> {
        self.named.borrow_mut().insert(pointer.address);
        let content = contents.object(kind, pointer)?;
        self.opened.borrow_mut().insert(pointer.address);
        Ok(content)
    }

    /// Requires every part, also each older value, because its damage can hide a file.
    fn everything(&mut self, contents: &Contents<'_>) -> Result<()> {
        self.each(contents, &mut |_, _, _, error| Err(error))
    }

    /// As `everything`, but notes each value that does not open unless the newest save shows it.
    pub(super) fn owned(
        &mut self,
        contents: &Contents<'_>,
        is_newest: bool,
        lost: &mut BTreeSet<(Id, VersionId)>,
    ) -> Result<()> {
        self.each(contents, &mut |item, version, is_current, error| {
            let may_go = !(is_newest && is_current);
            match error {
                Error::NeedsNewerApp | Error::Storage => Err(error),
                _ if may_go => {
                    lost.insert((*item, version.id));
                    Ok(())
                }
                _ => Err(error),
            }
        })
    }

    /// Opens each list, history and version. `fault` decides about a version that does not open.
    pub(crate) fn each(
        &mut self,
        contents: &Contents<'_>,
        fault: &mut dyn FnMut(&Id, &Version, bool, Error) -> Result<()>,
    ) -> Result<()> {
        let open = |kind, pointer: &Pointer| self.open(contents, kind, pointer);
        let rows = walk::<CurrentRow>(&contents.current, &open).whole()?;
        let rows: BTreeMap<Id, CurrentRow> = rows.into_iter().map(|row| (row.item, row)).collect();
        let past = contents.past.as_ref().unwrap_or(&None);
        let mut earlier = Vec::new();
        for row in walk::<HistoryRow>(past, &open).whole()? {
            let history = History::read(&row.item, &row.first_page, rows.get(&row.item), &open)?;
            earlier.extend(
                history
                    .earlier
                    .into_iter()
                    .map(|version| (row.item, version)),
            );
        }
        let current = rows.iter();
        let current =
            current.flat_map(|(item, row)| row.versions.iter().map(move |one| (item, one)));
        let all = earlier.iter().map(|(item, version)| (item, version, false));
        for (item, version, is_current) in all.chain(current.map(|(a, b)| (a, b, true))) {
            self.version(contents, item, version)
                .or_else(|error| fault(item, version, is_current, error))?;
        }
        Ok(())
    }

    /// Opens what it can, past any damage.
    fn what_opens(&mut self, contents: &Contents<'_>) {
        let open = |kind, pointer: &Pointer| self.open(contents, kind, pointer);
        let rows = walk::<CurrentRow>(&contents.current, &open).rows;
        let rows: BTreeMap<Id, CurrentRow> = rows.into_iter().map(|row| (row.item, row)).collect();
        let past = contents.past.as_ref().unwrap_or(&None);
        let mut versions = Vec::new();
        for row in walk::<HistoryRow>(past, &open).rows {
            let history = History::read(&row.item, &row.first_page, rows.get(&row.item), &open);
            let earlier = history.unwrap_or_default().earlier;
            versions.extend(earlier.into_iter().map(|version| (row.item, version)));
        }
        for (item, row) in rows {
            versions.extend(row.versions.into_iter().map(|version| (item, version)));
        }
        for (item, version) in &versions {
            // Damage only leaves out what is behind it.
            let _ = self.version(contents, item, version);
        }
    }

    pub(crate) fn version(
        &mut self,
        contents: &Contents<'_>,
        item: &Id,
        version: &Version,
    ) -> Result<()> {
        let Some(content) = &version.content else {
            return Ok(());
        };
        let (summary, details) = (&content.summary, &content.details);
        let name = sha256(&[
            item.bytes(),
            version.id.bytes(),
            &summary.address.0,
            summary.key.bytes(),
            &details.address.0,
            details.key.bytes(),
        ]);
        if let Some(fault) = self.versions.get(&name) {
            return fault.map_or(Ok(()), Err);
        }
        let result = self.open_version(contents, item, version, [summary, details]);
        self.versions.insert(name, result.err());
        result
    }

    fn open_version(
        &mut self,
        contents: &Contents<'_>,
        item: &Id,
        version: &Version,
        objects: [&Pointer; 2],
    ) -> Result<()> {
        self.named
            .get_mut()
            .extend(objects.map(|pointer| pointer.address));
        let content = contents.item(item, version)?;
        self.opened
            .get_mut()
            .extend(objects.map(|pointer| pointer.address));
        for file in &content.details.files {
            self.file(contents, file)?;
        }
        Ok(())
    }

    fn file(&mut self, contents: &Contents<'_>, file: &FileName) -> Result<()> {
        self.named.get_mut().insert(file.file.address);
        let record = contents.file_record(file)?;
        self.opened.get_mut().insert(file.file.address);
        let pieces = record.pieces.iter().map(|piece| piece.address);
        self.named.get_mut().extend(pieces);
        for (pointer, length) in record.lengths() {
            let name = sha256(&[
                &pointer.address.0,
                pointer.key.bytes(),
                &length.to_be_bytes(),
            ]);
            if let Some(fault) = self.pieces.get(&name) {
                fault.map_or(Ok(()), Err)?;
                continue;
            }
            let result = contents.piece(pointer, length).map(|_| ());
            self.pieces.insert(name, result.err());
            result?;
            self.opened.get_mut().insert(pointer.address);
        }
        Ok(())
    }
}
