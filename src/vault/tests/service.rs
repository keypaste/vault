//! A pretend ordering service. It holds no key and opens nothing.
use super::*;
use crate::contract::{IdentityId, MAX_LISTED_BLOCKS, VaultId, need};
use crate::record::{BlockList, SigningPublic, open};
use crate::testing::Memory;
use std::collections::BTreeSet;

#[derive(Clone, Default)]
pub struct Service {
    pub blocks: Memory,
    pub heads: ServiceHeads,
    /// Every block that the service ever had, as a thief could have copied it.
    pub copies: Memory,
    lines: BTreeMap<SectionId, Line>,
    pub needs: BTreeMap<SectionId, BTreeSet<Hash>>,
    /// The section that was accepted first. It orders the owner records.
    first: BTreeMap<VaultId, SectionId>,
    /// The identity record that the accepted home names.
    records: BTreeMap<IdentityId, Hash>,
    /// The signed records of each identity, with the boxes of the newest one.
    owned: BTreeMap<IdentityId, BTreeSet<Hash>>,
}

impl Service {
    /// Accepts one successor, or says again that this save was accepted.
    pub fn send(&mut self, upload: &Upload, block: &dyn Fn(Hash) -> Result<Vec<u8>>) -> Result<()> {
        let section = upload.section;
        let live = self.lines.get(&section);
        if live.is_some_and(|line| line.revision_of(upload.save).is_some()) {
            return Ok(());
        }
        let mut is_whole = live.is_none();
        let mut blocks = self.blocks.clone();
        for address in &upload.blocks {
            if let Ok(block) = block(*address) {
                assert_eq!(blocks.add(block), *address);
            }
        }
        for (record, votes) in &upload.votes {
            let name = HeadName::Votes(*record);
            blocks.heads.insert(name, votes.clone());
        }
        let reader = Reader::new(&blocks);
        let line = match live {
            Some(live) => {
                let next = open::<Save>(&reader.source.block(upload.save)?)?.body;
                let last = live.head()?.address;
                is_whole = next.previous != Some(last);
                let continues =
                    !is_whole || next.is_check && reader.save_chain(upload.save)?.contains(&last);
                ensure(continues, Error::OutOfDate, "another successor")?;
                reader.successors(live, upload.save)?
            }
            None => reader.line(reader.vault_of(section)?, section, upload.save)?,
        };
        let head = line.head()?;
        self.one_order(&line)?;
        self.known_records(&reader, live, head)?;
        self.other_sections(&line, upload)?;
        let (added, dropped) = read_lists(upload, &head.signer)?;
        let needed = self.needs.get(&section).cloned().unwrap_or_default();
        // Lists that name everything take the place of what the section needed.
        let before = if is_whole {
            BTreeSet::new()
        } else {
            needed.clone()
        };
        let mut needs = &before | &added;
        let signed = reader.line_blocks(&line, &[], 1)?;
        let tops = [head.save.current_top, head.save.history_top];
        let is_listed = signed
            .iter()
            .chain(&tops)
            .all(|block| needs.contains(block));
        need(is_listed, "block list not complete")?;
        let may_drop = dropped.is_empty() || head.save.is_check && live.is_some();
        need(may_drop, "only a check drops blocks")?;
        need(dropped.is_subset(&before), "drops what it never added")?;
        need(dropped.is_disjoint(&signed), "signed records stay")?;
        let keeps_tops = tops.iter().all(|top| !dropped.contains(top));
        need(keeps_tops, "drops what it needs")?;

        let mut record = head.access.identity;
        if let Some(first) = upload.identity_record {
            let found = reader.identity(first)?;
            let home = found.body.home;
            let is_first = found.body.previous.is_none()
                && live.is_none()
                && (home.vault, home.section) == (line.vault, section)
                && found.body.party() == head.access.owner.entity;
            need(is_first, "first record of another home")?;
            record = Some(first);
        }
        let is_start = self
            .first
            .get(&line.vault)
            .is_none_or(|first| *first == section);
        if is_start && !head.access.owner.is_organization {
            need(
                live.is_some() || record.is_some(),
                "a vault starts with its home",
            )?;
            reader.check_home_keys(&line)?;
        }
        let id = head.access.owner.entity.id;
        let mut owned = BTreeSet::new();
        if let Some(record) = record {
            if let Some(known) = self.records.get(&id) {
                let home = reader.identity(*known)?.body.home.section;
                need(home == section, "another home of this identity")?;
            }
            owned = reader.identity_blocks(record)?;
            let body = &reader.identity_record(record)?.body;
            owned.insert(body.recovery_box);
            owned.extend(body.devices.iter().map(|device| device.delivery));
        }
        let mut all = added.iter().chain(&owned);
        let has_all = all.all(|block| blocks.blocks.contains_key(block));
        need(has_all, "upload not complete")?;

        needs.retain(|block| !dropped.contains(block));
        let mut unused = dropped;
        unused.extend(needed.difference(&needs));
        if let Some(record) = record {
            let old = self.owned.insert(id, owned).unwrap_or_default();
            unused.extend(old.difference(&self.owned[&id]));
            self.records.insert(id, record);
        }
        self.first.entry(line.vault).or_insert(section);
        self.needs.insert(section, needs);
        self.heads.insert(section, upload.save);
        self.lines.insert(section, line);
        blocks.reads.take();
        self.copies.blocks.extend(blocks.blocks.clone());
        self.copies.heads.extend(blocks.heads.clone());
        self.blocks = blocks;
        // One section or identity never decides for another one.
        for block in unused {
            let mut all = self.needs.values().chain(self.owned.values());
            if !all.any(|needs| needs.contains(&block)) {
                self.blocks.blocks.remove(&block);
            }
        }
        Ok(())
    }

    /// An owner record counts only through the first section.
    fn one_order(&self, line: &Line) -> Result<()> {
        let access = &line.head()?.access;
        let first = self.first.get(&line.vault).unwrap_or(&line.section);
        let is_first = access.owner.is_organization && *first == line.section;
        need(
            access.list.is_first_section == is_first,
            "second first section",
        )?;
        let Some(first) = self
            .first
            .get(&line.vault)
            .filter(|one| **one != line.section)
        else {
            return Ok(());
        };
        let named = line.head()?.access.owner.address;
        let counts = self.lines[first].head()?.access.owner.address;
        ensure(
            named == counts,
            Error::OutOfDate,
            "owner record behind the first section",
        )
    }

    /// A new or changed row names the identity record that an accepted home names. A stolen old
    /// key could sign another one. A new locked copy changes nothing.
    fn known_records(&self, reader: &Reader<'_>, live: Option<&Line>, head: &Head) -> Result<()> {
        let rows = |head: &Head| -> BTreeSet<_> {
            let access = &head.access;
            let members = access.members.iter();
            let members = members.map(|one| {
                let rights = Some((one.role, one.history));
                (one.party.id, one.identity_record, rights)
            });
            let owners = access.owner.owners.iter().zip(&access.owner.rows);
            let owners = owners.map(|(owner, row)| (owner.id, row.identity_record, None));
            let owners = owners.filter(|_| access.list.is_first_section);
            members.chain(owners).collect()
        };
        let known = live.map(|line| line.head().map(|head| rows(head)));
        let known = known.transpose()?.unwrap_or_default();
        for (id, record, _) in rows(head).difference(&known) {
            let counts = match self.records.get(id) {
                Some(counts) => counts == record,
                None => reader.identity(*record)?.body.previous.is_none(),
            };
            need(counts, "identity record without its save")?;
        }
        Ok(())
    }

    /// The accepted record of an identity, which another person needs to add it.
    pub fn record_of(&self, id: &IdentityId) -> Hash {
        self.records[id]
    }

    /// The accepted saves of the sections that this identity can open.
    pub fn heads_of(&self, id: &IdentityId) -> ServiceHeads {
        let can_open = |line: &Line| {
            // The first section says who owns the others, also one that is not renewed.
            let first = &self.lines[&self.first[&line.vault]];
            let owner = &first.head().unwrap().access.owner;
            line.head().unwrap().access.names(id) || owner.is_owned_by(id)
        };
        let all = self.lines.iter().filter(|(_, line)| can_open(line));
        all.map(|(section, _)| (*section, self.heads[section]))
            .collect()
    }

    pub fn head_of(&self, section: SectionId) -> Arc<Head> {
        self.lines[&section].head().unwrap().clone()
    }

    pub fn votes(&self, record: Hash) -> Result<Vec<u8>> {
        let votes = self.blocks.heads.get(&HeadName::Votes(record));
        votes.cloned().ok_or(Error::Missing)
    }

    /// New owner keys come with the saves of the other sections that their bookmarks name.
    fn other_sections(&self, line: &Line, upload: &Upload) -> Result<()> {
        let Some(live) = self.lines.get(&line.section) else {
            return Ok(());
        };
        let owner = |line: &Line| -> Result<_> { Ok(line.head()?.access.owner.address) };
        if self.first.get(&line.vault) != Some(&line.section) || owner(live)? == owner(line)? {
            return Ok(());
        }
        let others = self.lines.values();
        let mut others =
            others.filter(|one| one.vault == line.vault && one.section != line.section);
        let named = upload.sections.as_ref();
        let is_same = others.all(|one| {
            let named = named.and_then(|named| named.get(&one.section));
            named == self.heads.get(&one.section)
        });
        ensure(is_same, Error::OutOfDate, "another save of a section")
    }

    /// Accepts a save whose content it cannot judge, as a real service would.
    pub fn accept_broken(&mut self, vault: &Vault, section: SectionId, save: Hash) {
        let source = |block| vault.block(block);
        let (mut blocks, line) = (self.blocks.clone(), &self.lines[&section]);
        blocks.add(source(save).unwrap());
        let reader = Reader::new(&blocks);
        let line = reader.successors(line, save).unwrap();
        let head = line.head().unwrap().clone();
        for top in [head.save.current_top, head.save.history_top] {
            if let Ok(block) = source(top) {
                blocks.add(block);
            }
            self.needs.get_mut(&section).unwrap().insert(top);
        }
        self.needs.get_mut(&section).unwrap().insert(save);
        self.blocks = blocks;
        self.heads.insert(section, save);
        self.lines.insert(section, line);
    }

    pub fn owned_blocks(&self) -> BTreeSet<Hash> {
        self.owned.values().flatten().copied().collect()
    }

    pub fn block(&self, address: Hash) -> Result<Vec<u8>> {
        self.blocks
            .blocks
            .get(&address)
            .cloned()
            .ok_or(Error::Missing)
    }

    /// Sends everything that a device has. It stops at the first refusal.
    pub fn send_all(&mut self, vault: &mut Vault) -> Result<()> {
        // An accepted check, section or move brings new saves.
        loop {
            let all = vault.give(&self.heads_of(&vault.identity()))?;
            if all.is_empty() {
                return Ok(());
            }
            for given in all {
                for upload in given.uploads? {
                    self.send(&upload, &|block| vault.block(block))?;
                    vault.accepted(&upload)?;
                }
            }
        }
    }

    pub fn finish<T>(&mut self, vault: &mut Vault, pending: &Pending<T>) -> Result<Taken> {
        self.send(&pending.upload, &|block| pending.block(vault, block))?;
        let changes = Changes {
            heads: &self.heads_of(&vault.identity()),
            block: &|block| self.block(block),
            votes: &|record| self.votes(record),
        };
        Ok(vault.finish(pending, &changes)?.value)
    }

    pub fn give_to(&self, vault: &mut Vault) -> Result<Taken> {
        self.give_with(vault, None)
    }

    pub fn give_with(&self, vault: &mut Vault, unlock: Option<Unlock<'_>>) -> Result<Taken> {
        let changes = Changes {
            heads: &self.heads_of(&vault.identity()),
            block: &|block| self.block(block),
            votes: &|record| self.votes(record),
        };
        Ok(vault.take(&changes, unlock)?.value)
    }
}

/// The save fixes both sets, so a repeat gives the same parts.
pub fn read_lists(
    upload: &Upload,
    signer: &SigningPublic,
) -> Result<(BTreeSet<Hash>, BTreeSet<Hash>)> {
    let (mut added, mut dropped) = (Vec::new(), Vec::new());
    let count = upload.lists.len();
    for (part, list) in (1..).zip(&upload.lists) {
        let found = open::<BlockList>(list)?;
        let list = found.body;
        let is_it = (list.section, list.save) == (upload.section, upload.save)
            && found.signer == *signer
            && (list.part, list.parts) == (part, upload.lists.len() as u64);
        need(is_it, "block list")?;
        let size = list.added.len() + list.dropped.len();
        let is_full = size == MAX_LISTED_BLOCKS || part == count as u64 && (size > 0 || part == 1);
        need(is_full, "block list size")?;
        need(
            dropped.is_empty() || list.added.is_empty(),
            "added before dropped",
        )?;
        added.extend(list.added);
        dropped.extend(list.dropped);
    }
    let in_order = [&added, &dropped]
        .iter()
        .all(|all| all.is_sorted_by(|a, b| a < b));
    need(in_order, "block order")?;
    let (added, dropped) = (BTreeSet::from_iter(added), BTreeSet::from_iter(dropped));
    need(added.is_disjoint(&dropped), "block added and dropped")?;
    Ok((added, dropped))
}
