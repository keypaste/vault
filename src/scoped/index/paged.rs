//! Scoped 4 keeps only current tickets, search terms and history page addresses at open.
mod codec;
#[cfg(test)]
mod measure;
#[cfg(test)]
mod tests;
mod write;

use super::{Checkpoint, Entry, Group, Index, Loaded, MAX_ROWS, WRONG_WRITER, Writers, check_rows};
use crate::{
    INVALID, LIMIT, Result, UNSUPPORTED, crypto,
    scoped::{
        GroupKey, Id, Store, Ticket,
        envelope::{Bytes, OVERHEAD},
        merge::order,
        sign,
    },
};
use std::{
    borrow::Cow,
    collections::{BTreeSet, HashSet},
    sync::Arc,
};
use zeroize::Zeroizing;

pub(in crate::scoped) const HISTORY: usize = u16::MAX as usize;
pub(in crate::scoped) const MAX_ALTERNATIVES: usize = 255;
pub(super) const VERSIONS: usize = 131_072;
pub(super) const ROW_BYTES: usize = 32 * 1024 * 1024;
// Even empty strings allocate slots. The 3.x index cannot contain this many JSON strings.
pub(super) const LIST_TERMS: usize = 3 * 1024 * 1024;
const BLOCK: usize = 64;

pub(super) use codec::row_cost;

#[derive(Clone, Default, PartialEq, Eq)]
pub(in crate::scoped) struct Prior {
    pub(in crate::scoped) count: usize,
    pub(in crate::scoped) next: u16,
    blocks: Arc<[Bytes<32>]>,
}

struct Leaf {
    last: Id,
    address: Bytes<32>,
}

#[derive(Default)]
pub(super) struct Layout {
    leaves: Vec<Leaf>,
    pub(super) changed: BTreeSet<Id>,
    pub(super) slots: usize,
    pub(super) terms: usize,
}

struct Root {
    previous: Option<Checkpoint>,
    merged: Option<Checkpoint>,
    operation: Id,
    authority: Bytes<32>,
    pages: Vec<Bytes<32>>,
}

fn verified_root(
    key: &GroupKey,
    writers: &Writers,
    pin: Checkpoint,
    packet: &[u8],
) -> Result<Root> {
    writers.check(&pin.writer())?;
    if packet.len() > LIMIT || crypto::sha256(packet)? != pin.digest() {
        return Err(INVALID);
    }
    let plain = key.open_index(&pin.writer(), packet, true)?;
    let root = codec::read_root(&plain)?;
    if root.authority != writers.stamp {
        return Err(WRONG_WRITER);
    }
    if root.merged.is_some() && (root.previous.is_none() || root.merged == root.previous) {
        return Err(INVALID);
    }
    Ok(root)
}

impl Group {
    // A merge can retain an identical local row or a prefix of its old history.
    pub(super) fn reuse_pages(&mut self, rows: &mut Vec<Entry>, left: &[Entry]) -> Result<()> {
        let bytes = check_rows(rows, true)?;
        let layout = self.pages.as_mut().ok_or(INVALID)?;
        layout.slots = rows.iter().map(Entry::slots).sum();
        layout.terms = rows.iter().map(Entry::terms).sum();
        for row in rows.iter_mut() {
            let id = row.current.id();
            if let Ok(i) = left.binary_search_by_key(&id, |entry| entry.current.id()) {
                let prior = &self.rows[i].prior;
                if left[i] == *row {
                    *row = self.rows[i].clone();
                    continue;
                }
                let count = prior.count;
                if count != 0
                    && row.history.starts_with(&left[i].history)
                    && (0..count).all(|n| left[i].depth(n) == row.depth(n))
                {
                    row.history.drain(..count);
                    if !row.depths.is_empty() {
                        row.depths.drain(..count);
                    }
                    row.prior = prior.clone();
                }
            }
            layout.changed.insert(id);
        }
        self.rows = std::mem::take(rows);
        self.bytes = bytes;
        Ok(())
    }

    // Signed parent links suffice between the two endpoints of an ancestry walk.
    pub(in crate::scoped) fn parents(
        &self,
        store: &dyn Store,
        pin: Checkpoint,
        packet: &[u8],
    ) -> Result<[Option<Checkpoint>; 2]> {
        if packet.starts_with(sign::PAGED) != self.is_paged() {
            return Err(INVALID);
        }
        if self.is_paged() {
            let root = verified_root(&self.key, &self.writers, pin, packet)?;
            Ok([root.previous, root.merged])
        } else {
            let (index, _, _) = Self::verified_index(store, &self.key, &self.writers, pin, packet)?;
            Ok([index.previous, index.merged])
        }
    }

    pub(in crate::scoped) fn expanded_rows<'a>(
        &self,
        store: &dyn Store,
        rows: &'a [Entry],
    ) -> Result<Cow<'a, [Entry]>> {
        if rows.iter().all(|row| row.prior.count == 0) {
            return Ok(Cow::Borrowed(rows));
        }
        let mut full = Vec::with_capacity(rows.len());
        for row in rows {
            full.push(row.expanded(&self.key, store)?.into_owned());
        }
        check_rows(&full, self.is_paged())?;
        Ok(Cow::Owned(full))
    }
}

fn open_block(
    key: &GroupKey,
    packet: &[u8],
    address: Bytes<32>,
    aad: &[u8],
    max: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let len = packet.len().checked_sub(OVERHEAD).ok_or(INVALID)?;
    if len > max || packet.len() > LIMIT || crypto::sha256(packet)? != address.0 {
        return Err(INVALID);
    }
    let mut plain = Zeroizing::new(vec![0; len]);
    key.key.open(aad, packet, &mut plain)?;
    Ok(plain)
}

pub(super) fn load(
    store: &dyn Store,
    key: &GroupKey,
    writers: &Writers,
    pin: Checkpoint,
    packet: &[u8],
) -> Result<Loaded> {
    let root = verified_root(key, writers, pin, packet)?;
    let mut layout = Layout {
        leaves: Vec::with_capacity(root.pages.len()),
        ..Layout::default()
    };
    let mut rows = vec![];
    let aad = key.scope.context(7);
    let mut remaining = ROW_BYTES;
    for address in root.pages {
        let plain = open_block(
            key,
            &store.get_published(&address.hex())?,
            address,
            &aad,
            remaining + 2,
        )?;
        let start = rows.len();
        codec::read_page(&plain, &mut rows)?;
        let header = if rows.len() - start < 24 { 1 } else { 2 };
        remaining = remaining
            .checked_sub(plain.len() - header)
            .ok_or(UNSUPPORTED)?;
        if rows[start.saturating_sub(1)..]
            .windows(2)
            .any(|pair| pair[0].current.id() >= pair[1].current.id())
        {
            return Err(INVALID);
        }
        let last = rows.last().ok_or(INVALID)?.current.id();
        layout.leaves.push(Leaf { last, address });
        layout.slots += rows[start..].iter().map(Entry::slots).sum::<usize>();
        layout.terms += rows[start..].iter().map(Entry::terms).sum::<usize>();
        if layout.slots > VERSIONS || layout.terms > LIST_TERMS {
            return Err(UNSUPPORTED);
        }
    }
    let bytes = check_rows(&rows, true)?;
    if bytes != ROW_BYTES - remaining {
        return Err(INVALID);
    }
    let index = Index {
        previous: root.previous,
        merged: root.merged,
        operation: root.operation,
        authority: root.authority,
        rows,
    };
    Ok((index, bytes, Some(layout)))
}

fn history_aad(key: &GroupKey, id: Id, ordinal: usize) -> Vec<u8> {
    let mut aad = key.scope.context(8);
    aad.extend_from_slice(id.bytes());
    aad.extend_from_slice(&(ordinal as u32).to_be_bytes());
    aad
}

impl Entry {
    fn open_history(
        &self,
        key: &GroupKey,
        store: &dyn Store,
        ordinal: usize,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let id = self.current.id();
        let address = *self.prior.blocks.get(ordinal).ok_or(INVALID)?;
        let aad = history_aad(key, id, ordinal);
        // A signed record ticket plus its depth needs less than 256 bytes.
        open_block(
            key,
            &store.get(&address.hex())?,
            address,
            &aad,
            2 + BLOCK * 256,
        )
    }

    // Keep results private until every page, the in-memory tail and the tips agree.
    pub(in crate::scoped) fn visit_prior(
        &self,
        key: &GroupKey,
        store: &dyn Store,
        mut collect: impl FnMut(Ticket, u16),
    ) -> Result<()> {
        if self.prior.count == 0 {
            return Ok(());
        }
        let mut ids = HashSet::with_capacity(self.slots());
        let mut order = order::HistoryOrder::default();
        if self.prior.blocks.len() != self.prior.count.div_ceil(BLOCK) {
            return Err(INVALID);
        }
        for ordinal in 0..self.prior.blocks.len() {
            let plain = self.open_history(key, store, ordinal)?;
            let count = (self.prior.count - ordinal * BLOCK).min(BLOCK);
            codec::visit_history(&plain, self.current.id(), count, |ticket, depth| {
                if !ids.insert(ticket.version()) {
                    return Err(INVALID);
                }
                order.push(depth, ticket.version())?;
                collect(ticket, depth);
                Ok(())
            })?;
        }
        if self.versions().any(|t| !ids.insert(t.version())) {
            return Err(INVALID);
        }
        order.finish(self, HISTORY)
    }

    pub(in crate::scoped) fn checked_versions<'a>(
        &'a self,
        key: &GroupKey,
        store: &dyn Store,
        versions: &mut HashSet<Id>,
    ) -> Result<Cow<'a, Self>> {
        let row = self.expanded(key, store)?;
        if row.versions().any(|t| !versions.insert(t.version())) {
            return Err(INVALID);
        }
        Ok(row)
    }

    pub(in crate::scoped) fn expanded<'a>(
        &'a self,
        key: &GroupKey,
        store: &dyn Store,
    ) -> Result<Cow<'a, Self>> {
        if self.prior.count == 0 {
            return Ok(Cow::Borrowed(self));
        }
        let mut history = Vec::with_capacity(self.past_len());
        let mut depths = Vec::with_capacity(self.slots());
        self.visit_prior(key, store, |ticket, depth| {
            history.push(ticket);
            depths.push(depth);
        })?;
        history.extend_from_slice(&self.history);
        depths.extend((0..=self.history.len() + self.alternatives.len()).map(|i| self.depth(i)));
        if depths
            .iter()
            .enumerate()
            .all(|(i, &d)| d as usize == i.min(history.len()))
        {
            depths.clear();
        }
        let full = Self {
            current: self.current.clone(),
            search: self.search.clone(),
            trashed: self.trashed,
            alternatives: self.alternatives.clone(),
            history,
            depths,
            prior: Prior::default(),
        };
        Ok(Cow::Owned(full))
    }
}

/// Remaining structural space for a record and for its containing group.
/// Byte limits, conflict resolution and future branch sizes can constrain edits sooner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capacity {
    pub records_remaining: usize,
    pub record_versions_remaining: usize,
    pub group_versions_remaining: Option<usize>,
    pub index_bytes_remaining: usize,
    pub list_terms_remaining: Option<usize>,
}

impl Group {
    pub fn capacity(&self, store: &dyn Store, id: Id) -> Result<Capacity> {
        self.ensure_current(store)?;
        let row = self.entry(id)?;
        Ok(Capacity {
            records_remaining: MAX_ROWS - self.len(),
            record_versions_remaining: self.history_limit() + 1 - row.slots(),
            group_versions_remaining: self.pages.as_ref().map(|layout| VERSIONS - layout.slots),
            index_bytes_remaining: super::byte_limit(self.is_paged()) - self.bytes,
            list_terms_remaining: self.pages.as_ref().map(|layout| LIST_TERMS - layout.terms),
        })
    }
}
