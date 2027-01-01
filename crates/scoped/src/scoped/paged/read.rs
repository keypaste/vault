//! Authenticate page addresses and deferred history against the signed root.
use super::{
    BLOCK, HISTORY, LIST_TERMS, Layout, Leaf, ROW_BYTES, Root, VERSIONS, codec, history_aad,
};
use crate::{
    contract::Store,
    scoped::{
        authority::{Checkpoint, Writers},
        envelope::{Bytes, GroupKey, Id, OVERHEAD},
        format::Pages,
        index::{Entry, Index, Prior},
        order,
        version::Ticket,
    },
};
use std::{borrow::Cow, collections::HashSet};
use vault_base::{INVALID, LIMIT, Result, UNSUPPORTED, crypto};
use zeroize::Zeroizing;

fn verified_root(
    key: &GroupKey,
    writers: &Writers,
    pin: Checkpoint,
    packet: &[u8],
    profile: Pages,
) -> Result<Root> {
    writers.check(&pin.writer())?;
    if packet.len() > LIMIT || crypto::sha256(packet)? != pin.digest() {
        return Err(INVALID);
    }
    let plain = key.open_index(&pin.writer(), packet, profile.format())?;
    let root = codec::read_root(&plain)?;
    writers.check_stamp(root.authority)?;
    if root.merged.is_some() && (root.previous.is_none() || root.merged == root.previous) {
        return Err(INVALID);
    }
    Ok(root)
}

pub(in crate::scoped) fn parents(
    key: &GroupKey,
    writers: &Writers,
    pin: Checkpoint,
    packet: &[u8],
    profile: Pages,
) -> Result<[Option<Checkpoint>; 2]> {
    let root = verified_root(key, writers, pin, packet, profile)?;
    Ok([root.previous, root.merged])
}

pub(super) struct BlockReader<'a> {
    key: &'a GroupKey,
    #[cfg(vault_lab_zstd)]
    decoder: vault_base::zstd::Decoder,
}

impl<'a> BlockReader<'a> {
    pub(super) fn new(key: &'a GroupKey) -> Self {
        Self {
            key,
            #[cfg(vault_lab_zstd)]
            decoder: vault_base::zstd::Decoder::default(),
        }
    }

    fn open(
        &mut self,
        profile: Pages,
        packet: &[u8],
        address: Bytes<32>,
        aad: &[u8],
        max: usize,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let len = packet.len().checked_sub(OVERHEAD).ok_or(INVALID)?;
        let max = max.min(LIMIT - OVERHEAD);
        if len > max + profile.frame_overhead()
            || packet.len() > LIMIT
            || crypto::sha256(packet)? != address.0
        {
            return Err(INVALID);
        }
        let mut plain = Zeroizing::new(vec![0; len]);
        self.key.key.open(aad, packet, &mut plain)?;
        #[cfg(vault_lab_zstd)]
        if profile == Pages::CompactZstd {
            return self.decoder.decode(&plain, max);
        }
        Ok(plain)
    }

    pub(super) fn history(
        &mut self,
        row: &Entry,
        store: &dyn Store,
        ordinal: usize,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let id = row.current.id();
        let address = *row.prior.blocks.get(ordinal).ok_or(INVALID)?;
        let aad = history_aad(row.prior.profile, self.key, id, ordinal);
        // A signed record ticket plus its depth needs less than 256 bytes.
        self.open(
            row.prior.profile,
            &store.get(&address.hex())?,
            address,
            &aad,
            2 + BLOCK * 256,
        )
    }
}

pub(in crate::scoped) fn load(
    store: &dyn Store,
    key: &GroupKey,
    writers: &Writers,
    pin: Checkpoint,
    packet: &[u8],
    profile: Pages,
) -> Result<(Index, usize, Layout)> {
    let root = verified_root(key, writers, pin, packet, profile)?;
    let mut layout = Layout {
        profile,
        leaves: Vec::with_capacity(root.pages.len()),
        ..Layout::default()
    };
    let mut rows = vec![];
    let aad = key.scope.context(profile.current_tag());
    let mut remaining = ROW_BYTES;
    let mut reader = BlockReader::new(key);
    for address in root.pages {
        let plain = reader.open(
            profile,
            &store.get_published(&address.hex())?,
            address,
            &aad,
            remaining + 2,
        )?;
        let start = rows.len();
        codec::read_page(profile, &plain, &mut rows)?;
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
    let index = Index {
        previous: root.previous,
        merged: root.merged,
        operation: root.operation,
        authority: root.authority,
        rows,
    };
    Ok((index, ROW_BYTES - remaining, layout))
}

impl Entry {
    // Keep results private until every page, the in-memory tail and the tips agree.
    pub(in crate::scoped) fn visit_prior(
        &self,
        key: &GroupKey,
        store: &dyn Store,
        collect: impl FnMut(Ticket, u16),
    ) -> Result<()> {
        self.visit_prior_from(key, store, None, collect)
    }

    fn visit_prior_from(
        &self,
        key: &GroupKey,
        store: &dyn Store,
        accepted: Option<(&Entry, &dyn Store)>,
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
        let mut reader = BlockReader::new(key);
        for ordinal in 0..self.prior.blocks.len() {
            // An unchanged address at the same ordinal can be authenticated from the trusted base.
            let source = match accepted {
                Some((old, source))
                    if old.current.id() == self.current.id()
                        && old.prior.profile == self.prior.profile
                        && old.prior.blocks.get(ordinal) == Some(&self.prior.blocks[ordinal]) =>
                {
                    source
                }
                _ => store,
            };
            let plain = reader.history(self, source, ordinal)?;
            let count = (self.prior.count - ordinal * BLOCK).min(BLOCK);
            codec::visit_history(
                self.prior.profile,
                &plain,
                self.current.id(),
                count,
                |ticket, depth| {
                    if !ids.insert(ticket.version()) {
                        return Err(INVALID);
                    }
                    order.push(depth, ticket.version())?;
                    collect(ticket, depth);
                    Ok(())
                },
            )?;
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
        self.expanded_from(key, store, None)
    }

    pub(in crate::scoped) fn expanded_from<'a>(
        &'a self,
        key: &GroupKey,
        store: &dyn Store,
        accepted: Option<(&Entry, &dyn Store)>,
    ) -> Result<Cow<'a, Self>> {
        if self.prior.count == 0 {
            return Ok(Cow::Borrowed(self));
        }
        let mut history = Vec::with_capacity(self.past_len());
        let mut depths = Vec::with_capacity(self.slots());
        self.visit_prior_from(key, store, accepted, |ticket, depth| {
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
