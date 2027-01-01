//! Stage changed pages and verify their dependencies before sealing the next root.
use super::{BLOCK, Layout, Leaf, Root, codec, history_aad};
use crate::{
    contract::Store,
    scoped::{
        authority::Checkpoint,
        envelope::{Bytes, GroupKey, Id, OVERHEAD},
        format::Pages,
        index::{Entry, Prior},
        sign::SigningKey,
        version,
    },
};
use std::collections::HashSet;
use vault_base::{INVALID, LIMIT, Result, UNSUPPORTED, crypto};
use zeroize::Zeroizing;

impl Pages {
    fn frame(self, plain: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>> {
        #[cfg(vault_lab_zstd)]
        if self == Self::CompactZstd {
            return vault_base::zstd::encode(&plain);
        }
        Ok(plain)
    }
}

fn stage_block(
    profile: Pages,
    store: &dyn Store,
    key: &GroupKey,
    aad: &[u8],
    plain: Zeroizing<Vec<u8>>,
    staged: &mut HashSet<Bytes<32>>,
) -> Result<Bytes<32>> {
    let packet = key.key.seal(aad, &profile.frame(plain)?)?;
    let address = version::stage(store, &packet)?;
    staged.insert(address);
    Ok(address)
}

impl Entry {
    // Only the incomplete last block can change when a linear history grows.
    pub(in crate::scoped) fn archive(
        &mut self,
        profile: Pages,
        store: &dyn Store,
        key: &GroupKey,
        staged: &mut HashSet<Bytes<32>>,
    ) -> Result<()> {
        if self.prior.count != 0 && self.prior.profile != profile {
            return Err(INVALID);
        }
        if self.history.is_empty() {
            return Ok(());
        }
        let full = self.prior.count / BLOCK;
        let mut blocks = self.prior.blocks[..full].to_vec();
        let tail = if self.prior.count.is_multiple_of(BLOCK) {
            vec![]
        } else {
            let plain = super::read::BlockReader::new(key).history(self, store, full)?;
            let tail =
                codec::read_history(profile, &plain, self.current.id(), self.prior.count % BLOCK)?;
            if tail.last().and_then(|(_, depth)| depth.checked_add(1)) != Some(self.prior.next) {
                return Err(INVALID);
            }
            tail
        };
        let mut pending = tail.iter().map(|(t, d)| (t, *d)).chain(
            self.history
                .iter()
                .enumerate()
                .map(|(i, t)| (t, self.depth(i))),
        );
        let mut chunk = Vec::with_capacity(BLOCK);
        loop {
            chunk.clear();
            chunk.extend(pending.by_ref().take(BLOCK));
            if chunk.is_empty() {
                break;
            }
            let bytes = codec::history(profile, &chunk)?;
            let aad = history_aad(profile, key, self.current.id(), blocks.len());
            blocks.push(stage_block(profile, store, key, &aad, bytes, staged)?);
        }
        let next = self.next_depth();
        let mut depths: Vec<_> = (0..=self.alternatives.len())
            .map(|i| self.depth(self.history.len() + i))
            .collect();
        if depths.iter().all(|&d| d == next) {
            depths = Vec::new();
        }
        self.prior = Prior {
            profile,
            count: self.past_len(),
            next,
            blocks: blocks.into(),
        };
        self.depths = depths;
        self.history = vec![];
        Ok(())
    }

    // Keep a long unsaved sequence from cloning the entire draft history at each edit.
    pub(in crate::scoped) fn archive_full_block(
        &mut self,
        profile: Pages,
        store: &dyn Store,
        key: &GroupKey,
        staged: &mut HashSet<Bytes<32>>,
    ) -> Result<()> {
        if !self.history.is_empty()
            && self.past_len().is_multiple_of(BLOCK)
            && self.alternatives.is_empty()
        {
            self.archive(profile, store, key, staged)?;
        }
        Ok(())
    }
}

// The page writer borrows only the rows and staging set that it may change.
pub(in crate::scoped) struct Update<'a> {
    pub(in crate::scoped) previous: Option<Checkpoint>,
    pub(in crate::scoped) merged: Option<Checkpoint>,
    pub(in crate::scoped) authority: Bytes<32>,
    pub(in crate::scoped) rows: &'a mut [Entry],
    pub(in crate::scoped) staged: &'a mut HashSet<Bytes<32>>,
}

impl Layout {
    pub(in crate::scoped) fn prepare(
        &mut self,
        store: &dyn Store,
        key: &GroupKey,
        signer: &SigningKey,
        update: Update<'_>,
    ) -> Result<Checkpoint> {
        let format = self.profile.format();
        let Update {
            previous,
            merged,
            authority,
            rows,
            staged,
        } = update;
        // An edit rewrites the changed rows and a root with one address for each page.
        let target = match self.profile {
            Pages::Scoped4 | Pages::Records | Pages::Scoped5 => BLOCK,
            _ => rows.len().isqrt().div_ceil(2).clamp(8, BLOCK),
        };
        let mut leaves = vec![];
        let mut start = 0;
        let aad = key.scope.context(self.profile.current_tag());
        // Keep existing page boundaries so one insertion need not shift the entire index.
        for i in 0..self.leaves.len().max(1) {
            let old = self.leaves.get(i);
            let end = if i + 1 >= self.leaves.len() {
                rows.len()
            } else {
                let last = self.leaves[i].last;
                start + rows[start..].partition_point(|r| r.current.id() <= last)
            };
            if start == end {
                continue;
            }
            if let Some(leaf) = old
                && self
                    .changed
                    .range(rows[start].current.id()..=rows[end - 1].current.id())
                    .next()
                    .is_none()
            {
                leaves.push(Leaf {
                    last: leaf.last,
                    address: leaf.address,
                });
                start = end;
                continue;
            }
            while start < end {
                let mut stop = start;
                let budget = LIMIT - OVERHEAD - 2 - self.profile.frame_overhead();
                let mut space = budget;
                let count = (end - start).div_ceil((end - start).div_ceil(target));
                for row in &mut rows[start..start + count] {
                    let Some(remaining) = space.checked_sub(codec::row_cost(row)?) else {
                        break;
                    };
                    row.archive(self.profile, store, key, staged)?;
                    space = remaining;
                    stop += 1;
                }
                if stop == start {
                    return Err(UNSUPPORTED);
                }
                let bytes =
                    codec::page_with_size(self.profile, &rows[start..stop], budget - space)?;
                let address = stage_block(self.profile, store, key, &aad, bytes, staged)?;
                leaves.push(Leaf {
                    last: rows[stop - 1].current.id(),
                    address,
                });
                start = stop;
            }
        }
        let root = Root {
            previous,
            merged,
            operation: Id::random()?,
            authority,
            pages: leaves.iter().map(|leaf| leaf.address).collect(),
        };
        // Old page addresses can point into a different, incomplete provider.
        let history = rows.iter().flat_map(|row| row.prior.blocks.iter().copied());
        let parents = [root.previous, root.merged]
            .into_iter()
            .flatten()
            .map(|p| Bytes(p.digest()));
        for address in root.pages.iter().copied().chain(history).chain(parents) {
            if !staged.contains(&address)
                && crypto::sha256(&store.get(&address.hex())?)? != address.0
            {
                return Err(INVALID);
            }
        }
        let bytes = codec::root(&root)?;
        let packet = key.seal_index(signer, &bytes, format)?;
        let address = version::stage(store, &packet)?;
        if key
            .open_index(&signer.writer(), &packet, format)?
            .as_slice()
            != bytes.as_slice()
        {
            return Err(INVALID);
        }
        self.leaves = leaves;
        self.changed.clear();
        Ok(Checkpoint::from_parts(address.0, signer.writer()))
    }
}
