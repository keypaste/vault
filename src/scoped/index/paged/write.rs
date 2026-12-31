use super::{BLOCK, Leaf, Prior, Root, codec, history_aad, row_cost};
use crate::{
    INVALID, LIMIT, Result, UNSUPPORTED, crypto,
    scoped::{
        Checkpoint, Group, GroupKey, Id, SigningKey, Store,
        envelope::{Bytes, OVERHEAD},
        index::{Entry, check_rows},
        version,
    },
};
use std::collections::HashSet;

fn stage_block(
    store: &dyn Store,
    key: &GroupKey,
    aad: &[u8],
    plain: &[u8],
    staged: &mut HashSet<Bytes<32>>,
) -> Result<Bytes<32>> {
    let packet = key.key.seal(aad, plain)?;
    let address = version::stage(store, &packet)?;
    staged.insert(address);
    Ok(address)
}

impl Entry {
    // Only the incomplete last block can change when a linear history grows.
    fn archive(
        &mut self,
        store: &dyn Store,
        key: &GroupKey,
        staged: &mut HashSet<Bytes<32>>,
    ) -> Result<()> {
        if self.history.is_empty() {
            return Ok(());
        }
        let full = self.prior.count / BLOCK;
        let mut blocks = self.prior.blocks[..full].to_vec();
        let tail = if self.prior.count.is_multiple_of(BLOCK) {
            vec![]
        } else {
            let plain = self.open_history(key, store, full)?;
            let tail = codec::read_history(&plain, self.current.id(), self.prior.count % BLOCK)?;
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
            let bytes = codec::history(&chunk)?;
            let aad = history_aad(key, self.current.id(), blocks.len());
            blocks.push(stage_block(store, key, &aad, &bytes, staged)?);
        }
        let next = self.next_depth();
        let mut depths: Vec<_> = (0..=self.alternatives.len())
            .map(|i| self.depth(self.history.len() + i))
            .collect();
        if depths.iter().all(|&d| d == next) {
            depths = Vec::new();
        }
        self.prior = Prior {
            count: self.past_len(),
            next,
            blocks: blocks.into(),
        };
        self.depths = depths;
        self.history = vec![];
        Ok(())
    }
}

impl Group {
    // Keep a long unsaved sequence from cloning the entire draft history at each edit.
    pub(in crate::scoped::index) fn archive_full_block(
        &mut self,
        store: &dyn Store,
        i: usize,
    ) -> Result<()> {
        let row = &mut self.rows[i];
        if !row.history.is_empty()
            && row.past_len().is_multiple_of(BLOCK)
            && row.alternatives.is_empty()
        {
            row.archive(store, &self.key, &mut self.staged)?;
        }
        Ok(())
    }

    pub(in crate::scoped::index) fn prepare_paged(
        &mut self,
        store: &dyn Store,
        signer: &SigningKey,
    ) -> Result<Checkpoint> {
        self.bytes = check_rows(&self.rows, true)?;
        let layout = self.pages.as_mut().ok_or(INVALID)?;
        let mut leaves = vec![];
        let mut start = 0;
        let aad = self.key.scope.context(7);
        // Keep existing page boundaries so one insertion need not shift the entire index.
        for i in 0..layout.leaves.len().max(1) {
            let old = layout.leaves.get(i);
            let end = if i + 1 >= layout.leaves.len() {
                self.rows.len()
            } else {
                let last = layout.leaves[i].last;
                start + self.rows[start..].partition_point(|r| r.current.id() <= last)
            };
            if start == end {
                continue;
            }
            if let Some(leaf) = old
                && layout
                    .changed
                    .range(self.rows[start].current.id()..=self.rows[end - 1].current.id())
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
                let budget = LIMIT - OVERHEAD - 2;
                let mut space = budget;
                let count = (end - start).div_ceil((end - start).div_ceil(BLOCK));
                for row in &mut self.rows[start..start + count] {
                    let Some(remaining) = space.checked_sub(row_cost(row)?) else {
                        break;
                    };
                    row.archive(store, &self.key, &mut self.staged)?;
                    space = remaining;
                    stop += 1;
                }
                if stop == start {
                    return Err(UNSUPPORTED);
                }
                let bytes = codec::page_with_size(&self.rows[start..stop], budget - space)?;
                let address = stage_block(store, &self.key, &aad, &bytes, &mut self.staged)?;
                leaves.push(Leaf {
                    last: self.rows[stop - 1].current.id(),
                    address,
                });
                start = stop;
            }
        }
        let root = Root {
            previous: if self.generation_start {
                None
            } else {
                self.accepted
            },
            merged: self.merge_parent,
            operation: Id::random()?,
            authority: self.writers.stamp,
            pages: leaves.iter().map(|leaf| leaf.address).collect(),
        };
        // Old page addresses can point into a different, incomplete provider.
        let history = self
            .rows
            .iter()
            .flat_map(|row| row.prior.blocks.iter().copied());
        let parents = [root.previous, root.merged]
            .into_iter()
            .flatten()
            .map(|p| Bytes(p.digest()));
        for address in root.pages.iter().copied().chain(history).chain(parents) {
            if !self.staged.contains(&address)
                && crypto::sha256(&store.get(&address.hex())?)? != address.0
            {
                return Err(INVALID);
            }
        }
        let bytes = codec::root(&root)?;
        let packet = self.key.seal_index(signer, &bytes, true)?;
        let address = version::stage(store, &packet)?;
        if self
            .key
            .open_index(&signer.writer(), &packet, true)?
            .as_slice()
            != bytes.as_slice()
        {
            return Err(INVALID);
        }
        layout.leaves = leaves;
        layout.changed.clear();
        Ok(Checkpoint::from_parts(address.0, signer.writer()))
    }
}
