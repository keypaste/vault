//! Authenticate the pinned update and load only the current index at open.
use super::Group;
use crate::{
    contract::Store,
    scoped::{
        authority::{Checkpoint, Writers},
        budget::check_rows,
        envelope::GroupKey,
        format::Format,
        index::{Entry, Index},
        paged::{Layout, read},
    },
};
use std::{borrow::Cow, collections::HashSet};
use vault_base::STALE;
use vault_base::{INVALID, Result, crypto};

type Loaded = (Index, usize, Option<Layout>);

impl Group {
    /// Open exactly the version approved by the host. A replayed store cannot choose the pin.
    pub fn open(
        store: &dyn Store,
        key: GroupKey,
        writers: Writers,
        expected: Checkpoint,
    ) -> Result<Self> {
        writers.check(&expected.writer())?;
        let head = expected.address();
        if store.head(&key.scope.group.hex())?.as_deref() != Some(head.as_str()) {
            return Err(STALE);
        }
        let packet = store.get_published(&head)?;
        let (index, bytes, pages) = Self::verified_index(store, &key, &writers, expected, &packet)?;
        let group = Self {
            key,
            writers,
            rows: index.rows,
            bytes,
            pages,
            accepted: Some(expected),
            staged: HashSet::new(),
            pending: None,
            merge_parent: None,
            generation_start: false,
            dirty: false,
        };
        group.ensure_current(store)?;
        Ok(group)
    }

    pub(in crate::scoped) fn base_entries(
        &self,
        store: &dyn Store,
        pin: Checkpoint,
    ) -> Result<Vec<Entry>> {
        let (index, _, layout) = Self::verified_index(
            store,
            &self.key,
            &self.writers,
            pin,
            &store.get_published(&pin.address())?,
        )?;
        if layout.as_ref().map(|p| p.profile) != self.pages.as_ref().map(|p| p.profile) {
            return Err(INVALID);
        }
        if self.is_paged() {
            Ok(self.expanded_rows(store, &index.rows)?.into_owned())
        } else {
            Ok(index.rows)
        }
    }

    fn verified_index(
        store: &dyn Store,
        key: &GroupKey,
        writers: &Writers,
        expected: Checkpoint,
        packet: &[u8],
    ) -> Result<Loaded> {
        if let Some(profile) = Format::from_update(packet)?.pages() {
            let (index, stored, layout) =
                read::load(store, key, writers, expected, packet, profile)?;
            // Admission always uses the full writer keys, independent of page breaks.
            let bytes = check_rows(&index.rows, true)?;
            if stored > bytes || (!profile.uses_writer_table() && stored != bytes) {
                return Err(INVALID);
            }
            return Ok((index, bytes, Some(layout)));
        }
        writers.check(&expected.writer())?;
        if packet.len() > vault_base::LIMIT || crypto::sha256(packet)? != expected.digest() {
            return Err(INVALID);
        }
        let body = key.open_update(&expected.writer(), packet)?;
        let index: Index = serde_json::from_slice(&body).map_err(|_| INVALID)?;
        writers.check_stamp(index.authority)?;
        if index.merged.is_some() && (index.previous.is_none() || index.previous == index.merged) {
            return Err(INVALID);
        }
        let bytes = check_rows(&index.rows, false)?;
        Ok((index, bytes, None))
    }

    // Signed parent links suffice between the two endpoints of an ancestry walk.
    pub(in crate::scoped) fn parents(
        &self,
        store: &dyn Store,
        pin: Checkpoint,
        packet: &[u8],
    ) -> Result<[Option<Checkpoint>; 2]> {
        if Format::from_update(packet)? != self.format() {
            return Err(INVALID);
        }
        if let Some(layout) = &self.pages {
            read::parents(&self.key, &self.writers, pin, packet, layout.profile)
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
