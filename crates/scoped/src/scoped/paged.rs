//! A paged group keeps only current tickets, search terms and history page addresses at open.
pub(super) mod codec;
#[cfg(test)]
mod measure;
pub(super) mod read;
#[cfg(test)]
mod tests;
pub(super) mod write;
mod writers;

use super::{
    authority::Checkpoint,
    envelope::{Bytes, GroupKey, Id},
    format::Pages,
};
use std::collections::BTreeSet;

pub(super) const HISTORY: usize = u16::MAX as usize;
pub(super) const VERSIONS: usize = 131_072;
pub(super) const ROW_BYTES: usize = 32 * 1024 * 1024;
// Even empty strings allocate slots. The 3.x index cannot contain this many JSON strings.
pub(super) const LIST_TERMS: usize = 3 * 1024 * 1024;
pub(super) const BLOCK: usize = 64;

struct Leaf {
    last: Id,
    address: Bytes<32>,
}

#[derive(Default)]
pub(super) struct Layout {
    pub(super) profile: Pages,
    leaves: Vec<Leaf>,
    pub(super) changed: BTreeSet<Id>,
    pub(super) slots: usize,
    pub(super) terms: usize,
}

impl Layout {
    pub(super) fn new(profile: Pages) -> Self {
        Self {
            profile,
            ..Self::default()
        }
    }
}

struct Root {
    previous: Option<Checkpoint>,
    merged: Option<Checkpoint>,
    operation: Id,
    authority: Bytes<32>,
    pages: Vec<Bytes<32>>,
}

pub(super) fn history_aad(profile: Pages, key: &GroupKey, id: Id, ordinal: usize) -> Vec<u8> {
    let mut aad = key.scope.context(profile.history_tag());
    aad.extend_from_slice(id.bytes());
    aad.extend_from_slice(&(ordinal as u32).to_be_bytes());
    aad
}
