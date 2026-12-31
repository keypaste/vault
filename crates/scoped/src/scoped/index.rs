//! A group index records its ancestry, current tickets and retained revisions.
use super::{
    authority::Checkpoint,
    envelope::{Bytes, Id},
    format::Pages,
    search::Search,
    status::CONFLICT,
    version::Ticket,
};
use std::sync::Arc;
use vault_base::Result;
use vault_base::{
    data::{bounded, object_members},
    object,
};

pub(super) const MAX_ROWS: usize = 16_384;
pub(super) const HISTORY: usize = 256;
pub(super) const MAX_ALTERNATIVES: usize = 255;

#[derive(Clone, Default, PartialEq, Eq)]
pub(super) struct Prior {
    pub(super) profile: Pages,
    pub(super) count: usize,
    pub(super) next: u16,
    pub(super) blocks: Arc<[Bytes<32>]>,
}

#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub(super) struct Entry {
    pub(super) current: Ticket,
    pub(super) search: Search,
    // Existing full indexes must fit the same byte budget on re-encoding.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(super) trashed: bool,
    #[serde(skip)]
    pub(super) prior: Prior,
    pub(super) history: Vec<Ticket>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) alternatives: Vec<Ticket>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) depths: Vec<u16>,
}

impl Entry {
    pub(super) fn past_len(&self) -> usize {
        self.prior.count + self.history.len()
    }

    pub(super) fn terms(&self) -> usize {
        let s = &self.search;
        s.sites.len() + s.usernames.len() + s.tags.len() + s.places.len()
    }

    pub(super) fn slots(&self) -> usize {
        self.past_len() + 1 + self.alternatives.len() + usize::from(!self.alternatives.is_empty())
    }

    pub(super) fn depth(&self, i: usize) -> u16 {
        self.depths
            .get(i)
            .copied()
            .unwrap_or_else(|| self.prior.next + i.min(self.history.len()) as u16)
    }

    pub(super) fn next_depth(&self) -> u16 {
        (0..=self.alternatives.len())
            .map(|i| self.depth(self.history.len() + i))
            .max()
            .unwrap_or(0)
    }

    pub(super) fn tips(&self) -> impl Iterator<Item = &Ticket> {
        std::iter::once(&self.current).chain(&self.alternatives)
    }
    pub(super) fn versions(&self) -> impl Iterator<Item = &Ticket> {
        self.history.iter().chain(self.tips())
    }
    pub(super) fn single(&self) -> Result<&Ticket> {
        if self.alternatives.is_empty() {
            Ok(&self.current)
        } else {
            Err(CONFLICT)
        }
    }
}

impl<'de> serde::Deserialize<'de> for Entry {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Row {
            current: Ticket,
            search: Search,
            #[serde(default)]
            trashed: bool,
            #[serde(deserialize_with = "bounded::<HISTORY, _, _>")]
            history: Vec<Ticket>,
            #[serde(default, deserialize_with = "bounded::<HISTORY, _, _>")]
            alternatives: Vec<Ticket>,
            #[serde(default, deserialize_with = "bounded::<{HISTORY+1}, _, _>")]
            depths: Vec<u16>,
        }
        let Row {
            current,
            search,
            trashed,
            history,
            alternatives,
            depths,
        } = object_members(de)?;
        Ok(Self {
            current,
            search,
            trashed,
            prior: Default::default(),
            history,
            alternatives,
            depths,
        })
    }
}

object! {
    pub(super) struct Index {
        previous: Option<Checkpoint>,
        merged: Option<Checkpoint>,
        operation:Id,
        authority:Bytes<32>,
        #[serde(deserialize_with = "bounded::<MAX_ROWS, _, _>")]
        rows:Vec<Entry>,
    }
}
