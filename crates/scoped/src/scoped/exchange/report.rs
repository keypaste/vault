//! One review covers the parser limits and all item or document differences.
use crate::scoped::envelope::Id;
use std::collections::BTreeSet;

// Bound parser state, hierarchy walks, attachments and decompression independently.
pub(super) const MAX_NODES: u32 = 500_000;
pub(super) const MAX_XML: usize = 32 * 1024 * 1024;
pub(super) const MAX_DEPTH: usize = 64;
pub(super) const MAX_FILES: usize = 4096;

/// A difference applies to one record (including its history) or to the entire exchange.
/// Treat record IDs as sensitive. Messages never contain field names or values.
#[derive(Default, PartialEq, Eq)]
pub struct Report(BTreeSet<(Option<Id>, &'static str)>);

impl Report {
    pub(super) fn note(&mut self, id: Option<Id>, message: &'static str) {
        self.0.insert((id, message));
    }

    pub fn differences(&self) -> impl Iterator<Item = (Option<Id>, &'static str)> + '_ {
        self.0.iter().copied()
    }
}
