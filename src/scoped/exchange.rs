//! Optional, synthetic-only interchange through KeePassXC XML.
//!
//! A trusted local adapter opens and creates the encrypted KDBX files. The XML boundary
//! contains plaintext. Use a protected scratch space and discard it on every exit.
//! The host screens app-private fields and reviews differences before calling stage or write.
mod desktop;
pub use desktop::{Input, KeePassXC};
mod export;
mod import;

use super::Id;
pub use export::Export;
pub use import::Import;
use std::collections::BTreeSet;

// Bound parser state, hierarchy walks, attachments and decompression independently.
pub(crate) const MAX_NODES: u32 = 500_000;
pub(crate) const MAX_XML: usize = 32 * 1024 * 1024;
pub(crate) const MAX_DEPTH: usize = 64;
pub(crate) const MAX_FILES: usize = 4096;

/// A difference applies to one record (including its history) or to the entire exchange.
/// Treat record IDs as sensitive. Messages never contain field names or values.
#[derive(Default, PartialEq, Eq)]
pub struct Report(BTreeSet<(Option<Id>, &'static str)>);

impl Report {
    fn note(&mut self, id: Option<Id>, message: &'static str) {
        self.0.insert((id, message));
    }

    pub fn differences(&self) -> impl Iterator<Item = (Option<Id>, &'static str)> + '_ {
        self.0.iter().copied()
    }
}

#[cfg(test)]
mod tests;
