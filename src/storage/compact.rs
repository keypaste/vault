//! Synthetic-only experiment. Compact files have their own authenticated header.
//!
//! Compression can expose relationships between values through the file length.
//! The compressor's internal buffers are outside the engine's clearing guarantees.
//! Initial IDs in newly created compact records are predictable from the owner ID.
//! They identify objects and grant no authority.

mod codec;
mod projection;

use std::io::Write;
use std::path::Path;

use crate::batch::{BatchResult, NewField};
use crate::crypto::{self, Writer};
use crate::history::HistoricalRevision;
use crate::{Edit, FieldInfo, FieldValue, INVALID, Inspection, Result, Target, Vault, model};

const PREFIX: &[u8; 8] = b"VLTCPX\x01\x01";
const ID_LENGTH: usize = 32;

// Slot zero names the first revision. Initial fields use slots 1 through 256.
fn initial_id(owner: &str, slot: usize) -> Result<String> {
    const CAPACITY: usize = b"VLTCPX/1/".len() + ID_LENGTH + b"/256".len();
    if owner.len() != ID_LENGTH || slot > model::MAX_FIELDS {
        return Err(INVALID);
    }
    let mut input = [0; CAPACITY];
    let mut rest = &mut input[..];
    write!(rest, "VLTCPX/1/{owner}/{slot}").map_err(|_| INVALID)?;
    let length = CAPACITY - rest.len();
    let digest = crypto::sha256(&input[..length])?;
    Ok(crypto::hex(&digest[..ID_LENGTH / 2]))
}

#[derive(Clone, Copy)]
enum Markers {
    Literal,
    // Every history-free record has only slot-derived IDs. Pruning would require rechecking them.
    Initial,
    Compare,
}

/// A compact draft can publish only through the compact writer.
pub struct CompactVault {
    inner: Vault,
    markers: Markers,
}

impl CompactVault {
    /// Start a new empty compact draft with a random vault ID.
    pub fn new() -> Result<Self> {
        Vault::new().map(Self::convert)
    }

    /// Consume a v1 draft without altering its records, IDs or references.
    pub fn convert(vault: Vault) -> Self {
        Self {
            inner: vault,
            markers: Markers::Literal,
        }
    }

    /// Authenticate an experimental compact file and validate the complete expanded snapshot.
    pub fn open(path: &Path, password: &[u8]) -> Result<Self> {
        crypto::init()?;
        let (body, ()) = super::authenticate(path, PREFIX, password, |_| Ok(()))?;
        codec::decode(body)
    }

    /// Save a fresh compact file. Existing IDs and all references survive conversion exactly.
    pub fn save_as(&self, path: &Path, password: &[u8]) -> Result<()> {
        if path.as_os_str().is_empty() {
            return Err("output_exists");
        }
        #[cfg(windows)]
        let path = &crate::platform::local_path(path)?;
        super::check_destination(path)?;
        let doc = &self.inner.snapshot.vault;
        model::validate(doc)?;
        let expanded = self.inner.snapshot.compact_size()?;
        let writer = Writer::fresh(PREFIX, password)?;
        let body = codec::encode(doc, expanded, self.markers)?;
        let sealed = writer.seal(&body)?;
        super::publish(path, sealed, &body)
    }

    /// Create one record with a random owner and reconstructible initial IDs.
    /// Subsequent edits use the ordinary independent ID generators.
    pub fn create_record_with_fields(
        &mut self,
        title: &str,
        fields: &[NewField<'_>],
    ) -> Result<BatchResult> {
        let result = self
            .inner
            .create_record_with_ids(title, fields, initial_id)?;
        if matches!(self.markers, Markers::Literal) {
            self.markers = if self.inner.snapshot.vault.records.len() == 1 {
                Markers::Initial
            } else {
                Markers::Compare
            };
        }
        Ok(result)
    }

    /// Borrow the same metadata available to a v1 reader.
    pub fn inspect(&self) -> Inspection<'_> {
        self.inner.inspect()
    }

    /// Select a record by its unique current title.
    pub fn record_by_title<'a>(
        &'a self,
        title: &str,
    ) -> Result<(Target, impl Iterator<Item = FieldInfo<'a>> + use<'a>)> {
        self.inner.record_by_title(title)
    }

    /// Index current titles for repeated lookups until the next edit.
    pub fn title_index(&self) -> crate::index::TitleIndex<'_> {
        self.inner.title_index()
    }

    /// Select a record's current revision by its owner ID.
    pub fn target(&self, owner: &str) -> Result<Target> {
        self.inner.target(owner)
    }

    /// Borrow a current field value from the selected revision.
    pub fn field_value(&self, target: &Target, field_id: &str) -> Result<FieldValue<'_>> {
        self.inner.field_value(target, field_id)
    }

    /// Borrow a retained revision by its ID in the selected record.
    pub fn historical(&self, target: &Target, id: &str) -> Result<HistoricalRevision<'_>> {
        self.inner.historical(target, id)
    }

    /// Apply the ordinary edit and retain the displaced revision.
    pub fn edit(&mut self, target: &Target, id: &str, action: Edit<'_>) -> Result<()> {
        self.inner.edit(target, id, action)
    }
}

#[cfg(test)]
mod tests;
