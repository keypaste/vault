//! Read retained revisions and review the effect of pruning selected history.

use std::collections::HashSet;
use std::iter::once;

use vault_base::Result;

use crate::catalog::{AttachmentBytes, FieldValue, current_index, revision_field};
use crate::model::{self, Record, Revision, Target};
use crate::vault::Vault;

/// A retained revision borrowed from the unlocked snapshot.
pub struct HistoricalRevision<'a> {
    doc: &'a model::Vault,
    row: &'a Revision,
}

impl<'a> HistoricalRevision<'a> {
    /// The revision ID within this record.
    pub fn id(&self) -> &'a str {
        &self.row.id
    }

    pub fn title(&self) -> &'a str {
        &self.row.title
    }

    /// Seconds since the Unix epoch. Several revisions can have the same time.
    pub fn modified(&self) -> u64 {
        self.row.modified
    }

    /// Read an exact field from this revision, even if it has since been deleted.
    pub fn field_value(&self, id: &str) -> Result<FieldValue<'a>> {
        FieldValue::from_field(revision_field(self.row, id)?)
    }

    /// Read the bytes referenced by this revision's attachment.
    pub fn attachment_bytes(&self, id: &str) -> Result<AttachmentBytes<'a>> {
        AttachmentBytes::read(self.doc, self.row, id)
    }
}

/// Exclusive review of a single draft. Dropping the review leaves the draft untouched.
#[must_use = "only apply() removes the selected history"]
pub struct PruneReview<'a> {
    draft: &'a mut Vault,
    target: Target,
    index: usize,
    selected: HashSet<String>,
    released: HashSet<String>,
}

impl PruneReview<'_> {
    /// The vault, record and current revision that will keep the remaining history.
    pub fn target(&self) -> &Target {
        &self.target
    }

    /// The exact revisions to remove, in stored history order.
    pub fn selected(&self) -> impl Iterator<Item = HistoricalRevision<'_>> {
        let doc = &self.draft.snapshot.vault;
        doc.records[self.index]
            .history
            .iter()
            .filter(|row| self.selected.contains(&row.id))
            .map(|row| HistoricalRevision { doc, row })
    }

    /// Number of historical revisions that would remain in this record.
    pub fn remaining(&self) -> usize {
        self.draft.snapshot.vault.records[self.index].history.len() - self.selected.len()
    }

    /// Blob IDs and raw byte lengths that would lose their last reference.
    pub fn released_blobs(&self) -> impl Iterator<Item = (&str, usize)> {
        self.draft
            .snapshot
            .vault
            .blobs
            .iter()
            .filter(|blob| self.released.contains(&blob.id))
            .map(|blob| (blob.id.as_str(), blob.data.len()))
    }

    /// Total raw attachment bytes released, counting each blob once.
    pub fn released_bytes(&self) -> usize {
        self.released_blobs().map(|(_, bytes)| bytes).sum()
    }

    /// Remove the reviewed history and newly unreferenced blobs in memory.
    /// The exclusive borrow keeps the draft unchanged from review to application.
    pub fn apply(self) {
        let doc = &mut self.draft.snapshot.vault;
        doc.records[self.index]
            .history
            .retain(|row| !self.selected.contains(&row.id));
        doc.blobs.retain(|blob| !self.released.contains(&blob.id));
        self.draft.snapshot.changed();
    }
}

fn released_blobs(
    doc: &model::Vault,
    owner: &Record,
    selected: &HashSet<String>,
) -> HashSet<String> {
    let mut candidates: HashSet<_> = owner
        .history
        .iter()
        .filter(|row| selected.contains(&row.id))
        .flat_map(|row| &row.attachments)
        .map(|file| file.blob.as_str())
        .collect();
    for record in &doc.records {
        if candidates.is_empty() {
            break;
        }
        for row in once(&record.current).chain(&record.history) {
            // Revision IDs are local to a record. Blob IDs span the entire vault.
            if record.id == owner.id && selected.contains(&row.id) {
                continue;
            }
            for file in &row.attachments {
                candidates.remove(file.blob.as_str());
            }
        }
    }
    candidates.into_iter().map(str::to_owned).collect()
}

impl Vault {
    /// Read a retained revision by ID under the expected current target.
    pub fn historical(&self, target: &Target, id: &str) -> Result<HistoricalRevision<'_>> {
        let doc = &self.snapshot.vault;
        let row = doc.records[current_index(doc, target)?]
            .history
            .iter()
            .find(|row| row.id == id)
            .ok_or("missing_revision")?;
        Ok(HistoricalRevision { doc, row })
    }

    /// Review a nonempty set of distinct retained revision IDs for one record.
    /// Call [PruneReview::apply] to confirm. No edit or save happens during review.
    ///
    /// The whole draft stays reserved until the decision. Rust rejects an intervening edit.
    /// ```compile_fail,E0499
    /// # use vault_v1 as vault;
    /// fn change_during_review(vault: &mut vault::Vault, target: &vault::Target, id: &str) {
    ///     let review = vault.review_prune(target, &[id]).unwrap();
    ///     vault.retitle(target, "Changed").unwrap();
    ///     review.apply();
    /// }
    /// ```
    pub fn review_prune(&mut self, target: &Target, ids: &[&str]) -> Result<PruneReview<'_>> {
        let doc = &self.snapshot.vault;
        let index = current_index(doc, target)?;
        let record = &doc.records[index];
        if ids.is_empty() || ids.len() > record.history.len() {
            return Err("invalid_selection");
        }
        let requested: HashSet<_> = ids.iter().copied().collect();
        let selected: HashSet<_> = record
            .history
            .iter()
            .filter(|row| requested.contains(row.id.as_str()))
            .map(|row| row.id.clone())
            .collect();
        // A duplicate, current or missing ID cannot match a distinct retained row.
        if selected.len() != ids.len() {
            return Err("invalid_selection");
        }
        let released = released_blobs(doc, record, &selected);
        Ok(PruneReview {
            draft: self,
            target: target.clone(),
            index,
            selected,
            released,
        })
    }
}

#[cfg(test)]
mod tests;
