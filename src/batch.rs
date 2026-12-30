#![doc = include_str!("../docs/batch.md")]

use crate::catalog::{check_length, current_index, name, new_record};
use crate::crypto::identifier;
use crate::model::{Field, Kind, MAX_FIELDS, Project, Record};
use crate::operations::{advance, check_replacement, next_revision_header};
use crate::storage::encoded_size;
use crate::{FieldKind, INVALID, Result, Target, Vault};

/// A borrowed input. The caller retains responsibility for the original value.
#[derive(Clone, Copy)]
pub struct NewField<'a> {
    pub kind: FieldKind,
    pub label: &'a str,
    pub value: &'a str,
}

/// One step in an ordered edit of the current fields.
#[derive(Clone, Copy)]
pub enum FieldEdit<'a> {
    /// Append a field with a fresh identity.
    Add(NewField<'a>),
    /// Change the label and preserve bindings.
    Rename { id: &'a str, label: &'a str },
    /// Change the value and preserve bindings.
    Rotate { id: &'a str, value: &'a str },
    /// Keep the label and kind but give the new field a fresh identity.
    Replace { id: &'a str, value: &'a str },
    /// Remove the field from the current revision and leave any bindings broken.
    Delete { id: &'a str },
}

/// A successful batch returns only identities.
pub struct BatchResult {
    /// The record and revision now current in this vault.
    pub target: Target,
    /// One ID per added or replaced field, in input order.
    pub new_ids: Vec<String>,
}

struct DraftField<'a> {
    id: String,
    kind: Kind,
    label: &'a str,
    value: &'a str,
}

fn stage<'a>(
    projects: &[Project],
    record: &'a Record,
    edits: impl Iterator<Item = FieldEdit<'a>>,
    base_size: usize,
    field_id: impl Fn(usize) -> Result<String>,
) -> Result<(Vec<Field>, Vec<String>)> {
    let mut fields: Vec<_> = record
        .current
        .fields
        .iter()
        .map(|f| DraftField {
            id: f.id.clone(),
            kind: f.kind,
            label: &f.label,
            value: &f.value,
        })
        .collect();
    let mut new_ids = Vec::new();
    let mut fresh_id = || {
        let id = field_id(new_ids.len())?;
        check_replacement(record, projects, &id)?;
        if new_ids.contains(&id) {
            return Err("reused_identity");
        }
        new_ids.push(id.clone());
        Ok(id)
    };
    for edit in edits {
        let index = |id: &str| fields.iter().position(|f| f.id == id).ok_or("broken_field");
        let check_label = |label: &str| {
            if label.trim().is_empty() || fields.iter().any(|f| f.label == label) {
                return Err("name_conflict");
            }
            name(label)
        };
        match edit {
            FieldEdit::Add(input) => {
                check_label(input.label)?;
                if fields.len() >= MAX_FIELDS {
                    return Err(INVALID);
                }
                check_length(input.value.len())?;
                fields.push(DraftField {
                    id: fresh_id()?,
                    kind: input.kind.into(),
                    label: input.label,
                    value: input.value,
                });
            }
            FieldEdit::Rename { id, label } => {
                let slot = index(id)?;
                check_label(label)?;
                fields[slot].label = label;
            }
            FieldEdit::Rotate { id, value } | FieldEdit::Replace { id, value } => {
                let slot = index(id)?;
                check_length(value.len())?;
                if matches!(edit, FieldEdit::Replace { .. }) {
                    fields[slot].id = fresh_id()?;
                }
                fields[slot].value = value;
            }
            FieldEdit::Delete { id } => {
                fields.remove(index(id)?);
            }
        }
    }
    // Bound allocations before copying even a single value. The final count includes JSON escaping.
    let mut minimum = base_size;
    for field in &fields {
        minimum += field.label.len() + field.value.len();
        check_length(minimum)?;
    }
    let ready = fields
        .into_iter()
        .map(|f| Field {
            id: f.id,
            kind: f.kind,
            label: f.label.into(),
            value: f.value.to_owned(),
        })
        .collect();
    Ok((ready, new_ids))
}

impl Vault {
    /// Create the first revision with all supplied fields and no history.
    /// An error leaves the entire snapshot unchanged.
    pub fn create_record_with_fields(
        &mut self,
        title: &str,
        fields: &[NewField<'_>],
    ) -> Result<BatchResult> {
        self.create_record_with_ids(title, fields, |_, _| Ok(identifier()))
    }

    // The initial revision uses slot zero. Staged fields follow in creation order.
    pub(crate) fn create_record_with_ids(
        &mut self,
        title: &str,
        fields: &[NewField<'_>],
        initial: impl Fn(&str, usize) -> Result<String>,
    ) -> Result<BatchResult> {
        let doc = &self.snapshot.vault;
        let (mut record, target) = new_record(doc, title, |owner| initial(owner, 0))?;
        let base = self.snapshot.compact_size()? + usize::from(!doc.records.is_empty());
        let edits = fields.iter().copied().map(FieldEdit::Add);
        // new_record already excluded every owner reserved by a project binding.
        let (fields, new_ids) = stage(&[], &record, edits, base, |index| {
            initial(&record.id, index + 1)
        })?;
        record.current.fields = fields;
        let bytes = base + encoded_size(&record)?;
        check_length(bytes)?;
        self.snapshot.vault.records.push(record);
        self.snapshot.counted(bytes);
        Ok(BatchResult { target, new_ids })
    }

    /// Apply a nonempty sequence to one record and retain its previous revision exactly once.
    /// An error leaves the entire snapshot unchanged.
    pub fn edit_fields(&mut self, target: &Target, edits: &[FieldEdit<'_>]) -> Result<BatchResult> {
        let doc = &self.snapshot.vault;
        let index = current_index(doc, target)?;
        if edits.is_empty() {
            return Err(INVALID);
        }
        let record = &doc.records[index];
        let mut next = next_revision_header(record, &record.current)?;
        // The displaced current already counts once. Moving it into nonempty history adds a comma.
        let base = self.snapshot.compact_size()? + usize::from(!record.history.is_empty());
        let (fields, new_ids) = stage(&doc.projects, record, edits.iter().copied(), base, |_| {
            Ok(identifier())
        })?;
        next.fields = fields;
        let bytes = base + encoded_size(&next)?;
        check_length(bytes)?;
        let target = Target {
            vault: target.vault.clone(),
            owner: target.owner.clone(),
            current: next.id.clone(),
        };
        advance(&mut self.snapshot.vault.records[index], next);
        self.snapshot.counted(bytes);
        Ok(BatchResult { target, new_ids })
    }
}

#[cfg(test)]
mod tests;
