//! Operations start with a validated snapshot, so IDs and binding keys are unique in their scopes.

use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::crypto::{fingerprint, identifier};
use crate::model::{
    Binding, Blob, Field, MAX_BLOBS, MAX_HISTORY, MAX_TIME, Project, Record, Revision, Vault,
    check_name, object,
};
use crate::storage::encode;
use crate::{INVALID, LIMIT, Result, UNSUPPORTED};

pub const FILE_TOO_LARGE: &str = "attachment_too_large";

object! {
    /// The vault, record and current revision the caller intends to edit.
    pub struct Target {
        vault: String,
        owner: String,
        current: String,
    }
}

#[derive(Serialize)]
pub struct Lookup<'a> {
    pub code: &'a str,
    pub owner: &'a str,
    pub revision: &'a str,
    pub field_id: &'a str,
    pub before: &'a str,
    pub after: &'a str,
}

pub(crate) fn record_index(doc: &Vault, owner: &str) -> Result<usize> {
    doc.records
        .iter()
        .position(|item| item.id == owner)
        .ok_or("broken_item")
}

pub(crate) fn target_index(doc: &Vault, target: &Target) -> Result<usize> {
    if doc.id != target.vault {
        return Err("wrong_vault");
    }
    record_index(doc, &target.owner)
}

pub(crate) fn lookup<'a>(
    doc: &'a Vault,
    project: &str,
    stage: &str,
    variable: &str,
) -> Result<Lookup<'a>> {
    let binding = doc
        .projects
        .iter()
        .find(|p| p.id == project)
        .and_then(|p| {
            p.bindings
                .iter()
                .find(|b| b.stage == stage && b.variable == variable)
        })
        .ok_or("missing_binding")?;
    resolve_direct(doc, binding).map(Resolved::metadata)
}

#[derive(Clone, Copy)]
pub(crate) struct Resolved<'a> {
    record: &'a Record,
    field: &'a Field,
}

pub(crate) fn resolve_direct<'a>(doc: &'a Vault, binding: &Binding) -> Result<Resolved<'a>> {
    let record = doc.records.iter().find(|item| item.id == binding.owner);
    resolve(binding, record)
}

pub(crate) fn resolve<'a>(binding: &Binding, record: Option<&'a Record>) -> Result<Resolved<'a>> {
    let record = record.ok_or("broken_item")?;
    let field = record
        .current
        .fields
        .iter()
        .find(|field| field.id == binding.field_id)
        .ok_or("broken_field")?;
    if field.kind != binding.kind {
        return Err("wrong_type");
    }
    Ok(Resolved { record, field })
}

impl<'a> Resolved<'a> {
    pub(crate) fn metadata(self) -> Lookup<'a> {
        Lookup {
            code: "resolved",
            owner: &self.record.id,
            revision: &self.record.current.id,
            field_id: &self.field.id,
            before: &self.field.label,
            after: &self.field.label,
        }
    }
}

pub enum Edit<'a> {
    Rename(&'a str),
    Rotate(&'a str),
    Replace(&'a str),
    Delete,
    File(&'a [u8]),
}

pub(crate) fn check_replacement(item: &Record, projects: &[Project], id: &str) -> Result<()> {
    let retained = std::iter::once(&item.current)
        .chain(&item.history)
        .any(|row| row.fields.iter().any(|field| field.id == id));
    let reserved = projects
        .iter()
        .flat_map(|p| &p.bindings)
        .any(|b| b.owner == item.id && b.field_id == id);
    if id.is_empty() || retained || reserved {
        return Err("reused_identity");
    }
    Ok(())
}

pub(crate) fn check_history_room(item: &Record) -> Result<()> {
    (item.history.len() < MAX_HISTORY)
        .then_some(())
        .ok_or("history_full")
}

pub(crate) fn modification_time() -> Result<u64> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| INVALID)?
        .as_secs();
    (seconds <= MAX_TIME).then_some(seconds).ok_or(INVALID)
}

pub(crate) fn next_revision_header(item: &Record, source: &Revision) -> Result<Revision> {
    check_history_room(item)?;
    let id = identifier();
    if item.current.id == id || item.history.iter().any(|row| row.id == id) {
        return Err(INVALID);
    }
    Ok(Revision {
        id,
        modified: modification_time()?,
        title: source.title.clone(),
        attachments: source.attachments.clone(),
        fields: Vec::new(),
    })
}

pub(crate) fn next_revision(
    item: &Record,
    source: &Revision,
    omit_field: Option<usize>,
) -> Result<Revision> {
    let mut next = next_revision_header(item, source)?;
    // Keep the old value in history without cloning it into a field about to change.
    next.fields.reserve_exact(source.fields.len());
    for (index, field) in source.fields.iter().enumerate() {
        if Some(index) != omit_field {
            next.fields.push(field.clone());
        }
    }
    Ok(next)
}

pub(crate) fn advance(item: &mut Record, next: Revision) {
    let old = std::mem::replace(&mut item.current, next);
    item.history.insert(0, old);
}

pub(crate) fn new_blob(blobs: &[Blob], bytes: &[u8]) -> Result<Blob> {
    // Retained history still needs the displaced blob, including on replacement.
    if blobs.len() >= MAX_BLOBS {
        return Err(UNSUPPORTED);
    }
    // Blob bytes alone give a lower bound. The writer still checks the complete JSON.
    let sizes = std::iter::once(bytes.len()).chain(blobs.iter().map(|b| b.data.len()));
    let mut remaining = LIMIT;
    for size in sizes {
        let encoded = base64::encoded_len(size, true).ok_or(FILE_TOO_LARGE)?;
        if encoded >= remaining {
            return Err(FILE_TOO_LARGE);
        }
        remaining -= encoded;
    }
    let id = identifier();
    if blobs.iter().any(|b| b.id == id) {
        return Err(INVALID);
    }
    Ok(Blob {
        id,
        data: bytes.into(),
    })
}

pub(crate) fn edit(
    doc: &mut Vault,
    target: &Target,
    field_id: &str,
    action: Edit<'_>,
) -> Result<usize> {
    let index = target_index(doc, target)?;
    let item = &mut doc.records[index];
    let current = &item.current;
    let stale = current.id != target.current;
    let field_index = || {
        let slot = current
            .fields
            .iter()
            .position(|field| field.id == field_id)
            .ok_or("broken_field")?;
        if stale {
            return Err("stale_edit");
        }
        Ok(slot)
    };
    let mut next;
    match action {
        Edit::Rename(label) => {
            let slot = field_index()?;
            if label.trim().is_empty() || current.fields.iter().any(|f| f.label.as_ref() == label) {
                return Err("name_conflict");
            }
            next = next_revision(item, current, Some(slot))?;
            check_name(label)?;
            let old = &current.fields[slot];
            next.fields.insert(
                slot,
                Field {
                    id: old.id.clone(),
                    label: label.into(),
                    kind: old.kind,
                    value: old.value.clone(),
                },
            );
        }
        Edit::Rotate(value) | Edit::Replace(value) => {
            let slot = field_index()?;
            next = next_revision(item, current, Some(slot))?;
            let old = &current.fields[slot];
            let id = if matches!(action, Edit::Replace(_)) {
                let fresh = identifier();
                check_replacement(item, &doc.projects, &fresh)?;
                fresh
            } else {
                old.id.clone()
            };
            next.fields.insert(
                slot,
                Field {
                    id,
                    label: old.label.clone(),
                    kind: old.kind,
                    value: value.to_owned(),
                },
            );
        }
        Edit::Delete => {
            let slot = field_index()?;
            next = next_revision(item, current, Some(slot))?;
        }
        Edit::File(bytes) => {
            if stale {
                return Err("stale_edit");
            }
            let slot = current
                .attachments
                .iter()
                .position(|file| file.id == field_id)
                .ok_or("broken_file")?;
            check_history_room(item)?;
            let blob = new_blob(&doc.blobs, bytes)?;
            next = next_revision(item, current, None)?;
            next.attachments[slot].blob = blob.id.clone();
            doc.blobs.push(blob);
        }
    }
    advance(item, next);
    Ok(index)
}

object! {
    Receipt {
        target: Target,
        selected: String,
        digest: String,
    }
}

// Field order fixes the compact JSON bytes hashed in a v1 review receipt.
#[derive(Serialize)]
struct Evidence<'a> {
    vault: &'a str,
    owner: &'a str,
    current: &'a Revision,
    selected: &'a Revision,
    blobs: Vec<&'a Blob>,
}

fn stamp(doc: &Vault, item: &Record, selected: &Revision) -> Result<String> {
    let referenced: HashSet<_> = item
        .current
        .attachments
        .iter()
        .chain(&selected.attachments)
        .map(|file| file.blob.as_str())
        .collect();
    let mut blobs: Vec<_> = doc
        .blobs
        .iter()
        .filter(|blob| referenced.contains(blob.id.as_str()))
        .collect();
    blobs.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    let body = encode(&Evidence {
        vault: &doc.id,
        owner: &item.id,
        current: &item.current,
        selected,
        blobs,
    })?;
    fingerprint(&body)
}

fn same_fields(current: &Revision, prior: &Revision) -> bool {
    if current.fields.len() != prior.fields.len() {
        return false;
    }
    // Validation guarantees unique IDs and stable kinds across this record's revisions.
    if current
        .fields
        .iter()
        .zip(&prior.fields)
        .all(|(a, b)| a.id == b.id)
    {
        return true;
    }
    let ids: HashSet<_> = current
        .fields
        .iter()
        .map(|field| field.id.as_str())
        .collect();
    prior
        .fields
        .iter()
        .all(|field| ids.contains(field.id.as_str()))
}

fn historical<'a>(item: &'a Record, target: &Target, selected: &str) -> Result<&'a Revision> {
    let current = &item.current;
    if current.id != target.current {
        return Err("review_again");
    }
    let prior = item
        .history
        .iter()
        .find(|row| row.id == selected)
        .ok_or("review_again")?;
    // An older revision must never silently revive a removed field identity.
    if !same_fields(current, prior) {
        return Err("identity_change");
    }
    Ok(prior)
}

pub(crate) fn review(doc: &Vault, target: Target, selected: &str) -> Result<Receipt> {
    let item = &doc.records[target_index(doc, &target)?];
    let prior = historical(item, &target, selected)?;
    Ok(Receipt {
        target,
        selected: selected.to_owned(),
        digest: stamp(doc, item, prior)?,
    })
}

pub(crate) fn restore(doc: &mut Vault, ticket: &Receipt) -> Result<usize> {
    let index = target_index(doc, &ticket.target)?;
    let item = &doc.records[index];
    let prior = historical(item, &ticket.target, &ticket.selected)?;
    if ticket.digest != stamp(doc, item, prior)? {
        return Err("review_again");
    }
    let next = next_revision(item, prior, None)?;
    advance(&mut doc.records[index], next);
    Ok(index)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortening_a_large_field_keeps_only_the_historical_allocation() {
        let mut doc = fixture();
        doc.records[0].current.fields[0].value = "x".repeat(65536);
        let field = &doc.records[0].current.fields[0];
        let field_id = field.id.clone();
        let old = field.value.as_ptr();
        let original = target(&doc, &doc.records[0]);
        edit(&mut doc, &original, &field_id, Edit::Rotate("")).unwrap();
        let record = &doc.records[0];
        assert_eq!(record.history[0].fields[0].value.as_ptr(), old);
        assert_eq!(record.history[0].fields[0].value.len(), 65536);
        assert!(
            record.history[0].fields[0]
                .value
                .bytes()
                .all(|byte| byte == b'x')
        );
        assert_eq!(record.current.fields[0].value.capacity(), 0);
        assert!(record.current.fields[1] == record.history[0].fields[1]);
    }

    fn fixture() -> Vault {
        crate::crypto::init().unwrap();
        crate::shop::shop()
    }

    use crate::shop::target;

    #[test]
    fn lookup_stays_in_one_project_even_with_a_broken_link() {
        let mut doc = fixture();
        let project = identifier();
        let mut other = doc.projects[0].clone();
        other.id = project.clone();
        other.bindings[0].kind = crate::model::Kind::Note;
        doc.projects.push(other);
        let resolve = |doc: &Vault| lookup(doc, &project, "dev", "PAYMENTS_KEY").err();
        assert_eq!(resolve(&doc), Some("wrong_type"));
        doc.projects[1].bindings[0].owner = identifier();
        assert_eq!(resolve(&doc), Some("broken_item"));
        assert!(lookup(&doc, &doc.projects[0].id, "dev", "PAYMENTS_KEY").is_ok());
    }

    #[test]
    fn replacement_respects_history_and_every_project_within_the_same_owner() {
        let mut doc = fixture();
        let item = &mut doc.records[0];
        let prior_id = identifier();
        let mut prior = item.current.clone();
        prior.id = identifier();
        prior.fields[0].id = prior_id.clone();
        item.history.push(prior);
        let reserved = identifier();
        let mut other = doc.projects[0].clone();
        other.id = identifier();
        other.bindings[0].field_id = reserved.clone();
        doc.projects.push(other);
        for id in [&item.current.fields[0].id, &prior_id, &reserved] {
            assert_eq!(
                check_replacement(item, &doc.projects, id),
                Err("reused_identity")
            );
        }
        doc.projects[1].bindings[0].owner = identifier();
        assert_eq!(check_replacement(item, &doc.projects, &reserved), Ok(()));
    }

    #[test]
    fn stale_targets_with_missing_fields_or_files_preserve_the_snapshot() {
        let mut doc = fixture();
        let before = doc.clone();
        let mut stale = target(&doc, &doc.records[0]);
        stale.current = identifier();
        let missing = identifier();
        assert_eq!(
            edit(&mut doc, &stale, &missing, Edit::Delete),
            Err("broken_field")
        );
        assert_eq!(
            edit(&mut doc, &stale, &missing, Edit::File(b"")),
            Err("stale_edit")
        );
        assert!(doc == before);
    }

    #[test]
    fn retained_files_count_toward_the_limit_before_the_edit_mutates_history() {
        let mut doc = fixture();
        let note = &doc.records[4];
        let request = target(&doc, note);
        let file = note.current.attachments[0].id.clone();
        // The two retained four-byte files each need eight bytes of padded Base64.
        let payload = vec![0; (LIMIT - 16) / 4 * 3];
        let before = doc.clone();
        assert_eq!(
            edit(&mut doc, &request, &file, Edit::File(&payload)),
            Err(FILE_TOO_LARGE)
        );
        assert!(doc == before);

        let note = &mut doc.records[4];
        while note.history.len() < MAX_HISTORY {
            let mut prior = note.current.clone();
            prior.id = identifier();
            note.history.push(prior);
        }
        assert_eq!(crate::model::validate(&doc), Ok(()));
        let full = doc.clone();
        assert_eq!(
            edit(&mut doc, &request, &file, Edit::File(&payload)),
            Err("history_full")
        );
        assert!(doc == full);
    }

    #[test]
    fn review_allows_reordered_fields_but_restore_checks_the_reviewed_order() {
        let mut doc = fixture();
        let item = &mut doc.records[0];
        let mut prior = item.current.clone();
        let selected = identifier();
        prior.id = selected.clone();
        prior.fields.reverse();
        item.history.push(prior);
        let ticket = review(&doc, target(&doc, &doc.records[0]), &selected).unwrap();
        let mut changed = doc.clone();
        changed.records[0].history[0].fields.reverse();
        assert_eq!(restore(&mut changed, &ticket), Err("review_again"));
        changed.records[0].history[0].fields[0].id = identifier();
        assert_eq!(crate::model::validate(&changed), Ok(()));
        assert_eq!(restore(&mut changed, &ticket), Err("identity_change"));
        changed.records[0].history[0].fields.pop();
        assert_eq!(restore(&mut changed, &ticket), Err("identity_change"));
        doc.blobs[0].data = b"".as_slice().into();
        let expected = doc.records[0].history[0].clone();
        restore(&mut doc, &ticket).unwrap();
        assert!(doc.records[0].current.fields == expected.fields);
        assert!(doc.records[0].history[1] == expected);
    }

    #[test]
    fn both_receipt_layers_require_objects_with_unique_known_members() {
        for input in [
            r#"[{"vault":"v","owner":"o","current":"c"},"s","d"]"#,
            r#"{"target":["v","o","c"],"selected":"s","digest":"d"}"#,
            r#"{"target":{"vault":"v","owner":"o","current":"c","extra":0},"selected":"s","digest":"d"}"#,
            r#"{"target":{"vault":"v","owner":"o","current":"c"},"selected":"s","digest":"d","\u0064igest":"d"}"#,
        ] {
            assert!(serde_json::from_str::<Receipt>(input).is_err());
        }
    }
}
