#![doc = include_str!("../docs/sync.md")]

mod rows;

use std::collections::HashMap;

use crate::model::{self, Binding, Project, Record};
use crate::operations::resolve;
use crate::{BindingKey, Result, Vault, storage};
use rows::{Row, align};

/// A complete draft or the conflicts that prevented one. The inputs remain untouched.
pub enum Merge<'a> {
    Merged(Vault),
    Conflicts(Vec<Conflict<'a>>),
}

/// Borrowed IDs and assignment keys only. Treat even these names as private metadata.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Conflict<'a> {
    /// Two versions of one record diverged, even if different fields changed.
    Record(&'a str),
    /// A base record or revision was lost or rewritten, or an ID returned after a gap.
    History(&'a str),
    /// A blob disappeared or bytes differ under the same ID.
    Blob(&'a str),
    /// A project was removed, collides with another owner or has incompatible edits.
    Project(&'a str),
    /// The two sides changed one assignment differently.
    Binding(BindingKey<'a>),
    /// Combining edits would change a binding's resolution without a corresponding edit.
    Reference(BindingKey<'a>),
    /// Opaque settings changed on an existing owner, or on the vault itself (None).
    Settings(Option<&'a str>),
    /// The ordered tables cannot be combined while preserving both input orders.
    Order,
}

/// Merge two unlocked copies against the actual shared base supplied by the host.
///
/// Returns a detached [Vault] for [Vault::save_as]. No files are read or written.
/// A vault ID alone cannot establish ancestry or protect against replay.
pub fn merge<'a>(base: &'a Vault, local: &'a Vault, incoming: &'a Vault) -> Result<Merge<'a>> {
    if local.id() != base.id() || incoming.id() != base.id() {
        return Err("wrong_vault");
    }
    for input in [base, local, incoming] {
        input.snapshot.compact_size()?;
        model::validate(&input.snapshot.vault)?;
    }
    let docs = [base, local, incoming].map(|v| &v.snapshot.vault);
    let mut conflicts = Vec::new();
    if docs.iter().any(|d| d.extras != docs[0].extras) {
        conflicts.push(Conflict::Settings(None));
    }

    let (Some(records), Some(blobs), Some(projects)) = (
        align(docs.map(|d| d.records.as_slice()), |r| r.id.as_str()),
        align(docs.map(|d| d.blobs.as_slice()), |b| b.id.as_str()),
        align(docs.map(|d| d.projects.as_slice()), |p| p.id.as_str()),
    ) else {
        return Ok(Merge::Conflicts(vec![Conflict::Order]));
    };

    let mut selected = Vec::with_capacity(records.len());
    for row in records {
        match record(row) {
            Ok(item) => selected.push(item),
            Err(conflict) => conflicts.push(conflict),
        }
    }
    for row in &blobs {
        let [old, a, b] = row.versions;
        if (old.is_some() && (a.is_none() || b.is_none()))
            || row
                .versions
                .into_iter()
                .flatten()
                .any(|blob| blob != row.item)
        {
            conflicts.push(Conflict::Blob(&row.item.id));
        }
    }
    if !conflicts.is_empty() {
        return Ok(Merge::Conflicts(conflicts));
    }

    let targets = docs.map(|d| owners(d.records.iter(), d.projects.iter()));
    let combined = owners(
        selected.iter().copied(),
        projects.iter().map(|row| row.item),
    );
    let mut merged_projects = Vec::with_capacity(projects.len());
    for row in projects {
        if let Some(item) = project(base.id(), row, &targets, &combined, &mut conflicts) {
            merged_projects.push(item);
        }
    }
    if !conflicts.is_empty() {
        return Ok(Merge::Conflicts(conflicts));
    }

    let document = model::Vault {
        id: base.id().to_owned(),
        required: vec![],
        records: selected.into_iter().cloned().collect(),
        projects: merged_projects,
        blobs: blobs.into_iter().map(|row| row.item.clone()).collect(),
        extras: docs[0].extras.clone(),
    };
    model::validate(&document)?;
    let bytes = storage::encoded_size(&document)?;
    let mut merged = Vault::from_document(document);
    merged.snapshot.counted(bytes);
    Ok(Merge::Merged(merged))
}

// Newest first. Compare every displaced row, including the old current revision.
fn extends(new: &Record, old: &Record) -> bool {
    let count = new.history.len().saturating_sub(old.history.len());
    let (added, retained) = new.history.split_at(count);
    retained == old.history && added.last().unwrap_or(&new.current) == &old.current
}

// A new revision must not revive a deleted identity, even inside a longer shared chain.
fn revives_id(new: &Record, base: &Record) -> bool {
    let added = new.history.len() - base.history.len();
    if added == 0 {
        return false;
    }
    let mut fields = HashMap::new();
    let mut files = HashMap::new();
    for (index, row) in std::iter::once(&new.current)
        .chain(&new.history)
        .enumerate()
    {
        let gap = |last: Option<usize>| last.is_some_and(|i| i < added && i + 1 < index);
        if row.fields.iter().any(|f| gap(fields.insert(&f.id, index)))
            || row
                .attachments
                .iter()
                .any(|f| gap(files.insert(&f.id, index)))
        {
            return true;
        }
    }
    false
}

fn record<'a>(row: Row<'a, Record>) -> std::result::Result<&'a Record, Conflict<'a>> {
    let id = row.item.id.as_str();
    match row.versions {
        [Some(base), Some(a), Some(b)] => {
            if base.extras != a.extras || base.extras != b.extras {
                return Err(Conflict::Settings(Some(id)));
            }
            if !extends(a, base) || !extends(b, base) {
                return Err(Conflict::History(id));
            }
            let tip = if extends(a, b) {
                a
            } else if extends(b, a) {
                b
            } else {
                return Err(Conflict::Record(id));
            };
            if revives_id(tip, base) {
                return Err(Conflict::History(id));
            }
            Ok(tip)
        }
        [Some(_), ..] => Err(Conflict::History(id)),
        [None, Some(a), Some(b)] if a != b => Err(Conflict::Record(id)),
        _ => Ok(row.item),
    }
}

// Both kinds of owner reserve IDs, even when a binding to that ID cannot resolve.
type Owners<'a> = HashMap<&'a str, Option<&'a Record>>;

fn owners<'a>(
    records: impl Iterator<Item = &'a Record>,
    projects: impl Iterator<Item = &'a Project>,
) -> Owners<'a> {
    let mut owners: Owners<'_> = projects.map(|p| (p.id.as_str(), None)).collect();
    // Keep the record visible so project selection detects cross-copy owner collisions.
    for record in records {
        owners.insert(&record.id, Some(record));
    }
    owners
}

fn compatible(
    binding: &Binding,
    versions: [Option<&Binding>; 3],
    sources: &[Owners<'_>; 3],
    combined: &Owners<'_>,
) -> bool {
    let status = |owners: &Owners<'_>| match owners.get(binding.owner.as_str()) {
        Some(None) => Some("project"),
        record => resolve(binding, record.copied().flatten()).err(),
    };
    let merged = status(combined);
    if versions[0] == Some(binding) {
        // A normal field deletion can break an old link. Never reconnect a broken one.
        let original = status(&sources[0]);
        original.is_none() || original == merged
    } else {
        versions
            .into_iter()
            .zip(sources)
            .all(|(source, owners)| source != Some(binding) || status(owners) == merged)
    }
}

fn choice<T: Copy + Eq>([base, a, b]: [T; 3]) -> Option<T> {
    if a == b || b == base {
        Some(a)
    } else if a == base {
        Some(b)
    } else {
        None
    }
}

fn project<'a>(
    vault: &'a str,
    row: Row<'a, Project>,
    sources: &[Owners<'a>; 3],
    combined: &Owners<'a>,
    conflicts: &mut Vec<Conflict<'a>>,
) -> Option<Project> {
    let id = row.item.id.as_str();
    let title = match row.versions {
        _ if combined[id].is_some() => None,
        [Some(base), Some(a), Some(b)] => {
            if a.extras != base.extras || b.extras != base.extras {
                conflicts.push(Conflict::Settings(Some(id)));
                return None;
            }
            choice([&base.title, &a.title, &b.title])
        }
        [Some(_), ..] => None,
        [None, Some(a), Some(b)] if a != b => None,
        _ => Some(&row.item.title),
    };
    let lists = row
        .versions
        .map(|p| p.map_or(&[][..], |p| p.bindings.as_slice()));
    let (Some(title), Some(bindings)) = (
        title,
        align(lists, |b| (b.stage.as_str(), b.variable.as_str())),
    ) else {
        conflicts.push(Conflict::Project(id));
        return None;
    };

    let mut merged = Vec::with_capacity(bindings.len());
    for row in bindings {
        let key = BindingKey {
            vault,
            project: id,
            stage: &row.item.stage,
            variable: &row.item.variable,
        };
        match choice(row.versions) {
            None => conflicts.push(Conflict::Binding(key)),
            Some(None) => {}
            Some(Some(binding)) if compatible(binding, row.versions, sources, combined) => {
                merged.push(binding.clone());
            }
            Some(Some(_)) => conflicts.push(Conflict::Reference(key)),
        }
    }
    Some(Project {
        id: id.to_owned(),
        title: title.clone(),
        bindings: merged,
        extras: row.item.extras.clone(),
    })
}

#[cfg(test)]
mod tests;
