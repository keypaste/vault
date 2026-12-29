//! Project only the fields that a caller may see without returning vault values.
use crate::model::{Attachment, Binding, Revision, Vault};
use serde::Serialize;

#[derive(Serialize)]
struct FieldInfo<'a> {
    id: &'a str,
    label: &'a str,
    kind: &'a str,
}

#[derive(Serialize)]
struct RevisionInfo<'a> {
    id: &'a str,
    modified: u64,
    title: &'a str,
    fields: Vec<FieldInfo<'a>>,
    attachments: &'a [Attachment],
}

#[derive(Serialize)]
struct RecordInfo<'a> {
    id: &'a str,
    current: RevisionInfo<'a>,
    history: Vec<RevisionInfo<'a>>,
}

#[derive(Serialize)]
struct ProjectInfo<'a> {
    id: &'a str,
    title: &'a str,
    bindings: &'a [Binding],
}

#[derive(Serialize)]
pub(crate) struct Inspection<'a> {
    vault: &'a str,
    records: Vec<RecordInfo<'a>>,
    projects: Vec<ProjectInfo<'a>>,
}

fn revision(row: &Revision) -> RevisionInfo<'_> {
    RevisionInfo {
        id: &row.id,
        modified: row.modified,
        title: &row.title,
        attachments: &row.attachments,
        fields: row
            .fields
            .iter()
            .map(|f| FieldInfo {
                id: &f.id,
                label: &f.label,
                kind: &f.kind,
            })
            .collect(),
    }
}

pub(crate) fn describe(doc: &Vault) -> Inspection<'_> {
    Inspection {
        vault: &doc.id,
        records: doc
            .records
            .iter()
            .map(|r| RecordInfo {
                id: &r.id,
                current: revision(&r.current),
                history: r.history.iter().map(revision).collect(),
            })
            .collect(),
        projects: doc
            .projects
            .iter()
            .map(|p| ProjectInfo {
                id: &p.id,
                title: &p.title,
                bindings: &p.bindings,
            })
            .collect(),
    }
}
