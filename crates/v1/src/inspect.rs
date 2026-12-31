//! Serialize a borrowed view that exposes only the allowed metadata.
use crate::model::{Attachment, Binding, Field, Kind, Project, Record, Revision, Vault};
use serde::{Serialize, Serializer};

#[derive(Serialize)]
struct FieldInfo<'a> {
    id: &'a str,
    label: &'a str,
    kind: Kind,
}

#[derive(Serialize)]
struct RevisionInfo<'a> {
    id: &'a str,
    modified: u64,
    title: &'a str,
    #[serde(serialize_with = "fields")]
    fields: &'a [Field],
    attachments: &'a [Attachment],
}

#[derive(Serialize)]
struct RecordInfo<'a> {
    id: &'a str,
    current: RevisionInfo<'a>,
    #[serde(serialize_with = "history")]
    history: &'a [Revision],
}

#[derive(Serialize)]
struct ProjectInfo<'a> {
    id: &'a str,
    title: &'a str,
    bindings: &'a [Binding],
}

/// Serializable metadata for the whole vault. Values, bytes and settings are omitted.
#[derive(Serialize)]
pub struct Inspection<'a> {
    vault: &'a str,
    #[serde(serialize_with = "records")]
    records: &'a [Record],
    #[serde(serialize_with = "projects")]
    projects: &'a [Project],
}

fn fields<S: Serializer>(rows: &[Field], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(rows.iter().map(|f| FieldInfo {
        id: &f.id,
        label: &f.label,
        kind: f.kind,
    }))
}

fn revision(row: &Revision) -> RevisionInfo<'_> {
    RevisionInfo {
        id: &row.id,
        modified: row.modified,
        title: &row.title,
        fields: &row.fields,
        attachments: &row.attachments,
    }
}

fn history<S: Serializer>(rows: &[Revision], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(rows.iter().map(revision))
}

fn records<S: Serializer>(rows: &[Record], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(rows.iter().map(|r| RecordInfo {
        id: &r.id,
        current: revision(&r.current),
        history: &r.history,
    }))
}

fn projects<S: Serializer>(rows: &[Project], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(rows.iter().map(|p| ProjectInfo {
        id: &p.id,
        title: &p.title,
        bindings: &p.bindings,
    }))
}

pub(crate) fn describe(doc: &Vault) -> Inspection<'_> {
    Inspection {
        vault: &doc.id,
        records: &doc.records,
        projects: &doc.projects,
    }
}
