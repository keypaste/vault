//! Borrow the expanded model so the writer never clones a password, blob or opaque value.
use super::{INVALID, Markers, Result, initial_id, model};
use serde::Serialize;
use std::io::Write;

#[derive(Serialize)]
pub(super) struct Document<'a> {
    id: &'a str,
    required: &'a [String],
    records: Vec<Record<'a>>,
    projects: &'a [model::Project],
    blobs: &'a [model::Blob],
    extras: &'a [model::Extra],
}

#[derive(Serialize)]
struct Record<'a> {
    id: &'static str,
    current: Revision<'a>,
    history: Vec<Revision<'a>>,
    extras: &'a [model::Extra],
}

#[derive(Serialize)]
struct Revision<'a> {
    id: &'static str,
    modified: u64,
    title: &'a str,
    fields: Vec<Field<'a>>,
    attachments: &'a [model::Attachment],
}

#[derive(Serialize)]
struct Field<'a> {
    id: &'static str,
    label: &'a str,
    kind: model::Kind,
    value: &'a str,
}

struct Writer<'a, 'b> {
    table: &'a mut &'b mut [u8],
    markers: Markers,
}

impl Writer<'_, '_> {
    fn literal(&mut self, id: &str) -> Result<&'static str> {
        let bytes = u128::from_str_radix(id, 16)
            .map_err(|_| INVALID)?
            .to_be_bytes();
        self.table.write_all(&bytes).map_err(|_| INVALID)?;
        Ok("-")
    }

    // A moved field keeps its literal ID unless the new slot reconstructs it exactly.
    fn marker(&mut self, owner: &str, slot: usize, id: &str) -> Result<&'static str> {
        match self.markers {
            Markers::Initial => Ok(""),
            Markers::Compare if initial_id(owner, slot)? == id => Ok(""),
            _ => self.literal(id),
        }
    }

    fn revision<'a>(&mut self, owner: &str, row: &'a model::Revision) -> Result<Revision<'a>> {
        let model::Revision {
            id,
            modified,
            title,
            fields,
            attachments,
        } = row;
        let id = self.marker(owner, 0, id)?;
        let mut projected = Vec::with_capacity(fields.len());
        for (
            slot,
            model::Field {
                id,
                label,
                kind,
                value,
            },
        ) in fields.iter().enumerate()
        {
            projected.push(Field {
                id: self.marker(owner, slot + 1, id)?,
                label,
                kind: *kind,
                value,
            });
        }
        Ok(Revision {
            id,
            modified: *modified,
            title,
            fields: projected,
            attachments,
        })
    }
}

pub(super) fn project<'a>(
    doc: &'a model::Vault,
    table: &mut &mut [u8],
    markers: Markers,
) -> Result<Document<'a>> {
    let model::Vault {
        id,
        required,
        records,
        projects,
        blobs,
        extras,
    } = doc;
    let mut projected = Vec::with_capacity(records.len());
    for model::Record {
        id,
        current,
        history,
        extras,
    } in records
    {
        // Every compact edit retains the displaced revision, including same-slot replacements.
        let mut out = Writer {
            table,
            markers: match markers {
                Markers::Initial if !history.is_empty() => Markers::Compare,
                _ => markers,
            },
        };
        projected.push(Record {
            id: out.literal(id)?,
            current: out.revision(id, current)?,
            history: history
                .iter()
                .map(|row| out.revision(id, row))
                .collect::<Result<_>>()?,
            extras,
        });
    }
    Ok(Document {
        id,
        required,
        records: projected,
        projects,
        blobs,
        extras,
    })
}
