use super::{
    codes::{field_code, item_code},
    login,
};
use crate::scoped::{
    envelope::Id,
    format::CborBody,
    metadata::{FieldInfo, Metadata, Origin},
    record::Contents,
    wire::values::search,
};
use keypaste_cbor::{Encoder, Result};

fn optional<T>(
    e: &mut Encoder<'_>,
    value: Option<T>,
    write: impl FnOnce(&mut Encoder<'_>, T) -> Result<()>,
) -> Result<()> {
    match value {
        None => e.null(),
        Some(v) => write(e, v),
    }
}

fn id(e: &mut Encoder<'_>, value: Id) -> Result<()> {
    e.bytes(value.bytes())
}

fn seconds(e: &mut Encoder<'_>, value: i64) -> Result<()> {
    // ZigZag keeps signed Unix seconds within the unsigned CBOR subset.
    e.uint(((value as u64) << 1) ^ ((value >> 63) as u64))
}

fn origin(e: &mut Encoder<'_>, value: &Origin) -> Result<()> {
    e.array(2)?;
    e.text(&value.supplier)?;
    seconds(e, value.supplied_at)
}

fn labels(e: &mut Encoder<'_>, values: &[String]) -> Result<()> {
    e.array(values.len())?;
    for label in values {
        e.text(label)?;
    }
    Ok(())
}

fn metadata(e: &mut Encoder<'_>, v: &Metadata) -> Result<()> {
    if v == &Metadata::default() {
        return e.null();
    }
    e.array(11)?;
    e.uint(item_code(v.kind))?;
    optional(e, v.creator.as_ref(), origin)?;
    optional(e, v.folder, id)?;
    optional(e, v.created_at, seconds)?;
    optional(e, v.modified_at, seconds)?;
    optional(e, v.expires_at, seconds)?;
    optional(e, v.trash, |e, t| {
        e.array(2)?;
        optional(e, t.deleted_at, seconds)?;
        optional(e, t.original_folder, id)
    })?;
    optional(e, v.project, id)?;
    optional(e, v.external_id.as_deref(), |e, s| e.text(s))?;
    labels(e, &v.former_names)?;
    labels(e, &v.retired_ids)
}

fn field_info(e: &mut Encoder<'_>, v: &FieldInfo) -> Result<()> {
    if v == &FieldInfo::default() {
        return e.null();
    }
    e.array(6)?;
    e.uint(field_code(v.kind))?;
    e.boolean(v.protected)?;
    e.boolean(v.inferred)?;
    optional(e, v.origin.as_ref(), origin)?;
    optional(e, v.reference, |e, r| {
        e.array(3)?;
        id(e, r.group)?;
        id(e, r.record)?;
        optional(e, r.field, id)
    })?;
    optional(e, v.external_id.as_deref(), |e, s| e.text(s))
}

pub(super) fn record(e: &mut Encoder<'_>, profile: CborBody, row: &Contents) -> Result<()> {
    e.array(7)?;
    if profile == CborBody::CompactLogin
        && let Some(login) = login::fields(row)
    {
        e.uint(login.tag)?;
        id(e, row.id)?;
        if login.tag == login::SIMPLE {
            e.text(&row.search.title)?;
            e.text(login.username)?;
        } else {
            search(e, &row.search)?;
            e.array(3)?;
            metadata(e, &row.metadata)?;
            field_info(e, &login.user.info)?;
            field_info(e, &login.password.info)?;
        }
        e.bytes(login.password.value.as_bytes())?;
        id(e, login.user.id)?;
        return id(e, login.password.id);
    }
    id(e, row.id)?;
    search(e, &row.search)?;
    metadata(e, &row.metadata)?;
    e.array(row.fields.len())?;
    for f in &row.fields {
        e.array(4)?;
        id(e, f.id)?;
        e.text(&f.label)?;
        e.bytes(f.value.as_bytes())?;
        field_info(e, &f.info)?;
    }
    e.array(row.names.len())?;
    for n in &row.names {
        e.array(2)?;
        id(e, n.id)?;
        labels(e, &n.labels)?;
    }
    e.boolean(row.names_withheld)?;
    e.array(row.files.len())?;
    for f in &row.files {
        e.array(2)?;
        e.text(&f.name)?;
        f.ticket.encode_file(e)?;
    }
    Ok(())
}
