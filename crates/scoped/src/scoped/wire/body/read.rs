use super::{
    codes::{field_type, item_kind},
    login,
};
use crate::scoped::{
    attachment::{Attachment, MAX_FILES},
    envelope::Id,
    format::CborBody,
    metadata::{FieldInfo, MAX_ALIASES, MAX_RETIRED, Metadata, Origin, Reference, Trash},
    record::{Contents, Field, MAX_FIELDS, Names},
    search::Search,
    version::Ticket,
    wire::values::{fixed, list, read_search, term},
};
use keypaste_cbor::Decoder;
use vault_base::data::Binary;
use vault_base::{INVALID, Result};

fn shape(d: &mut Decoder<'_>, count: usize) -> Result<()> {
    if d.array() != Ok(count) {
        return Err(INVALID);
    }
    Ok(())
}

fn many<T>(
    d: &mut Decoder<'_>,
    max: usize,
    mut read: impl FnMut(&mut Decoder<'_>) -> Result<T>,
) -> Result<Vec<T>> {
    let count = list(d, max)?;
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        values.push(read(d)?);
    }
    Ok(values)
}

fn optional<T>(
    d: &mut Decoder<'_>,
    read: impl FnOnce(&mut Decoder<'_>) -> Result<T>,
) -> Result<Option<T>> {
    if d.is_null() {
        d.null().map_err(|_| INVALID)?;
        Ok(None)
    } else {
        read(d).map(Some)
    }
}

fn compact<T: Default + Eq>(
    d: &mut Decoder<'_>,
    read: impl FnOnce(&mut Decoder<'_>) -> Result<T>,
) -> Result<T> {
    match optional(d, read)? {
        None => Ok(T::default()),
        Some(v) if v == T::default() => Err(INVALID),
        Some(v) => Ok(v),
    }
}

fn id(d: &mut Decoder<'_>) -> Result<Id> {
    Id::from_bytes(fixed(d)?.0)
}

fn seconds(d: &mut Decoder<'_>) -> Result<i64> {
    let value = d.uint().map_err(|_| INVALID)?;
    Ok(((value >> 1) as i64) ^ -((value & 1) as i64))
}

fn origin(d: &mut Decoder<'_>) -> Result<Origin> {
    shape(d, 2)?;
    Ok(Origin {
        supplier: term(d)?,
        supplied_at: seconds(d)?,
    })
}

fn metadata(d: &mut Decoder<'_>) -> Result<Metadata> {
    shape(d, 11)?;
    Ok(Metadata {
        kind: item_kind(d.uint().map_err(|_| INVALID)?)?,
        creator: optional(d, origin)?,
        folder: optional(d, id)?,
        created_at: optional(d, seconds)?,
        modified_at: optional(d, seconds)?,
        expires_at: optional(d, seconds)?,
        trash: optional(d, |d| {
            shape(d, 2)?;
            Ok(Trash {
                deleted_at: optional(d, seconds)?,
                original_folder: optional(d, id)?,
            })
        })?,
        project: optional(d, id)?,
        external_id: optional(d, term)?,
        former_names: many(d, MAX_ALIASES, term)?,
        retired_ids: many(d, MAX_RETIRED, term)?,
    })
}

fn field_info(d: &mut Decoder<'_>) -> Result<FieldInfo> {
    shape(d, 6)?;
    Ok(FieldInfo {
        kind: field_type(d.uint().map_err(|_| INVALID)?)?,
        protected: d.boolean().map_err(|_| INVALID)?,
        inferred: d.boolean().map_err(|_| INVALID)?,
        origin: optional(d, origin)?,
        reference: optional(d, |d| {
            shape(d, 3)?;
            Ok(Reference {
                group: id(d)?,
                record: id(d)?,
                field: optional(d, id)?,
            })
        })?,
        external_id: optional(d, term)?,
    })
}

fn read_login(d: &mut Decoder<'_>, tag: u64) -> Result<Contents> {
    let record = id(d)?;
    let (search, metadata, user_info, password_info) = if tag == login::SIMPLE {
        let mut search = Search::new(term(d)?);
        search.usernames.push(term(d)?);
        (
            search,
            Metadata::default(),
            FieldInfo::default(),
            FieldInfo::default(),
        )
    } else {
        let search = read_search(d)?;
        shape(d, 3)?;
        (
            search,
            compact(d, metadata)?,
            compact(d, field_info)?,
            compact(d, field_info)?,
        )
    };
    let [username] = search.usernames.as_slice() else {
        return Err(INVALID);
    };
    let user_value = Binary::from(username.as_bytes());
    let password = Binary::from(d.bytes().map_err(|_| INVALID)?);
    let row = Contents {
        id: record,
        search,
        metadata,
        fields: vec![
            Field {
                id: id(d)?,
                label: login::USERNAME.into(),
                value: user_value,
                info: user_info,
            },
            Field {
                id: id(d)?,
                label: login::PASSWORD.into(),
                value: password,
                info: password_info,
            },
        ],
        names: vec![],
        names_withheld: false,
        files: vec![],
    };
    if login::fields(&row).is_none_or(|actual| actual.tag != tag) {
        return Err(INVALID);
    }
    Ok(row)
}

pub(super) fn record(d: &mut Decoder<'_>, profile: CborBody) -> Result<Contents> {
    shape(d, 7)?;
    if profile == CborBody::CompactLogin {
        // A full record starts with the record ID as a byte string.
        match d.uint() {
            Ok(tag @ (login::SIMPLE | login::DETAILED)) => return read_login(d, tag),
            Err(keypaste_cbor::Error::UnexpectedType) => {}
            _ => return Err(INVALID),
        }
    }
    let row = Contents {
        id: id(d)?,
        search: read_search(d)?,
        metadata: compact(d, metadata)?,
        fields: many(d, MAX_FIELDS, |d| {
            shape(d, 4)?;
            Ok(Field {
                id: id(d)?,
                label: term(d)?,
                value: Binary::from(d.bytes().map_err(|_| INVALID)?),
                info: compact(d, field_info)?,
            })
        })?,
        names: many(d, MAX_RETIRED, |d| {
            shape(d, 2)?;
            Ok(Names {
                id: id(d)?,
                labels: many(d, MAX_ALIASES, term)?,
            })
        })?,
        names_withheld: d.boolean().map_err(|_| INVALID)?,
        files: many(d, MAX_FILES, |d| {
            shape(d, 2)?;
            Ok(Attachment {
                name: term(d)?,
                ticket: Ticket::decode_file(d)?,
            })
        })?,
    };
    if profile == CborBody::CompactLogin && login::fields(&row).is_some() {
        return Err(INVALID);
    }
    Ok(row)
}
