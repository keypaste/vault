//! Record and catalog serialization selected by the signed container. Never guess from plaintext.
use super::{envelope::Id, format::Bodies, record::Record};
use vault_base::json;
use vault_base::{INVALID, Result, buffer::Buffer};
use zeroize::Zeroizing;

mod body;
pub(super) mod catalog;
#[cfg(test)]
mod tests;
pub(super) mod values;

pub(super) fn check_size(format: Bodies, row: &Record) -> Result<()> {
    let data = row.contents();
    match format {
        Bodies::Json => json::encoded_size(data),
        Bodies::Cbor(profile) => body::size(profile, data),
    }
    .map(|_| ())
}

pub(super) fn encode(format: Bodies, row: &Record) -> Result<Buffer> {
    row.validate()?;
    match format {
        Bodies::Json => json::encode(row.contents()),
        Bodies::Cbor(profile) => body::encode(profile, row.contents()),
    }
}

pub(super) fn decode(
    format: Bodies,
    body: Zeroizing<Vec<u8>>,
    id: Id,
    version: Id,
) -> Result<Record> {
    let data = match format {
        Bodies::Json => serde_json::from_slice(&body).map_err(|_| INVALID)?,
        Bodies::Cbor(profile) => body::decode(profile, &body)?,
    };
    Record::from_contents(data, id, version)
}
