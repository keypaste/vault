//! Encode the catalog message under the exact profile selected by its header.
use super::values::{fixed, list};
use crate::scoped::{
    authority::Checkpoint,
    catalog::{Catalog, Grant, MAX_GROUPS},
    envelope::{Id, Scope},
    format::Format,
};
use keypaste_cbor::{Decoder, Encoder};
use vault_base::{INVALID, LIMIT, Result, UNSUPPORTED};

fn write_cbor(value: &Catalog, e: &mut Encoder<'_>) -> keypaste_cbor::Result<()> {
    e.array(5)?;
    e.bytes(value.owner.bytes())?;
    e.bytes(value.vault.bytes())?;
    e.bytes(&value.personal.0)?;
    e.bytes(&value.signer.0)?;
    e.array(value.grants.len())?;
    for grant in &value.grants {
        e.array(4)?;
        e.bytes(grant.scope.group.bytes())?;
        e.uint(grant.scope.generation)?;
        e.bytes(&grant.checkpoint.digest())?;
        e.bytes(&grant.wrapped.0)?;
    }
    Ok(())
}

fn read_cbor(format: Format, body: &[u8], writer: [u8; 32]) -> Result<Catalog> {
    let mut d = Decoder::new(body);
    if d.array() != Ok(5) {
        return Err(INVALID);
    }
    let owner = Id::from_bytes(fixed(&mut d)?.0)?;
    let vault = Id::from_bytes(fixed(&mut d)?.0)?;
    let personal = fixed(&mut d)?;
    let signer = fixed(&mut d)?;
    let count = list(&mut d, MAX_GROUPS)?;
    let mut grants = Vec::with_capacity(count);
    for _ in 0..count {
        if d.array() != Ok(4) {
            return Err(INVALID);
        }
        grants.push(Grant {
            scope: Scope {
                owner,
                vault,
                group: Id::from_bytes(fixed(&mut d)?.0)?,
                generation: d.uint().map_err(|_| INVALID)?,
            },
            checkpoint: Checkpoint::from_parts(fixed(&mut d)?.0, writer),
            wrapped: fixed(&mut d)?,
        });
    }
    d.finish().map_err(|_| INVALID)?;
    Ok(Catalog {
        format,
        owner,
        vault,
        personal,
        signer,
        grants,
    })
}

pub(in crate::scoped) fn message(value: &Catalog) -> Result<Vec<u8>> {
    let header = value.format.catalog();
    let packet = if value.format.has_cbor_catalog() {
        let mut size = Encoder::sizing();
        write_cbor(value, &mut size).map_err(|_| INVALID)?;
        let len = size.finish().map_err(|_| INVALID)?;
        if len > LIMIT - header.len() - 64 {
            return Err(UNSUPPORTED);
        }
        let mut bytes = Vec::with_capacity(header.len() + len + 64);
        bytes.extend_from_slice(header);
        bytes.resize(header.len() + len, 0);
        let mut e = Encoder::new(&mut bytes[header.len()..]);
        write_cbor(value, &mut e).map_err(|_| INVALID)?;
        if e.finish() != Ok(len) {
            return Err(INVALID);
        }
        bytes
    } else {
        let mut bytes = header.to_vec();
        serde_json::to_writer(&mut bytes, value).map_err(|_| INVALID)?;
        bytes
    };
    Ok(packet)
}

pub(in crate::scoped) fn decode(format: Format, body: &[u8], writer: [u8; 32]) -> Result<Catalog> {
    let catalog = if format.has_cbor_catalog() {
        read_cbor(format, body, writer)?
    } else {
        let mut value: Catalog = serde_json::from_slice(body).map_err(|_| INVALID)?;
        value.format = format;
        if serde_json::to_vec(&value).map_err(|_| INVALID)? != body {
            return Err(INVALID);
        }
        value
    };
    Ok(catalog)
}
