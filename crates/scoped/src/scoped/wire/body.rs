//! Deterministic CBOR record bodies. The model validates semantics after decoding.
mod codes;
mod login;
mod read;
mod write;

use crate::scoped::{format::CborBody, record::Contents};
use keypaste_cbor::{Decoder, Encoder};
use vault_base::{INVALID, LIMIT, Result, UNSUPPORTED, buffer::Buffer};

pub(super) fn size(profile: CborBody, row: &Contents) -> Result<usize> {
    let mut e = Encoder::sizing();
    write::record(&mut e, profile, row).map_err(|_| INVALID)?;
    let len = e.finish().map_err(|_| INVALID)?;
    if len > LIMIT {
        return Err(UNSUPPORTED);
    }
    Ok(len)
}

pub(super) fn encode(profile: CborBody, row: &Contents) -> Result<Buffer> {
    let len = size(profile, row)?;
    let mut bytes = Buffer::new(len)?;
    let mut e = Encoder::new(&mut bytes);
    write::record(&mut e, profile, row).map_err(|_| INVALID)?;
    if e.finish() != Ok(len) {
        return Err(INVALID);
    }
    Ok(bytes)
}

pub(super) fn decode(profile: CborBody, bytes: &[u8]) -> Result<Contents> {
    if bytes.len() > LIMIT {
        return Err(UNSUPPORTED);
    }
    let mut d = Decoder::new(bytes);
    let row = read::record(&mut d, profile)?;
    d.finish().map_err(|_| INVALID)?;
    Ok(row)
}
