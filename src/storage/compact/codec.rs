//! One encrypted body holds a table of literal IDs and a zlib stream of projected JSON.
use super::{CompactVault, ID_LENGTH, Markers, initial_id, projection};
use crate::buffer::Buffer;
use crate::catalog::check_length;
use crate::storage::{EncodingSize, encoded_size};
use crate::{INVALID, LIMIT, Result, UNSUPPORTED, Vault, crypto, model};
use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};

const LENGTHS: usize = 8;
const LITERAL: usize = ID_LENGTH / 2;

pub(super) fn encode(doc: &model::Vault, expanded: usize, markers: Markers) -> Result<Buffer> {
    let mut raw = false;
    let packed = Buffer::fill(expanded, |remaining| {
        let (header, mut output) = std::mem::take(remaining)
            .split_at_mut_checked(LENGTHS)
            .ok_or(INVALID)?;
        let available = output.len();
        let view = projection::project(doc, &mut output, markers)?;
        let json = EncodingSize::UpperBound(expanded).encode(&view)?;
        drop(view);
        let table = available - output.len();
        header[..4].copy_from_slice(&(json.len() as u32).to_be_bytes());
        header[4..].copy_from_slice(&(table as u32).to_be_bytes());
        let mut z = Compress::new(Compression::new(4), true);
        let status = z
            .compress(&json, output, FlushCompress::Finish)
            .map_err(|_| INVALID)?;
        if status != Status::StreamEnd || z.total_out() as usize >= output.len() {
            raw = true;
            return Ok(());
        }
        if z.total_in() != json.len() as u64 {
            return Err(INVALID);
        }
        *remaining = &mut output[z.total_out() as usize..];
        Ok(())
    })?;
    // An expanded JSON object starts with '{'. Every possible projected length starts with zero.
    if raw {
        drop(packed);
        EncodingSize::Exact(expanded).encode(doc)
    } else {
        Ok(packed)
    }
}

pub(super) fn unpack(body: &[u8]) -> Result<(&[u8], Buffer)> {
    let (header, rest) = body.split_first_chunk::<LENGTHS>().ok_or(INVALID)?;
    let length = u32::from_be_bytes(header[..4].try_into().unwrap()) as usize;
    let table = u32::from_be_bytes(header[4..].try_into().unwrap()) as usize;
    if !(1..=LIMIT).contains(&length) || !table.is_multiple_of(LITERAL) {
        return Err(UNSUPPORTED);
    }
    let (ids, stream) = rest.split_at_checked(table).ok_or(INVALID)?;
    let mut json = Buffer::new(length)?;
    let mut z = Decompress::new(true);
    let status = z
        .decompress(stream, &mut json, FlushDecompress::Finish)
        .map_err(|_| INVALID)?;
    if status != Status::StreamEnd
        || z.total_in() != stream.len() as u64
        || z.total_out() != length as u64
    {
        return Err(INVALID);
    }
    Ok((ids, json))
}

struct Ids<'a> {
    remaining: &'a [u8],
    size: usize,
    derived: bool,
}

impl Ids<'_> {
    fn restore(&mut self, id: &mut String, recipe: Option<(&str, usize)>) -> Result<()> {
        match id.as_str() {
            "-" => {
                self.size += ID_LENGTH - 1;
                check_length(self.size)?;
                let (bytes, rest) = self
                    .remaining
                    .split_first_chunk::<LITERAL>()
                    .ok_or(INVALID)?;
                self.remaining = rest;
                *id = crypto::hex(bytes);
            }
            "" => {
                let (owner, slot) = recipe.ok_or(INVALID)?;
                self.size += ID_LENGTH;
                check_length(self.size)?;
                *id = initial_id(owner, slot)?;
                self.derived = true;
            }
            _ => return Err(INVALID),
        }
        Ok(())
    }
}

pub(super) fn decode(body: Buffer) -> Result<CompactVault> {
    let (mut doc, table): (model::Vault, Option<&[u8]>) = if body.first() == Some(&b'{') {
        (serde_json::from_slice(&body).map_err(|_| INVALID)?, None)
    } else {
        let (table, json) = unpack(&body)?;
        (
            serde_json::from_slice(&json).map_err(|_| INVALID)?,
            Some(table),
        )
    };
    let mut ids = Ids {
        remaining: table.unwrap_or_default(),
        size: encoded_size(&doc)?,
        derived: false,
    };
    let mut initial = true;
    if table.is_some() {
        for record in &mut doc.records {
            ids.restore(&mut record.id, None)?;
            let before = ids.remaining.len();
            for row in std::iter::once(&mut record.current).chain(&mut record.history) {
                ids.restore(&mut row.id, Some((&record.id, 0)))?;
                for (slot, field) in row.fields.iter_mut().enumerate() {
                    ids.restore(&mut field.id, Some((&record.id, slot + 1)))?;
                }
            }
            // Only literal markers consume table bytes. Edited records are always checked on save.
            if record.history.is_empty() && ids.remaining.len() != before {
                initial = false;
            }
        }
        if !ids.remaining.is_empty() {
            return Err(INVALID);
        }
    }
    model::validate(&doc)?;
    let mut inner = Vault::from_document(doc);
    inner.snapshot.counted(ids.size);
    let markers = if !ids.derived {
        Markers::Literal
    } else if initial {
        Markers::Initial
    } else {
        Markers::Compare
    };
    Ok(CompactVault { inner, markers })
}
