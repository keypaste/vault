//! Bounded reads, private uploads and sequential writes to the immutable part of a log.

use crate::store::common::MAX_OBJECT;
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use vault_base::{INVALID, IO, Result, UNSUPPORTED, crypto};

pub(super) type Digest = [u8; 32];
pub(super) const FIRST_BYTE: u64 = 8192;

pub(super) fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N]> {
    let (value, rest) = input.split_first_chunk().ok_or(INVALID)?;
    *input = rest;
    Ok(*value)
}

pub(super) fn read_at(mut file: &File, offset: u64, bytes: &mut [u8]) -> Result<()> {
    file.seek(SeekFrom::Start(offset)).map_err(|_| IO)?;
    file.read_exact(bytes).map_err(|_| IO)
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct Span {
    pub(super) offset: u64,
    pub(super) size: u32,
}

impl Span {
    pub(super) fn end(self) -> Result<u64> {
        self.offset.checked_add(self.size.into()).ok_or(INVALID)
    }

    pub(super) fn encode(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.offset.to_be_bytes());
        out.extend_from_slice(&self.size.to_be_bytes());
    }

    pub(super) fn decode(input: &mut &[u8], limit: usize, before: u64) -> Result<Self> {
        Self::within(input, limit, FIRST_BYTE..before)
    }

    pub(super) fn staged(input: &mut &[u8], before: u64) -> Result<Self> {
        Self::within(input, MAX_OBJECT, 0..before)
    }

    fn within(input: &mut &[u8], limit: usize, bounds: std::ops::Range<u64>) -> Result<Self> {
        let span = Self {
            offset: u64::from_be_bytes(take(input)?),
            size: u32::from_be_bytes(take(input)?),
        };
        if span.offset < bounds.start
            || !(1..=limit).contains(&(span.size as usize))
            || span.end()? > bounds.end
        {
            return Err(INVALID);
        }
        Ok(span)
    }

    pub(super) fn read(self, file: &File, digest: &Digest) -> Result<Vec<u8>> {
        let mut bytes = vec![0; self.size as usize];
        read_at(file, self.offset, &mut bytes)?;
        if crypto::sha256(&bytes)? != *digest {
            return Err(INVALID);
        }
        Ok(bytes)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Block {
    pub(super) span: Span,
    pub(super) digest: Digest,
}

impl Block {
    pub(super) fn encode(self, out: &mut Vec<u8>) {
        self.span.encode(out);
        out.extend_from_slice(&self.digest);
    }

    pub(super) fn decode(input: &mut &[u8], limit: usize, before: u64) -> Result<Self> {
        Ok(Self {
            span: Span::decode(input, limit, before)?,
            digest: take(input)?,
        })
    }
}

pub(super) struct Appender<'a> {
    file: BufWriter<&'a File>,
    pub(super) end: u64,
}

impl<'a> Appender<'a> {
    pub(super) fn new(mut file: &'a File, end: u64) -> Result<Self> {
        file.seek(SeekFrom::Start(end)).map_err(|_| IO)?;
        Ok(Self {
            file: BufWriter::with_capacity(64 * 1024, file),
            end,
        })
    }

    pub(super) fn write(&mut self, bytes: &[u8]) -> Result<Span> {
        let span = Span {
            offset: self.end,
            size: bytes.len().try_into().map_err(|_| UNSUPPORTED)?,
        };
        self.end = span.end()?;
        self.file.write_all(bytes).map_err(|_| IO)?;
        Ok(span)
    }

    pub(super) fn finish(mut self) -> Result<()> {
        self.file.flush().map_err(|_| IO)
    }
}
