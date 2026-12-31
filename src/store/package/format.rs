//! The directory is bounded independently of the payloads it indexes.

use super::{Address, Namespace, Span};
use crate::store::MAX_OBJECT;
use crate::{INVALID, IO, Result, UNSUPPORTED, crypto};
use std::io::Read;
use std::sync::Arc;

pub(super) const MAX_OBJECTS: usize = 262_144;
const MAGIC: &[u8; 8] = b"VLTPKG\x01\x01";
const PREFIX: usize = MAGIC.len() + 32;
const HEADER: usize = PREFIX + 4 + 16 + 32 + 1 + 32;
const ROW: usize = 32 + 4;

pub(super) struct Index {
    header: [u8; HEADER],
    length: u64,
    pub(super) namespace: Namespace,
    pub(super) head: Address,
    pub(super) previous: Option<Address>,
    pub(super) objects: Vec<(Address, Span)>,
}

fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N]> {
    let (value, rest) = input.split_first_chunk::<N>().ok_or(INVALID)?;
    *input = rest;
    Ok(*value)
}

impl Index {
    pub(super) fn read(
        mut reader: impl Read,
        length: u64,
        cached: Option<&Arc<Self>>,
    ) -> Result<Arc<Self>> {
        if length < HEADER as u64 {
            return Err(INVALID);
        }
        let mut header = [0; HEADER];
        reader.read_exact(&mut header).map_err(|_| IO)?;
        if !header.starts_with(MAGIC) {
            return Err(UNSUPPORTED);
        }
        // A cooperating replacement changes the header, which commits to the whole directory.
        if let Some(index) = cached
            && index.header == header
            && index.length == length
        {
            return Ok(Arc::clone(index));
        }

        let mut fields = &header[PREFIX..];
        let count = u32::from_be_bytes(take(&mut fields)?) as usize;
        if count > MAX_OBJECTS {
            return Err(UNSUPPORTED);
        }
        let directory_size = HEADER + count * ROW;
        if count == 0 || length < (directory_size + count) as u64 {
            return Err(INVALID);
        }
        let namespace = take(&mut fields)?;
        if namespace == [0; 16] {
            return Err(INVALID);
        }
        let head = take(&mut fields)?;
        let previous = match (take::<1>(&mut fields)?, take(&mut fields)?) {
            ([0], id) if id == [0; 32] => None,
            ([1], id) => Some(id),
            _ => return Err(INVALID),
        };

        let mut directory = vec![0; directory_size];
        directory[..HEADER].copy_from_slice(&header);
        reader
            .read_exact(&mut directory[HEADER..])
            .map_err(|_| IO)?;
        if crypto::sha256(&directory[PREFIX..])? != header[MAGIC.len()..PREFIX] {
            return Err(INVALID);
        }

        let mut objects: Vec<(Address, Span)> = Vec::with_capacity(count);
        let mut offset = directory_size as u64;
        for row in directory[HEADER..].as_chunks::<ROW>().0 {
            let mut row = row.as_slice();
            let id = take(&mut row)?;
            let size = u32::from_be_bytes(take(&mut row)?);
            if !(1..=MAX_OBJECT).contains(&(size as usize))
                || objects.last().is_some_and(|(last, _)| *last >= id)
            {
                return Err(INVALID);
            }
            objects.push((id, Span { offset, size }));
            offset = offset.checked_add(u64::from(size)).ok_or(INVALID)?;
        }
        let missing = |id| objects.binary_search_by_key(&id, |&(key, _)| key).is_err();
        if offset != length || missing(head) || previous.is_some_and(missing) {
            return Err(INVALID);
        }
        Ok(Arc::new(Self {
            header,
            length,
            namespace,
            head,
            previous,
            objects,
        }))
    }

    pub(super) fn span(&self, id: &Address) -> Option<&Span> {
        let i = self
            .objects
            .binary_search_by_key(id, |&(key, _)| key)
            .ok()?;
        Some(&self.objects[i].1)
    }

    pub(super) fn same_version(&self, other: &Self) -> bool {
        self.length == other.length && self.header == other.header
    }

    pub(super) fn matches(&self, directory: &[u8]) -> bool {
        directory.starts_with(&self.header)
    }
}

pub(super) fn encode<'a>(
    namespace: Namespace,
    head: Address,
    previous: Option<Address>,
    count: usize,
    sizes: impl Iterator<Item = (&'a Address, u32)>,
) -> Result<Vec<u8>> {
    if count > MAX_OBJECTS {
        return Err(UNSUPPORTED);
    }
    let mut directory = Vec::with_capacity(HEADER + count * ROW);
    directory.extend_from_slice(MAGIC);
    directory.resize(PREFIX, 0);
    directory.extend_from_slice(&(count as u32).to_be_bytes());
    directory.extend_from_slice(&namespace);
    directory.extend_from_slice(&head);
    directory.push(u8::from(previous.is_some()));
    directory.extend_from_slice(&previous.unwrap_or_default());
    let mut has_head = false;
    for (id, size) in sizes {
        has_head |= id == &head;
        directory.extend_from_slice(id);
        directory.extend_from_slice(&size.to_be_bytes());
    }
    if !has_head {
        return Err(IO);
    }
    if directory.len() != HEADER + count * ROW {
        return Err(INVALID);
    }
    let digest = crypto::sha256(&directory[PREFIX..])?;
    directory[MAGIC.len()..PREFIX].copy_from_slice(&digest);
    Ok(directory)
}
