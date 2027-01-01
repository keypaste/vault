//! Deterministic CBOR for the signed root, current rows and revision references.
use super::{BLOCK, Root, writers::PageWriters};
use crate::scoped::{
    authority::Checkpoint,
    envelope::{Bytes, Id, OVERHEAD},
    format::Pages,
    index::{Entry, MAX_ALTERNATIVES, MAX_ROWS, Prior},
    version::Ticket,
    wire::values::{fixed, list, read_search, search},
};
use keypaste_cbor::{Decoder, Encoder, Result as Encoded};
use vault_base::{INVALID, LIMIT, Result, UNSUPPORTED};
use zeroize::Zeroizing;

fn size(write: &impl Fn(&mut Encoder<'_>) -> Encoded<()>) -> Result<usize> {
    let mut e = Encoder::sizing();
    write(&mut e).map_err(|_| INVALID)?;
    e.finish().map_err(|_| INVALID)
}

pub(in crate::scoped) fn encode(
    write: impl Fn(&mut Encoder<'_>) -> Encoded<()>,
) -> Result<Zeroizing<Vec<u8>>> {
    encode_sized(size(&write)?, write)
}

fn encode_sized(
    len: usize,
    write: impl FnOnce(&mut Encoder<'_>) -> Encoded<()>,
) -> Result<Zeroizing<Vec<u8>>> {
    if len > LIMIT - OVERHEAD {
        return Err(UNSUPPORTED);
    }
    let mut bytes = Zeroizing::new(vec![0; len]);
    let mut e = Encoder::new(&mut bytes);
    write(&mut e).map_err(|_| INVALID)?;
    if e.finish() != Ok(len) {
        return Err(INVALID);
    }
    Ok(bytes)
}

fn short(d: &mut Decoder<'_>) -> Result<u16> {
    u16::try_from(d.uint().map_err(|_| INVALID)?).map_err(|_| UNSUPPORTED)
}

pub(in crate::scoped) fn write_pin(e: &mut Encoder<'_>, pin: Option<Checkpoint>) -> Encoded<()> {
    if let Some(pin) = pin {
        e.array(2)?;
        e.bytes(&pin.digest())?;
        e.bytes(&pin.writer())
    } else {
        e.null()
    }
}

pub(in crate::scoped) fn pin(d: &mut Decoder<'_>) -> Result<Option<Checkpoint>> {
    if d.is_null() {
        d.null().map_err(|_| INVALID)?;
        return Ok(None);
    }
    if d.array() != Ok(2) {
        return Err(INVALID);
    }
    Ok(Some(Checkpoint::from_parts(fixed(d)?.0, fixed(d)?.0)))
}

pub(super) fn root(root: &Root) -> Result<Zeroizing<Vec<u8>>> {
    encode(|e| {
        e.array(5)?;
        write_pin(e, root.previous)?;
        write_pin(e, root.merged)?;
        e.bytes(root.operation.bytes())?;
        e.bytes(&root.authority.0)?;
        e.array(root.pages.len())?;
        for address in &root.pages {
            e.bytes(&address.0)?;
        }
        Ok(())
    })
}

pub(super) fn read_root(bytes: &[u8]) -> Result<Root> {
    let mut d = Decoder::new(bytes);
    if d.array() != Ok(5) {
        return Err(INVALID);
    }
    let previous = pin(&mut d)?;
    let merged = pin(&mut d)?;
    let operation = Id::from_bytes(fixed(&mut d)?.0)?;
    let authority = fixed(&mut d)?;
    let pages = (0..list(&mut d, MAX_ROWS)?)
        .map(|_| fixed(&mut d))
        .collect::<Result<_>>()?;
    d.finish().map_err(|_| INVALID)?;
    Ok(Root {
        previous,
        merged,
        operation,
        authority,
        pages,
    })
}

fn write_ticket(
    e: &mut Encoder<'_>,
    ticket: &Ticket,
    writers: &mut Option<PageWriters>,
) -> Encoded<()> {
    let reference = match writers {
        Some(table) => table
            .reference(Bytes(ticket.writer()))
            .map_err(|_| keypaste_cbor::Error::UnexpectedType)?,
        None => None,
    };
    ticket.encode_index(e, reference)
}

fn read_ticket(d: &mut Decoder<'_>, writers: &mut Option<PageWriters>) -> Result<Ticket> {
    Ticket::decode_index(d, |d| {
        let Some(table) = writers else {
            return fixed(d);
        };
        match d.uint() {
            Ok(index) => table.lookup(index),
            Err(keypaste_cbor::Error::UnexpectedType) => {
                let key = fixed(d)?;
                if table.reference(key)?.is_some() {
                    return Err(INVALID);
                }
                Ok(key)
            }
            Err(_) => Err(INVALID),
        }
    })
}

fn row(
    e: &mut Encoder<'_>,
    entry: &Entry,
    measure: bool,
    writers: &mut Option<PageWriters>,
) -> Encoded<()> {
    e.array(8)?;
    write_ticket(e, &entry.current, writers)?;
    search(e, &entry.search)?;
    e.boolean(entry.trashed)?;
    e.array(entry.alternatives.len())?;
    for t in &entry.alternatives {
        write_ticket(e, t, writers)?;
    }
    e.array(1 + entry.alternatives.len())?;
    for i in 0..=entry.alternatives.len() {
        e.uint(entry.depth(entry.history.len() + i) as u64)?;
    }
    let past = entry.past_len();
    e.uint(past as u64)?;
    e.uint(entry.next_depth() as u64)?;
    let count = past.div_ceil(BLOCK);
    e.array(count)?;
    if measure {
        // The staged addresses will have the same fixed width.
        for _ in 0..count {
            e.bytes(&[0; 32])?;
        }
    } else {
        if !entry.history.is_empty() || count != entry.prior.blocks.len() {
            return Err(keypaste_cbor::Error::Incomplete);
        }
        for address in entry.prior.blocks.iter() {
            e.bytes(&address.0)?;
        }
    }
    Ok(())
}

pub(in crate::scoped) fn row_cost(entry: &Entry) -> Result<usize> {
    // Admission charges every writer in full, independent of page boundaries.
    size(&|e| row(e, entry, true, &mut None))
}

fn read_row(
    d: &mut Decoder<'_>,
    profile: Pages,
    writers: &mut Option<PageWriters>,
) -> Result<Entry> {
    if d.array() != Ok(8) {
        return Err(INVALID);
    }
    let current = read_ticket(d, writers)?;
    let search = read_search(d)?;
    let trashed = d.boolean().map_err(|_| INVALID)?;
    let alternatives = (0..list(d, MAX_ALTERNATIVES)?)
        .map(|_| read_ticket(d, writers))
        .collect::<Result<Vec<_>>>()?;
    if d.array() != Ok(1 + alternatives.len()) {
        return Err(INVALID);
    }
    let first = short(d)?;
    let mut depths = Vec::new();
    if !alternatives.is_empty() {
        depths.reserve_exact(1 + alternatives.len());
        depths.push(first);
        for _ in &alternatives {
            depths.push(short(d)?);
        }
    }
    let count = short(d)? as usize;
    let next = short(d)?;
    if (count == 0) != (next == 0) || next as usize > count {
        return Err(INVALID);
    }
    if alternatives.is_empty() && first != next {
        return Err(INVALID);
    }
    if depths.iter().all(|&depth| depth == next) {
        depths = Vec::new();
    }
    let n = count.div_ceil(BLOCK);
    if d.array() != Ok(n) {
        return Err(INVALID);
    }
    let blocks = if n == 0 {
        Default::default()
    } else {
        (0..n).map(|_| fixed(d)).collect::<Result<Vec<_>>>()?.into()
    };
    Ok(Entry {
        current,
        search,
        trashed,
        alternatives,
        depths,
        history: vec![],
        prior: Prior {
            profile: if count == 0 {
                Pages::default()
            } else {
                profile
            },
            count,
            next,
            blocks,
        },
    })
}

#[cfg(test)]
pub(in crate::scoped) fn page(entries: &[Entry]) -> Result<Zeroizing<Vec<u8>>> {
    page_for(Pages::Scoped4, entries)
}

#[cfg(test)]
pub(super) fn page_for(profile: Pages, entries: &[Entry]) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = entries
        .iter()
        .try_fold(0, |total, entry| row_cost(entry).map(|n| total + n))?;
    page_with_size(profile, entries, bytes)
}

pub(in crate::scoped) fn page_with_size(
    profile: Pages,
    entries: &[Entry],
    row_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    if !(1..=BLOCK).contains(&entries.len())
        || entries
            .iter()
            .any(|row| row.alternatives.len() > MAX_ALTERNATIVES)
    {
        return Err(INVALID);
    }
    let header = if entries.len() < 24 { 1 } else { 2 };
    let mut len = row_bytes.checked_add(header).ok_or(UNSUPPORTED)?;
    // Admission already measured every row. Only repeated writer slots change width.
    if let Some(mut table) = PageWriters::for_page(profile) {
        let full = size(&|e| e.bytes(&[0; 32]))?;
        for ticket in entries.iter().flat_map(Entry::tips) {
            if let Some(index) = table.reference(Bytes(ticket.writer()))? {
                let saved = full - size(&|e| e.uint(index as u64))?;
                len = len.checked_sub(saved).ok_or(INVALID)?;
            }
        }
    }
    encode_sized(len, |e| {
        let mut writers = PageWriters::for_page(profile);
        e.array(entries.len())?;
        for entry in entries {
            row(e, entry, false, &mut writers)?;
        }
        Ok(())
    })
}

pub(in crate::scoped) fn read_page(
    profile: Pages,
    bytes: &[u8],
    rows: &mut Vec<Entry>,
) -> Result<()> {
    let mut d = Decoder::new(bytes);
    let n = list(&mut d, BLOCK.min(MAX_ROWS - rows.len()))?;
    if n == 0 {
        return Err(INVALID);
    }
    if rows.is_empty() {
        // A one-row group need not allocate room for several large entries.
        rows.reserve_exact(n);
    }
    let mut writers = PageWriters::for_page(profile);
    for _ in 0..n {
        rows.push(read_row(&mut d, profile, &mut writers)?);
    }
    d.finish().map_err(|_| INVALID)
}

pub(in crate::scoped) fn history(
    profile: Pages,
    items: &[(&Ticket, u16)],
) -> Result<Zeroizing<Vec<u8>>> {
    if !(1..=BLOCK).contains(&items.len()) {
        return Err(INVALID);
    }
    encode(|e| {
        let mut writers = PageWriters::for_page(profile);
        e.array(items.len())?;
        for (ticket, depth) in items {
            e.array(2)?;
            write_ticket(e, ticket, &mut writers)?;
            e.uint(*depth as u64)?;
        }
        Ok(())
    })
}

pub(super) fn read_history(
    profile: Pages,
    bytes: &[u8],
    record: Id,
    expected: usize,
) -> Result<Vec<(Ticket, u16)>> {
    let mut past = Vec::with_capacity(expected.min(BLOCK));
    visit_history(profile, bytes, record, expected, |ticket, depth| {
        past.push((ticket, depth));
        Ok(())
    })?;
    Ok(past)
}

pub(super) fn visit_history(
    profile: Pages,
    bytes: &[u8],
    record: Id,
    expected: usize,
    mut visit: impl FnMut(Ticket, u16) -> Result<()>,
) -> Result<()> {
    let mut d = Decoder::new(bytes);
    if !(1..=BLOCK).contains(&expected) || d.array() != Ok(expected) {
        return Err(INVALID);
    }
    let mut writers = PageWriters::for_page(profile);
    for _ in 0..expected {
        if d.array() != Ok(2) {
            return Err(INVALID);
        }
        let ticket = read_ticket(&mut d, &mut writers)?;
        if ticket.id() != record {
            return Err(INVALID);
        }
        visit(ticket, short(&mut d)?)?;
    }
    d.finish().map_err(|_| INVALID)
}
