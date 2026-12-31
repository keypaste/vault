//! Deterministic CBOR for the signed root, current rows and revision references.
use super::{BLOCK, MAX_ALTERNATIVES, Prior, Root};
use crate::{
    INVALID, LIMIT, Result, UNSUPPORTED,
    scoped::{
        Checkpoint, Id, Search, Ticket,
        envelope::{Bytes, OVERHEAD},
        index::{Entry, MAX_ROWS},
        search::{MAX_PER_LIST, MAX_TERM_BYTES},
    },
};
use keypaste_cbor::{Decoder, Encoder, Result as Encoded};
use zeroize::Zeroizing;

fn size(write: &impl Fn(&mut Encoder<'_>) -> Encoded<()>) -> Result<usize> {
    let mut e = Encoder::sizing();
    write(&mut e).map_err(|_| INVALID)?;
    e.finish().map_err(|_| INVALID)
}

fn encode(write: impl Fn(&mut Encoder<'_>) -> Encoded<()>) -> Result<Zeroizing<Vec<u8>>> {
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

fn fixed<const N: usize>(d: &mut Decoder<'_>) -> Result<Bytes<N>> {
    Ok(Bytes(
        d.bytes()
            .map_err(|_| INVALID)?
            .try_into()
            .map_err(|_| INVALID)?,
    ))
}

fn short(d: &mut Decoder<'_>) -> Result<u16> {
    u16::try_from(d.uint().map_err(|_| INVALID)?).map_err(|_| UNSUPPORTED)
}

fn list(d: &mut Decoder<'_>, maximum: usize) -> Result<usize> {
    let n = d.array().map_err(|_| INVALID)?;
    if n > maximum {
        return Err(UNSUPPORTED);
    }
    Ok(n)
}

fn write_pin(e: &mut Encoder<'_>, pin: Option<Checkpoint>) -> Encoded<()> {
    if let Some(pin) = pin {
        e.array(2)?;
        e.bytes(&pin.digest())?;
        e.bytes(&pin.writer())
    } else {
        e.null()
    }
}

fn pin(d: &mut Decoder<'_>) -> Result<Option<Checkpoint>> {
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

fn search(e: &mut Encoder<'_>, search: &Search) -> Encoded<()> {
    e.array(5)?;
    e.text(&search.title)?;
    for list in [
        &search.sites,
        &search.usernames,
        &search.tags,
        &search.places,
    ] {
        e.array(list.len())?;
        for text in list {
            e.text(text)?;
        }
    }
    Ok(())
}

fn term(d: &mut Decoder<'_>) -> Result<String> {
    let s = d.text().map_err(|_| INVALID)?;
    if s.len() > MAX_TERM_BYTES {
        return Err(UNSUPPORTED);
    }
    if s.contains('\0') {
        return Err(INVALID);
    }
    Ok(s.to_owned())
}

fn read_search(d: &mut Decoder<'_>) -> Result<Search> {
    if d.array() != Ok(5) {
        return Err(INVALID);
    }
    let mut s = Search::new(term(d)?);
    for members in [&mut s.sites, &mut s.usernames, &mut s.tags, &mut s.places] {
        let n = list(d, MAX_PER_LIST)?;
        members.reserve_exact(n);
        for _ in 0..n {
            members.push(term(d)?);
        }
    }
    Ok(s)
}

fn row(e: &mut Encoder<'_>, entry: &Entry, measure: bool) -> Encoded<()> {
    e.array(8)?;
    entry.current.encode_index(e)?;
    search(e, &entry.search)?;
    e.boolean(entry.trashed)?;
    e.array(entry.alternatives.len())?;
    for t in &entry.alternatives {
        t.encode_index(e)?;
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

pub(in crate::scoped::index) fn row_cost(entry: &Entry) -> Result<usize> {
    size(&|e| row(e, entry, true))
}

fn read_row(d: &mut Decoder<'_>) -> Result<Entry> {
    if d.array() != Ok(8) {
        return Err(INVALID);
    }
    let current = Ticket::decode_index(d)?;
    let search = read_search(d)?;
    let trashed = d.boolean().map_err(|_| INVALID)?;
    let alternatives = (0..list(d, MAX_ALTERNATIVES)?)
        .map(|_| Ticket::decode_index(d))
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
            count,
            next,
            blocks,
        },
    })
}

#[cfg(test)]
pub(super) fn page(entries: &[Entry]) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = entries
        .iter()
        .try_fold(0, |total, entry| row_cost(entry).map(|n| total + n))?;
    page_with_size(entries, bytes)
}

pub(super) fn page_with_size(entries: &[Entry], row_bytes: usize) -> Result<Zeroizing<Vec<u8>>> {
    if !(1..=BLOCK).contains(&entries.len()) {
        return Err(INVALID);
    }
    let header = if entries.len() < 24 { 1 } else { 2 };
    encode_sized(header + row_bytes, |e| {
        e.array(entries.len())?;
        for entry in entries {
            row(e, entry, false)?;
        }
        Ok(())
    })
}

pub(super) fn read_page(bytes: &[u8], rows: &mut Vec<Entry>) -> Result<()> {
    let mut d = Decoder::new(bytes);
    let n = list(&mut d, BLOCK.min(MAX_ROWS - rows.len()))?;
    if n == 0 {
        return Err(INVALID);
    }
    if rows.is_empty() {
        // A one-row group need not allocate room for several large entries.
        rows.reserve_exact(n);
    }
    for _ in 0..n {
        rows.push(read_row(&mut d)?);
    }
    d.finish().map_err(|_| INVALID)
}

pub(super) fn history(items: &[(&Ticket, u16)]) -> Result<Zeroizing<Vec<u8>>> {
    encode(|e| {
        e.array(items.len())?;
        for (ticket, depth) in items {
            e.array(2)?;
            ticket.encode_index(e)?;
            e.uint(*depth as u64)?;
        }
        Ok(())
    })
}

pub(super) fn read_history(
    bytes: &[u8],
    record: Id,
    expected: usize,
) -> Result<Vec<(Ticket, u16)>> {
    let mut past = Vec::with_capacity(expected);
    visit_history(bytes, record, expected, |ticket, depth| {
        past.push((ticket, depth));
        Ok(())
    })?;
    Ok(past)
}

pub(super) fn visit_history(
    bytes: &[u8],
    record: Id,
    expected: usize,
    mut visit: impl FnMut(Ticket, u16) -> Result<()>,
) -> Result<()> {
    let mut d = Decoder::new(bytes);
    if d.array() != Ok(expected) {
        return Err(INVALID);
    }
    for _ in 0..expected {
        if d.array() != Ok(2) {
            return Err(INVALID);
        }
        let ticket = Ticket::decode_index(&mut d)?;
        if ticket.id() != record {
            return Err(INVALID);
        }
        visit(ticket, short(&mut d)?)?;
    }
    d.finish().map_err(|_| INVALID)
}
