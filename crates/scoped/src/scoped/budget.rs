//! Admission checks for both full and paged indexes, before staging any record.
use super::{
    index::{Entry, HISTORY, MAX_ROWS},
    order, paged,
    version::ObjectKind,
};
use std::collections::HashSet;
use vault_base::json::encoded_size;
use vault_base::{INVALID, Result, UNSUPPORTED};

// Bound accumulated draft metadata before allocating the finished packet.
const ROW_BYTES: usize = vault_base::LIMIT - 1024;

pub(super) fn row_cost(row: &Entry, paged: bool) -> Result<usize> {
    if paged {
        paged::codec::row_cost(row)
    } else if row.prior.count == 0 {
        Ok(encoded_size(row)? + 1)
    } else {
        Err(INVALID)
    }
}

pub(super) fn byte_limit(paged: bool) -> usize {
    if paged { paged::ROW_BYTES } else { ROW_BYTES }
}

pub(super) fn history_limit(paged: bool) -> usize {
    if paged { paged::HISTORY } else { HISTORY }
}

pub(super) fn check_rows(rows: &[Entry], paged: bool) -> Result<usize> {
    if rows.len() > MAX_ROWS {
        return Err(UNSUPPORTED);
    }
    let mut bytes = 0;
    let mut slots = 0;
    let mut terms = 0;
    let mut previous = None;
    let mut versions = HashSet::with_capacity(rows.len());
    for entry in rows {
        let id = entry.current.id();
        if previous.is_some_and(|last| last >= id) {
            return Err(INVALID);
        }
        previous = Some(id);
        order::check_depths(entry, history_limit(paged))?;
        slots += entry.slots();
        terms += entry.terms();
        if paged && (slots > paged::VERSIONS || terms > paged::LIST_TERMS) {
            return Err(UNSUPPORTED);
        }
        entry.search.validate()?;
        for ticket in entry.versions() {
            ticket.check()?;
            if ticket.kind() != ObjectKind::Record
                || ticket.id() != id
                || !versions.insert(ticket.version())
            {
                return Err(INVALID);
            }
        }
        bytes += row_cost(entry, paged)?;
        if bytes > byte_limit(paged) {
            return Err(UNSUPPORTED);
        }
    }
    Ok(bytes)
}
