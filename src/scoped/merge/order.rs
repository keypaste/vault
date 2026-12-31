//! A revision's depth is one more than the greatest depth it replaced.
//! Concurrent versions can have different depths. Only history retires a tip.
use crate::{
    INVALID, Result, UNSUPPORTED,
    scoped::{
        Id, Search, Ticket,
        index::{Entry, MAX_ROWS, paged},
    },
};
use std::collections::BTreeMap;

#[derive(Clone, Copy)]
struct Revision<'a> {
    ticket: &'a Ticket,
    depth: u16,
    historical: bool,
    metadata: Option<(&'a Search, bool)>,
}

impl Revision<'_> {
    fn order(&self) -> (u16, Id) {
        (self.depth, self.ticket.version())
    }
}

fn revisions(entry: &Entry) -> impl Iterator<Item = Revision<'_>> {
    let past = entry.history.len();
    entry
        .versions()
        .enumerate()
        .map(move |(i, ticket)| Revision {
            ticket,
            depth: entry.depth(i),
            historical: i < past,
            metadata: (i == past && entry.alternatives.is_empty())
                .then_some((&entry.search, entry.trashed)),
        })
}

// A single line of edits needs no extra index bytes.
fn pack(depths: impl Iterator<Item = u16>, past: usize) -> Vec<u16> {
    let depths: Vec<_> = depths.collect();
    if depths
        .iter()
        .enumerate()
        .all(|(i, &d)| d as usize == i.min(past))
    {
        Vec::new()
    } else {
        depths
    }
}

// A resolution needs room to retain the current tip too.
fn capacity(history: usize, alternatives: usize, limit: usize) -> Result<()> {
    (alternatives <= paged::MAX_ALTERNATIVES
        && history + alternatives + usize::from(alternatives != 0) <= limit)
        .then_some(())
        .ok_or(UNSUPPORTED)
}

#[derive(Default)]
pub(in crate::scoped) struct HistoryOrder {
    previous: Option<(u16, Id)>,
    next: u16,
}

impl HistoryOrder {
    pub(in crate::scoped) fn push(&mut self, depth: u16, version: Id) -> Result<()> {
        let key = (depth, version);
        if depth > self.next || self.previous.is_some_and(|p| p >= key) {
            return Err(INVALID);
        }
        self.previous = Some(key);
        self.next = depth.checked_add(1).ok_or(INVALID)?;
        Ok(())
    }

    pub(in crate::scoped) fn finish(mut self, entry: &Entry, limit: usize) -> Result<()> {
        capacity(entry.past_len(), entry.alternatives.len(), limit)?;
        if self.next != entry.prior.next || entry.prior.next as usize > entry.prior.count {
            return Err(INVALID);
        }
        let extra = entry.history.len() + entry.alternatives.len();
        if (!entry.depths.is_empty() && entry.depths.len() != extra + 1)
            || (!entry.alternatives.is_empty()
                && (entry.trashed || entry.search != Search::new("")))
        {
            return Err(INVALID);
        }
        let mut last_tip = None;
        let mut greatest = 0;
        for revision in revisions(entry) {
            if revision.historical {
                self.push(revision.depth, revision.ticket.version())?;
            } else {
                let id = revision.ticket.version();
                if last_tip.is_some_and(|last| last >= id) {
                    return Err(INVALID);
                }
                last_tip = Some(id);
                greatest = greatest.max(revision.depth);
            }
        }
        (greatest == self.next).then_some(()).ok_or(INVALID)
    }
}

pub(in crate::scoped) fn check_depths(entry: &Entry, limit: usize) -> Result<()> {
    HistoryOrder {
        previous: None,
        next: entry.prior.next,
    }
    .finish(entry, limit)
}

/// A normal edit or explicit resolution supersedes every live tip.
pub(in crate::scoped) fn advance(entry: &Entry, limit: usize) -> Result<(Vec<Ticket>, Vec<u16>)> {
    if entry.past_len() + entry.alternatives.len() >= limit {
        return Err(UNSUPPORTED);
    }
    if entry.alternatives.is_empty() && entry.depths.is_empty() {
        return Ok((entry.versions().cloned().collect(), vec![]));
    }
    if entry.prior.count != 0 {
        return Err(INVALID);
    }
    let mut old: Vec<_> = revisions(entry).collect();
    old.sort_unstable_by_key(Revision::order);
    let next = old
        .last()
        .ok_or(INVALID)?
        .depth
        .checked_add(1)
        .ok_or(UNSUPPORTED)?;
    let depths = pack(old.iter().map(|v| v.depth).chain([next]), old.len());
    Ok((old.into_iter().map(|v| v.ticket.clone()).collect(), depths))
}

// New random version IDs may change the tie order within one generation.
pub(in crate::scoped) fn renewed(
    entry: &Entry,
    mut write: impl FnMut(&Ticket) -> Result<Ticket>,
) -> Result<Entry> {
    if entry.prior.count != 0 {
        return Err(INVALID);
    }
    let mut history = vec![];
    let mut tips = vec![];
    for revision in revisions(entry) {
        let fresh = write(revision.ticket)?;
        if revision.historical {
            history.push((revision.depth, fresh));
        } else {
            tips.push((revision.depth, fresh));
        }
    }
    history.sort_unstable_by_key(|(depth, t)| (*depth, t.version()));
    tips.sort_unstable_by_key(|(_, t)| t.version());
    let depths = pack(history.iter().chain(&tips).map(|(d, _)| *d), history.len());
    let mut tips = tips.into_iter().map(|(_, t)| t);
    Ok(Entry {
        prior: Default::default(),
        current: tips.next().ok_or(INVALID)?,
        alternatives: tips.collect(),
        history: history.into_iter().map(|(_, t)| t).collect(),
        search: entry.search.clone(),
        trashed: entry.trashed,
        depths,
    })
}

fn reconcile([base, left, right]: [Option<Revision<'_>>; 3]) -> Result<Revision<'_>> {
    let mut merged = left.or(right).ok_or(INVALID)?;
    if let Some(ancestor) = base {
        for side in [left, right] {
            let side = side.ok_or(INVALID)?;
            if ancestor.historical && !side.historical {
                return Err(INVALID);
            }
        }
    }
    for other in [base, right].into_iter().flatten() {
        if merged.ticket != other.ticket || merged.depth != other.depth {
            return Err(INVALID);
        }
        if let (Some(a), Some(b)) = (merged.metadata, other.metadata)
            && a != b
        {
            return Err(INVALID);
        }
        merged.metadata = merged.metadata.or(other.metadata);
        merged.historical |= other.historical;
    }
    Ok(merged)
}

// An already known tip cannot acquire new ancestors after publication.
fn check_history(versions: &BTreeMap<Id, [Option<Revision>; 3]>) -> Result<()> {
    let (base, left, right) = (0, 1, 2);
    for (side, other) in [(left, base), (right, base), (left, right), (right, left)] {
        let mut required = 0;
        let mut available = 0;
        for states in versions.values() {
            let Some(revision) = states[side] else {
                continue;
            };
            if revision.historical {
                if !states[other].is_some_and(|r| r.historical) {
                    required = required.max(revision.depth.checked_add(1).ok_or(INVALID)?);
                }
            } else if states[other].is_none() {
                available = available.max(revision.depth);
            }
        }
        if required > available {
            return Err(INVALID);
        }
    }
    Ok(())
}

fn combine(base: Option<&Entry>, left: &Entry, right: &Entry, limit: usize) -> Result<Entry> {
    let mut versions = BTreeMap::<Id, [Option<Revision>; 3]>::new();
    for (i, row) in [base, Some(left), Some(right)].into_iter().enumerate() {
        if let Some(row) = row {
            for revision in revisions(row) {
                versions.entry(revision.ticket.version()).or_default()[i] = Some(revision);
                if versions.len() > limit + 1 {
                    return Err(UNSUPPORTED);
                }
            }
        }
    }
    check_history(&versions)?;
    let mut history = Vec::new();
    let mut tips = Vec::new();
    for states in versions.into_values() {
        let revision = reconcile(states)?;
        if revision.historical {
            history.push(revision);
        } else {
            tips.push(revision);
        }
    }
    history.sort_unstable_by_key(Revision::order);
    let depths = pack(history.iter().chain(&tips).map(|v| v.depth), history.len());
    let (current, alternatives) = tips.split_first().ok_or(INVALID)?;
    capacity(history.len(), alternatives.len(), limit)?;
    let (search, trashed) = if alternatives.is_empty() {
        let (search, trashed) = current.metadata.ok_or(INVALID)?;
        (search.clone(), trashed)
    } else {
        (Search::new(""), false)
    };
    Ok(Entry {
        prior: Default::default(),
        current: current.ticket.clone(),
        search,
        trashed,
        history: history.into_iter().map(|v| v.ticket.clone()).collect(),
        alternatives: alternatives.iter().map(|v| v.ticket.clone()).collect(),
        depths,
    })
}

pub(super) fn join(
    base: &[Entry],
    left: &[Entry],
    right: &[Entry],
    limit: usize,
) -> Result<Vec<Entry>> {
    let mut rows = BTreeMap::<Id, [Option<&Entry>; 3]>::new();
    for (i, side) in [base, left, right].into_iter().enumerate() {
        for entry in side {
            if entry.prior.count != 0 {
                return Err(INVALID);
            }
            rows.entry(entry.current.id()).or_default()[i] = Some(entry);
            if rows.len() > MAX_ROWS {
                return Err(UNSUPPORTED);
            }
        }
    }
    rows.into_values()
        .map(|row| match row {
            [None, Some(new), None] | [None, None, Some(new)] => Ok(new.clone()),
            [base, Some(left), Some(right)] => combine(base, left, right, limit),
            _ => Err(INVALID),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scoped::index::HISTORY;
    use std::slice::from_ref;

    fn ticket(version: usize) -> Ticket {
        let layout = Ticket::record_layout(Id::from_bytes([99; 16]).unwrap(), 1).unwrap();
        let mut json = serde_json::to_value(layout).unwrap();
        json["descriptor"]["version"] = format!("{version:032x}").into();
        serde_json::from_value(json).unwrap()
    }

    fn row(version: usize) -> Entry {
        Entry {
            prior: Default::default(),
            current: ticket(version),
            history: Vec::new(),
            alternatives: Vec::new(),
            depths: Vec::new(),
            search: Search::new("example"),
            trashed: false,
        }
    }

    fn edit(entry: &Entry, version: usize) -> Result<Entry> {
        let (history, depths) = advance(entry, HISTORY)?;
        Ok(Entry {
            history,
            depths,
            ..row(version)
        })
    }

    fn pair(left: &Entry, right: &Entry) -> Result<Entry> {
        let mut result = join(&[], from_ref(left), from_ref(right), HISTORY)?;
        let entry = result.pop().ok_or(INVALID)?;
        check_depths(&entry, HISTORY)?;
        Ok(entry)
    }

    #[test]
    fn overlapping_resolutions_keep_each_edit_in_order() -> Result<()> {
        let a = row(1);
        let b = row(2);
        let after_b = edit(&b, 3)?;
        let left = edit(&pair(&a, &b)?, 4)?;
        let right = edit(&pair(&a, &after_b)?, 5)?;
        let merged = pair(&left, &right)?;
        assert!(merged == pair(&right, &left)?);
        assert!(merged == pair(&merged, &left)?);
        assert!(merged.history == [ticket(1), ticket(2), ticket(3)]);
        assert!(merged.current == ticket(4) && merged.alternatives == [ticket(5)]);
        assert_eq!(merged.depths, [0, 0, 1, 1, 2]);
        let resolved = edit(&merged, 6)?;
        assert!(resolved == pair(&resolved, &right)?);
        assert!(resolved == pair(&resolved, &merged)?);
        Ok(())
    }

    #[test]
    fn neither_a_missing_record_nor_an_omitted_revision_is_a_deletion() -> Result<()> {
        let base = [row(1)];
        let edited = [edit(&base[0], 2)?];
        assert!(join(&base, &edited, &base, HISTORY)? == edited);
        assert!(matches!(join(&base, &edited, &[], HISTORY), Err(INVALID)));
        assert!(matches!(
            join(&base, &edited, &[row(3)], HISTORY),
            Err(INVALID)
        ));
        Ok(())
    }

    #[test]
    fn a_known_revision_cannot_change_metadata_or_gain_an_ancestor() -> Result<()> {
        let a = row(1);
        let b = edit(&a, 2)?;
        let mut changed = b.clone();
        changed.trashed = true;
        assert!(matches!(pair(&b, &changed), Err(INVALID)));
        let concurrent = pair(&b, &row(3))?;
        changed.history.push(ticket(3));
        changed.depths = vec![0, 0, 1];
        check_depths(&changed, HISTORY)?;
        assert!(matches!(pair(&concurrent, &changed), Err(INVALID)));
        Ok(())
    }

    #[test]
    fn a_conflict_must_leave_room_for_its_resolution() -> Result<()> {
        let mut left = row(HISTORY);
        left.history = (1..HISTORY).map(ticket).collect();
        let mut right = left.clone();
        right.current = ticket(HISTORY + 1);
        assert!(matches!(pair(&left, &right), Err(UNSUPPORTED)));
        left.history.pop();
        right.history.pop();
        let resolved = edit(&pair(&left, &right)?, HISTORY + 2)?;
        assert_eq!(resolved.history.len(), HISTORY);
        assert!(matches!(advance(&resolved, HISTORY), Err(UNSUPPORTED)));
        Ok(())
    }
}
