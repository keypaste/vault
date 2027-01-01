//! Walk only signed first parents. A merge's second parent is not a server sequence.
use crate::{Receipt, STALE};
use vault::{
    Result, UNSUPPORTED,
    scoped::{Checkpoint, IndexedGroup, Store},
};

// Bound work from an untrusted sequence counter before following a single pointer.
const MAX_EDITS: usize = 65536;

/// Return the same-generation suffix in publication order. Never trust a sequence number alone.
pub(crate) fn suffix(
    anchor: &IndexedGroup,
    store: &dyn Store,
    start: Option<Checkpoint>,
    tip: Checkpoint,
    steps: Option<u64>,
) -> Result<Vec<Checkpoint>> {
    if steps.is_some_and(|n| n > MAX_EDITS as u64) {
        return Err(UNSUPPORTED);
    }
    let mut current = Some(tip);
    let mut path = Vec::new();
    while current != start {
        if path.len() == MAX_EDITS {
            return Err(UNSUPPORTED);
        }
        if steps == Some(path.len() as u64) {
            return Err(STALE);
        }
        let pin = current.ok_or(STALE)?;
        path.push(pin);
        current = if anchor.checkpoint() == current && !anchor.is_dirty() {
            anchor.parent()
        } else {
            anchor.snapshot(store, pin)?.0.parent()
        };
    }
    if steps.is_some_and(|n| n != path.len() as u64) {
        return Err(STALE);
    }
    path.reverse();
    Ok(path)
}

/// A delayed reply may arrive after more saves. Locate the signed checkpoint in that slot.
pub(crate) fn at_sequence(
    anchor: &IndexedGroup,
    store: &dyn Store,
    observed: Receipt,
    sequence: u64,
) -> Result<Checkpoint> {
    let steps = observed.sequence.checked_sub(sequence).ok_or(STALE)?;
    if observed.scope != anchor.scope() || steps > MAX_EDITS as u64 {
        return Err(STALE);
    }
    let mut pin = observed.pin;
    for _ in 0..steps {
        let (group, _) = anchor.snapshot(store, pin)?;
        pin = group.parent().ok_or(STALE)?;
    }
    Ok(pin)
}
