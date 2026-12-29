//! Align validated lists with unique keys. Keep the order of surviving rows on both sides.

use std::collections::HashSet;
use std::hash::Hash;

pub(super) struct Row<'a, T> {
    pub item: &'a T,
    pub versions: [Option<&'a T>; 3],
}

/// Accept removals and appends. Reject moved base rows and incompatible addition orders.
pub(super) fn align<'a, T, K: Hash + Ord>(
    [base, local, incoming]: [&'a [T]; 3],
    key: impl Fn(&'a T) -> K,
) -> Option<Vec<Row<'a, T>>> {
    let mut a = local.iter().peekable();
    let mut b = incoming.iter().peekable();
    let mut rows = Vec::with_capacity(base.len());
    for item in base {
        let id = key(item);
        rows.push(Row {
            item,
            versions: [
                Some(item),
                a.next_if(|row| key(row) == id),
                b.next_if(|row| key(row) == id),
            ],
        });
    }
    let left: HashSet<_> = a.clone().map(&key).collect();
    let right: HashSet<_> = b.clone().map(&key).collect();
    if base.iter().any(|item| {
        let id = key(item);
        left.contains(&id) || right.contains(&id)
    }) {
        return None;
    }

    // Cache membership so a large binding key waiting at the front is hashed only once.
    let mut a = a.map(|x| (x, right.contains(&key(x)))).peekable();
    let mut b = b.map(|x| (x, left.contains(&key(x)))).peekable();
    // Consume a shared key together. Only independent additions need an ordering tie-break.
    loop {
        let item = match (a.peek().copied(), b.peek().copied()) {
            (None, None) => break,
            (Some((item, _)), None) | (None, Some((item, _))) => item,
            (Some((x, true)), Some((y, true))) if key(x) != key(y) => return None,
            (Some((_, true)), Some((y, false))) => y,
            (Some((x, false)), Some((_, true))) => x,
            (Some((x, _)), Some((y, _))) if key(x) <= key(y) => x,
            (_, Some((y, _))) => y,
        };
        let id = key(item);
        rows.push(Row {
            item,
            versions: [
                None,
                a.next_if(|(row, _)| key(row) == id).map(|(row, _)| row),
                b.next_if(|(row, _)| key(row) == id).map(|(row, _)| row),
            ],
        });
    }
    Some(rows)
}
