//! Compares a save with the one that it is based on. Nothing disappears unseen.
use super::{Contents, Head, Line, Reader};
use crate::contract::{Error, Id, Result, VersionId, refusal};
use crate::item::History;
use crate::record::Keyring;
use crate::tree::{CurrentRow, HistoryRow, Path, Pointer, Version, changes};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub enum Comparison {
    Follows(Losses),
    /// The save breaks a rule, so no value of it is used.
    Breaks,
}

/// What a save took away in an allowed way.
#[derive(Debug, Default)]
pub struct Losses {
    pub deleted: u64,
    pub erased: u64,
    pub given_up: Vec<GivenUp>,
}

impl Losses {
    fn is_empty(&self) -> bool {
        self.deleted == 0 && self.erased == 0 && self.given_up.is_empty()
    }
}

/// What a return left out.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GivenUp {
    /// The source did not open.
    Everything,
    /// Items in a damaged part of the list, without a name.
    Unnamed(u64),
    /// An item, or its history.
    Item(Id),
    Version(Id, VersionId),
}

enum Fault {
    Breaks,
    /// Damage or newer content prevents the comparison.
    Unknown(Error),
}

impl From<Error> for Fault {
    fn from(error: Error) -> Self {
        Self::Unknown(error)
    }
}

type Checked<T> = std::result::Result<T, Fault>;

fn rule(holds: bool, reason: &'static str) -> Checked<()> {
    if holds {
        return Ok(());
    }
    refusal(reason);
    Err(Fault::Breaks)
}

/// Compares a save with its base. `is_return` says that the save goes back to it.
///
/// An error says that damage or newer content prevents the comparison.
pub fn compare(
    reader: &Reader<'_>,
    base: &Arc<Head>,
    save: &Arc<Head>,
    is_return: bool,
    ring: &Keyring,
) -> Result<Comparison> {
    let new = Contents::open(reader, save, ring)?;
    let mut losses = Losses::default();
    let old = match Contents::open(reader, base, ring) {
        Ok(old) => old,
        Err(error) if !is_return || error == Error::NeedsNewerApp => return Err(error),
        Err(_) => {
            losses.given_up.push(GivenUp::Everything);
            return Ok(Comparison::Follows(losses));
        }
    };
    let result = if is_return {
        compare_return(&old, &new, &mut losses)
    } else {
        compare_change(&old, &new, &mut losses)
    };
    match result {
        Ok(()) => Ok(Comparison::Follows(losses)),
        Err(Fault::Breaks) => Ok(Comparison::Breaks),
        Err(Fault::Unknown(error)) => Err(error),
    }
}

fn compare_change(old: &Contents<'_>, new: &Contents<'_>, losses: &mut Losses) -> Checked<()> {
    let open_old = |kind, pointer: &Pointer| old.object(kind, pointer);
    let open_new = |kind, pointer: &Pointer| new.object(kind, pointer);
    let mut rows = BTreeMap::new();
    for (before, after) in changes::<CurrentRow>(&old.current, &new.current, &open_old, &open_new)?
    {
        rule(before.is_none() || after.is_some(), "item disappeared")?;
        count_deletion(before.as_ref(), after.as_ref(), losses);
        rows.extend(after.map(|after| (after.item, (before, after))));
    }
    let (Some(old_past), Some(new_past)) = (&old.past, &new.past) else {
        return Ok(());
    };
    let past = changes::<HistoryRow>(old_past, new_past, &open_old, &open_new)?;
    let past = past
        .into_iter()
        .filter_map(|(before, after)| before.or(after));
    let past: BTreeSet<_> = past.map(|row| row.item).collect();
    let limit = new.head.access.list.history_limit;
    let mut follows = |item: &Id, before: Option<CurrentRow>, after: CurrentRow| {
        // History needs a current row, so a new item without a changed history has none.
        let is_bare = before.is_none() && !past.contains(item);
        let history = |contents: &Contents<'_>| {
            if is_bare {
                return Ok(History::default());
            }
            contents.history(item)
        };
        let before = (before, history(old)?);
        let after = (Some(after), history(new)?);
        let gone = compare_versions(&before, &after, limit, losses)?;
        rule(gone.is_empty(), "version disappeared")
    };
    for item in past.iter().filter(|item| !rows.contains_key(item)) {
        let after = new.row(item)?;
        rule(after.is_some(), "item disappeared")?;
        if let Some(after) = after {
            follows(item, old.row(item)?, after)?;
        }
    }
    for (item, (before, after)) in rows {
        follows(&item, before, after)?;
    }
    Ok(())
}

fn count_deletion(before: Option<&CurrentRow>, after: Option<&CurrentRow>, losses: &mut Losses) {
    let was_live = before.is_some_and(|row| !row.is_deleted());
    if was_live && after.is_some_and(CurrentRow::is_deleted) {
        losses.deleted = losses.deleted.saturating_add(1);
    }
}

/// Every part of the source is kept, or listed as given up. What stays follows all other rules.
fn compare_return(old: &Contents<'_>, new: &Contents<'_>, losses: &mut Losses) -> Checked<()> {
    let by_item = |rows: Vec<CurrentRow>| -> BTreeMap<Id, CurrentRow> {
        rows.into_iter().map(|row| (row.item, row)).collect()
    };
    let source = old.rows();
    let before = by_item(source.rows);
    let after = by_item(new.rows().whole()?);
    let limit = new.head.access.list.history_limit;
    let is_damaged = |item: &Id| {
        let mut places = source.faults.iter();
        places.any(|(place, _)| Path::of(item, place.depth()) == Some(*place))
    };
    let mut from_earlier = 0_u64;
    for (item, row) in &after {
        if before.contains_key(item) {
            continue;
        }
        if is_damaged(item) {
            // The content of this item is from an earlier save.
            losses.given_up.push(GivenUp::Item(*item));
            from_earlier = from_earlier.saturating_add(1);
        } else {
            let after = (Some(row.clone()), new.history(item)?);
            compare_versions(&Versions::default(), &after, limit, losses)?;
        }
    }
    if !source.faults.is_empty() {
        let count = old.current.as_ref().map_or(0, |root| u64::from(root.count));
        let hidden = count.saturating_sub(before.len() as u64);
        let unnamed = hidden.saturating_sub(from_earlier);
        losses.given_up.push(GivenUp::Unnamed(unnamed));
    }
    for (item, row) in before {
        let Some(new_row) = after.get(&item) else {
            losses.given_up.push(GivenUp::Item(item));
            continue;
        };
        count_deletion(Some(&row), Some(new_row), losses);
        let same = |version: &Version| new_row.versions.iter().any(|new| new.id == version.id);
        let is_new = !row.versions.iter().any(same);
        rule(is_new, "restored version needs a new ID")?;
        let new_history = new.history(&item)?;
        let history = match old.history(&item) {
            Ok(history) => history,
            Err(Error::NeedsNewerApp) => return Err(Error::NeedsNewerApp.into()),
            Err(_) => {
                losses.given_up.push(GivenUp::Item(item));
                History::default()
            }
        };
        let (before, after) = ((Some(row), history), (Some(new_row.clone()), new_history));
        let gone = compare_versions(&before, &after, limit, losses)?;
        let gone = gone
            .into_iter()
            .map(|version| GivenUp::Version(item, version));
        losses.given_up.extend(gone);
    }
    Ok(())
}

type Versions = (Option<CurrentRow>, History);

fn current((row, _): &Versions) -> &[Version] {
    row.as_ref().map_or(&[], |row| &row.versions)
}

fn with_content(versions: &Versions) -> BTreeMap<VersionId, &Version> {
    let all = current(versions).iter().chain(&versions.1.earlier);
    all.map(|version| (version.id, version)).collect()
}

fn all_ids(versions: &Versions) -> BTreeSet<VersionId> {
    let erased = versions.1.erased.iter().copied();
    with_content(versions).into_keys().chain(erased).collect()
}

/// The rules for the versions of one item. Returns the IDs that are gone.
fn compare_versions(
    before: &Versions,
    after: &Versions,
    limit: u64,
    losses: &mut Losses,
) -> Checked<BTreeSet<VersionId>> {
    let ids = |versions: &[Version]| -> BTreeSet<VersionId> {
        versions.iter().map(|version| version.id).collect()
    };
    let (was_current, is_current) = (ids(current(before)), ids(current(after)));
    let was_erased: BTreeSet<_> = before.1.erased.iter().copied().collect();
    let is_erased: BTreeSet<_> = after.1.erased.iter().copied().collect();
    let (old, new) = (with_content(before), with_content(after));
    let (known, seen) = (all_ids(before), all_ids(after));

    let was_past = |id: &VersionId| known.contains(id) && !was_current.contains(id);
    rule(
        !is_current.iter().any(was_past),
        "replaced version returned",
    )?;
    let returned = was_erased.iter().any(|id| new.contains_key(id));
    rule(!returned, "erased version returned")?;
    let same =
        |(id, version): (&VersionId, &&Version)| new.get(id).is_none_or(|new| new == version);
    rule(old.iter().all(same), "version content changed")?;

    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let past = seen.iter().rev().filter(|id| !is_current.contains(id));
    let beyond: BTreeSet<_> = past.skip(limit).copied().collect();
    let erased: Vec<_> = old.keys().filter(|id| is_erased.contains(id)).collect();
    let allowed = erased.iter().all(|id| beyond.contains(id));
    rule(allowed, "erased within the history limit")?;
    let at_once = erased.iter().any(|id| was_current.contains(id));
    rule(!at_once, "current value erased at once")?;
    let too_long =
        |version: &Version| beyond.contains(&version.id) && !was_current.contains(&version.id);
    rule(
        !after.1.earlier.iter().any(too_long),
        "history above the limit",
    )?;
    losses.erased = losses.erased.saturating_add(erased.len() as u64);

    let mut top = known.last().map_or(0, VersionId::step);
    for id in seen.difference(&known) {
        rule(id.step() <= top.saturating_add(1), "version step")?;
        top = top.max(id.step());
    }
    Ok(known.difference(&seen).copied().collect())
}

/// The save to show, after the comparison of every save since the retention point.
pub struct Followed {
    pub shown: Arc<Head>,
    /// Damage or newer content prevented at least one comparison.
    pub not_compared: Option<Error>,
    /// What the shown save and each compared one below it took away, by revision, newest first.
    pub losses: Vec<(u64, Losses)>,
}

/// Follows the bases from the head. A save that breaks a rule, and each one based on it, is
/// not used.
///
/// `seen` is the revision that a device had, or zero. Only later saves are compared.
pub fn follow(reader: &Reader<'_>, line: &Line, ring: &Keyring, seen: u64) -> Result<Followed> {
    let head = line.head()?;
    let mut found = Followed {
        shown: head.clone(),
        not_compared: None,
        losses: Vec::new(),
    };
    let (mut save, last) = (head, head.retention_point().max(seen));
    while save.save.revision > last {
        let Some((base, is_return)) = line.base(save) else {
            break;
        };
        if base.access.names(&ring.id) && save.access.names(&ring.id) {
            let new_list = base.access.address != save.access.address;
            // Whoever wrote the new list opened the base, so only this holder's copy was false.
            if seen > 0 && !is_return && new_list && Contents::open(reader, base, ring).is_err() {
                break;
            }
            match compare(reader, base, save, is_return, ring) {
                Ok(Comparison::Follows(losses)) if losses.is_empty() => {}
                Ok(Comparison::Follows(losses)) => found.losses.push((save.save.revision, losses)),
                Ok(Comparison::Breaks) => {
                    found.shown = base.clone();
                    found.losses.clear();
                }
                Err(error) => found.not_compared = Some(error),
            }
        }
        save = base;
    }
    Ok(found)
}
