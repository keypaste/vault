//! Compares a save with the one that it is based on. Nothing disappears unseen.
use super::{Contents, Head, Line, Reader};
use crate::contract::{Error, Id, Result, VersionId, refusal};
use crate::item::History;
use crate::record::Keyring;
use crate::tree::{CurrentRow, HistoryRow, Pointer, Version, changes};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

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
    base: &Rc<Head>,
    save: &Rc<Head>,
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
    let mut touched = BTreeSet::new();
    for (before, after) in changes::<CurrentRow>(&old.current, &new.current, &open_old, &open_new)?
    {
        rule(before.is_none() || after.is_some(), "item disappeared")?;
        count_deletion(before.as_ref(), after.as_ref(), losses);
        touched.extend(after.map(|row| row.item));
    }
    let (Some(old_past), Some(new_past)) = (&old.past, &new.past) else {
        return Ok(());
    };
    for (before, after) in changes::<HistoryRow>(old_past, new_past, &open_old, &open_new)? {
        touched.extend(before.or(after).map(|row| row.item));
    }
    for item in &touched {
        let after = new.row(item)?;
        rule(after.is_some(), "item disappeared")?;
        let before = (old.row(item)?, old.history(item)?);
        let after = (after, new.history(item)?);
        compare_versions(&before, &after, new.head.access.list.history_limit, losses)?;
    }
    Ok(())
}

fn count_deletion(before: Option<&CurrentRow>, after: Option<&CurrentRow>, losses: &mut Losses) {
    let was_live = before.is_some_and(|row| !row.is_deleted());
    if was_live && after.is_some_and(CurrentRow::is_deleted) {
        losses.deleted = losses.deleted.saturating_add(1);
    }
}

/// Every part of the source is kept, or listed as given up.
fn compare_return(old: &Contents<'_>, new: &Contents<'_>, losses: &mut Losses) -> Checked<()> {
    let by_item = |rows: Vec<CurrentRow>| -> BTreeMap<Id, CurrentRow> {
        rows.into_iter().map(|row| (row.item, row)).collect()
    };
    let before = by_item(old.rows().rows);
    let after = by_item(new.rows().whole()?);
    let count = old.current.as_ref().map_or(0, |root| u64::from(root.count));
    let hidden = count.saturating_sub(before.len() as u64);
    if hidden > 0 {
        // The content of these items is from an earlier save.
        let found = after.keys().filter(|item| !before.contains_key(item));
        let found: Vec<_> = found.map(|item| GivenUp::Item(*item)).collect();
        let unnamed = hidden.saturating_sub(found.len() as u64);
        losses.given_up.extend(found);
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
                continue;
            }
        };
        let (before, after) = ((Some(row), history), (Some(new_row.clone()), new_history));
        let kept = all_ids(&after);
        let gone: Vec<_> = all_ids(&before).difference(&kept).copied().collect();
        if gone.is_empty() {
            compare_versions(&before, &after, new.head.access.list.history_limit, losses)?;
        }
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

/// The rules for the versions of one item.
fn compare_versions(
    before: &Versions,
    after: &Versions,
    limit: u64,
    losses: &mut Losses,
) -> Checked<()> {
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
    rule(known.is_subset(&seen), "version disappeared")?;
    rule(was_erased.is_subset(&is_erased), "erased version returned")?;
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
    Ok(())
}

/// The save to show, after the comparison of every save since the retention point.
pub struct Followed {
    pub shown: Rc<Head>,
    /// Damage or newer content prevented at least one comparison.
    pub not_compared: Option<Error>,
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
                Ok(Comparison::Follows(_)) => {}
                Ok(Comparison::Breaks) => found.shown = base.clone(),
                Err(error) => found.not_compared = Some(error),
            }
        }
        save = base;
    }
    Ok(found)
}
