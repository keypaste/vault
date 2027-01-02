//! What an owner opens and confirms before signing a check.
use super::keep::Visit;
use super::{AccessChange, Comparison, Contents, GivenUp, Head, Line, Reader, compare};
use crate::contract::{Error, Id, IdentityId, Place, Result, VersionId};
use crate::record::Keyring;
use crate::tree::{CurrentRow, Pointer, changes};
use std::collections::BTreeSet;
use std::sync::Arc;

/// Everything that went since the last check, and each older value that does not open.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Audit {
    pub deleted: u64,
    pub erased: u64,
    pub given_up: Vec<GivenUp>,
    /// Saves that a return left behind.
    pub undone: Vec<Undone>,
    /// Revisions before a return that do not open or cannot be compared.
    pub damaged_saves: Vec<u64>,
    pub lost: BTreeSet<(Id, VersionId)>,
    /// Who came, went or got other rights. A return does not undo this.
    pub access: Vec<AccessChange>,
}

/// A save that a return left behind.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Undone {
    pub revision: u64,
    pub signer: IdentityId,
    /// The items that it changed, or `None` if it does not open.
    pub items: Option<Vec<Id>>,
}

/// Opens every save since the last check and compares each with its base.
///
/// Every current value of the newest save must open. Older ones are listed if they do not.
pub fn audit(reader: &Reader<'_>, line: &Line, ring: &Keyring) -> Result<Audit> {
    let head = line.head()?;
    let (mut found, mut visit) = (Audit::default(), Visit::default());
    let newest = Contents::open(reader, head, ring)?;
    visit.owned(&newest, true, &mut found.lost)?;
    let (mut tip, mut is_before_return) = (head, false);
    let checked = head.last_check_of(&ring.id);
    found.access = line.access_changes(checked);
    while tip.save.revision > checked && tip.access.names(&ring.id) {
        let base = line.base(tip);
        let mut open = || {
            if tip.address != head.address {
                let contents = Contents::open(reader, tip, ring)?;
                visit.owned(&contents, false, &mut found.lost)?;
            }
            match base {
                Some((base, is_return)) if base.access.names(&ring.id) => {
                    compare(reader, base, tip, is_return, ring).map(Some)
                }
                _ => Ok(None),
            }
        };
        match open() {
            Ok(Some(Comparison::Follows(losses))) => {
                found.deleted = found.deleted.saturating_add(losses.deleted);
                found.erased = found.erased.saturating_add(losses.erased);
                found.given_up.extend(losses.given_up);
            }
            Ok(Some(Comparison::Breaks)) => return Err(Error::Damaged(Place::Block(tip.address))),
            Ok(None) => {}
            Err(Error::Damaged(_) | Error::Missing | Error::DidNotOpen) if is_before_return => {
                found.damaged_saves.push(tip.save.revision);
            }
            Err(error) => return Err(error),
        }
        let Some((base, is_return)) = base else {
            break;
        };
        if is_return {
            found
                .undone
                .extend(undone(reader, line, base, tip.save.revision, ring));
            is_before_return = true;
        }
        tip = base;
    }
    Ok(found)
}

/// The saves between the source of a return and the save that returns.
pub fn undone(
    reader: &Reader<'_>,
    line: &Line,
    source: &Arc<Head>,
    end: u64,
    ring: &Keyring,
) -> Vec<Undone> {
    let between = |save: &&Arc<Head>| {
        (source.save.revision.saturating_add(1)..end).contains(&save.save.revision)
    };
    let mut before = source;
    line.saves()
        .iter()
        .filter(between)
        .map(|save| {
            let items = changed_items(reader, before, save, ring).ok();
            before = save;
            Undone {
                revision: save.save.revision,
                signer: save.signer_id(),
                items,
            }
        })
        .collect()
}

fn changed_items(
    reader: &Reader<'_>,
    before: &Arc<Head>,
    after: &Arc<Head>,
    ring: &Keyring,
) -> Result<Vec<Id>> {
    let old = Contents::open(reader, before, ring)?;
    let new = Contents::open(reader, after, ring)?;
    let rows = changes::<CurrentRow>(
        &old.current,
        &new.current,
        &|kind, pointer: &Pointer| old.object(kind, pointer),
        &|kind, pointer: &Pointer| new.object(kind, pointer),
    )?;
    let item = |(before, after): (Option<CurrentRow>, Option<CurrentRow>)| after.or(before);
    let mut items: Vec<_> = rows
        .into_iter()
        .filter_map(item)
        .map(|row| row.item)
        .collect();
    items.sort();
    Ok(items)
}

/// One thing that does not open.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fault {
    /// The newest save that shows it, or `None` for the signed records.
    pub revision: Option<u64>,
    /// The version, or `None` for a list or history.
    pub value: Option<(Id, VersionId)>,
    pub error: Error,
}

/// Opens everything in every kept save, past any damage.
pub fn faults(reader: &Reader<'_>, line: &Line, ring: &Keyring) -> Result<Vec<Fault>> {
    let first = line.head()?.retention_point();
    let (mut found, mut visit) = (Vec::<Fault>::new(), Visit::default());
    let held = |save: &&Arc<Head>| save.save.revision >= first && save.access.names(&ring.id);
    for save in line.saves().iter().rev().filter(held) {
        let mut add = |value, error| {
            let is_known = |one: &Fault| (one.value, one.error) == (value, error);
            if !found.iter().any(is_known) {
                found.push(Fault {
                    revision: Some(save.save.revision),
                    value,
                    error,
                });
            }
        };
        let contents = match Contents::open(reader, save, ring) {
            Ok(contents) => contents,
            Err(Error::Storage) => return Err(Error::Storage),
            Err(error) => {
                add(None, error);
                continue;
            }
        };
        for (_, error) in contents.rows().faults {
            add(None, error);
        }
        let listed = visit.each(&contents, &mut |item, version, _, error| {
            add(Some((*item, version.id)), error);
            Ok(())
        });
        if let Err(error) = listed {
            add(None, error);
        }
    }
    Ok(found)
}
