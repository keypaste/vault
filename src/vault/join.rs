//! Puts unsent edits on the accepted save. Both values of a clash stay.
use super::Open;
use super::change::{Change, NewRows};
use crate::contract::{Error, Hash, Id, MAX_CURRENT_VERSIONS, Result, VersionId, ensure, need};
use crate::crypto::{Key, sha256};
use crate::item::History;
use crate::tree::{CurrentRow, HistoryRow, Pointer, Version, changes};
use crate::verify::{Contents, Line};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// The current versions of an item and its history.
#[derive(Default)]
struct Item {
    current: Vec<Version>,
    past: History,
}

impl Item {
    fn read(contents: &Contents<'_>, item: &Id) -> Result<Self> {
        Ok(Self {
            current: contents
                .row(item)?
                .map(|row| row.versions)
                .unwrap_or_default(),
            past: contents.history(item)?,
        })
    }

    fn with_content(&self) -> impl Iterator<Item = &Version> {
        self.current.iter().chain(&self.past.earlier)
    }
}

/// Unites an accepted item with an unsent one. `is_same` compares two contents of one version.
///
/// If both have a version, the accepted one stays.
fn join(
    accepted: &Item,
    draft: &Item,
    limit: u64,
    is_same: &dyn Fn(&Version, &Version) -> Result<bool>,
) -> Result<Item> {
    let ids = |versions: &[Version]| -> BTreeSet<VersionId> {
        versions.iter().map(|version| version.id).collect()
    };
    let mut versions = BTreeMap::new();
    for version in accepted.with_content().chain(draft.with_content()) {
        let known = versions.entry(version.id).or_insert(version);
        if *known != version {
            need(
                is_same(known, version)?,
                "different content for one version",
            )?;
        }
    }
    let mut erased: BTreeSet<_> = accepted.past.erased.iter().copied().collect();
    erased.extend(&draft.past.erased);
    let mut replaced = ids(&accepted.past.earlier);
    replaced.extend(ids(&draft.past.earlier));
    // What the accepted save still shows stays for one more change, even if the draft erased it.
    let was_current: BTreeSet<_> = ids(&accepted.current)
        .into_iter()
        .filter(|id| replaced.contains(id) || erased.contains(id))
        .collect();
    let accepted_past = ids(&accepted.past.earlier);
    erased.retain(|id| !was_current.contains(id) && !accepted_past.contains(id));
    let take = |wanted: &dyn Fn(&VersionId) -> bool| -> Vec<Version> {
        let found = versions.values().filter(|version| wanted(&version.id));
        found.map(|version| Version::clone(version)).collect()
    };
    let current =
        take(&|id| !replaced.contains(id) && !was_current.contains(id) && !erased.contains(id));
    let count = 1..=MAX_CURRENT_VERSIONS;
    ensure(
        count.contains(&current.len()),
        Error::Clash,
        "too many versions",
    )?;
    let earlier =
        take(&|id| replaced.contains(id) && !was_current.contains(id) && !erased.contains(id));
    let past = History {
        earlier,
        erased: erased.into_iter().collect(),
    };
    Ok(Item {
        current,
        past: past.after(&take(&|id| was_current.contains(id)), limit),
    })
}

impl Change<'_> {
    /// Writes the unsent edits of this section again as one draft on the accepted save.
    ///
    /// After an error nothing counts, and the file still names the old draft.
    pub fn join_draft(&mut self, open: &Open, draft: Hash) -> Result<()> {
        let on = Arc::new(Open {
            draft: Some(draft),
            ..open.without_draft()?
        });
        on.may_change()?;
        let (line, start) = self.reader.unsent(&on.line, draft)?;
        let me = self.session.identity.body.id;
        self.reader.check_draft(&on.line, &line, start, &me)?;
        let accepted = self.contents(on.line.head()?)?;
        let unsent = self.contents(line.head()?)?;
        let section = on.line.section;
        let limit = accepted.head.access.list.history_limit;
        let (mut rows, mut written) = (NewRows::default(), Vec::new());
        for item in self.changed_items(&line, start)? {
            let (ours, theirs) = (Item::read(&unsent, &item)?, Item::read(&accepted, &item)?);
            let is_same = |a: &Version, b: &Version| {
                // Both belong to one section, and each pointer has its own key.
                Ok(content_hash(&unsent, &item, a)? == content_hash(&unsent, &item, b)?)
            };
            let mut joined = join(&theirs, &ours, limit, &is_same)?;
            let known: BTreeSet<_> = theirs.with_content().map(|version| version.id).collect();
            for version in joined.current.iter_mut().chain(&mut joined.past.earlier) {
                if !known.contains(&version.id) && version.content.is_some() {
                    *version = self.written_again(&unsent, &item, version)?;
                    written.push((item, version.clone()));
                }
            }
            let seal = |kind, bytes: &[u8]| self.sealed(&section, kind, bytes);
            rows.past.push(joined.past.write(item, &seal)?);
            rows.current.push(CurrentRow {
                item,
                versions: joined.current,
            });
        }
        if rows.current.is_empty() {
            // Only checks are left, and these do not cover the accepted saves.
            return self.drop_draft(&on);
        }
        self.save_rows(&on, &accepted, rows, &written)
    }

    /// The items that differ between the start of a draft and its end.
    fn changed_items(&self, draft: &Line, start: u64) -> Result<BTreeSet<Id>> {
        let before = self.contents(draft.at(start).ok_or(Error::Missing)?)?;
        let after = self.contents(draft.head()?)?;
        let open_before = |kind, pointer: &Pointer| before.object(kind, pointer);
        let open_after = |kind, pointer: &Pointer| after.object(kind, pointer);
        let (old, new) = (before.roots(), after.roots());
        let rows = changes::<CurrentRow>(&old.0, &new.0, &open_before, &open_after)?;
        let past = changes::<HistoryRow>(&old.1, &new.1, &open_before, &open_after)?;
        let rows = rows.into_iter().filter_map(|(_, after)| after);
        let past = past.into_iter().filter_map(|(_, after)| after);
        Ok(rows
            .map(|row| row.item)
            .chain(past.map(|row| row.item))
            .collect())
    }

    /// The same version with new object keys.
    fn written_again(
        &self,
        contents: &Contents<'_>,
        item: &Id,
        version: &Version,
    ) -> Result<Version> {
        let mut content = contents.item(item, version)?;
        let section = contents.head.save.section;
        for file in &mut content.details.files {
            file.file = self.copy_file(contents, file, &section)?;
        }
        self.stored_version(&section, *item, version.id, Some(content))
    }

    /// Forgets the unsent saves. Cleanup then removes them.
    pub fn drop_draft(&mut self, open: &Open) -> Result<()> {
        let name = crate::contract::HeadName::Draft(open.line.section);
        let stored = self.writer.head(name)?;
        self.writer.set_head(name, stored, None)?;
        let open = open.without_draft()?;
        self.note(open.line.section, Some(open));
        Ok(())
    }
}

/// A hash of what a version says, whatever keys lock it.
fn content_hash(contents: &Contents<'_>, item: &Id, version: &Version) -> Result<Option<Hash>> {
    if version.content.is_none() {
        return Ok(None);
    }
    let mut content = contents.item(item, version)?;
    for file in &mut content.details.files {
        let mut hash = sha256(&[]);
        contents.read_file(file, |piece| {
            hash = sha256(&[&hash.0, piece]);
            Ok(())
        })?;
        file.file = Pointer {
            address: hash,
            key: Key::from_slice(&[0; 32])?,
        };
    }
    let (summary, details) = content.encode()?;
    Ok(Some(sha256(&[
        &sha256(&[summary.bytes()]).0,
        details.bytes(),
    ])))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Numbers, refused};
    use crate::tree::Content;

    fn version(step: u8, random: u8) -> Version {
        let mut id = [random; 24];
        id[..8].copy_from_slice(&u64::from(step).to_be_bytes());
        let pointer = || Pointer {
            address: Hash([random; 32]),
            key: Key::from_slice(&[random; 32]).unwrap(),
        };
        Version {
            id: VersionId::new(id).unwrap(),
            content: Some(Content {
                summary: pointer(),
                details: pointer(),
            }),
        }
    }

    fn item(current: &[&Version]) -> Item {
        Item {
            current: current.iter().copied().cloned().collect(),
            past: History::default(),
        }
    }

    /// An edit that replaces everything current.
    fn edited(before: &Item, step: u8, random: u8, limit: u64) -> Item {
        let past = History {
            earlier: before.past.earlier.clone(),
            erased: before.past.erased.clone(),
        };
        Item {
            current: vec![version(step, random)],
            past: past.after(&before.current, limit),
        }
    }

    fn ids(versions: &[Version]) -> Vec<VersionId> {
        versions.iter().map(|version| version.id).collect()
    }

    fn same(_: &Version, _: &Version) -> Result<bool> {
        Ok(true)
    }

    #[test]
    fn two_edits_join_to_the_same_versions_either_way() {
        let mut numbers = Numbers::new(7);
        for _ in 0..200 {
            let limit = 1 + numbers.below(4) as u64;
            let mut sides = [item(&[&version(1, 1)]), item(&[&version(1, 1)])];
            let mut random = 2;
            for (at, side) in (0..).zip(&mut sides) {
                // Only items that the draft changed are joined.
                for step in 0..at + numbers.below(6) as u8 {
                    *side = edited(side, step + 2, random, limit);
                    random += 1;
                }
            }
            let [a, b] = &sides;
            let one = join(a, b, limit, &same).unwrap();
            let other = join(b, a, limit, &same).unwrap();
            assert_eq!(ids(&one.current), ids(&other.current));
            let all = |item: &Item| {
                let ids = item.with_content().map(|version| version.id);
                ids.chain(item.past.erased.clone()).collect::<BTreeSet<_>>()
            };
            assert_eq!(all(&one), all(&other));
            // Everything that was current on a side still has its content.
            for side in &sides {
                let kept: BTreeSet<_> = one.with_content().map(|version| version.id).collect();
                assert!(
                    side.current
                        .iter()
                        .all(|version| kept.contains(&version.id))
                );
            }
        }
    }

    #[test]
    fn a_version_has_one_content_and_an_item_at_most_sixteen_current_ones() {
        let (a, mut changed) = (version(1, 1), version(1, 1));
        changed.content = version(1, 2).content;
        let differs = |_: &Version, _: &Version| Ok(false);
        refused(
            "different content for one version",
            join(&item(&[&a]), &item(&[&changed]), 10, &differs),
        );
        let found = join(&item(&[&a]), &item(&[&changed]), 10, &same).unwrap();
        assert!(found.current == [a]);
        let many: Vec<_> = (1..=17).map(|random| version(1, random)).collect();
        let (left, right) = many.split_at(9);
        let side = |versions: &[Version]| item(&versions.iter().collect::<Vec<_>>());
        refused(
            "too many versions",
            join(&side(left), &side(right), 10, &same),
        );
        assert!(join(&side(left), &side(&right[1..]), 10, &same).is_ok());
    }
}
