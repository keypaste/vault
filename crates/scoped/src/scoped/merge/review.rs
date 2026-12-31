//! References are never rebound by name. A crossing into another group needs a separate unlock.
use crate::{
    contract::Store,
    scoped::{
        envelope::Id, group::Group, index::Entry, metadata::Reference, status::CONFLICT,
        version::Ticket,
    },
};
use std::collections::BTreeMap;
use vault_base::{Result, UNSUPPORTED};

/// All concurrent revisions are peers. The order is by identity, never preference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    pub record: Id,
    pub revisions: Vec<Id>,
}

impl Entry {
    pub(super) fn conflict(&self) -> Option<Conflict> {
        (!self.alternatives.is_empty()).then(|| Conflict {
            record: self.current.id(),
            revisions: self.tips().map(Ticket::version).collect(),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    Folder,
    Project,
    Field(Id),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceIssue {
    pub record: Id,
    pub link: Link,
    pub target: Reference,
    pub reason: &'static str,
}

#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct MergeReport {
    pub conflicts: Vec<Conflict>,
    pub references: Vec<ReferenceIssue>,
}

struct Pending {
    record: Id,
    link: Link,
    target: Reference,
}

impl Group {
    /// List every unresolved item, including edits that compete with Trash.
    pub fn conflicts(&self, store: &dyn Store) -> Result<Vec<Conflict>> {
        self.ensure_current(store)?;
        Ok(self.rows.iter().filter_map(Entry::conflict).collect())
    }

    /// Inspect the joined state, including dangling links on otherwise conflict-free rows.
    /// Cross-group references remain unchecked until the host opens that scope separately.
    pub fn review(&self, store: &dyn Store) -> Result<MergeReport> {
        let mut report = MergeReport {
            conflicts: self.conflicts(store)?,
            references: vec![],
        };
        let mut links = BTreeMap::<Id, Vec<Pending>>::new();
        let mut remaining = 262_144usize;
        let here = self.scope().group;
        for record in self.records(store, false)? {
            let row = self.read(store, record)?;
            let mut visit = |link: Link, target: Reference| -> Result<()> {
                remaining = remaining.checked_sub(1).ok_or(UNSUPPORTED)?;
                links.entry(target.record).or_default().push(Pending {
                    record,
                    link,
                    target,
                });
                Ok(())
            };
            for (link, id) in [
                (Link::Folder, row.metadata().folder),
                (Link::Project, row.metadata().project),
            ] {
                if let Some(id) = id {
                    visit(
                        link,
                        Reference {
                            group: here,
                            record: id,
                            field: None,
                        },
                    )?;
                }
            }
            for (field, target) in row.references() {
                visit(Link::Field(field), target)?;
            }
        }
        for (id, linked) in links {
            let mut target_row = None;
            for Pending {
                record,
                link,
                target,
            } in linked
            {
                let status = if target.group != here {
                    "other_group_unchecked"
                } else {
                    match self.entry(id) {
                        Err(reason) => reason,
                        Ok(entry) if !entry.alternatives.is_empty() => CONFLICT,
                        Ok(entry) if entry.trashed => "record_in_trash",
                        Ok(_) => {
                            let Some(field) = target.field else { continue };
                            let row = match &target_row {
                                Some(row) => row,
                                None => target_row.insert(self.read(store, id)?),
                            };
                            match row.field_info(field) {
                                Err(error) => error,
                                Ok(_) => continue,
                            }
                        }
                    }
                };
                report.references.push(ReferenceIssue {
                    record,
                    link,
                    target,
                    reason: status,
                });
            }
        }
        self.ensure_current(store)?;
        Ok(report)
    }
}
