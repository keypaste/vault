#![doc = include_str!("../docs/index.md")]

use std::collections::HashMap;

use crate::catalog::{record_info, unique_title};
use crate::model::{self, Record};
use crate::operations::{Resolved, resolve, resolve_direct};
use crate::{FieldInfo, Lookup, Result, Target, Vault};

/// Records borrowed from one unlocked snapshot, sorted by current title.
pub struct TitleIndex<'a> {
    doc: &'a model::Vault,
    records: Box<[&'a Record]>,
}

impl Vault {
    /// Index current titles for repeated [Vault::record_by_title] queries.
    /// Sorting in place uses one heap array of one reference per record.
    /// Finish using the index before editing or locking the vault.
    pub fn title_index(&self) -> TitleIndex<'_> {
        let doc = &self.snapshot.vault;
        let mut records: Box<[_]> = doc.records.iter().collect();
        records.sort_unstable_by_key(|&record| record.current.title.as_ref());
        TitleIndex { doc, records }
    }
}

impl<'a> TitleIndex<'a> {
    /// Return the same target, fields or error as [Vault::record_by_title].
    /// The field iterator borrows the vault and can outlive the index.
    pub fn record_by_title(
        &self,
        title: &str,
    ) -> Result<(Target, impl Iterator<Item = FieldInfo<'a>> + use<'a>)> {
        let first = self
            .records
            .partition_point(|r| r.current.title.as_ref() < title);
        let matches = self.records[first..]
            .iter()
            .copied()
            .take_while(|r| r.current.title.as_ref() == title);
        Ok(record_info(self.doc, unique_title(matches)?))
    }
}

// A few scans avoid building a temporary map of every record in a sparse vault.
const SCAN_LIMIT: usize = 8;

type Key<'a> = (&'a str, &'a str, &'a str);

/// Exact binding outcomes borrowed from one unlocked snapshot.
pub struct BindingIndex<'a> {
    bindings: HashMap<Key<'a>, Result<Resolved<'a>>>,
}

impl Vault {
    /// Resolve every binding once for repeated reads. Use [Vault::lookup] for a single read.
    ///
    /// An index cannot be reused across an edit.
    /// ```compile_fail,E0502
    /// let mut vault = vault::Vault::new().unwrap();
    /// let index = vault.binding_index();
    /// vault.create_project("New").unwrap();
    /// let _ = index.lookup("project", "dev", "TOKEN");
    /// ```
    ///
    /// Locking consumes the vault, ending access to its index.
    /// ```compile_fail,E0505
    /// let vault = vault::Vault::new().unwrap();
    /// let index = vault.binding_index();
    /// vault.lock();
    /// let _ = index.lookup("project", "dev", "TOKEN");
    /// ```
    pub fn binding_index(&self) -> BindingIndex<'_> {
        let doc = &self.snapshot.vault;
        let count = doc.projects.iter().map(|p| p.bindings.len()).sum();
        let mut bindings = HashMap::with_capacity(count);
        let records = (count > SCAN_LIMIT).then(|| {
            doc.records
                .iter()
                .map(|r| (r.id.as_str(), r))
                .collect::<HashMap<_, _>>()
        });
        for project in &doc.projects {
            for binding in &project.bindings {
                let key = (
                    project.id.as_str(),
                    binding.stage.as_str(),
                    binding.variable.as_str(),
                );
                let outcome = match &records {
                    Some(records) => resolve(binding, records.get(binding.owner.as_str()).copied()),
                    None => resolve_direct(doc, binding),
                };
                bindings.insert(key, outcome);
            }
        }
        BindingIndex { bindings }
    }
}

impl<'a> BindingIndex<'a> {
    /// Return the same metadata or error as [Vault::lookup]. Results borrow the vault.
    pub fn lookup(&self, project: &str, stage: &str, variable: &str) -> Result<Lookup<'a>> {
        self.bindings
            .get(&(project, stage, variable))
            .copied()
            .ok_or("missing_binding")?
            .map(Resolved::metadata)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Edit, FieldKind, crypto, shop};

    #[test]
    fn title_index_matches_exact_scans_at_boundaries_and_between_duplicates() -> Result<()> {
        let mut vault = Vault::new()?;
        assert_eq!(
            vault.title_index().record_by_title("").err(),
            Some("missing_title")
        );
        for title in ["M", "Z", "A", "Café", "A", "M", "Cafe\u{301}", "Z", "M"] {
            vault.create_record(title)?;
        }
        let index = vault.title_index();
        for title in ["", "B", "café", "Café ", "ZZ"] {
            assert_eq!(index.record_by_title(title).err(), Some("missing_title"));
        }
        for title in ["A", "M", "Z"] {
            assert_eq!(index.record_by_title(title).err(), Some("ambiguous_title"));
        }
        for title in ["Café", "Cafe\u{301}"] {
            let (target, fields) = index.record_by_title(title)?;
            assert!(target == vault.record_by_title(title)?.0);
            assert_eq!(fields.count(), 0);
        }
        Ok(())
    }

    #[test]
    fn indexed_fields_outlive_the_index_and_rebuilding_excludes_history() -> Result<()> {
        let mut vault = Vault::new()?;
        let original = vault.create_record("Build")?;
        vault.add_field(&original, FieldKind::Text, "User", "synthetic-user")?;
        let current = vault.target(&original.owner)?;
        vault.add_field(&current, FieldKind::Secret, "Token", "synthetic-token")?;
        let (target, fields) = vault.title_index().record_by_title("Build")?;
        let (direct, expected) = vault.record_by_title("Build")?;
        assert!(target == direct);
        fn metadata(field: FieldInfo<'_>) -> (&str, &str, Result<FieldKind>) {
            (field.id, field.label, field.kind())
        }
        assert!(fields.map(metadata).eq(expected.map(metadata)));
        vault.retitle(&target, "Release")?;
        let index = vault.title_index();
        assert_eq!(index.record_by_title("Build").err(), Some("missing_title"));
        assert!(index.record_by_title("Release")?.0 == vault.target(&target.owner)?);
        Ok(())
    }

    fn metadata(hit: Lookup<'_>) -> [&str; 6] {
        [
            hit.code,
            hit.owner,
            hit.revision,
            hit.field_id,
            hit.before,
            hit.after,
        ]
    }

    #[test]
    fn exact_keys_match_direct_lookups_including_broken_targets() -> Result<()> {
        crypto::init()?;
        let mut doc = shop::shop();
        let mut other = doc.projects[0].clone();
        other.id = crypto::identifier();
        other.bindings[0].kind = model::Kind::Note;
        other.bindings[1].owner = crypto::identifier();
        other.bindings[2].field_id = crypto::identifier();
        doc.projects.push(other);
        model::validate(&doc)?;
        let vault = Vault::from_document(doc);
        let index = vault.binding_index();
        let projects = &vault.snapshot.vault.projects;
        for project in projects {
            for binding in &project.bindings {
                let stage = &binding.stage;
                let variable = &binding.variable;
                assert_eq!(
                    index.lookup(&project.id, stage, variable).map(metadata),
                    vault.lookup(&project.id, stage, variable).map(metadata)
                );
            }
        }
        let other = &projects[1].id;
        for (stage, expected) in [
            ("dev", "wrong_type"),
            ("staging", "broken_item"),
            ("prod", "broken_field"),
        ] {
            assert_eq!(
                index.lookup(other, stage, "PAYMENTS_KEY").err(),
                Some(expected)
            );
        }
        let shop = projects[0].id.as_str();
        for (project, stage, variable) in [
            ("unknown", "dev", "PAYMENTS_KEY"),
            (shop, "Dev", "PAYMENTS_KEY"),
            (shop, "dev", "payments_key"),
            (shop, "prod", "MAIL_FROM"),
        ] {
            assert_eq!(
                index.lookup(project, stage, variable).err(),
                Some("missing_binding")
            );
        }
        Ok(())
    }

    #[test]
    fn results_borrow_the_vault_and_rebuilding_uses_only_current_fields() -> Result<()> {
        crypto::init()?;
        let mut vault = Vault::from_document(shop::shop());
        let project = vault.snapshot.vault.projects[0].id.clone();
        let index = vault.binding_index();
        let hit = index.lookup(&project, "dev", "PAYMENTS_KEY")?;
        drop(index);
        let target = vault.target(hit.owner)?;
        assert_eq!(target.current, hit.revision);
        assert_eq!(
            vault.field_value(&target, hit.field_id)?.kind(),
            FieldKind::Secret
        );
        let field = hit.field_id.to_owned();
        vault.edit(&target, &field, Edit::Delete)?;
        let index = vault.binding_index();
        for stage in ["dev", "staging"] {
            assert_eq!(
                index.lookup(&project, stage, "PAYMENTS_KEY").err(),
                Some("broken_field")
            );
        }
        assert_ne!(
            index.lookup(&project, "prod", "PAYMENTS_KEY")?.owner,
            target.owner
        );
        vault.lock();
        Ok(())
    }
}
