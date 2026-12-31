//! Resolve bindings once for repeated lookups on a borrowed snapshot.

use std::collections::HashMap;

use vault_base::Result;

use crate::operations::{Lookup, Resolved, resolve, resolve_direct};
use crate::vault::Vault;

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
    /// # use vault_v1 as vault;
    /// let mut vault = vault::Vault::new().unwrap();
    /// let index = vault.binding_index();
    /// vault.create_project("New").unwrap();
    /// let _ = index.lookup("project", "dev", "TOKEN");
    /// ```
    ///
    /// Locking consumes the vault, ending access to its index.
    /// ```compile_fail,E0505
    /// # use vault_v1 as vault;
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
    use crate::{Edit, FieldKind, model, shop};
    use vault_base::crypto;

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
