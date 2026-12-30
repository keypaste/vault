//! Keep mutable values inside their original group, including during a pending commit.
use super::Group;
use crate::{
    BindingKey, BindingTarget, Edit, FieldKind, Result, Review, Target, Vault,
    batch::{BatchResult, FieldEdit, NewField},
    history::PruneReview,
};

/// The record mutations of [Vault] without whole-snapshot replacement.
pub struct RecordEditor<'a>(&'a mut Vault, &'a mut std::collections::HashSet<String>);

/// Website code mutations tied to logins in this group.
pub struct CodeEditor<'a>(&'a mut Group);

impl Group {
    /// Apply record edits while keeping the draft attached to its own publication base.
    ///
    /// ~~~compile_fail
    /// use vault::grouped::Group;
    /// fn replace(a: &mut Group, b: &mut Group) {
    ///     std::mem::swap(a.vault_mut(), b.vault_mut());
    /// }
    /// ~~~
    pub fn vault_mut(&mut self) -> RecordEditor<'_> {
        RecordEditor(&mut self.vault, self.edits.get_or_insert_default())
    }

    /// Edit code sets without being able to substitute an older usage history.
    ///
    /// ~~~compile_fail
    /// use vault::grouped::Group;
    /// fn replace(a: &mut Group, b: &mut Group) {
    ///     std::mem::swap(a.codes_mut(), b.codes_mut());
    /// }
    /// ~~~
    pub fn codes_mut(&mut self) -> CodeEditor<'_> {
        self.edits.get_or_insert_default();
        CodeEditor(self)
    }
}

impl<'a> RecordEditor<'a> {
    fn change<T>(
        &mut self,
        target: &Target,
        edit: impl FnOnce(&mut Vault) -> Result<T>,
    ) -> Result<T> {
        let result = edit(self.0)?;
        self.1.insert(target.owner.clone());
        Ok(result)
    }

    pub fn create_record(&mut self, title: &str) -> Result<Target> {
        self.0.create_record(title)
    }

    pub fn create_record_with_fields(
        &mut self,
        title: &str,
        fields: &[NewField<'_>],
    ) -> Result<BatchResult> {
        self.0.create_record_with_fields(title, fields)
    }

    pub fn retitle(&mut self, target: &Target, title: &str) -> Result<()> {
        self.change(target, |vault| vault.retitle(target, title))
    }

    pub fn add_field(
        &mut self,
        target: &Target,
        kind: FieldKind,
        label: &str,
        value: &str,
    ) -> Result<String> {
        self.change(target, |vault| vault.add_field(target, kind, label, value))
    }

    pub fn edit(&mut self, target: &Target, id: &str, action: Edit<'_>) -> Result<()> {
        self.change(target, |vault| vault.edit(target, id, action))
    }

    pub fn edit_fields(&mut self, target: &Target, edits: &[FieldEdit<'_>]) -> Result<BatchResult> {
        self.change(target, |vault| vault.edit_fields(target, edits))
    }

    /// Embed a v1 attachment in the record model. See [Group::attach_external] for lazy loading.
    pub fn attach(&mut self, target: &Target, name: &str, bytes: &[u8]) -> Result<String> {
        self.change(target, |vault| vault.attach(target, name, bytes))
    }

    pub fn create_project(&mut self, title: &str) -> Result<String> {
        self.0.create_project(title)
    }

    pub fn bind(&mut self, key: BindingKey<'_>, target: &Target, field_id: &str) -> Result<()> {
        self.0.bind(key, target, field_id)
    }

    pub fn rebind(
        &mut self,
        key: BindingKey<'_>,
        previous: &BindingTarget,
        target: &Target,
        field_id: &str,
    ) -> Result<()> {
        self.0.rebind(key, previous, target, field_id)
    }

    pub fn unbind(&mut self, key: BindingKey<'_>, previous: &BindingTarget) -> Result<()> {
        self.0.unbind(key, previous)
    }

    pub fn review_prune(self, target: &Target, ids: &[&str]) -> Result<PruneReview<'a>> {
        let review = self.0.review_prune(target, ids)?;
        // Applying the review can remove history without advancing the current ID.
        self.1.insert(target.owner.clone());
        Ok(review)
    }

    /// Restore the reviewed record. Its external files and code usage are independent.
    pub fn restore(&mut self, review: &Review) -> Result<()> {
        self.change(review.target(), |vault| vault.restore(review))
    }
}

impl CodeEditor<'_> {
    /// Issue a first code set only for an existing record in this group.
    pub fn issue(&mut self, owner: &str, codes: &[&str]) -> Result<String> {
        crate::operations::record_index(&self.0.vault.snapshot.vault, owner)
            .map_err(|_| "missing_login")?;
        self.0.codes.issue(owner, codes)
    }

    pub fn replace(&mut self, owner: &str, set_id: &str, codes: &[&str]) -> Result<String> {
        self.0.codes.replace(owner, set_id, codes)
    }

    pub fn confirm_use(&mut self, owner: &str, set_id: &str, code_id: &str) -> Result<()> {
        self.0.codes.confirm_use(owner, set_id, code_id)
    }

    pub fn mark_unknown(&mut self, owner: &str, set_id: &str, code_id: &str) -> Result<()> {
        self.0.codes.mark_unknown(owner, set_id, code_id)
    }

    pub fn mark_all_unknown(&mut self) {
        self.0.codes.mark_all_unknown()
    }
}
