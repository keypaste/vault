#![doc = include_str!("../docs/catalog.md")]

use crate::crypto::identifier;
use crate::model::{
    self, Attachment, Binding, Field, Kind, MAX_ATTACHMENTS, MAX_BINDINGS, MAX_FIELDS,
    MAX_PROJECTS, MAX_RECORDS, Project, Record, Revision, check_name,
};
use crate::operations::{
    advance, check_history_room, check_replacement, modification_time, new_blob, next_revision,
    record_index, target_index,
};
use crate::{FieldInfo, INVALID, LIMIT, Result, Target, UNSUPPORTED, Vault};

/// The meaning of a field. All three kinds share the vault's encryption boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FieldKind {
    Text,
    Secret,
    Note,
}

impl From<FieldKind> for Kind {
    fn from(value: FieldKind) -> Self {
        match value {
            FieldKind::Text => Self::Text,
            FieldKind::Secret => Self::Secret,
            FieldKind::Note => Self::Note,
        }
    }
}

impl TryFrom<Kind> for FieldKind {
    type Error = &'static str;

    fn try_from(value: Kind) -> Result<Self> {
        match value {
            Kind::Text => Ok(Self::Text),
            Kind::Secret => Ok(Self::Secret),
            Kind::Note => Ok(Self::Note),
            Kind::Unsupported => Err(UNSUPPORTED),
        }
    }
}

/// A borrowed field with no formatting or serialization implementation.
pub struct FieldValue<'a> {
    kind: FieldKind,
    value: &'a str,
}

impl<'a> FieldValue<'a> {
    pub(crate) fn from_field(field: &'a Field) -> Result<Self> {
        Ok(Self {
            kind: field.kind.try_into()?,
            value: &field.value,
        })
    }

    pub fn kind(&self) -> FieldKind {
        self.kind
    }

    /// Borrow the exact value, including any whitespace or an empty string.
    pub fn expose(&self) -> &'a str {
        self.value
    }
}

/// Borrowed file contents with no formatting or serialization implementation.
pub struct AttachmentBytes<'a>(&'a [u8]);

impl<'a> AttachmentBytes<'a> {
    pub(crate) fn read(doc: &'a model::Vault, revision: &Revision, id: &str) -> Result<Self> {
        let file = revision
            .attachments
            .iter()
            .find(|a| a.id == id)
            .ok_or("broken_file")?;
        let blob = doc
            .blobs
            .iter()
            .find(|b| b.id == file.blob)
            .ok_or(INVALID)?;
        Ok(Self(blob.data.as_bytes()))
    }

    /// Borrow the original bytes. The attachment name never selects a path.
    pub fn expose(&self) -> &'a [u8] {
        self.0
    }
}

/// The exact assignment to create, replace or remove. Names are case-sensitive.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BindingKey<'a> {
    pub vault: &'a str,
    pub project: &'a str,
    pub stage: &'a str,
    pub variable: &'a str,
}

/// The stored assignment to compare before a change, even if resolution fails.
#[derive(Clone, PartialEq, Eq)]
pub struct BindingTarget {
    pub owner: String,
    pub field_id: String,
    pub kind: FieldKind,
}

impl BindingKey<'_> {
    fn project_index(self, doc: &model::Vault) -> Result<usize> {
        if self.vault != doc.id {
            return Err("wrong_vault");
        }
        doc.projects
            .iter()
            .position(|p| p.id == self.project)
            .ok_or("missing_project")
    }

    fn slot(self, project: &Project) -> Option<usize> {
        project
            .bindings
            .iter()
            .position(|binding| binding.stage == self.stage && binding.variable == self.variable)
    }

    fn existing(self, doc: &model::Vault) -> Result<(usize, usize)> {
        let project = self.project_index(doc)?;
        let slot = self.slot(&doc.projects[project]).ok_or("missing_binding")?;
        Ok((project, slot))
    }

    fn checked_slot(self, doc: &model::Vault, previous: &BindingTarget) -> Result<(usize, usize)> {
        let (project, slot) = self.existing(doc)?;
        let old = &doc.projects[project].bindings[slot];
        if previous.owner != old.owner
            || previous.field_id != old.field_id
            || Kind::from(previous.kind) != old.kind
        {
            return Err("stale_binding");
        }
        Ok((project, slot))
    }
}

pub(crate) fn check_length(bytes: usize) -> Result<()> {
    (bytes <= LIMIT).then_some(()).ok_or(UNSUPPORTED)
}

pub(crate) fn name(value: &str) -> Result<()> {
    check_length(value.len())?;
    check_name(value)
}

fn check_owner_id(doc: &model::Vault, id: &str) -> Result<()> {
    // A broken binding still reserves its owner's identity in the shared namespace.
    if doc.records.iter().any(|record| record.id == id)
        || doc.projects.iter().any(|project| {
            project.id == id || project.bindings.iter().any(|binding| binding.owner == id)
        })
    {
        return Err("reused_identity");
    }
    Ok(())
}

fn record_target(doc: &model::Vault, record: &Record) -> Target {
    Target {
        vault: doc.id.clone(),
        owner: record.id.clone(),
        current: record.current.id.clone(),
    }
}

pub(crate) fn unique_title<'a>(
    mut matches: impl Iterator<Item = &'a Record>,
) -> Result<&'a Record> {
    let record = matches.next().ok_or("missing_title")?;
    if matches.next().is_some() {
        return Err("ambiguous_title");
    }
    Ok(record)
}

pub(crate) fn record_info<'a>(
    doc: &model::Vault,
    record: &'a Record,
) -> (Target, impl Iterator<Item = FieldInfo<'a>> + use<'a>) {
    let fields = record.current.fields.iter().map(crate::inspect::field_info);
    (record_target(doc, record), fields)
}

pub(crate) fn new_record(
    doc: &model::Vault,
    title: &str,
    revision_id: impl FnOnce(&str) -> Result<String>,
) -> Result<(Record, Target)> {
    if doc.records.len() >= MAX_RECORDS {
        return Err(UNSUPPORTED);
    }
    name(title)?;
    let owner = identifier();
    check_owner_id(doc, &owner)?;
    let current = revision_id(&owner)?;
    let record = Record {
        id: owner,
        current: Revision {
            id: current,
            modified: modification_time()?,
            title: title.into(),
            fields: Vec::new(),
            attachments: Vec::new(),
        },
        history: Vec::new(),
        extras: Vec::new(),
    };
    let target = record_target(doc, &record);
    Ok((record, target))
}

pub(crate) fn current_index(doc: &model::Vault, target: &Target) -> Result<usize> {
    let index = target_index(doc, target)?;
    if doc.records[index].current.id != target.current {
        return Err("stale_edit");
    }
    Ok(index)
}

pub(crate) fn revision_field<'a>(revision: &'a Revision, id: &str) -> Result<&'a Field> {
    revision
        .fields
        .iter()
        .find(|f| f.id == id)
        .ok_or("broken_field")
}

fn selected_field<'a>(doc: &'a model::Vault, target: &Target, field_id: &str) -> Result<&'a Field> {
    let current = &doc.records[target_index(doc, target)?].current;
    let field = revision_field(current, field_id)?;
    if current.id != target.current {
        return Err("stale_edit");
    }
    Ok(field)
}

impl Vault {
    /// Get the current revision for a known record in this snapshot.
    /// Keep the returned target while reviewing an edit so stale edits fail.
    pub fn target(&self, owner: &str) -> Result<Target> {
        let doc = &self.snapshot.vault;
        let record = &doc.records[record_index(doc, owner)?];
        Ok(record_target(doc, record))
    }

    /// Select one exact current title and borrow its field metadata in stored order.
    /// Returns `missing_title` for no match or `ambiguous_title` for multiple matches.
    /// Keep the returned target and field ID to read or edit the selected revision.
    /// For repeated queries on one snapshot, see [Vault::title_index].
    pub fn record_by_title<'a>(
        &'a self,
        title: &str,
    ) -> Result<(Target, impl Iterator<Item = FieldInfo<'a>> + use<'a>)> {
        let doc = &self.snapshot.vault;
        let matches = doc
            .records
            .iter()
            .filter(|r| r.current.title.as_ref() == title);
        Ok(record_info(doc, unique_title(matches)?))
    }

    /// Create an empty record and return its first editable revision.
    pub fn create_record(&mut self, title: &str) -> Result<Target> {
        let doc = &mut self.snapshot.vault;
        let (record, target) = new_record(doc, title, |_| Ok(identifier()))?;
        doc.records.push(record);
        self.snapshot.changed();
        Ok(target)
    }

    /// Change only the record's title. Keep the prior revision in history.
    pub fn retitle(&mut self, target: &Target, title: &str) -> Result<()> {
        let doc = &mut self.snapshot.vault;
        let index = current_index(doc, target)?;
        let record = &mut doc.records[index];
        name(title)?;
        if record.current.title.as_ref() == title {
            return Err("name_conflict");
        }
        let mut next = next_revision(record, &record.current, None)?;
        next.title = title.into();
        advance(record, next);
        self.snapshot.revised(index);
        Ok(())
    }

    /// Append a field under a fresh ID and return that ID.
    /// Call [Vault::target] after the edit to obtain the new revision.
    pub fn add_field(
        &mut self,
        target: &Target,
        kind: FieldKind,
        label: &str,
        value: &str,
    ) -> Result<String> {
        let doc = &mut self.snapshot.vault;
        let index = current_index(doc, target)?;
        let record = &mut doc.records[index];
        let fields = &record.current.fields;
        if label.trim().is_empty() || fields.iter().any(|f| f.label.as_ref() == label) {
            return Err("name_conflict");
        }
        check_history_room(record)?;
        if fields.len() >= MAX_FIELDS {
            return Err(INVALID);
        }
        name(label)?;
        check_length(value.len())?;
        let id = identifier();
        check_replacement(record, &doc.projects, &id)?;
        let mut next = next_revision(record, &record.current, None)?;
        next.fields.push(Field {
            id: id.clone(),
            label: label.into(),
            kind: kind.into(),
            value: value.to_owned(),
        });
        advance(record, next);
        self.snapshot.revised(index);
        Ok(id)
    }

    /// Read one current field by ID. Treat all returned values as sensitive.
    pub fn field_value(&self, target: &Target, field_id: &str) -> Result<FieldValue<'_>> {
        let field = selected_field(&self.snapshot.vault, target, field_id)?;
        FieldValue::from_field(field)
    }

    /// Store file bytes in a new blob and return the new attachment ID.
    pub fn attach(&mut self, target: &Target, file_name: &str, bytes: &[u8]) -> Result<String> {
        let doc = &mut self.snapshot.vault;
        let index = current_index(doc, target)?;
        let record = &mut doc.records[index];
        if record
            .current
            .attachments
            .iter()
            .any(|a| a.name.as_ref() == file_name)
        {
            return Err("name_conflict");
        }
        check_history_room(record)?;
        if record.current.attachments.len() >= MAX_ATTACHMENTS {
            return Err(INVALID);
        }
        name(file_name)?;
        let id = identifier();
        if std::iter::once(&record.current)
            .chain(&record.history)
            .any(|row| row.attachments.iter().any(|file| file.id == id))
        {
            return Err("reused_identity");
        }
        let blob = new_blob(&doc.blobs, bytes)?;
        let mut next = next_revision(record, &record.current, None)?;
        next.attachments.push(Attachment {
            id: id.clone(),
            name: file_name.into(),
            blob: blob.id.clone(),
        });
        doc.blobs.push(blob);
        advance(record, next);
        self.snapshot.revised(index);
        Ok(id)
    }

    /// Read one current attachment by ID without creating a plaintext file.
    pub fn attachment_bytes(&self, target: &Target, id: &str) -> Result<AttachmentBytes<'_>> {
        let doc = &self.snapshot.vault;
        let record = &doc.records[current_index(doc, target)?];
        AttachmentBytes::read(doc, &record.current, id)
    }

    /// Create a project without bindings and return its ID.
    pub fn create_project(&mut self, title: &str) -> Result<String> {
        let doc = &mut self.snapshot.vault;
        if doc.projects.len() >= MAX_PROJECTS {
            return Err(UNSUPPORTED);
        }
        name(title)?;
        let id = identifier();
        check_owner_id(doc, &id)?;
        doc.projects.push(Project {
            id: id.clone(),
            title: title.into(),
            bindings: Vec::new(),
            extras: Vec::new(),
        });
        self.snapshot.changed();
        Ok(id)
    }

    /// Read the stored target for review even when the binding no longer resolves.
    /// Keep this value across edits to detect changes to that assignment.
    pub fn binding_target(&self, key: BindingKey<'_>) -> Result<BindingTarget> {
        let doc = &self.snapshot.vault;
        let (project, slot) = key.existing(doc)?;
        let binding = &doc.projects[project].bindings[slot];
        Ok(BindingTarget {
            owner: binding.owner.clone(),
            field_id: binding.field_id.clone(),
            kind: binding.kind.try_into()?,
        })
    }

    /// Add a previously unassigned variable, pinning the selected field ID and kind.
    pub fn bind(&mut self, key: BindingKey<'_>, target: &Target, field_id: &str) -> Result<()> {
        let doc = &mut self.snapshot.vault;
        let project = key.project_index(doc)?;
        if key.slot(&doc.projects[project]).is_some() {
            return Err("binding_exists");
        }
        if doc.projects[project].bindings.len() >= MAX_BINDINGS {
            return Err(UNSUPPORTED);
        }
        name(key.stage)?;
        name(key.variable)?;
        let kind = selected_field(doc, target, field_id)?.kind;
        doc.projects[project].bindings.push(Binding {
            stage: key.stage.to_owned(),
            variable: key.variable.to_owned(),
            owner: target.owner.clone(),
            field_id: field_id.to_owned(),
            kind,
        });
        self.snapshot.changed();
        Ok(())
    }

    /// Replace exactly the expected assignment with a checked current field.
    /// This can explicitly change its kind and repair a broken link.
    pub fn rebind(
        &mut self,
        key: BindingKey<'_>,
        previous: &BindingTarget,
        target: &Target,
        field_id: &str,
    ) -> Result<()> {
        let doc = &mut self.snapshot.vault;
        let (project, slot) = key.checked_slot(doc, previous)?;
        let kind = selected_field(doc, target, field_id)?.kind;
        let binding = &mut doc.projects[project].bindings[slot];
        binding.owner.clone_from(&target.owner);
        field_id.clone_into(&mut binding.field_id);
        binding.kind = kind;
        self.snapshot.changed();
        Ok(())
    }

    /// Remove exactly the expected assignment. The field and its history remain intact.
    pub fn unbind(&mut self, key: BindingKey<'_>, previous: &BindingTarget) -> Result<()> {
        let doc = &mut self.snapshot.vault;
        let (project, slot) = key.checked_slot(doc, previous)?;
        doc.projects[project].bindings.remove(slot);
        self.snapshot.changed();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Edit;

    #[test]
    fn title_lookup_requires_one_exact_current_match_and_omits_values() -> Result<()> {
        let mut vault = Vault::new()?;
        let first = vault.create_record("Build")?;
        let second = vault.create_record("Build")?;
        assert_eq!(
            vault.record_by_title("Build").err(),
            Some("ambiguous_title")
        );
        vault.retitle(&first, "Other")?;
        for title in ["build", "Build "] {
            assert_eq!(vault.record_by_title(title).err(), Some("missing_title"));
        }
        let user = vault.add_field(&second, FieldKind::Text, "User", "synthetic-user")?;
        let token = vault.add_field(
            &vault.target(&second.owner)?,
            FieldKind::Secret,
            "Token",
            "synthetic-secret",
        )?;
        let (target, fields) = vault.record_by_title("Build")?;
        assert!(target == vault.target(&second.owner)?);
        let fields: Vec<_> = fields.collect();
        assert_eq!(fields[1].kind()?, FieldKind::Secret);
        assert_eq!(
            serde_json::to_value(&fields).unwrap(),
            serde_json::json!([
                {"id": user, "label": "User", "kind": "text"},
                {"id": token, "label": "Token", "kind": "secret"}
            ])
        );
        assert_eq!(
            vault.field_value(&target, fields[1].id)?.expose(),
            "synthetic-secret"
        );
        Ok(())
    }

    #[test]
    fn owner_reads_and_restores_exact_contents_while_inspection_omits_them() -> Result<()> {
        let mut vault = Vault::new()?;
        let first = vault.create_record("Deployment")?;
        let secret = vault.add_field(&first, FieldKind::Secret, "Token", "synthetic-secret")?;
        let text = vault.add_field(&vault.target(&first.owner)?, FieldKind::Text, "Host", "")?;
        let note = vault.add_field(
            &vault.target(&first.owner)?,
            FieldKind::Note,
            "Body",
            "synthetic-note\n",
        )?;
        let file = vault.attach(&vault.target(&first.owner)?, "../opaque", b"\0\xff")?;
        let selected = vault.target(&first.owner)?;
        assert_eq!(
            vault.review(&selected, &first.current).err(),
            Some("identity_change")
        );
        assert_eq!(
            vault.field_value(&selected, &secret)?.kind(),
            FieldKind::Secret
        );
        assert_eq!(vault.field_value(&selected, &text)?.expose(), "");
        assert_eq!(
            vault.field_value(&selected, &note)?.expose(),
            "synthetic-note\n"
        );
        vault.retitle(&selected, "Deployment 2")?;
        vault.edit(
            &vault.target(&first.owner)?,
            &file,
            Edit::File(b"synthetic-file"),
        )?;
        vault.edit(
            &vault.target(&first.owner)?,
            &secret,
            Edit::Rotate("latest-secret"),
        )?;
        let current = vault.target(&first.owner)?;
        assert_eq!(
            vault.attachment_bytes(&current, &file)?.expose(),
            b"synthetic-file"
        );
        let inspection = serde_json::to_string(&vault.inspect()).unwrap();
        for omitted in [
            "synthetic-secret",
            "synthetic-note",
            "latest-secret",
            "synthetic-file",
            "c3ludGhldGljLWZpbGU=",
            "AP8=",
            "\"value\"",
            "\"data\"",
        ] {
            assert!(!inspection.contains(omitted));
        }
        assert!(inspection.contains(&current.current) && inspection.contains(&selected.current));
        let review = vault.review(&current, &selected.current)?;
        vault.restore(&review)?;
        let restored = vault.target(&first.owner)?;
        assert_ne!(restored.current, selected.current);
        assert_eq!(
            vault.attachment_bytes(&restored, &file)?.expose(),
            b"\0\xff"
        );
        assert_eq!(
            vault.field_value(&restored, &secret)?.expose(),
            "synthetic-secret"
        );
        let record = &vault.snapshot.vault.records[0];
        assert_eq!(record.current.title.as_ref(), "Deployment");
        assert_eq!(record.history[0].id, current.current);
        assert_eq!(record.history.last().unwrap().id, first.current);
        model::validate(&vault.snapshot.vault)
    }

    #[test]
    fn assignment_changes_compare_old_identity_and_validate_new_revision() -> Result<()> {
        let mut vault = Vault::new()?;
        let first = vault.create_record("Build")?;
        let original = vault.add_field(&first, FieldKind::Secret, "Token", "synthetic")?;
        let before = vault.target(&first.owner)?;
        let project = vault.create_project("Service")?;
        let dev = BindingKey {
            vault: &first.vault,
            project: &project,
            stage: "dev",
            variable: "TOKEN",
        };
        let prod = BindingKey {
            stage: "prod",
            ..dev
        };
        vault.bind(dev, &before, &original)?;
        vault.bind(prod, &before, &original)?;
        vault.edit(&before, &original, Edit::Delete)?;
        let replacement =
            vault.add_field(&vault.target(&first.owner)?, FieldKind::Text, "Token", "")?;
        let now = vault.target(&first.owner)?;
        let old = vault.binding_target(dev)?;
        assert_eq!(old.field_id, original);
        assert_eq!(
            vault.lookup(&project, "dev", "TOKEN").err(),
            Some("broken_field")
        );
        let unchanged = vault.snapshot.vault.clone();
        assert_eq!(vault.bind(dev, &now, &replacement), Err("binding_exists"));
        assert_eq!(
            vault.rebind(dev, &old, &before, &replacement),
            Err("stale_edit")
        );
        assert_eq!(
            vault.rebind(dev, &old, &now, &original),
            Err("broken_field")
        );
        for stale in [
            BindingTarget {
                kind: FieldKind::Text,
                ..old.clone()
            },
            BindingTarget {
                owner: identifier(),
                ..old.clone()
            },
            BindingTarget {
                field_id: replacement.clone(),
                ..old.clone()
            },
        ] {
            assert_eq!(
                vault.rebind(dev, &stale, &now, &replacement),
                Err("stale_binding")
            );
            assert_eq!(vault.unbind(dev, &stale), Err("stale_binding"));
        }
        assert!(unchanged == vault.snapshot.vault);
        vault.rebind(dev, &old, &now, &replacement)?;
        assert_eq!(
            vault.lookup(&project, "dev", "TOKEN")?.field_id,
            replacement
        );
        assert_eq!(vault.binding_target(dev)?.kind, FieldKind::Text);
        assert_eq!(vault.unbind(dev, &old), Err("stale_binding"));
        assert_eq!(
            vault.lookup(&project, "prod", "TOKEN").err(),
            Some("broken_field")
        );
        vault.unbind(prod, &old)?;
        assert_eq!(vault.binding_target(prod).err(), Some("missing_binding"));
        assert!(unchanged.records == vault.snapshot.vault.records);
        model::validate(&vault.snapshot.vault)
    }

    #[test]
    fn refused_operations_preserve_the_record_and_blob_table() -> Result<()> {
        let mut vault = Vault::new()?;
        let first = vault.create_record("Notes")?;
        let field = vault.add_field(&first, FieldKind::Text, "Title", "synthetic")?;
        vault.attach(&vault.target(&first.owner)?, "file", b"")?;
        let target = vault.target(&first.owner)?;
        let foreign = Target {
            vault: identifier(),
            ..target.clone()
        };
        let before = vault.snapshot.vault.clone();
        assert_eq!(vault.retitle(&foreign, "Other"), Err("wrong_vault"));
        assert_eq!(vault.attach(&first, "file", b"x"), Err("stale_edit"));
        assert_eq!(
            vault.add_field(&first, FieldKind::Text, "Title", ""),
            Err("stale_edit")
        );
        assert_eq!(vault.field_value(&first, &field).err(), Some("stale_edit"));
        assert_eq!(
            vault.field_value(&first, "missing").err(),
            Some("broken_field")
        );
        assert_eq!(
            vault.attachment_bytes(&first, &field).err(),
            Some("stale_edit")
        );
        assert_eq!(vault.attach(&target, "file", b"x"), Err("name_conflict"));
        assert_eq!(
            vault.add_field(&target, FieldKind::Note, "Title", ""),
            Err("name_conflict")
        );
        assert_eq!(vault.create_record("   ").err(), Some(INVALID));
        assert_eq!(vault.create_project("bad\nname").err(), Some(INVALID));
        assert_eq!(vault.retitle(&target, "bad\0title"), Err(INVALID));
        assert!(before == vault.snapshot.vault);
        Ok(())
    }

    #[test]
    fn broken_binding_reserves_owner_even_when_the_record_is_missing() -> Result<()> {
        crate::crypto::init()?;
        let mut vault = Vault::from_document(crate::shop::shop());
        let doc = &mut vault.snapshot.vault;
        let missing = identifier();
        doc.projects[0].bindings[0].owner = missing.clone();
        model::validate(doc)?;
        for id in [&missing, &doc.records[0].id, &doc.projects[0].id] {
            assert_eq!(check_owner_id(doc, id), Err("reused_identity"));
        }
        Ok(())
    }
}
