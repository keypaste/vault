//! Portable item data. Operational choices and account preferences belong to the host.
use super::{Id, envelope::string_kind, record::valid_label};
use crate::{
    INVALID, Result, UNSUPPORTED,
    model::{bounded, object},
};
use zeroize::Zeroize;

pub(super) const MAX_ALIASES: usize = 256;
pub(super) const MAX_RETIRED: usize = 4096;

string_kind! {
    #[derive(Default)]
    pub enum ItemKind {
        #[default]
        Unclassified,
        Login,
        ApiKey,
        Database,
        Server,
        SecureNote,
        Card,
        Identity,
        SshKey,
        Wifi,
        Project,
        Folder,
        TrashFolder,
        ProjectDefinition,
        Environment,
    }
}

string_kind! {
    #[derive(Default)]
    pub enum FieldType {
        #[default]
        Text,
        Secret,
        Url,
        Email,
        Date,
        Note,
        Otp,
        Checkbox,
        File,
        Passkey,
        PrivateKey,
        Certificate,
        Reference,
    }
}

object! {
    /// A stable target in an explicitly named group. A missing field means the item itself.
    #[derive(Copy, Debug)]
    pub struct Reference {
        group:Id,
        record:Id,
        field:Option<Id>,
    }
}

object! {
    /// A claim by the writer about the value, cleared on replacement.
    pub struct Origin {
        supplier:String,
        supplied_at:i64,
    }
}

impl Drop for Origin {
    fn drop(&mut self) {
        self.supplier.zeroize();
    }
}

object! {
    /// A display hint never changes the encryption of a field. Unresolved text stays inert.
    #[derive(Default)]
    pub struct FieldInfo {
        kind:FieldType,
        protected:bool,
        inferred:bool,
        origin:Option<Origin>,
        reference:Option<Reference>,
        external_id:Option<String>,
    }
}

impl Drop for FieldInfo {
    fn drop(&mut self) {
        self.external_id.zeroize();
    }
}

impl FieldInfo {
    pub(super) fn validate(&self) -> Result<()> {
        if let Some(target) = self.reference {
            if self.kind != FieldType::Reference {
                return Err(INVALID);
            }
            target.group.check()?;
            target.record.check()?;
            if let Some(field) = target.field {
                field.check()?;
            }
        }
        if self.external_id.as_deref().is_some_and(|s| !valid_label(s))
            || self
                .origin
                .as_ref()
                .is_some_and(|o| !valid_label(&o.supplier))
        {
            return Err(INVALID);
        }
        Ok(())
    }
}

object! {
    #[derive(Copy)]
    pub struct Trash {
        deleted_at:Option<i64>,
        original_folder:Option<Id>,
    }
}

object! {
    /// Times are Unix seconds. Folder and project IDs never imply access to another group.
    /// Project definition fields may name variables. Environment fields may name selections.
    #[derive(Default)]
    pub struct Metadata {
        kind:ItemKind,
        #[serde(default)]
        creator:Option<Origin>,
        folder:Option<Id>,
        created_at:Option<i64>,
        modified_at:Option<i64>,
        expires_at:Option<i64>,
        trash:Option<Trash>,
        project:Option<Id>,
        external_id:Option<String>,
        #[serde(deserialize_with="bounded::<MAX_ALIASES, _, _>")]
        former_names:Vec<String>,
        #[serde(deserialize_with="bounded::<MAX_RETIRED, _, _>")]
        retired_ids:Vec<String>,
    }
}

impl Drop for Metadata {
    fn drop(&mut self) {
        self.external_id.zeroize();
        self.former_names.zeroize();
        self.retired_ids.zeroize();
    }
}

impl Metadata {
    pub(super) fn validate(&self, id: Id) -> Result<()> {
        for target in [
            self.folder,
            self.trash.and_then(|t| t.original_folder),
            self.project,
        ]
        .into_iter()
        .flatten()
        {
            target.check()?;
            if target == id {
                return Err(INVALID);
            }
        }
        if self
            .creator
            .as_ref()
            .is_some_and(|origin| !valid_label(&origin.supplier))
        {
            return Err(INVALID);
        }
        if (self.kind == ItemKind::Environment) != self.project.is_some() {
            return Err(INVALID);
        }
        if self.former_names.len() > MAX_ALIASES || self.retired_ids.len() > MAX_RETIRED {
            return Err(UNSUPPORTED);
        }
        if self
            .former_names
            .iter()
            .chain(&self.retired_ids)
            .chain(&self.external_id)
            .any(|v| !valid_label(v))
        {
            return Err(INVALID);
        }
        Ok(())
    }
}

impl FieldInfo {
    pub fn new(kind: FieldType) -> Self {
        Self {
            kind,
            protected: false,
            inferred: false,
            origin: None,
            reference: None,
            external_id: None,
        }
    }
}

impl Metadata {
    pub fn new(kind: ItemKind) -> Self {
        Self {
            kind,
            creator: None,
            folder: None,
            created_at: None,
            modified_at: None,
            expires_at: None,
            trash: None,
            project: None,
            external_id: None,
            former_names: Vec::new(),
            retired_ids: Vec::new(),
        }
    }
}

impl super::Group {
    /// Check the target of one link without following any chain or guessing by name.
    /// Pass the result to [`Self::with_value`] for current-only use. Historical reads are explicit.
    pub fn check_reference(&self, store: &dyn super::Store, target: Reference) -> Result<Id> {
        if self.scope().group != target.group {
            return Err(super::LOCKED);
        }
        if store.historical() || self.is_dirty() {
            return Err(crate::recovery::STALE);
        }
        let revision = self.current(store, target.record)?;
        if self.entry(target.record)?.trashed {
            return Err("record_in_trash");
        }
        if let Some(field) = target.field {
            self.read_version(store, target.record, revision)?
                .field_info(field)?;
        }
        Ok(revision)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn item_kind_json_requires_a_string() {
        let input = r#"{"retired_ids":[],"kind":"api\u005fkey","former_names":[]}"#;
        let metadata: Metadata = serde_json::from_str(input).unwrap();
        assert!(metadata == Metadata::new(ItemKind::ApiKey));
        assert!(serde_json::from_str::<ItemKind>(r#"{"api_key":null}"#).is_err());
    }

    #[test]
    fn field_type_json_requires_a_string() {
        let input = r#"{"kind":"private_key","protected":false,"inferred":false}"#;
        let info: FieldInfo = serde_json::from_str(input).unwrap();
        assert!(info == FieldInfo::new(FieldType::PrivateKey));
        assert!(serde_json::from_str::<FieldType>(r#"{"private_key":null}"#).is_err());
    }
}
