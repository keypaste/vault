use super::{
    FieldInfo, Id, Metadata, Search,
    files::{self, Attachment, MAX_FILES},
    metadata::{MAX_ALIASES, MAX_RETIRED},
};
use crate::{
    INVALID, Result, UNSUPPORTED,
    buffer::Buffer,
    model::{Binary, bounded, object},
    storage,
};
use std::collections::HashSet;
use zeroize::{Zeroize, Zeroizing};

const MAX_FIELDS: usize = 256;
// Keep the spellings of removed fields too. A later restore can bring their IDs back.
object! {
    pub(super) struct Names {
        id:Id,
        #[serde(deserialize_with="bounded::<MAX_ALIASES, _, _>")]
        labels:Vec<String>,
    }
}

impl Drop for Names {
    fn drop(&mut self) {
        self.labels.zeroize();
    }
}

fn remember(history: &mut Vec<Names>, id: Id, label: &str) -> Result<()> {
    if let Some(found) = history.iter_mut().find(|n| n.id == id) {
        if !found.labels.iter().any(|name| name == label) {
            if found.labels.len() >= MAX_ALIASES {
                return Err(UNSUPPORTED);
            }
            found.labels.push(label.to_owned());
        }
    } else {
        if history.len() >= MAX_RETIRED {
            return Err(UNSUPPORTED);
        }
        history.push(Names {
            id,
            labels: vec![label.to_owned()],
        });
    }
    Ok(())
}

object! {
    struct Field {
        id: Id,
        label: String,
        value: Binary,
        #[serde(default)]
        info:FieldInfo,
    }
}

impl Drop for Field {
    fn drop(&mut self) {
        self.label.zeroize();
    }
}

object! {
    struct Contents {
        id: Id,
        search: Search,
        #[serde(default)]
        metadata:Metadata,
        #[serde(deserialize_with = "bounded::<MAX_FIELDS, _, _>")]
        fields: Vec<Field>,
        #[serde(default,deserialize_with="bounded::<MAX_RETIRED, _, _>")]
        names:Vec<Names>,
        #[serde(default)]
        names_withheld:bool,
        #[serde(default, deserialize_with = "bounded::<MAX_FILES, _, _>")]
        files:Vec<Attachment>,
    }
}

/// One revision in trusted memory. The record has no serializer for the host to log by accident.
pub struct Record {
    data: Contents,
    base: Option<Id>,
    uploads: HashSet<Id>,
}

impl Record {
    pub fn new(search: Search) -> Result<Self> {
        search.validate()?;
        Ok(Self {
            data: Contents {
                id: Id::random()?,
                search,
                metadata: Metadata::default(),
                fields: vec![],
                names: vec![],
                names_withheld: false,
                files: vec![],
            },
            base: None,
            uploads: HashSet::new(),
        })
    }
    #[cfg(feature = "keepass-exchange")]
    pub(super) fn imported(id: Id, base: Option<Id>, search: Search) -> Result<Self> {
        id.check()?;
        let mut row = Self::new(search)?;
        row.data.id = id;
        row.base = base;
        Ok(row)
    }

    pub fn id(&self) -> Id {
        self.data.id
    }
    pub fn revision(&self) -> Option<Id> {
        self.base
    }
    pub fn search(&self) -> &Search {
        &self.data.search
    }

    pub fn set_search(&mut self, terms: Search) -> Result<()> {
        terms.validate()?;
        self.data.search = terms;
        Ok(())
    }

    pub fn metadata(&self) -> &Metadata {
        &self.data.metadata
    }

    pub fn set_metadata(&mut self, metadata: Metadata) -> Result<()> {
        metadata.validate(self.id())?;
        if self.base.is_some() && metadata.creator != self.metadata().creator {
            return Err("creator_changed");
        }
        let retired: HashSet<_> = metadata.retired_ids.iter().collect();
        if retired.len() != metadata.retired_ids.len()
            || self
                .metadata()
                .retired_ids
                .iter()
                .any(|id| !retired.contains(id))
            || self
                .data
                .fields
                .iter()
                .filter_map(|f| f.info.external_id.as_ref())
                .any(|id| retired.contains(id))
        {
            return Err(INVALID);
        }
        self.data.metadata = metadata;
        Ok(())
    }

    pub(super) fn files(&self) -> &[Attachment] {
        &self.data.files
    }
    pub(super) fn files_mut(&mut self) -> &mut Vec<Attachment> {
        &mut self.data.files
    }
    pub(super) fn note_file(&mut self, version: Id) {
        self.uploads.retain(|id| {
            self.data
                .files
                .iter()
                .any(|file| file.ticket.version() == *id)
        });
        self.uploads.insert(version);
    }
    pub(super) fn uploaded(&self, version: Id) -> bool {
        self.uploads.contains(&version)
    }
    pub(super) fn check_size(&self) -> Result<()> {
        storage::encoded_size(&self.data).map(|_| ())
    }
    pub(super) fn imported_ids(&self) -> impl Iterator<Item = (&str, Option<Id>)> {
        self.data
            .fields
            .iter()
            .filter_map(|f| f.info.external_id.as_deref().map(|name| (name, Some(f.id))))
            .chain(
                self.metadata()
                    .retired_ids
                    .iter()
                    .map(|name| (name.as_str(), None)),
            )
    }

    pub(super) fn for_generation(&mut self, base: Option<Id>, include_names: bool) {
        self.base = base;
        self.uploads.clear();
        if !include_names {
            self.data.names_withheld |= !self.data.names.is_empty()
                || !self.data.metadata.former_names.is_empty()
                || !self.data.metadata.retired_ids.is_empty();
            self.data.names.clear();
            self.data.metadata.former_names.zeroize();
            self.data.metadata.retired_ids.zeroize();
        }
    }

    /// Withheld names are unknown to this audience. An empty list cannot prove there were none.
    pub fn names_withheld(&self) -> bool {
        self.data.names_withheld
    }

    pub(super) fn restore_over(&mut self, current: Id) {
        self.base = Some(current);
        // A restored file enters the current revision just like a new upload.
        self.uploads
            .extend(self.data.files.iter().map(|file| file.ticket.version()));
    }

    pub fn fields(&self) -> impl Iterator<Item = (Id, &str)> {
        self.data.fields.iter().map(|f| (f.id, f.label.as_str()))
    }

    pub(super) fn references(&self) -> impl Iterator<Item = (Id, super::Reference)> {
        self.data
            .fields
            .iter()
            .filter_map(|f| f.info.reference.map(|target| (f.id, target)))
    }

    pub(super) fn literals(&self) -> impl Iterator<Item = (Id, &str, &FieldInfo, &[u8])> {
        self.data
            .fields
            .iter()
            .filter(|f| f.info.reference.is_none())
            .map(|f| (f.id, f.label.as_str(), &f.info, f.value.as_bytes()))
    }

    fn values_fit(&self, replacing: Option<Id>, extra: usize) -> bool {
        let used = self
            .data
            .fields
            .iter()
            .filter(|field| Some(field.id) != replacing)
            .map(|field| field.value.len())
            .sum::<usize>();
        used.checked_add(extra).is_some_and(|n| n <= crate::LIMIT)
    }

    pub fn add_field(&mut self, label: &str, value: &[u8]) -> Result<Id> {
        if self.data.fields.len() >= MAX_FIELDS || !self.values_fit(None, value.len()) {
            return Err(UNSUPPORTED);
        }
        let id = Id::random()?;
        if !valid_label(label)
            || self
                .data
                .fields
                .iter()
                .any(|f| f.label == label || f.id == id)
        {
            return Err(INVALID);
        }
        self.data.fields.push(Field {
            id,
            label: label.to_owned(),
            value: Binary::from(value),
            info: FieldInfo::default(),
        });
        Ok(id)
    }

    fn position(&self, id: Id) -> Result<usize> {
        self.data
            .fields
            .iter()
            .position(|f| f.id == id)
            .ok_or("broken_field")
    }

    pub fn field_info(&self, id: Id) -> Result<&FieldInfo> {
        Ok(&self.data.fields[self.position(id)?].info)
    }

    pub fn set_field_info(&mut self, id: Id, info: FieldInfo) -> Result<()> {
        info.validate()?;
        let index = self.position(id)?;
        let old = &self.data.fields[index].info;
        if self.names_withheld()
            && old.external_id != info.external_id
            && info.external_id.is_some()
        {
            return Err("external_id_history_withheld");
        }
        if old.origin.is_some() && old.origin != info.origin {
            return Err("origin_changed");
        }
        if let Some(new) = &info.external_id
            && self
                .imported_ids()
                .any(|(name, owner)| name == new && owner != Some(id))
        {
            return Err(INVALID);
        }
        if self.data.fields[index].info.external_id != info.external_id {
            self.retire(index)?;
        }
        self.data.fields[index].info = info;
        Ok(())
    }

    /// A rename retains identity. A removed field's ID is never assigned to a new field.
    pub fn rename_field(&mut self, id: Id, name: &str) -> Result<()> {
        let index = self.position(id)?;
        if !valid_label(name)
            || self
                .data
                .fields
                .iter()
                .any(|f| f.id != id && f.label == name)
        {
            return Err(INVALID);
        }
        let field = &mut self.data.fields[index];
        if field.label != name {
            remember(&mut self.data.names, id, &field.label)?;
            field.label.zeroize();
            field.label = name.to_owned();
        }
        Ok(())
    }

    /// Include every recorded spelling when applying a host restriction to this field.
    pub fn former_field_names(&self, id: Id) -> Result<&[String]> {
        self.position(id)?;
        if self.names_withheld() {
            return Err("field_name_history_withheld");
        }
        Ok(self
            .data
            .names
            .iter()
            .find(|n| n.id == id)
            .map_or(&[], |n| n.labels.as_slice()))
    }

    #[cfg(feature = "keepass-exchange")]
    pub(super) fn has_former_names(&self) -> bool {
        !self.data.names.is_empty()
    }

    pub(super) fn names_for_restore(&self) -> Vec<Names> {
        let mut prior = self.data.names.clone();
        prior.extend(self.data.fields.iter().map(|f| Names {
            id: f.id,
            labels: vec![f.label.clone()],
        }));
        prior
    }

    pub(super) fn retain_names(&mut self, previous: &[Names], withheld: bool) -> Result<()> {
        self.data.names_withheld |= withheld;
        for field in previous {
            let current = self.data.fields.iter().find(|f| f.id == field.id);
            for name in &field.labels {
                if !current.is_some_and(|f| f.label == *name) {
                    remember(&mut self.data.names, field.id, name)?;
                }
            }
        }
        Ok(())
    }

    fn retire(&mut self, index: usize) -> Result<()> {
        if let Some(old) = &self.data.fields[index].info.external_id {
            let ids = &mut self.data.metadata.retired_ids;
            if ids.len() >= super::metadata::MAX_RETIRED {
                return Err(UNSUPPORTED);
            }
            ids.push(old.clone());
        }
        Ok(())
    }

    pub fn remove_field(&mut self, id: Id) -> Result<()> {
        let index = self.position(id)?;
        let field = &self.data.fields[index];
        if field.info.external_id.is_some() && self.data.metadata.retired_ids.len() >= MAX_RETIRED {
            return Err(UNSUPPORTED);
        }
        remember(&mut self.data.names, id, &field.label)?;
        self.retire(index)?;
        self.data.fields.remove(index);
        Ok(())
    }

    pub fn set_value(&mut self, field: Id, value: &[u8]) -> Result<()> {
        if !self.values_fit(Some(field), value.len()) {
            return Err(UNSUPPORTED);
        }
        let entry = self
            .data
            .fields
            .iter_mut()
            .find(|f| f.id == field)
            .ok_or("broken_field")?;
        entry.value = Binary::from(value);
        entry.info.origin = None;
        // A new literal must never inherit a previous literal's destination.
        entry.info.reference = None;
        Ok(())
    }

    pub fn value(&self, field: Id) -> Result<&[u8]> {
        self.data
            .fields
            .iter()
            .find(|f| f.id == field)
            .map(|f| f.value.as_bytes())
            .ok_or("broken_field")
    }

    pub(super) fn validate(&self) -> Result<()> {
        self.data.id.check()?;
        self.data.search.validate()?;
        self.data.metadata.validate(self.id())?;
        files::check(&self.data.files)?;
        if self.data.fields.len() > MAX_FIELDS || self.data.names.len() > MAX_RETIRED {
            return Err(UNSUPPORTED);
        }
        let mut ids = HashSet::new();
        let mut name_ids = HashSet::new();
        for former in &self.data.names {
            if former.labels.len() > MAX_ALIASES {
                return Err(UNSUPPORTED);
            }
            former.id.check()?;
            if !name_ids.insert(former.id)
                || former.labels.is_empty()
                || former.labels.iter().any(|s| !valid_label(s))
            {
                return Err(INVALID);
            }
        }
        let mut names = HashSet::new();
        let mut external: HashSet<&str> = HashSet::new();
        for id in &self.metadata().retired_ids {
            if !external.insert(id) {
                return Err(INVALID);
            }
        }
        for field in &self.data.fields {
            field.info.validate()?;
            if field
                .info
                .external_id
                .as_deref()
                .is_some_and(|id| !external.insert(id))
            {
                return Err(INVALID);
            }
            field.id.check()?;
            if !ids.insert(field.id)
                || !names.insert(field.label.as_str())
                || !valid_label(&field.label)
            {
                return Err(INVALID);
            }
        }
        Ok(())
    }

    pub(super) fn encode(&self) -> Result<Buffer> {
        self.validate()?;
        storage::encode(&self.data)
    }

    pub(super) fn decode(body: Zeroizing<Vec<u8>>, id: Id, version: Id) -> Result<Self> {
        let data: Contents = serde_json::from_slice(&body).map_err(|_| INVALID)?;
        if data.id != id {
            return Err(INVALID);
        }
        let row = Self {
            data,
            base: Some(version),
            uploads: HashSet::new(),
        };
        row.validate()?;
        Ok(row)
    }
}

pub(super) fn valid_label(label: &str) -> bool {
    !label.is_empty() && label.len() <= 4096 && !label.contains('\0')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aliases_cannot_be_silently_trimmed_by_the_bounded_reader() -> Result<()> {
        let mut row = Record::new(Search::new("example"))?;
        let check = |r: &Record| -> Result<()> {
            let bytes = Zeroizing::new(serde_json::to_vec(&r.data).unwrap());
            assert_eq!(
                Record::decode(bytes, r.id(), Id::random()?).err(),
                Some(UNSUPPORTED)
            );
            Ok(())
        };
        row.data.names.push(Names {
            id: Id::random()?,
            labels: (0..MAX_ALIASES + 2).map(|i| i.to_string()).collect(),
        });
        check(&row)?;
        row.data.names.clear();
        for _ in 0..MAX_RETIRED + 2 {
            row.data.names.push(Names {
                id: Id::random()?,
                labels: vec!["old".to_owned()],
            });
        }
        check(&row)
    }
}
