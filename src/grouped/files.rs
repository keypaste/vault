//! External attachments follow a record across revisions. The encrypted index
//! authenticates each file's owner, ordered ciphertext IDs, length and digest.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::buffer::Buffer;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::{Group, Store, objects, store};
use crate::{
    FILE_TOO_LARGE, INVALID, LIMIT, Result, Target, UNSUPPORTED, Vault, catalog, crypto, model,
    operations, storage,
};

const PART_BYTES: usize = 1024 * 1024;
const MAX_PARTS: usize = 64;
const MAX_NAME_BYTES: usize = 256;
// Even fully escaped names and 64 object IDs per file fit in one encrypted index.
const MAX_FILES: usize = 1024;
const CONFLICT: &str = "file_conflict";

/// Metadata for one immutable attachment. The name is a display label only.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExternalFile<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub length: usize,
}

model::object! {
    #[derive(ZeroizeOnDrop)]
    struct Entry {
        owner: String,
        id: String,
        name: String,
        length: usize,
        digest: [u8; 32],
        #[serde(deserialize_with = "model::bounded::<MAX_PARTS, _, _>")]
        parts: Vec<String>,
    }
}

model::object! {
    #[derive(Default)]
    struct Index {
        #[serde(deserialize_with = "model::bounded::<MAX_FILES, _, _>")]
        entries: Vec<Entry>,
    }
}

#[derive(Default, PartialEq, Eq)]
pub(super) struct Files {
    index: Index,
}

fn check_name(name: &str) -> Result<()> {
    if name.len() > MAX_NAME_BYTES {
        return Err(UNSUPPORTED);
    }
    model::check_name(name)
}

impl Entry {
    fn key(&self) -> (&str, &str) {
        (&self.owner, &self.name)
    }

    fn check(&self) -> Result<()> {
        model::check_id(&self.owner)?;
        model::check_id(&self.id)?;
        check_name(&self.name)?;
        if self.length > PART_BYTES * MAX_PARTS || self.parts.len() > MAX_PARTS {
            return Err(UNSUPPORTED);
        }
        if self.parts.len() != self.length.div_ceil(PART_BYTES) {
            return Err(INVALID);
        }
        for part in &self.parts {
            store::check_id(part, 64)?;
        }
        Ok(())
    }
}

impl Files {
    pub(super) fn encode(&self) -> Result<Buffer> {
        storage::encode(&self.index)
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > LIMIT {
            return Err(UNSUPPORTED);
        }
        let index: Index = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
        if index.entries.len() > MAX_FILES {
            return Err(UNSUPPORTED);
        }
        let mut ids = HashSet::new();
        let mut previous = None;
        for entry in &index.entries {
            entry.check()?;
            if !ids.insert(&entry.id) || previous.is_some_and(|key| key >= entry.key()) {
                return Err(INVALID);
            }
            previous = Some(entry.key());
        }
        Ok(Self { index })
    }

    pub(super) fn validate(&self, vault: &Vault) -> Result<()> {
        if self.index.entries.is_empty() {
            return Ok(());
        }
        let owners: HashSet<_> = vault
            .snapshot
            .vault
            .records
            .iter()
            .map(|record| &record.id)
            .collect();
        if self
            .index
            .entries
            .iter()
            .any(|entry| !owners.contains(&entry.owner))
        {
            return Err("broken_item");
        }
        Ok(())
    }

    pub(super) fn parts(&self) -> impl Iterator<Item = &str> {
        self.index
            .entries
            .iter()
            .flat_map(|entry| entry.parts.iter().map(String::as_str))
    }

    fn position(&self, owner: &str, id: &str) -> Result<usize> {
        self.index
            .entries
            .iter()
            .position(|entry| entry.owner == owner && entry.id == id)
            .ok_or("broken_file")
    }

    pub(super) fn merge(base: &Self, left: &Self, right: &Self) -> Result<Self> {
        // An ID always means the same file, even when a name has been reused.
        let mut identities = HashMap::new();
        let mut names = BTreeMap::new();
        for (side, files) in [base, left, right].into_iter().enumerate() {
            for entry in &files.index.entries {
                if identities
                    .insert(&entry.id, entry)
                    .is_some_and(|seen| seen != entry)
                {
                    return Err(CONFLICT);
                }
                names.entry(entry.key()).or_insert([None; 3])[side] = Some(entry);
            }
        }
        let mut merged = Self::default();
        for [old, a, b] in names.into_values() {
            let chosen = if a == b || b == old {
                a
            } else if a == old {
                b
            } else {
                return Err(CONFLICT);
            };
            if let Some(entry) = chosen {
                if merged.index.entries.len() == MAX_FILES {
                    return Err(UNSUPPORTED);
                }
                merged.index.entries.push(entry.clone());
            }
        }
        Ok(merged)
    }
}

impl Group {
    fn file_vault(&self) -> Result<&model::Vault> {
        if self.vault.id() != self.id() {
            return Err("wrong_vault");
        }
        Ok(&self.vault.snapshot.vault)
    }

    /// Stage an attachment of up to 64 MiB without changing the record revision.
    /// Names must be unique per record and fit in 256 UTF-8 bytes. Each group
    /// can hold 1,024 files. An interrupted upload can leave unreferenced parts.
    pub fn attach_external(
        &mut self,
        store: &dyn Store,
        target: &Target,
        name: &str,
        bytes: &[u8],
    ) -> Result<String> {
        catalog::current_index(self.file_vault()?, target)?;
        check_name(name)?;
        if bytes.len() > PART_BYTES * MAX_PARTS {
            return Err(FILE_TOO_LARGE);
        }
        let entries = &mut self.files.index.entries;
        if entries.len() >= MAX_FILES {
            return Err(UNSUPPORTED);
        }
        let position = match entries
            .binary_search_by(|entry| entry.key().cmp(&(target.owner.as_str(), name)))
        {
            Ok(_) => return Err("name_conflict"),
            Err(position) => position,
        };
        let id = crypto::identifier();
        if entries.iter().any(|entry| entry.id == id) {
            return Err("reused_identity");
        }
        let mut file = Entry {
            owner: target.owner.clone(),
            id: id.clone(),
            name: name.to_owned(),
            length: bytes.len(),
            digest: crypto::sha256(bytes)?,
            parts: Vec::with_capacity(bytes.len().div_ceil(PART_BYTES)),
        };
        for part in bytes.chunks(PART_BYTES) {
            file.parts.push(crypto::hex(&objects::write(
                store,
                &self.grant,
                objects::Kind::FilePart,
                part,
            )?));
        }
        entries.insert(position, file);
        self.edits.get_or_insert_default();
        Ok(id)
    }

    /// List this record's external files in name order without fetching their contents.
    pub fn external_files(&self, owner: &str) -> Result<Vec<ExternalFile<'_>>> {
        operations::record_index(self.file_vault()?, owner)?;
        Ok(self
            .files
            .index
            .entries
            .iter()
            .filter(|entry| entry.owner == owner)
            .map(|entry| ExternalFile {
                id: &entry.id,
                name: &entry.name,
                length: entry.length,
            })
            .collect())
    }

    /// Return plaintext only after checking every part and the complete file.
    pub fn read_external(
        &self,
        store: &dyn Store,
        owner: &str,
        id: &str,
    ) -> Result<Zeroizing<Vec<u8>>> {
        operations::record_index(self.file_vault()?, owner)?;
        let file = &self.files.index.entries[self.files.position(owner, id)?];
        if file.parts.len() != file.length.div_ceil(PART_BYTES) {
            return Err(INVALID);
        }
        let mut bytes = Zeroizing::new(vec![0; file.length]);
        for (part, destination) in file.parts.iter().zip(bytes.chunks_mut(PART_BYTES)) {
            objects::read_into(
                store,
                &self.grant,
                objects::Kind::FilePart,
                part,
                destination,
            )?;
        }
        if crypto::sha256(&bytes)? != file.digest {
            return Err(INVALID);
        }
        Ok(bytes)
    }

    /// Remove the expected file from the draft. Earlier commits can still refer to its parts.
    pub fn detach_external(&mut self, target: &Target, id: &str) -> Result<()> {
        catalog::current_index(self.file_vault()?, target)?;
        let index = self.files.position(&target.owner, id)?;
        self.files.index.entries.remove(index);
        self.edits.get_or_insert_default();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{IO, grouped::Keyring};
    use std::cell::RefCell;

    #[derive(Default)]
    struct Parts {
        data: RefCell<HashMap<String, Vec<u8>>>,
        fail_after: Option<usize>,
    }

    impl Store for Parts {
        fn get(&self, id: &str) -> Result<Vec<u8>> {
            self.data.borrow().get(id).cloned().ok_or(IO)
        }

        fn put(&self, id: &str, bytes: &[u8]) -> Result<()> {
            let mut data = self.data.borrow_mut();
            if self.fail_after == Some(data.len()) {
                return Err(IO);
            }
            data.insert(id.to_owned(), bytes.to_vec());
            Ok(())
        }

        fn head(&self, _: &str) -> Result<Option<String>> {
            unreachable!()
        }

        fn compare_exchange(&self, _: &str, _: Option<&str>, _: &str) -> Result<()> {
            unreachable!()
        }
    }

    fn draft() -> Result<(Group, Target)> {
        let mut keys = Keyring::new()?;
        let id = keys.add_group("group")?;
        let mut group = Group::new(&keys, &id)?;
        let target = group.vault_mut().create_record("one")?;
        Ok((group, target))
    }

    #[test]
    fn empty_file_tracks_one_owner_across_edits_and_requires_current_targets() -> Result<()> {
        let store = Parts::default();
        let (mut group, target) = draft()?;
        let other = group.vault_mut().create_record("two")?;
        let id = group.attach_external(&store, &target, "empty", &[])?;
        assert!(store.data.borrow().is_empty());
        assert_eq!(group.vault().target(&target.owner)?.current, target.current);
        assert_eq!(group.files.validate(&Vault::new()?), Err("broken_item"));
        assert_eq!(
            group.read_external(&store, &other.owner, &id).err(),
            Some("broken_file")
        );
        assert_eq!(group.detach_external(&other, &id), Err("broken_file"));
        group.vault_mut().retitle(&target, "edited")?;
        assert_eq!(group.detach_external(&target, &id), Err("stale_edit"));
        assert_eq!(
            group.attach_external(&store, &target, "extra", &[]),
            Err("stale_edit")
        );
        assert!(group.read_external(&store, &target.owner, &id)?.is_empty());
        let current = group.vault().target(&target.owner)?;
        group.detach_external(&current, &id)?;
        let next = group.attach_external(&store, &current, "empty", &[])?;
        assert_ne!(next, id);
        assert_eq!(group.detach_external(&current, &id), Err("broken_file"));
        assert_eq!(group.external_files(&current.owner)?[0].id, next);
        Ok(())
    }

    #[test]
    fn partial_uploads_and_parts_with_the_wrong_size_or_order_fail() -> Result<()> {
        let (mut group, target) = draft()?;
        let mut bytes = vec![0; 2 * PART_BYTES];
        bytes[0] = 1;
        let mut store = Parts {
            fail_after: Some(1),
            ..Parts::default()
        };
        assert_eq!(
            group.attach_external(&store, &target, "two", &bytes),
            Err(IO)
        );
        assert_eq!(store.data.borrow().len(), 1);
        assert!(group.external_files(&target.owner)?.is_empty());
        store.fail_after = None;
        let id = group.attach_external(&store, &target, "two", &bytes)?;
        group.files = Files::decode(&group.files.encode()?)?;
        assert_eq!(group.files.parts().count(), 2);
        assert!(*group.read_external(&store, &target.owner, &id)? == bytes);
        group.files.index.entries[0].parts.swap(0, 1);
        assert_eq!(
            group.read_external(&store, &target.owner, &id).err(),
            Some(INVALID)
        );
        group.files.index.entries[0].parts.swap(0, 1);
        group.files.index.entries[0].length -= 1;
        assert_eq!(
            group.read_external(&store, &target.owner, &id).err(),
            Some(INVALID)
        );
        group.files.index.entries[0].length = PART_BYTES;
        assert_eq!(Files::decode(&group.files.encode()?).err(), Some(INVALID));
        group.files.index.entries[0].length = PART_BYTES * MAX_PARTS + 1;
        assert_eq!(
            Files::decode(&group.files.encode()?).err(),
            Some(UNSUPPORTED)
        );
        Ok(())
    }

    #[test]
    fn merge_distinguishes_independent_files_from_conflicting_replacements() -> Result<()> {
        let store = Parts::default();
        let (mut group, target) = draft()?;
        let mut one = |name| -> Result<Files> {
            group.attach_external(&store, &target, name, &[])?;
            Ok(std::mem::take(&mut group.files))
        };
        let empty = Files::default();
        let a = one("A")?;
        let b = one("B")?;
        let both = Files::merge(&empty, &b, &a)?;
        assert_eq!(both.index.entries.len(), 2);
        assert!(*Files::merge(&both, &a, &both)?.encode()? == *a.encode()?);
        let mut replacement = one("A")?;
        assert_eq!(Files::merge(&a, &replacement, &empty).err(), Some(CONFLICT));
        assert_eq!(Files::merge(&empty, &a, &replacement).err(), Some(CONFLICT));
        replacement.index.entries[0]
            .id
            .clone_from(&b.index.entries[0].id);
        assert_eq!(Files::merge(&empty, &b, &replacement).err(), Some(CONFLICT));
        Ok(())
    }
}
