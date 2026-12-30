use super::{DirectoryStore, Group, Keyring, Store, test_store};
use crate::{INVALID, IO, Result};
use std::fs;

struct MetadataOnly<'a> {
    store: &'a DirectoryStore,
    parts: Vec<&'a str>,
}

impl Store for MetadataOnly<'_> {
    fn get(&self, id: &str) -> Result<Vec<u8>> {
        assert!(!self.parts.contains(&id), "unexpected file download");
        self.store.get(id)
    }

    fn put(&self, id: &str, bytes: &[u8]) -> Result<()> {
        assert!(!self.parts.contains(&id), "unexpected file upload");
        self.store.put(id, bytes)
    }

    fn head(&self, group: &str) -> Result<Option<String>> {
        self.store.head(group)
    }

    fn compare_exchange(&self, group: &str, expected: Option<&str>, next: &str) -> Result<()> {
        self.store.compare_exchange(group, expected, next)
    }
}

#[test]
fn unrelated_edits_and_detach_leave_multipart_contents_in_history() -> Result<()> {
    let (_dir, store) = test_store();
    let mut keys = Keyring::new()?;
    let id = keys.add_group("Shared")?;
    let mut draft = Group::new(&keys, &id)?;
    let login = draft.vault_mut().create_record("Login")?;
    let other = draft.vault_mut().create_record("Other")?;
    let mut bytes = vec![0; 1024 * 1024];
    bytes.extend_from_slice(b"tail");
    let file = draft.attach_external(&store, &login, "receipt", &bytes)?;
    draft.commit(&store)?;

    let metadata = MetadataOnly {
        store: &store,
        parts: draft.files.parts().collect(),
    };
    assert_eq!(metadata.parts.len(), 2);
    let mut edited = Group::open(&keys, &id, &metadata)?;
    let files = edited.external_files(&login.owner)?;
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].id, file);
    assert_eq!(files[0].name, "receipt");
    assert_eq!(files[0].length, bytes.len());
    edited.vault_mut().retitle(&other, "Renamed")?;
    let previous = edited.commit(&metadata)?;
    assert_eq!(previous.changed_records, 1);

    let mut latest = Group::open(&keys, &id, &metadata)?;
    latest.detach_external(&login, &file)?;
    assert_eq!(latest.commit(&metadata)?.changed_records, 0);
    let current = Group::open(&keys, &id, &metadata)?;
    assert!(current.external_files(&login.owner)?.is_empty());
    let historical = Group::open_revision(&keys, &id, &metadata, &previous.version)?;
    assert!(*historical.read_external(&store, &login.owner, &file)? == bytes);
    Ok(())
}

#[test]
fn damaged_or_missing_parts_fail_only_the_requested_read() -> Result<()> {
    let (dir, store) = test_store();
    let mut keys = Keyring::new()?;
    let id = keys.add_group("Shared")?;
    let mut group = Group::new(&keys, &id)?;
    let target = group.vault_mut().create_record("Login")?;
    let file = group.attach_external(&store, &target, "a", b"first")?;
    let other = group.attach_external(&store, &target, "b", b"second")?;
    group.commit(&store)?;

    let part = group.files.parts().next().unwrap();
    let path = dir.0.join(format!("{part}.object"));
    let mut ciphertext = store.get(part)?;
    *ciphertext.last_mut().unwrap() ^= 1;
    fs::write(&path, ciphertext).unwrap();
    let opened = Group::open(&keys, &id, &store)?;
    let owner = &target.owner;
    assert_eq!(
        opened.read_external(&store, owner, &file).err(),
        Some(INVALID)
    );
    fs::remove_file(path).unwrap();
    assert_eq!(opened.read_external(&store, owner, &file).err(), Some(IO));
    assert_eq!(
        opened.read_external(&store, owner, &other)?.as_slice(),
        b"second"
    );
    Ok(())
}

#[test]
fn a_commit_refuses_new_parts_staged_at_another_provider() -> Result<()> {
    let (_first, a) = test_store();
    let (_second, b) = test_store();
    let mut keys = Keyring::new()?;
    let id = keys.add_group("Shared")?;
    let mut group = Group::new(&keys, &id)?;
    let login = group.vault_mut().create_record("Login")?;
    let file = group.attach_external(&a, &login, "receipt", b"synthetic")?;
    assert!(group.commit(&b).is_err());
    assert_eq!(b.head(&id)?, None);
    assert_eq!(group.pending_version(), None);
    group.commit(&a)?;
    let current = Group::open(&keys, &id, &a)?;
    assert_eq!(
        current.read_external(&a, &login.owner, &file)?.as_slice(),
        b"synthetic"
    );
    Ok(())
}
