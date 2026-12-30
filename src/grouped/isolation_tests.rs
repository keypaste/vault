use super::*;
use crate::recovery::{COMMIT_UNCERTAIN, STALE};
use std::cell::RefCell;

// Reject any access to another group's head or objects, even if the caller ignores an error.
#[derive(PartialEq, Eq)]
enum Failure {
    None,
    BeforePublish,
    AfterPublish,
    CorruptReadback,
}

struct GroupStore<'a> {
    inner: &'a dyn Store,
    group: &'a str,
    writes: RefCell<Vec<(String, usize)>>,
    reads: RefCell<Vec<(String, usize)>>,
    failure: Failure,
}

impl<'a> GroupStore<'a> {
    fn new(inner: &'a dyn Store, group: &'a str) -> Self {
        Self {
            inner,
            group,
            writes: RefCell::default(),
            reads: RefCell::default(),
            failure: Failure::None,
        }
    }
}

impl Store for GroupStore<'_> {
    fn get(&self, id: &str) -> Result<Vec<u8>> {
        assert!(self.writes.borrow().iter().any(|(key, _)| key == id));
        let mut bytes = self.inner.get(id)?;
        if self.failure == Failure::CorruptReadback {
            *bytes.last_mut().unwrap() ^= 1;
        }
        self.reads.borrow_mut().push((id.into(), bytes.len()));
        Ok(bytes)
    }

    fn put(&self, id: &str, bytes: &[u8]) -> Result<()> {
        self.inner.put(id, bytes)?;
        self.writes.borrow_mut().push((id.into(), bytes.len()));
        Ok(())
    }

    fn head(&self, group: &str) -> Result<Option<String>> {
        assert_eq!(group, self.group);
        self.inner.head(group)
    }

    fn compare_exchange(&self, group: &str, expected: Option<&str>, next: &str) -> Result<()> {
        assert_eq!(group, self.group);
        if self.failure == Failure::BeforePublish {
            return Err(COMMIT_UNCERTAIN);
        }
        self.inner.compare_exchange(group, expected, next)?;
        if self.failure == Failure::AfterPublish {
            return Err(COMMIT_UNCERTAIN);
        }
        Ok(())
    }
}

#[test]
fn a_subset_edits_only_its_group_and_rejects_a_substituted_head() -> Result<()> {
    let (_dir, store) = test_store();
    let mut keys = Keyring::new()?;
    let private = keys.add_group("Private")?;
    let shared = keys.add_group("Shared")?;
    let mut personal = Group::new(&keys, &private)?;
    personal.vault_mut().create_record("Personal")?;
    let other = personal.commit(&store)?;

    let scoped = GroupStore::new(&store, &shared);
    let subset = keys.subset(&[&shared])?;
    assert!(matches!(
        Group::open(&subset, &private, &scoped),
        Err("group_unavailable")
    ));
    let mut owner = Group::new(&keys, &shared)?;
    let target = owner.vault_mut().create_record("Team")?;
    owner.commit(&scoped)?;
    let mut member = Group::open(&subset, &shared, &scoped)?;
    member.vault_mut().retitle(&target, "Updated")?;
    member.commit(&scoped)?;
    assert!(owner.refresh(&scoped)? == Refresh::Updated);
    assert_eq!(
        owner.vault().record_by_title("Updated")?.0.owner,
        target.owner
    );
    assert_eq!(store.head(&private)?.as_deref(), personal.version());

    store.compare_exchange(&shared, member.version(), &other.version)?;
    assert!(matches!(
        Group::open(&subset, &shared, &store),
        Err("authentication_or_crypto_failed")
    ));
    assert!(member.refresh(&store) == Err("authentication_or_crypto_failed"));
    assert_eq!(member.version(), owner.version());
    Ok(())
}

#[test]
fn refreshing_a_single_edit_downloads_only_the_new_record_and_manifest() -> Result<()> {
    let (_dir, store) = test_store();
    let mut keys = Keyring::new()?;
    let id = keys.add_group("Shared")?;
    let scoped = GroupStore::new(&store, &id);
    let mut writer = Group::new(&keys, &id)?;
    let edit = writer.vault_mut().create_record("Before")?;
    let kept = writer.vault_mut().create_record("Unchanged")?;
    writer.commit(&scoped)?;
    let mut reader = Group::open(&keys, &id, &scoped)?;

    let previous = scoped.writes.borrow().len();
    let version = reader.version().unwrap();
    let idle = writer.commit(&scoped)?;
    assert_eq!((idle.written_objects, idle.written_bytes), (0, 0));
    assert_eq!(idle.version, version);
    assert_eq!(scoped.writes.borrow().len(), previous);
    writer.vault_mut().retitle(&edit, "After")?;
    let change = writer.commit(&scoped)?;
    assert!(matches!(
        Group::open_pinned(&keys, &id, &scoped, version),
        Err(STALE)
    ));
    let mut uploaded = scoped.writes.borrow()[previous..].to_vec();
    assert_eq!(change.changed_records, 1);
    assert_eq!(change.written_objects, 2);
    assert_eq!(uploaded.len(), change.written_objects);
    assert_eq!(
        uploaded.iter().map(|(_, size)| size).sum::<usize>(),
        change.written_bytes
    );

    scoped.reads.borrow_mut().clear();
    assert!(reader.refresh(&scoped)? == Refresh::Updated);
    let mut downloaded = scoped.reads.take();
    downloaded.sort_unstable();
    uploaded.sort_unstable();
    assert_eq!(downloaded, uploaded);
    assert_eq!(reader.vault().record_by_title("After")?.0.owner, edit.owner);
    assert!(reader.vault().target(&kept.owner)? == kept);
    Ok(())
}

#[test]
fn a_lost_reply_requires_resolution_before_recommit_or_refresh() -> Result<()> {
    let (_dir, store) = test_store();
    let mut keys = Keyring::new()?;
    let id = keys.add_group("Shared")?;
    let mut scoped = GroupStore::new(&store, &id);
    let mut draft = Group::new(&keys, &id)?;
    draft.vault_mut().create_record("First")?;
    scoped.failure = Failure::AfterPublish;
    assert!(matches!(draft.commit(&scoped), Err(COMMIT_UNCERTAIN)));
    let published = store.head(&id)?.unwrap();
    assert_eq!(draft.version(), None);
    assert_eq!(draft.pending_version(), Some(published.as_str()));
    assert!(matches!(draft.commit(&store), Err(COMMIT_UNCERTAIN)));
    assert!(draft.refresh(&store) == Err(COMMIT_UNCERTAIN));
    draft.vault_mut().create_record("Local")?;
    let mut next = Group::open(&keys, &id, &store)?;
    next.vault_mut().create_record("Remote")?;
    next.commit(&store)?;
    assert!(draft.resolve_commit(&store)?);
    assert_eq!(draft.pending_version(), None);
    assert_eq!(draft.version(), Some(published.as_str()));
    assert!(draft.refresh(&store)? == Refresh::Updated);
    for title in ["First", "Local", "Remote"] {
        assert!(draft.vault().record_by_title(title).is_ok());
    }
    Ok(())
}

#[test]
fn failed_readback_and_unpublished_candidate_leave_edits_retriable() -> Result<()> {
    let (_dir, store) = test_store();
    let mut keys = Keyring::new()?;
    let id = keys.add_group("Shared")?;
    let mut scoped = GroupStore::new(&store, &id);
    let mut group = Group::new(&keys, &id)?;
    group.vault_mut().create_record("Created")?;
    let original = group.commit(&scoped)?.version;
    group.vault_mut().create_record("Pending")?;
    scoped.failure = Failure::CorruptReadback;
    assert!(group.commit(&scoped).is_err());
    assert_eq!(group.pending_version(), None);
    assert_eq!(store.head(&id)?.as_deref(), Some(original.as_str()));
    scoped.failure = Failure::BeforePublish;
    assert_eq!(group.commit(&scoped), Err(COMMIT_UNCERTAIN));
    assert!(group.pending_version().is_some());
    assert!(!group.resolve_commit(&store)?);
    assert_eq!(group.version(), Some(original.as_str()));
    group.commit(&store)?;
    let fresh = Group::open(&keys, &id, &store)?;
    assert!(fresh.vault().record_by_title("Pending").is_ok());
    Ok(())
}

#[test]
fn pruning_changes_the_record_object_without_changing_its_current_revision() -> Result<()> {
    let (_dir, store) = test_store();
    let mut keys = Keyring::new()?;
    let id = keys.add_group("Shared")?;
    let mut writer = Group::new(&keys, &id)?;
    let original = writer.vault_mut().create_record("Original")?;
    writer.vault_mut().retitle(&original, "Current")?;
    writer.commit(&store)?;
    let mut reader = Group::open(&keys, &id, &store)?;
    let now = writer.vault().target(&original.owner)?;
    writer
        .vault_mut()
        .review_prune(&now, &[&original.current])?
        .apply();
    assert_eq!(writer.commit(&store)?.changed_records, 1);
    let fresh = Group::open(&keys, &id, &store)?;
    assert!(fresh.vault().target(&original.owner)? == now);
    assert!(fresh.vault().historical(&now, &original.current).is_err());
    assert!(reader.refresh(&store)? == Refresh::Conflicts(vec![Conflict::History(original.owner)]));
    assert_eq!(
        reader.vault().historical(&now, &original.current)?.title(),
        "Original"
    );
    Ok(())
}
