mod edges;

use super::*;
use crate::scoped::{
    Search,
    testing::{Memory, keys},
};

#[test]
fn ordinary_edit_leaves_unrelated_bodies_closed_but_inspection_finds_damage() -> Result<()> {
    let (key, writers, signer) = keys()?;
    let store = Memory::default();
    let mut group = IndexedGroup::new(key.clone(), writers.clone());
    let mut a = Record::new(Search::new("Synthetic login"))?;
    let field = a.add_field("test", b"initial")?;
    let mut b = Record::new(Search::new("Another"))?;
    b.add_field("text", b"unrelated")?;
    let v1 = group.put(&store, &signer, &a)?;
    group.put(&store, &signer, &b)?;
    let base = group.save(&store, &signer)?;
    assert_eq!(group.check_change(&store, None)?.records, 2);
    let address = group.record(&store, b.id())?.rows[0].current.parts()[0].hex();
    let bytes = store.objects.borrow_mut().remove(&address).unwrap();
    store.reads.borrow_mut().clear();
    let mut edit = group.read(&store, a.id())?;
    edit.set_value(field, b"changed")?;
    let v2 = group.put(&store, &signer, &edit)?;
    let accepted = group.save(&store, &signer)?;
    let mut group = IndexedGroup::open(&store, key, writers, accepted)?;
    assert_eq!(group.check_change(&store, Some((&store, base)))?.records, 1);
    assert_eq!(group.read(&store, a.id())?.value(field)?, b"changed");
    assert!(!store.reads.borrow().contains(&address));
    assert!(group.read(&store, b.id()).is_err());
    assert_eq!(
        group
            .check_all(&store, |issue| assert_eq!(issue.record, b.id()))?
            .issues,
        1
    );
    store.put(&address, &bytes)?;
    group.restore(&store, &signer, a.id(), v2, v1)?;
    group.save(&store, &signer)?;
    assert_eq!(group.read(&store, a.id())?.value(field)?, b"initial");
    assert_eq!(group.check_all(&store, |_| panic!())?.revisions, 4);
    Ok(())
}
use crate::scoped::{DirectoryStore, Format, LogStore, Reference};
use vault_base::{INVALID, IO};

struct Sandbox(std::path::PathBuf);
impl Sandbox {
    fn new() -> Result<Self> {
        let path = std::env::temp_dir().join(format!("vault-indexed-{}", Id::random()?.hex()));
        crate::test_dir::create_test_dir(&path);
        Ok(Self(path))
    }
}
impl Drop for Sandbox {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn real_store_backup_reopens_with_history_and_rejects_stale_edits() -> Result<()> {
    let tmp = Sandbox::new()?;
    let archive = Sandbox::new()?;
    let path = tmp.0.join("vault.log");
    let (key, writers, signer) = keys()?;
    let mut group = IndexedGroup::new(key.clone(), writers.clone());
    let store = LogStore::open(&path)?;
    let mut row = Record::new(Search::new("Demo"))?;
    let field = row.add_field("test", b"one")?;
    let file = group.attach(&store, &signer, &mut row, "file", b"example")?;
    let first = group.put(&store, &signer, &row)?;
    let initial = group.save(&store, &signer)?;
    let stale = IndexedGroup::open(&store, key.clone(), writers.clone(), initial)?;
    let mut edit = group.read(&store, row.id())?;
    edit.rename_field(field, "renamed")?;
    edit.set_value(field, b"two")?;
    group.replace_file(&store, &signer, &mut edit, file, b"two files")?;
    let second = group.put(&store, &signer, &edit)?;
    assert_eq!(
        group.save_with(&store, &signer, |p| {
            assert_eq!(p.base, Some(initial));
            Err(IO)
        }),
        Err(IO)
    );
    assert_eq!(stale.current(&store, row.id())?, first);
    let pin = group.save(&store, &signer)?;
    assert_eq!(stale.current(&store, row.id()), Err(STALE));
    drop((group, store, stale));
    let store = LogStore::open(&path)?;
    store.inspect()?;
    let group = IndexedGroup::open(&store, key.clone(), writers.clone(), pin)?;
    let target = Reference {
        group: group.scope().group,
        record: row.id(),
        field: Some(field),
    };
    assert_eq!(group.check_reference(&store, target)?, second);
    let backup = store.backup(&target.group.hex())?.ok_or(IO)?;
    let prior = IndexedGroup::open(&backup, key.clone(), writers.clone(), initial)?;
    assert_eq!(prior.check_reference(&backup, target), Err(STALE));
    assert_eq!(prior.read(&backup, row.id())?.value(field)?, b"one");
    let out = DirectoryStore::open(&archive.0)?;
    let inspection = group.copy_verified(&store, &out)?;
    assert_eq!(
        (inspection.records, inspection.revisions, inspection.files),
        (1, 2, 2)
    );
    assert_eq!(group.copy_verified(&store, &out), Err(STALE));
    drop((store, group, out));
    let out = DirectoryStore::open(&archive.0)?;
    let mut copy = IndexedGroup::open(&out, key, writers, pin)?;
    let current = copy.read(&out, row.id())?;
    assert_eq!(&*copy.read_file(&out, &current, file)?, b"two files");
    assert_eq!(
        copy.restore(&out, &signer, row.id(), first, second),
        Err(STALE)
    );
    copy.restore(&out, &signer, row.id(), second, first)?;
    copy.save(&out, &signer)?;
    let current = copy.read(&out, row.id())?;
    assert_eq!(&*copy.read_file(&out, &current, file)?, b"example");
    assert_eq!(current.value(field)?, b"one");
    assert_eq!(copy.history(&out, row.id())?, [first, second]);
    Ok(())
}

#[test]
fn migration_keeps_tickets_and_source_untouched() -> Result<()> {
    let (key, writers, signer) = keys()?;
    let source = Memory::default();
    let mut legacy = Group::with_format(key.clone(), writers.clone(), Format::CompactLogin);
    let mut row = Record::new(Search::new("Name"))?;
    let field = row.add_field("field", b"text")?;
    let attachment = legacy.attach(&source, &signer, &mut row, "history", b"notes")?;
    let initial = legacy.put(&source, &signer, &row)?;
    legacy.save(&source, &signer)?;
    let mut changed = legacy.read(&source, row.id())?;
    changed.set_value(field, b"changed")?;
    let revision = legacy.put(&source, &signer, &changed)?;
    let old = legacy.save(&source, &signer)?;
    let old_count = source.objects.borrow().len();
    let store = Memory::default();
    let migrated = IndexedGroup::import_compact(&legacy, &source, &store, &signer, |_| Ok(()))?;
    assert_eq!(source.objects.borrow().len(), old_count);
    assert_eq!(legacy.checkpoint(), Some(old));
    assert_eq!(migrated.current(&store, row.id())?, revision);
    let prior = migrated.read_version(&store, row.id(), initial)?;
    assert_eq!(&*migrated.read_file(&store, &prior, attachment)?, b"notes");
    assert_eq!(migrated.author(&store, row.id(), initial)?, signer.writer());
    assert_eq!(
        migrated.file_author(&store, &prior, attachment)?,
        signer.writer()
    );
    assert_eq!(migrated.check_all(&store, |_| panic!())?.files, 2);
    let old_group = Group::open(&source, key, writers, old)?;
    assert_eq!(old_group.read(&source, row.id())?.value(field)?, b"changed");
    Ok(())
}

#[test]
fn delta_sends_changed_path_only_and_never_certifies_incomplete_backup() -> Result<()> {
    let (key, writers, signer) = keys()?;
    let source = Memory::default();
    let target = Memory::default();
    let mut group = IndexedGroup::new(key.clone(), writers.clone());
    let mut row = Record::new(Search::new("Target"))?;
    let field = row.add_field("x", b"one")?;
    let attachment = group.attach(&source, &signer, &mut row, "retained", b"unchanged data")?;
    let file_packet = row.files()[0].ticket.parts()[0].hex();
    group.put(&source, &signer, &row)?;
    for i in 0..192 {
        let other = Record::new(Search::new(format!("unrelated {i}")))?;
        group.put(&source, &signer, &other)?;
    }
    let base = group.save(&source, &signer)?;
    let original = group.copy_verified(&source, &target)?;
    assert_eq!(original.records, 193);
    let total = target.objects.borrow().len();
    let mut edit = group.read(&source, row.id())?;
    edit.set_value(field, b"two")?;
    let revision = group.put(&source, &signer, &edit)?;
    let pin = group.save(&source, &signer)?;
    let trace = Observed::new(&target, None);
    source.reads.borrow_mut().clear();
    let result = group.stage_to(&source, &trace, Some((&source, base)))?;
    assert!(!source.reads.borrow().contains(&file_packet));
    assert!(!trace.puts.borrow().contains(&file_packet));
    assert_eq!(trace.puts.borrow().len(), 7);
    assert_eq!((result.records, result.revisions), (1, 1));
    assert_eq!(target.objects.borrow().len() - total, 7);
    target.compare_exchange(
        &group.scope().group.hex(),
        Some(&base.address()),
        &pin.address(),
    )?;
    let copy = IndexedGroup::open(&target, key, writers, pin)?;
    assert_eq!(copy.current(&target, row.id())?, revision);
    assert_eq!(
        &*copy.read_file(&target, &copy.read(&target, row.id())?, attachment)?,
        b"unchanged data"
    );
    let lost = copy.record(&target, row.id())?.rows[0].current.parts()[0].hex();
    target.objects.borrow_mut().remove(&lost);
    let backup = Memory::default();
    assert_eq!(copy.copy_verified(&target, &backup), Err(INVALID));
    assert!(backup.heads.borrow().is_empty());
    Ok(())
}
use crate::scoped::{CONFLICT, DeviceKey, FieldInfo, FieldType, SigningKey};

#[test]
fn offline_saved_edits_merge_after_restart_and_retain_both_versions() -> Result<()> {
    let tmp = Sandbox::new()?;
    let (key, _, owner) = keys()?;
    let other = SigningKey::generate()?;
    let writers = Writers::new(2, vec![owner.writer(), other.writer()])?;
    let left_path = tmp.0.join("left");
    let right_path = tmp.0.join("right");
    let left = LogStore::open(&left_path)?;
    let right = LogStore::open(&right_path)?;
    let mut a = IndexedGroup::new(key.clone(), writers.clone());
    let mut row = Record::new(Search::new("Database"))?;
    let id = row.id();
    let field = row.add_field("address", b"one")?;
    let first = a.put(&left, &owner, &row)?;
    let mut project = Record::new(Search::new("Project"))?;
    let link = project.add_field("variable", b"")?;
    let mut info = FieldInfo::new(FieldType::Reference);
    info.reference = Some(Reference {
        group: a.scope().group,
        record: id,
        field: Some(field),
    });
    project.set_field_info(link, info)?;
    a.put(&left, &owner, &project)?;
    let base = a.save(&left, &owner)?;
    a.copy_verified(&left, &right)?;
    let mut b = IndexedGroup::open(&right, key.clone(), writers.clone(), base)?;
    let mut mine = a.read(&left, id)?;
    mine.set_value(field, b"one side")?;
    let local = a.put(&left, &owner, &mine)?;
    let pin = a.save(&left, &owner)?;
    let mut theirs = b.read(&right, id)?;
    theirs.set_value(field, b"other side")?;
    let file = b.attach(&right, &other, &mut theirs, "peer", b"peer data")?;
    let remote = b.put(&right, &other, &theirs)?;
    let extra = Record::new(Search::new("Unrelated"))?;
    b.put(&right, &other, &extra)?;
    let incoming = b.save(&right, &other)?;
    drop((a, b, left, right));
    let left = LogStore::open(&left_path)?;
    let right = LogStore::open(&right_path)?;
    let mut a = IndexedGroup::open(&left, key.clone(), writers.clone(), pin)?;
    assert!(a.merge_saved(&left, incoming, &right, incoming).is_err());
    assert!(!a.is_dirty());
    let report = a.merge_saved(&left, base, &right, incoming)?;
    assert_eq!(report.conflicts.len(), 1);
    assert_eq!(report.references[0].reason, CONFLICT);
    assert_eq!(a.read(&left, id).err(), Some(CONFLICT));
    let joined = a.save(&left, &owner)?;
    drop((a, left));
    let left = LogStore::open(&left_path)?;
    let mut a = IndexedGroup::open(&left, key, writers, joined)?;
    assert_eq!(a.committed_records(), 3);
    assert_eq!(a.conflicts(&left)?, report.conflicts);
    assert_eq!(a.check_change(&left, Some((&left, pin)))?.records, 2);
    assert_eq!(a.read_version(&left, id, local)?.value(field)?, b"one side");
    assert_eq!(a.author(&left, id, remote)?, other.writer());
    let choice = &report.conflicts[0];
    a.resolve_conflict(&left, &owner, choice, remote)?;
    a.save(&left, &owner)?;
    let picked = a.read(&left, id)?;
    assert_eq!(picked.value(field)?, b"other side");
    assert_eq!(&*a.read_file(&left, &picked, file)?, b"peer data");
    let history = a.history(&left, id)?;
    assert!(history.contains(&first) && history.contains(&local) && history.contains(&remote));
    assert_eq!(a.check_all(&left, |_| panic!())?.revisions, 6);
    assert!(a.review(&left)?.references.is_empty());
    Ok(())
}

#[test]
fn recovered_generation_uses_new_keys_preserves_contents_and_requires_readback() -> Result<()> {
    let (key, writers, original) = keys()?;
    let before = Memory::default();
    let after = Memory::default();
    let mut group = IndexedGroup::new(key.clone(), writers);
    let mut row = Record::new(Search::new("Retained"))?;
    let field = row.add_field("field", b"first")?;
    let file = group.attach(&before, &original, &mut row, "example", b"file")?;
    let old = group.put(&before, &original, &row)?;
    group.save(&before, &original)?;
    let mut row = group.read(&before, row.id())?;
    row.set_value(field, b"second")?;
    group.put(&before, &original, &row)?;
    let pin = group.save(&before, &original)?;
    drop(original);
    let next = SigningKey::generate()?;
    let authority = Writers::new(2, vec![next.writer()])?;
    let lost = group.rotate_into(
        &before,
        &after,
        authority.clone(),
        &next,
        |_| Ok(()),
        |_, _| Ok(key.clone()),
    );
    assert!(lost.is_err());
    assert!(after.heads.borrow().is_empty());
    assert_eq!(group.checkpoint(), Some(pin));
    let mut pairs = Vec::new();
    let rotated = group.rotate_into(
        &before,
        &after,
        authority.clone(),
        &next,
        |p| {
            pairs.push((p.previous.version(), p.replacement.version()));
            Ok(())
        },
        |_, key| Ok(key.clone()),
    )?;
    assert_eq!(pairs.len(), 3);
    assert!(pairs.iter().all(|(old, new)| old != new));
    let previous = pairs.iter().find(|(v, _)| *v == old).unwrap().1;
    let device = DeviceKey::generate()?;
    let envelope = rotated.for_device(&after, &device.public_key(), &next)?;
    let new_pin = rotated.checkpoint().ok_or(IO)?;
    assert_eq!(rotated.scope().generation, 2);
    assert!(
        device
            .receive(&envelope, rotated.scope(), pin, next.writer())
            .is_err()
    );
    let grant = device.receive(&envelope, rotated.scope(), new_pin, next.writer())?;
    assert!(IndexedGroup::open(&after, key, authority.clone(), new_pin).is_err());
    let reopened = IndexedGroup::open(&after, grant, authority, new_pin)?;
    assert_eq!(reopened.renewed_from(), Some(pin));
    assert_eq!(reopened.parent(), None);
    assert_eq!(reopened.parent(), None);
    assert_eq!(reopened.read(&after, row.id())?.value(field)?, b"second");
    let history = reopened.read_version(&after, row.id(), previous)?;
    assert_eq!(history.value(field)?, b"first");
    assert_eq!(&*reopened.read_file(&after, &history, file)?, b"file");
    assert_eq!(reopened.check_all(&after, |_| panic!())?.revisions, 2);
    Ok(())
}
#[test]
fn interrupted_publication_requires_the_verified_old_or_new_state() -> Result<()> {
    use crate::scoped::Prepared;
    let (key, writers, signer) = keys()?;
    let store = Memory::default();
    let mut group = IndexedGroup::new(key.clone(), writers.clone());
    let row = Record::new(Search::new("demo"))?;
    group.put(&store, &signer, &row)?;
    let mut intent = None;
    assert_eq!(
        group.save_with(&store, &signer, |p| {
            intent = Some(p);
            Err(IO)
        }),
        Err(IO)
    );
    let resume = |p: Prepared| IndexedGroup::resume(&store, key.clone(), writers.clone(), p);
    assert!(resume(intent.unwrap())?.is_none());
    let first = group.save_with(&store, &signer, |p| {
        intent = Some(p);
        Ok(())
    })?;
    assert_eq!(resume(intent.unwrap())?.unwrap().checkpoint(), Some(first));
    let mut draft = group.read(&store, row.id())?;
    draft.add_field("example", b"value")?;
    group.put(&store, &signer, &draft)?;
    let address = group.changes[&row.id()].current.parts()[0].hex();
    let prior = intent.unwrap();
    let latest = group.save_with(&store, &signer, |p| {
        intent = Some(p);
        Ok(())
    })?;
    assert_eq!(resume(prior).err(), Some(COMMIT_UNCERTAIN));
    let prepared = intent.unwrap();
    let bytes = store.objects.borrow_mut().remove(&address).unwrap();
    assert!(resume(prepared).is_err());
    store.put(&address, &bytes)?;
    assert_eq!(resume(prepared)?.unwrap().checkpoint(), Some(latest));
    Ok(())
}

#[test]
fn conflict_can_retire_an_ambiguous_identifier_after_rotation() -> Result<()> {
    let (key, writers, signer) = keys()?;
    let store = Memory::default();
    let peer = Memory::default();
    let mut group = IndexedGroup::new(key.clone(), writers.clone());
    let row = Record::new(Search::new("Example"))?;
    group.put(&store, &signer, &row)?;
    let base = group.save(&store, &signer)?;
    group.copy_verified(&store, &peer)?;
    let mut other = IndexedGroup::open(&peer, key, writers.clone(), base)?;
    for (copy, source, label) in [(&mut group, &store, "first"), (&mut other, &peer, "second")] {
        let mut edit = copy.read(source, row.id())?;
        let field = edit.add_field(label, label.as_bytes())?;
        let mut info = FieldInfo::new(FieldType::Secret);
        info.external_id = Some("reserved".to_owned());
        edit.set_field_info(field, info)?;
        copy.put(source, &signer, &edit)?;
        copy.save(source, &signer)?;
    }
    group.merge_saved(&store, base, &peer, other.checkpoint().unwrap())?;
    group.save(&store, &signer)?;
    let fresh = Memory::default();
    let rotated = group.rotate_into(
        &store,
        &fresh,
        writers.clone(),
        &signer,
        |_| Ok(()),
        |_, k| Ok(k.clone()),
    )?;
    let conflict = &rotated.conflicts(&fresh)?[0];
    for &choice in &conflict.revisions {
        let copy = Memory::default();
        rotated.copy_verified(&fresh, &copy)?;
        let open = |pin| IndexedGroup::open(&copy, rotated.key.clone(), writers.clone(), pin);
        let mut edit = open(rotated.checkpoint().unwrap())?;
        assert_eq!(
            edit.resolve_conflict(&copy, &signer, conflict, choice),
            Err("external_id_conflict")
        );
        assert!(!edit.is_dirty());
        edit.resolve_retiring(&copy, &signer, conflict, choice, &["reserved"])?;
        let checked = open(edit.save(&copy, &signer)?)?;
        assert_eq!(
            checked.read(&copy, row.id())?.metadata().retired_ids,
            ["reserved"]
        );
        assert_eq!(checked.history(&copy, row.id())?.len(), 3);
    }
    Ok(())
}
struct Observed<'a> {
    store: &'a dyn Store,
    lose: Option<bool>,
    unpublished: Option<String>,
    puts: std::cell::RefCell<Vec<String>>,
}
impl<'a> Observed<'a> {
    fn new(store: &'a dyn Store, lose: Option<bool>) -> Self {
        Self {
            store,
            lose,
            unpublished: None,
            puts: Default::default(),
        }
    }
}
impl Store for Observed<'_> {
    fn get(&self, id: &str) -> Result<Vec<u8>> {
        self.store.get(id)
    }
    fn get_published(&self, id: &str) -> Result<Vec<u8>> {
        if self.unpublished.as_deref() == Some(id) {
            return Err(IO);
        }
        self.store.get_published(id)
    }
    fn head(&self, group: &str) -> Result<Option<String>> {
        self.store.head(group)
    }
    fn confirmed_head(&self, group: &str) -> Result<Option<String>> {
        self.store.confirmed_head(group)
    }
    fn historical(&self) -> bool {
        self.store.historical()
    }
    fn put(&self, id: &str, data: &[u8]) -> Result<()> {
        self.puts.borrow_mut().push(id.to_owned());
        self.store.put(id, data)
    }
    fn compare_exchange(&self, id: &str, before: Option<&str>, next: &str) -> Result<()> {
        if self.lose != Some(false) {
            self.store.compare_exchange(id, before, next)?
        }
        if self.lose.is_some() {
            return Err(COMMIT_UNCERTAIN);
        }
        Ok(())
    }
}

#[test]
fn lost_file_acknowledgement_blocks_edits_until_durable_outcome_is_known() -> Result<()> {
    for published in [true, false] {
        let tmp = Sandbox::new()?;
        let path = tmp.0.join("sample.log");
        let (key, writers, signer) = keys()?;
        let store = LogStore::open(&path)?;
        let mut group = IndexedGroup::new(key.clone(), writers.clone());
        let mut row = Record::new(Search::new("pending"))?;
        let field = row.add_field("variable", b"before")?;
        group.put(&store, &signer, &row)?;
        group.save(&store, &signer)?;
        let mut edit = group.read(&store, row.id())?;
        edit.set_value(field, b"after")?;
        group.put(&store, &signer, &edit)?;
        let interrupted = Observed::new(&store, Some(published));
        assert_eq!(group.save(&interrupted, &signer), Err(COMMIT_UNCERTAIN));
        assert_eq!(group.read(&store, row.id()).err(), Some(COMMIT_UNCERTAIN));
        assert_eq!(group.put(&store, &signer, &edit), Err(COMMIT_UNCERTAIN));
        assert_eq!(group.resolve(&store)?, published);
        assert_eq!(group.is_dirty(), !published);
        let pin = group.save(&store, &signer)?;
        let reopened = LogStore::open(&path)?;
        let saved = IndexedGroup::open(&reopened, key, writers, pin)?;
        assert_eq!(saved.read(&reopened, row.id())?.value(field)?, b"after");
        assert_eq!(saved.check_all(&reopened, |_| panic!())?.revisions, 2);
    }
    Ok(())
}

#[test]
fn same_tip_merge_repairs_a_missing_attachment_before_republication() -> Result<()> {
    let (key, writers, signer) = keys()?;
    let store = Memory::default();
    let peer = Memory::default();
    let mut group = IndexedGroup::new(key.clone(), writers.clone());
    let mut row = Record::new(Search::new("copy"))?;
    let file = group.attach(&store, &signer, &mut row, "file", b"recover")?;
    let addr = row.files()[0].ticket.parts()[0].hex();
    group.put(&store, &signer, &row)?;
    let base = group.save(&store, &signer)?;
    group.copy_verified(&store, &peer)?;
    store.objects.borrow_mut().remove(&addr);
    assert_eq!(group.check_all(&store, |_| {})?.issues, 1);
    group.merge_saved(&store, base, &peer, base)?;
    assert!(group.is_dirty());
    let pin = group.save(&store, &signer)?;
    assert_ne!(pin, base);
    let group = IndexedGroup::open(&store, key, writers, pin)?;
    assert_eq!(
        &*group.read_file(&store, &group.read(&store, row.id())?, file)?,
        b"recover"
    );
    Ok(())
}
#[test]
fn unpublished_packets_do_not_mask_a_missing_saved_value() -> Result<()> {
    let (key, writers, signer) = keys()?;
    let store = Memory::default();
    let mut group = IndexedGroup::new(key, writers);
    let mut record = Record::new(Search::new("Example"))?;
    let field = record.add_field("value", b"one")?;
    let id = record.id();
    let revision = group.put(&store, &signer, &record)?;
    group.save(&store, &signer)?;
    let packet = group.record(&store, id)?.rows[0].current.parts()[0].hex();
    let mut missing = Observed::new(&store, None);
    assert!(missing.get(&packet).is_ok());
    missing.unpublished = Some(packet);
    assert!(matches!(group.read(&missing, id), Err(IO)));
    assert_eq!(
        group.with_value(&missing, id, revision, field, |_| panic!()),
        Err(IO)
    );
    assert_eq!(group.check_all(&missing, |_| {})?.issues, 1);
    Ok(())
}
#[test]
fn a_receiving_device_uses_its_accepted_complete_history_blocks() -> Result<()> {
    let (key, writers, signer) = keys()?;
    let remote = Memory::default();
    let local = Memory::default();
    let mut group = IndexedGroup::new(key.clone(), writers.clone());
    let mut row = Record::new(Search::new("Changed after a complete history block"))?;
    let field = row.add_field("n", b"first")?;
    let id = row.id();
    let first = group.put(&remote, &signer, &row)?;
    for n in 1..=crate::scoped::paged::BLOCK {
        let mut row = group.read(&remote, id)?;
        row.set_value(field, &[n as u8])?;
        group.put(&remote, &signer, &row)?;
    }
    let base = group.save(&remote, &signer)?;
    group.copy_verified(&remote, &local)?;
    let inherited = group.record(&remote, id)?.rows[0].prior.blocks[0].hex();
    let mut row = group.read(&remote, id)?;
    row.set_value(field, b"next")?;
    group.put(&remote, &signer, &row)?;
    let next = group.save(&remote, &signer)?;
    remote.reads.borrow_mut().clear();
    local.reads.borrow_mut().clear();
    group.stage_to(&remote, &local, Some((&local, base)))?;
    assert!(!remote.reads.borrow().contains(&inherited));
    assert!(local.reads.borrow().contains(&inherited));
    local.compare_exchange(
        &group.scope().group.hex(),
        Some(&base.address()),
        &next.address(),
    )?;
    let installed = IndexedGroup::open(&local, key, writers, next)?;
    assert_eq!(
        installed.read_version(&local, id, first)?.value(field)?,
        b"first"
    );
    assert_eq!(installed.read(&local, id)?.value(field)?, b"next");
    let bytes = local.objects.borrow_mut().remove(&inherited).ok_or(IO)?;
    assert!(group.check_change(&remote, Some((&local, base))).is_err());
    local.put(&inherited, &bytes)?;
    assert_eq!(installed.check_all(&local, |_| {})?.issues, 0);
    Ok(())
}
