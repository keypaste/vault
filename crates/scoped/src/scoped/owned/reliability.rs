//! Exercise complete edits through the private catalog and both persistent stores.
use super::*;
use crate::{
    scoped::{
        CONFLICT, Prepared, Record, Search,
        testing::{LocalTarget, Memory, TestDisk},
    },
    test_dir,
};
use std::{
    cell::{Cell, RefCell},
    fs,
    path::PathBuf,
    sync::mpsc::{self, Receiver, Sender},
};
use vault_base::IO;

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn factors() -> Factors<'static> {
    Factors::password(b"synthetic save test")
}

fn attachment(value: &[u8]) -> Vec<u8> {
    [b"\0\xff".as_slice(), value].concat()
}

struct Edit {
    value: &'static [u8],
    revision: Id,
    proposal: Prepared,
    saved: bool,
}

struct Fixture {
    target: LocalTarget,
    dir: Scratch,
    scope: Scope,
    record: Id,
    field: Id,
    file: Id,
    original: Id,
    empty: Checkpoint,
    base: Checkpoint,
}

impl Fixture {
    fn new(target: LocalTarget) -> Result<Self> {
        let owner = Id::random()?;
        let vault = Id::random()?;
        let path = std::env::temp_dir().join(format!("vault-edit-{}", vault.hex()));
        test_dir::create_test_dir(&path);
        let dir = Scratch(path);
        let path = dir.0.join("vault");
        target.prepare(&path);
        let disk = target.open(&path)?;
        let (mut root, group) = OwnedVault::create_with_format(
            disk.as_ref(),
            owner,
            vault,
            &factors(),
            target.format(),
        )?;
        let empty = root.publish()?;
        let (writer, mut groups) = root.unlock(&factors(), &[group])?;
        let mut row = Record::new(Search::new("sample"))?;
        let record = row.id();
        let field = row.add_field("value", b"original")?;
        let file = groups[0].attach(
            &root,
            &writer,
            &mut row,
            "sample.bin",
            &attachment(b"original"),
        )?;
        let original = groups[0].put(&root, &writer, &row)?;
        let base = root.save(&mut groups[0], &writer)?;
        Ok(Self {
            target,
            dir,
            scope: groups[0].scope(),
            record,
            field,
            file,
            original,
            empty,
            base,
        })
    }

    fn disk(&self) -> Result<Box<dyn TestDisk>> {
        self.target.open(&self.dir.0.join("vault"))
    }

    fn open<'a>(&self, store: &'a dyn Store, pin: Checkpoint) -> Result<OwnedVault<'a>> {
        OwnedVault::open(store, self.scope.owner, self.scope.vault, pin)
    }

    fn unlock(&self, root: &OwnedVault<'_>) -> Result<(SigningKey, Group)> {
        let (writer, mut groups) = root.unlock(&factors(), &[self.scope.group])?;
        Ok((writer, groups.pop().unwrap()))
    }

    fn check_version(
        &self,
        store: &dyn Store,
        group: &Group,
        revision: Id,
        value: &[u8],
    ) -> Result<()> {
        let row = group.read_version(store, self.record, revision)?;
        assert_eq!(row.value(self.field)?, value);
        assert_eq!(
            group.read_file(store, &row, self.file)?.as_slice(),
            attachment(value)
        );
        Ok(())
    }

    fn check_saved(
        &self,
        store: &dyn Store,
        pin: Checkpoint,
        revision: Id,
        value: &[u8],
    ) -> Result<()> {
        let root = self.open(store, pin)?;
        assert_eq!(root.format(), self.target.format());
        let (_, group) = self.unlock(&root)?;
        assert_eq!(group.current(&root, self.record)?, revision);
        let history = group.history(&root, self.record)?;
        if revision == self.original {
            assert!(history.is_empty());
        } else {
            assert_eq!(history, [self.original]);
            self.check_version(&root, &group, self.original, b"original")?;
        }
        self.check_version(&root, &group, revision, value)
    }

    fn compete(&self, value: &'static [u8], ready: Sender<()>, peer: Receiver<()>) -> Result<Edit> {
        let disk = self.disk()?;
        let proposed = Cell::new(None);
        let journal = |pair: Prepared| {
            assert_eq!(pair.base, Some(self.base));
            assert_eq!(pair.observed(disk.as_ref())?, pair.base);
            assert!(proposed.replace(Some(pair)).is_none());
            // Both editors must finish staging before either can publish.
            ready.send(()).unwrap();
            peer.recv().unwrap();
            Ok(())
        };
        let mut root = self.open(disk.as_ref(), self.base)?;
        root.journal(&journal);
        let (writer, mut group) = self.unlock(&root)?;
        let before = group.checkpoint();
        let mut row = group.read(&root, self.record)?;
        row.set_value(self.field, value)?;
        group.replace_file(&root, &writer, &mut row, self.file, &attachment(value))?;
        let revision = group.put(&root, &writer, &row)?;
        let saved = root.save(&mut group, &writer);
        let proposal = proposed.get().unwrap();
        assert_eq!(root.pending(), None);
        match saved {
            Ok(pin) => {
                assert_eq!(pin, proposal.candidate);
                assert_eq!(root.checkpoint(), Some(pin));
                assert!(!group.is_dirty());
            }
            Err(STALE) => {
                assert_eq!(root.checkpoint(), Some(self.base));
                assert_eq!(group.checkpoint(), before);
                assert!(group.is_dirty());
                assert_eq!(root.save(&mut group, &writer), Err(STALE));
            }
            Err(error) => return Err(error),
        }
        Ok(Edit {
            value,
            revision,
            proposal,
            saved: saved.is_ok(),
        })
    }
}

#[test]
fn competing_editors_preserve_the_refused_draft_for_explicit_merge() -> Result<()> {
    for target in [LocalTarget::Scoped3, LocalTarget::CompactDirectory] {
        race(target)?;
    }
    Ok(())
}

fn race(target: LocalTarget) -> Result<()> {
    let src = Fixture::new(target)?;
    let (send_left, left) = mpsc::channel();
    let (send_right, right) = mpsc::channel();
    let (a, b) = std::thread::scope(|scope| {
        let first = scope.spawn(|| src.compete(b"left", send_left, right));
        let second = src.compete(b"right", send_right, left);
        (first.join().unwrap(), second)
    });
    let (a, b) = (a?, b?);
    let (winner, refused) = match (a.saved, b.saved) {
        (true, false) => (a, b),
        (false, true) => (b, a),
        _ => panic!("exactly one edit must be published"),
    };
    let disk = src.disk()?;
    let saved = winner.proposal.candidate;
    assert_eq!(winner.proposal.observed(disk.as_ref())?, Some(saved));
    assert_eq!(
        refused.proposal.observed(disk.as_ref()),
        Err(COMMIT_UNCERTAIN)
    );
    src.check_saved(disk.as_ref(), saved, winner.revision, winner.value)?;
    let backup = disk.predecessor(src.scope.vault)?;
    src.check_saved(&backup, src.base, src.original, b"original")?;
    let mut current = src.open(disk.as_ref(), saved)?;
    // Both editor sessions are gone. Only the independently retained proposal selects the draft.
    let copy = Memory::default();
    for entry in fs::read_dir(src.dir.0.join("vault")).unwrap() {
        let name = entry.unwrap().file_name();
        if let Some(id) = name.to_str().unwrap().strip_suffix(".object") {
            copy.put(id, &disk.get(id)?)?;
        }
    }
    let other = refused.proposal.candidate;
    copy.compare_exchange(&src.scope.vault.hex(), None, &other.address())?;
    src.check_saved(&copy, other, refused.revision, refused.value)?;
    let peer = src.open(&copy, other)?;
    let merged = current.merge_saved(&factors(), src.base, &peer)?;
    let mut root = src.open(disk.as_ref(), merged.checkpoint)?;
    let (writer, mut group) = src.unlock(&root)?;
    assert_eq!(group.current(&root, src.record), Err(CONFLICT));
    let conflicts = group.conflicts(&root)?;
    assert_eq!(conflicts, merged.groups[0].1.conflicts);
    let mut tips = [winner.revision, refused.revision];
    tips.sort();
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].revisions, tips);
    for edit in [&winner, &refused] {
        src.check_version(&root, &group, edit.revision, edit.value)?;
    }
    let choice = group.resolve_conflict(&root, &writer, &conflicts[0], refused.revision)?;
    let resolved = root.save(&mut group, &writer)?;
    let disk = src.disk()?;
    let root = src.open(disk.as_ref(), resolved)?;
    let (_, group) = src.unlock(&root)?;
    assert_eq!(group.current(&root, src.record)?, choice);
    assert_eq!(
        group.history(&root, src.record)?,
        [src.original, tips[0], tips[1]]
    );
    src.check_version(&root, &group, choice, refused.value)?;
    src.check_version(&root, &group, src.original, b"original")?;
    for edit in [&winner, &refused] {
        src.check_version(&root, &group, edit.revision, edit.value)?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
enum Failure {
    Write,
    Read,
    ShortRead,
}

enum PublicationFailure {
    Refused,
    LostBeforeCommit,
    LostAfterCommit,
}

struct Interrupted {
    disk: Box<dyn TestDisk>,
    prefix: &'static [u8; 8],
    next: Cell<Option<Failure>>,
    catalog_only: Cell<bool>,
    readback: RefCell<Option<(String, Failure)>>,
    publication: Cell<Option<PublicationFailure>>,
    confirmation_unavailable: Cell<bool>,
}

impl Interrupted {
    fn new(disk: Box<dyn TestDisk>, format: Format) -> Self {
        Self {
            prefix: format.catalog(),
            disk,
            next: Cell::default(),
            catalog_only: Cell::default(),
            readback: RefCell::default(),
            publication: Cell::default(),
            confirmation_unavailable: Cell::default(),
        }
    }

    fn reject<T>(&self, mut operation: impl FnMut() -> Result<T>) {
        for (failure, reason) in [
            (Failure::Write, IO),
            (Failure::Read, IO),
            (Failure::ShortRead, INVALID),
        ] {
            self.next.set(Some(failure));
            assert_eq!(operation().err(), Some(reason), "{failure:?}");
            assert!(self.next.get().is_none());
            assert!(self.readback.borrow().is_none());
        }
    }
}

impl Store for Interrupted {
    fn get_published(&self, id: &str) -> Result<Vec<u8>> {
        self.disk.get_published(id)
    }

    fn get(&self, id: &str) -> Result<Vec<u8>> {
        let mut bytes = self.disk.get(id)?;
        if let Some((_, failure)) = self
            .readback
            .borrow_mut()
            .take_if(|(name, _)| name.as_str() == id)
        {
            match failure {
                Failure::Read => return Err(IO),
                Failure::ShortRead => {
                    bytes.pop();
                }
                Failure::Write => unreachable!(),
            }
        }
        Ok(bytes)
    }

    fn put(&self, id: &str, bytes: &[u8]) -> Result<()> {
        if (!self.catalog_only.get() || bytes.starts_with(self.prefix))
            && let Some(failure) = self.next.take()
        {
            if matches!(failure, Failure::Write) {
                return Err(IO);
            }
            self.readback.replace(Some((id.to_owned(), failure)));
        }
        self.disk.put(id, bytes)
    }

    fn head(&self, id: &str) -> Result<Option<String>> {
        self.disk.head(id)
    }

    fn confirmed_head(&self, id: &str) -> Result<Option<String>> {
        if self.confirmation_unavailable.get() {
            return Err(IO);
        }
        self.disk.confirmed_head(id)
    }

    fn compare_exchange(&self, id: &str, expected: Option<&str>, next: &str) -> Result<()> {
        match self.publication.take() {
            Some(PublicationFailure::Refused) => Err(IO),
            Some(PublicationFailure::LostBeforeCommit) => Err(COMMIT_UNCERTAIN),
            Some(PublicationFailure::LostAfterCommit) => {
                self.disk.compare_exchange(id, expected, next)?;
                Err(COMMIT_UNCERTAIN)
            }
            None => self.disk.compare_exchange(id, expected, next),
        }
    }
}

#[test]
fn failed_writes_and_readbacks_leave_the_same_edit_retryable() -> Result<()> {
    for target in [
        LocalTarget::Scoped3,
        LocalTarget::CompactDirectory,
        LocalTarget::CompactFile,
    ] {
        check_retry(target)?;
    }
    Ok(())
}

fn check_retry(target: LocalTarget) -> Result<()> {
    let src = Fixture::new(target)?;
    let store = Interrupted::new(src.disk()?, target.format());
    let prepared = Cell::new(None);
    let journal = |pair: Prepared| {
        assert_eq!(pair.base, Some(src.base));
        prepared.set(Some(pair));
        Ok(())
    };
    let mut root = src.open(&store, src.base)?;
    root.journal(&journal);
    let (writer, mut group) = src.unlock(&root)?;
    let before = group.checkpoint();
    let mut row = group.read(&root, src.record)?;
    row.set_value(src.field, b"new")?;
    let bytes = attachment(b"new");
    store.reject(|| group.replace_file(&root, &writer, &mut row, src.file, &bytes));
    assert_eq!(
        group.read_file(&root, &row, src.file)?.as_slice(),
        attachment(b"original")
    );
    group.replace_file(&root, &writer, &mut row, src.file, &bytes)?;
    store.reject(|| group.put(&root, &writer, &row));
    assert!(!group.is_dirty());
    assert_eq!(group.current(&root, src.record)?, src.original);
    let revision = group.put(&root, &writer, &row)?;
    // The uploaded attachment must still be readable when the index is prepared.
    let uploaded = row.files()[0].ticket.parts()[0].hex();
    store.readback.replace(Some((uploaded, Failure::Read)));
    assert_eq!(root.save(&mut group, &writer), Err(IO));
    assert!(store.readback.borrow().is_none());
    store.reject(|| root.save(&mut group, &writer));
    store.catalog_only.set(true);
    store.reject(|| root.save(&mut group, &writer));
    assert_eq!(prepared.get(), None);
    store.publication.set(Some(PublicationFailure::Refused));
    assert_eq!(root.save(&mut group, &writer), Err(IO));
    let disk = src.disk()?;
    assert_eq!(
        prepared.get().unwrap().observed(disk.as_ref())?,
        Some(src.base)
    );
    assert_eq!(root.checkpoint(), Some(src.base));
    assert_eq!(root.pending(), None);
    assert_eq!(group.checkpoint(), before);
    assert!(group.is_dirty());
    src.check_version(&root, &group, revision, b"new")?;
    src.check_saved(disk.as_ref(), src.base, src.original, b"original")?;
    src.open(&disk.predecessor(src.scope.vault)?, src.empty)?;

    let saved = root.save(&mut group, &writer)?;
    assert!(!group.is_dirty());
    assert_eq!(root.checkpoint(), Some(saved));
    let disk = src.disk()?;
    assert_eq!(prepared.get().unwrap().candidate, saved);
    src.check_saved(disk.as_ref(), saved, revision, b"new")?;
    src.check_saved(
        &disk.predecessor(src.scope.vault)?,
        src.base,
        src.original,
        b"original",
    )
}

#[test]
fn lost_save_reply_requires_checking_the_published_checkpoint() -> Result<()> {
    for target in [
        LocalTarget::Scoped3,
        LocalTarget::CompactDirectory,
        LocalTarget::CompactFile,
    ] {
        check_reply(target)?;
    }
    Ok(())
}

fn check_reply(target: LocalTarget) -> Result<()> {
    let src = Fixture::new(target)?;
    let store = Interrupted::new(src.disk()?, target.format());
    let prepared = Cell::new(None);
    let journal = |pair: Prepared| {
        prepared.set(Some(pair));
        Ok(())
    };
    let mut root = src.open(&store, src.base)?;
    root.journal(&journal);
    let (writer, mut group) = src.unlock(&root)?;
    let mut row = group.read(&root, src.record)?;
    row.set_value(src.field, b"edited")?;
    group.replace_file(&root, &writer, &mut row, src.file, &attachment(b"edited"))?;
    let revision = group.put(&root, &writer, &row)?;

    for (failure, committed) in [
        (PublicationFailure::LostBeforeCommit, false),
        (PublicationFailure::LostAfterCommit, true),
    ] {
        store.publication.set(Some(failure));
        assert_eq!(root.save(&mut group, &writer), Err(COMMIT_UNCERTAIN));
        let proposal = prepared.take().unwrap();
        // An ordinary head read may succeed while durable confirmation is unavailable.
        store.confirmation_unavailable.set(true);
        assert!(store.head(&src.scope.vault.hex())?.is_some());
        assert_eq!(proposal.observed(&store), Err(IO));
        assert_eq!(root.resolve(), Err(IO));
        assert_eq!(root.checkpoint(), Some(src.base));
        assert_eq!(root.pending(), Some(proposal.candidate));
        assert_eq!(root.save(&mut group, &writer), Err(COMMIT_UNCERTAIN));
        assert!(prepared.get().is_none());
        store.confirmation_unavailable.set(false);
        let disk = src.disk()?;
        let expected = if committed {
            proposal.candidate
        } else {
            src.base
        };
        assert_eq!(proposal.observed(disk.as_ref())?, Some(expected));
        assert_eq!(root.resolve()?, committed);
        assert_eq!(root.pending(), None);
        assert_eq!(root.checkpoint(), Some(expected));
        if committed {
            assert_eq!(root.save(&mut group, &writer), Err(STALE));
            src.check_saved(disk.as_ref(), expected, revision, b"edited")?;
            src.check_saved(
                &disk.predecessor(src.scope.vault)?,
                src.base,
                src.original,
                b"original",
            )?;
        } else {
            assert!(group.is_dirty());
            src.check_saved(disk.as_ref(), expected, src.original, b"original")?;
            src.open(&disk.predecessor(src.scope.vault)?, src.empty)?;
        }
    }
    Ok(())
}
