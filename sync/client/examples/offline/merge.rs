//! Keep the unsent branch. Pull a verified first-parent path into a separate copy of the base.
use super::{COPY, Device, OWNER, PEER, READER, REMOTE, row, verify};
use std::path::Path;
use vault::{
    INVALID, Result,
    scoped::{CONFLICT, Checkpoint, IndexedGroup, LogStore},
};
use vault_sync::{COMMIT_UNCERTAIN, Receipt, STALE};

pub enum Choice {
    Local,
    Remote,
}

pub fn reconcile(
    owner: &mut Device<'_>,
    local_pin: Checkpoint,
    destination: &str,
    choice: Choice,
) -> Result<IndexedGroup> {
    let f = owner.fixture;
    let before = owner.accepted()?;
    let pending = owner.journal.pending().ok_or(INVALID)?;
    let local = owner.open(local_pin)?;
    assert!(matches!(owner.pull(), Err(COMMIT_UNCERTAIN)));
    if matches!(choice, Choice::Remote) {
        // A valid same-scope sibling must not stand in for the missing local proposal.
        let peer = f.resume(PEER, REMOTE)?;
        let other = peer.open(peer.accepted()?.pin)?;
        assert_eq!(
            owner
                .client
                .resolve(&mut owner.journal, &other, &peer.store),
            Err(STALE)
        );
        assert_eq!(owner.journal.pending(), Some(pending));
        assert_eq!(owner.accepted()?, before);
    }
    let published = owner
        .client
        .resolve(&mut owner.journal, &local, &owner.store)?;
    let (base, expected, mine, theirs) = match choice {
        Choice::Local => {
            assert!(published);
            assert_ne!(pending.pin, local_pin);
            (pending, 4, "queued edit", "peer edit")
        }
        Choice::Remote => {
            assert!(!published);
            assert_eq!(pending.pin, local_pin);
            (before, 7, "second local", "second peer")
        }
    };
    assert_eq!(base.sequence, expected);
    assert_eq!(owner.journal.pending(), None);
    assert_eq!(owner.accepted()?, base);
    assert_eq!(local.parent(), Some(base.pin));
    assert_eq!(
        owner
            .client
            .publish_pending(&mut owner.journal, &local, &owner.store, |_| Ok(())),
        Err(STALE)
    );
    assert!(matches!(owner.pull(), Err(STALE)));
    verify(&local, &owner.store, mine.as_bytes(), expected as usize + 1)?;

    let target = LogStore::open(Path::new(destination))?;
    let (ancestor, view) = local.snapshot(&owner.store, base.pin)?;
    ancestor.copy_verified(&view, &target)?;
    drop(view);
    let branch = std::mem::replace(&mut owner.store, target);
    let mut merged = owner.pull()?;
    let winner = owner.accepted()?;
    assert_eq!(winner.sequence, expected + 1);
    assert_eq!(winner.pin.writer(), f.signers[PEER].writer());
    let (record, field) = row(&merged, &owner.store)?;
    let id = record.id();
    assert_eq!(record.value(field)?, theirs.as_bytes());
    let local_revision = local.current(&branch, id)?;
    let remote_revision = merged.current(&owner.store, id)?;
    let report = merged.merge_saved(&owner.store, base.pin, &branch, local_pin)?;
    assert_eq!(report.conflicts.len(), 1);
    let conflict = &report.conflicts[0];
    assert_eq!(conflict.record, id);
    assert_eq!(conflict.revisions.len(), 2);
    assert!(conflict.revisions.contains(&local_revision));
    assert!(conflict.revisions.contains(&remote_revision));
    let signer = &f.signers[OWNER];
    let joined = merged.save(&owner.store, signer)?;
    assert_eq!(merged.parent(), Some(winner.pin));
    assert_eq!(merged.read(&owner.store, id).err(), Some(CONFLICT));
    let (chosen, value) = match choice {
        Choice::Local => (local_revision, mine),
        Choice::Remote => (remote_revision, theirs),
    };
    merged.resolve_conflict(&owner.store, signer, conflict, chosen)?;
    let resolved = merged.save(&owner.store, signer)?;
    let mut approved = Vec::new();
    let published =
        owner
            .client
            .publish_pending(&mut owner.journal, &merged, &owner.store, |next| {
                approved.push(next.pin);
                Ok(())
            })?;
    assert_eq!(approved, [joined, resolved]);
    assert_eq!(
        published,
        Receipt {
            scope: base.scope,
            pin: resolved,
            sequence: expected + 3
        }
    );

    // Check independent downloads, including the losing revision's bytes and original author.
    for (i, path) in [(PEER, REMOTE), (READER, COPY)] {
        let mut device = f.resume(i, path)?;
        let copy = device.pull()?;
        assert_eq!(device.accepted()?, published);
        verify(
            &copy,
            &device.store,
            value.as_bytes(),
            published.sequence as usize,
        )?;
        let history = copy.history(&device.store, id)?;
        for (revision, writer, text) in [
            (local_revision, OWNER, mine),
            (remote_revision, PEER, theirs),
        ] {
            assert!(history.contains(&revision));
            assert_eq!(
                copy.author(&device.store, id, revision)?,
                f.signers[writer].writer()
            );
            assert_eq!(
                copy.read_version(&device.store, id, revision)?
                    .value(field)?,
                text.as_bytes()
            );
        }
    }
    Ok(merged)
}
