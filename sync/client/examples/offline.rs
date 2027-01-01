//! Run through sync/server/check/offline.mjs. Each phase starts a fresh Rust process.
#![forbid(unsafe_code)]
#[path = "offline/fixture.rs"]
mod fixture;
#[path = "offline/merge.rs"]
mod merge;

use fixture::{Device, Fixture, Host, OWNER, PEER, READER, load, retain};
use std::path::Path;
use vault::{
    INVALID, Result,
    scoped::{Checkpoint, Id, IndexedGroup, LogStore, Record, Search, SigningKey, Writers},
};
use vault_sync::{COMMIT_UNCERTAIN, Receipt, STALE};

// Start with one complete history page so later edits can reuse it across devices.
const IMPORTED: usize = 64;
const ORIGINAL: &str = "owner.vault";
const FIRST_JOIN: &str = "first-join.vault";
const SECOND_JOIN: &str = "second-join.vault";
const REMOTE: &str = "peer.vault";
const COPY: &str = "reader.vault";

fn row(group: &IndexedGroup, store: &LogStore) -> Result<(Record, Id)> {
    let ids = group.search(store, "shared")?;
    assert_eq!(ids.len(), 1);
    let record = group.read(store, ids[0])?;
    let field = record.fields().next().ok_or(INVALID)?.0;
    Ok((record, field))
}

fn edit(
    group: &mut IndexedGroup,
    store: &LogStore,
    signer: &SigningKey,
    text: &[u8],
) -> Result<Checkpoint> {
    let (mut record, field) = row(group, store)?;
    record.set_value(field, text)?;
    group.put(store, signer, &record)?;
    group.save(store, signer)
}

fn verify(group: &IndexedGroup, store: &LogStore, value: &[u8], revisions: usize) -> Result<()> {
    store.inspect()?;
    let audit = group.check_all(store, |_| {})?;
    assert_eq!((audit.records, audit.issues), (1, 0));
    let (record, field) = row(group, store)?;
    assert_eq!(record.value(field)?, value);
    let history = group.history(store, record.id())?;
    assert_eq!(history.len() + 1, IMPORTED + revisions);
    for index in [0, IMPORTED - 1] {
        let saved = group.read_version(store, record.id(), history[index])?;
        assert_eq!(saved.value(field)?, format!("earlier-{index}").as_bytes());
    }
    Ok(())
}

fn offline(f: &Fixture) -> Result<()> {
    let store = LogStore::open(Path::new(ORIGINAL))?;
    let client = f.connect(OWNER)?;
    let mut journal = f.create(OWNER, None)?;
    let mut group = IndexedGroup::new(f.key.clone(), f.writers.clone());
    let signer = &f.signers[OWNER];
    let mut record = Record::new(Search::new("shared"))?;
    let field = record.add_field("value", b"initial")?;
    for index in 0..IMPORTED {
        record.set_value(field, format!("earlier-{index}").as_bytes())?;
        group.put(&store, signer, &record)?;
        record = group.read(&store, record.id())?;
    }
    record.set_value(field, b"initial")?;
    group.put(&store, signer, &record)?;
    let pin = group.save(&store, signer)?;
    // The owner's signature binds both trusted writers, independent of SQL membership.
    let owner_only = Writers::new(1, vec![signer.writer()])?;
    assert!(matches!(
        IndexedGroup::open(&store, f.key.clone(), owner_only, pin),
        Err("writer_not_trusted")
    ));
    let initial = client.publish(&mut journal, &group, &store)?;
    assert_eq!((initial.sequence, initial.pin), (1, pin));
    for (i, path) in [(PEER, REMOTE), (READER, COPY)] {
        let local = LogStore::open(Path::new(path))?;
        let restored = f
            .connect(i)?
            .restore(initial, f.key.clone(), f.writers.clone(), &local)?;
        verify(&restored, &local, b"initial", 1)?;
        f.create(i, Some(initial))?;
    }
    // There is no connected client while these saves are made.
    drop(client);
    let mut saved = Vec::new();
    for value in ["two", "three", "four", "queued edit"] {
        saved.push(edit(&mut group, &store, signer, value.as_bytes())?);
    }
    assert_eq!(journal.accepted(), Some(initial));
    assert_eq!(journal.pending(), None);
    retain("queue.json", &saved)
}

fn interrupted(device: &mut Device<'_>, tip: &IndexedGroup, approved: &[Checkpoint]) -> Result<()> {
    let start = device.accepted()?;
    let mut attempts = Vec::new();
    let result =
        device
            .client
            .publish_pending(&mut device.journal, tip, &device.store, |receipt| {
                attempts.push(receipt);
                Ok(())
            });
    assert_eq!(result, Err(COMMIT_UNCERTAIN));
    let expected: Vec<_> = approved
        .iter()
        .enumerate()
        .map(|(i, &pin)| Receipt {
            scope: start.scope,
            sequence: start.sequence + 1 + i as u64,
            pin,
        })
        .collect();
    assert_eq!(attempts, expected);
    assert_eq!(device.journal.pending(), expected.last().copied());
    let before = attempts.iter().rev().nth(1).copied().unwrap_or(start);
    assert_eq!(device.accepted()?, before);
    Ok(())
}

fn publish_peer(peer: &mut Device<'_>, group: &mut IndexedGroup, value: &[u8]) -> Result<Receipt> {
    let pin = edit(group, &peer.store, &peer.fixture.signers[PEER], value)?;
    let published = peer.client.publish(&mut peer.journal, group, &peer.store)?;
    assert_eq!(published.pin, pin);
    Ok(published)
}

fn lost_reply(f: &Fixture) -> Result<()> {
    let mut owner = f.resume(OWNER, ORIGINAL)?;
    let queued: [Checkpoint; 4] = load("queue.json")?;
    let tip = owner.open(queued[3])?;
    verify(&tip, &owner.store, b"queued edit", 5)?;
    // The controller cuts the reply to save four, leaving save five entirely local.
    interrupted(&mut owner, &tip, &queued[..3])?;
    let fourth = owner.journal.pending().ok_or(INVALID)?;
    let mut reader = f.resume(READER, COPY)?;
    assert_eq!(reader.accepted()?.sequence, 1);
    let updated = reader.pull()?;
    assert_eq!(reader.accepted()?, fourth);
    verify(&updated, &reader.store, b"four", 4)?;
    let (record, field) = row(&updated, &reader.store)?;
    for (revision, value) in updated
        .history(&reader.store, record.id())?
        .into_iter()
        .skip(IMPORTED)
        .zip(["initial", "two", "three"])
    {
        let prior = updated.read_version(&reader.store, record.id(), revision)?;
        assert_eq!(prior.value(field)?, value.as_bytes());
    }
    let mut peer = f.resume(PEER, REMOTE)?;
    let mut remote = peer.pull()?;
    assert_eq!(peer.accepted()?, fourth);
    let advanced = publish_peer(&mut peer, &mut remote, b"peer edit")?;
    assert_eq!(advanced.sequence, 5);
    Ok(())
}

fn sibling(f: &Fixture) -> Result<()> {
    let queued: [Checkpoint; 4] = load("queue.json")?;
    let mut owner = f.resume(OWNER, ORIGINAL)?;
    assert_eq!(owner.accepted()?.pin, queued[1]);
    assert_eq!(owner.journal.pending().ok_or(INVALID)?.pin, queued[2]);
    let mut group = merge::reconcile(&mut owner, queued[3], FIRST_JOIN, merge::Choice::Local)?;
    let mine = edit(&mut group, &owner.store, &f.signers[OWNER], b"second local")?;
    retain("sibling.json", &mine)?;
    // This time the authenticated commit is held until its sibling has won.
    interrupted(&mut owner, &group, &[mine])?;
    let mut peer = f.resume(PEER, REMOTE)?;
    let mut remote = peer.open(peer.accepted()?.pin)?;
    let winner = publish_peer(&mut peer, &mut remote, b"second peer")?;
    assert_eq!(winner.sequence, 8);
    Ok(())
}

fn prepare_rotation(
    f: &Fixture,
    group: &IndexedGroup,
    store: &LogStore,
    destination: &LogStore,
    grant: &str,
) -> Result<IndexedGroup> {
    let signer = &f.signers[OWNER];
    group.rotate_into(
        store,
        destination,
        Writers::new(2, vec![signer.writer()])?,
        signer,
        |_| Ok(()),
        |prepared, key| f.retain_rotation(grant, prepared.candidate, key),
    )
}

fn rotate(f: &Fixture) -> Result<()> {
    let mut owner = f.resume(OWNER, FIRST_JOIN)?;
    let mine = load("sibling.json")?;
    assert_eq!(owner.journal.pending().ok_or(INVALID)?.pin, mine);
    merge::reconcile(&mut owner, mine, SECOND_JOIN, merge::Choice::Remote)?;

    let mut peer = f.resume(PEER, REMOTE)?;
    let mut group = peer.open(peer.accepted()?.pin)?;
    peer.client.take_traffic();
    owner.client.take_traffic();
    let source = publish_peer(&mut peer, &mut group, b"before renewal")?;
    let previous = owner.pull()?;
    let sent = peer.client.take_traffic();
    let received = owner.client.take_traffic();
    assert!(sent.uploaded_packets > 0 && sent.uploaded_packets < IMPORTED as u64);
    assert_eq!(sent.uploaded_packets, received.downloaded_packets);
    assert_eq!(sent.uploaded_bytes, received.downloaded_bytes);
    assert_eq!(owner.accepted()?, source);
    let signer = &f.signers[OWNER];
    assert_ne!(source.pin.writer(), signer.writer());
    let old_store = LogStore::open(Path::new("stale.vault"))?;
    let old = prepare_rotation(f, &previous, &owner.store, &old_store, "stale.grant")?;
    assert_eq!(old.renewed_from(), Some(source.pin));

    // The server receives the request only after a valid edit advances the old generation.
    assert_eq!(
        owner.client.publish(&mut owner.journal, &old, &old_store),
        Err(COMMIT_UNCERTAIN)
    );
    let current = publish_peer(&mut peer, &mut group, b"after renewal draft")?;
    assert_eq!(current.sequence, source.sequence + 1);
    assert_eq!(
        owner.journal.pending().ok_or(INVALID)?.pin,
        old.checkpoint().ok_or(INVALID)?
    );
    Ok(())
}

// Recover both generations and the competing writer's receipt from disk in a new process.
fn settle_rotation(f: &Fixture) -> Result<()> {
    let mut owner = f.resume(OWNER, SECOND_JOIN)?;
    let source = owner.accepted()?;
    let current = f.resume(PEER, REMOTE)?.accepted()?;
    let previous = owner.open(source.pin)?;
    let pending = owner.journal.pending().ok_or(INVALID)?;
    let old_store = LogStore::open(Path::new("stale.vault"))?;
    let old = IndexedGroup::open(
        &old_store,
        f.open_rotation("stale.grant", pending.pin, pending.scope)?,
        Writers::new(2, vec![f.signers[OWNER].writer()])?,
        pending.pin,
    )?;
    assert_eq!(old.renewed_from(), Some(source.pin));
    assert_eq!(
        owner.client.resolve(&mut owner.journal, &old, &old_store),
        Err(COMMIT_UNCERTAIN)
    );
    assert!(owner.journal.pending().is_some());
    assert!(!owner.client.resolve_rotation(
        &mut owner.journal,
        &old,
        &old_store,
        &previous,
        &owner.store
    )?);
    assert_eq!(owner.accepted()?, source);
    assert_eq!(owner.journal.pending(), None);
    let latest = owner.pull()?;
    assert_eq!(owner.accepted()?, current);
    assert_eq!(current.sequence, source.sequence + 1);
    owner.client.take_traffic();
    assert_eq!(
        owner.client.publish(&mut owner.journal, &old, &old_store),
        Err(STALE)
    );
    assert_eq!(owner.client.take_traffic().requests, 0);
    assert_eq!(owner.accepted()?, current);
    assert_eq!(owner.journal.pending(), None);
    assert_eq!(owner.client.observed(current.scope)?, Some(current));

    // Same authorized signer and writer list, now derived from the current predecessor.
    let fresh_store = LogStore::open(Path::new("fresh.vault"))?;
    let fresh = prepare_rotation(f, &latest, &owner.store, &fresh_store, "fresh.grant")?;
    assert_eq!(fresh.renewed_from(), Some(current.pin));
    let next = owner
        .client
        .publish(&mut owner.journal, &fresh, &fresh_store)?;
    assert_eq!(next.scope.generation, current.scope.generation + 1);
    assert_eq!(next.sequence, current.sequence + 1);
    assert_eq!(owner.client.observed(next.scope)?, Some(next));
    verify(&fresh, &fresh_store, b"after renewal draft", 12)
}

fn main() -> Result<()> {
    let host = Host::start()?;
    match std::env::args().nth(1).as_deref() {
        Some("provision") => host.provision(),
        Some("offline") => offline(&host.unlock()?),
        Some("lost") => lost_reply(&host.unlock()?),
        Some("sibling") => sibling(&host.unlock()?),
        Some("rotate") => rotate(&host.unlock()?),
        Some("settle") => settle_rotation(&host.unlock()?),
        _ => Err("run through sync/server/check/offline.mjs"),
    }
}
