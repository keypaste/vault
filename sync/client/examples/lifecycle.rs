//! Run only through sync/server/check/lifecycle.mjs. Each phase is a fresh synthetic client process.
#![forbid(unsafe_code)]
#[path = "lifecycle/fixture.rs"]
mod fixture;
#[path = "lifecycle/recover.rs"]
mod recover;

use fixture::{Device, Host, Record as HostRecord, save_kit, step};
use std::path::Path;
use vault::{
    IO, Result,
    scoped::{
        DeviceKey, GroupKey, Id, IndexedGroup, LogStore, Record, Scope, Search, SigningKey, Writers,
    },
};
use vault_sync::{
    COMMIT_UNCERTAIN, Client, DENIED, Journal, Receipt, STALE,
    identity::{Operation, OwnerKit, Role},
};

const JOURNAL: &str = "devices/writer";
const WRITER_STORE: &str = "devices/writer.vault";
const VALUES: [&[u8]; 3] = [b"initial", b"edited", b"recovered"];

fn seed(group: &mut IndexedGroup, store: &LogStore, signer: &SigningKey) -> Result<()> {
    let mut row = Record::new(Search::new("editable"))?;
    row.add_field("value", VALUES[0])?;
    group.put(store, signer, &row)?;
    let mut other = Record::new(Search::new("unchanged"))?;
    group.attach(store, signer, &mut other, "sample", &[17; 16384])?;
    group.put(store, signer, &other)?;
    group.save(store, signer)?;
    Ok(())
}

fn edit(
    group: &mut IndexedGroup,
    store: &LogStore,
    signer: &SigningKey,
    version: usize,
) -> Result<()> {
    let id = group.search(store, "editable")?[0];
    let mut row = group.read(store, id)?;
    let field = row.fields().next().unwrap().0;
    row.set_value(field, VALUES[version])?;
    group.put(store, signer, &row)?;
    group.save(store, signer)?;
    verify(group, store, version)
}

fn verify(group: &IndexedGroup, store: &LogStore, version: usize) -> Result<()> {
    store.inspect()?;
    let audit = group.check_all(store, |_| {})?;
    assert_eq!(
        (audit.issues, audit.records, audit.revisions, audit.files),
        (0, 2, 2 + version, 1)
    );
    let id = group.search(store, "editable")?[0];
    let mut history = group.history(store, id)?;
    history.push(group.current(store, id)?);
    assert_eq!(history.len(), version + 1);
    for (revision, expected) in history.into_iter().zip(VALUES) {
        let row = group.read_version(store, id, revision)?;
        let field = row.fields().next().unwrap().0;
        assert!(row.value(field)? == expected);
    }
    Ok(())
}

fn reopen(
    client: &Client<'_>,
    before: Receipt,
    next: Receipt,
    record: &HostRecord,
    kit: &OwnerKit,
    committed: bool,
) -> Result<Journal> {
    let mut journal = Journal::open(Path::new(JOURNAL), before.scope)?;
    assert_eq!(journal.accepted(), Some(before));
    assert_eq!(journal.pending(), Some(next));
    let store = LogStore::open(Path::new(WRITER_STORE))?;
    let group = IndexedGroup::open(&store, record.key(kit)?, record.writers()?, next.pin)?;
    assert_eq!(client.resolve(&mut journal, &group, &store)?, committed);
    let accepted = if committed { next } else { before };
    drop(journal);
    let journal = Journal::open(Path::new(JOURNAL), accepted.scope)?;
    assert_eq!(journal.pending(), None);
    assert_eq!(journal.accepted(), Some(accepted));
    Ok(journal)
}

fn original(host: &Host) -> Result<()> {
    let owner = Device::sign_in()?;
    let key = GroupKey::generate(Id::random()?, Id::random()?)?;
    let scope = key.scope();
    let kit = save_kit(scope)?;
    owner.authorize(owner.creation(scope, &kit)?, None, Some(&kit))?;
    let client = owner.connect(host)?;
    let mut journal = Journal::create(Path::new(JOURNAL), scope, None)?;
    let store = LogStore::open(Path::new(WRITER_STORE))?;
    let mut group = IndexedGroup::new(key.clone(), Writers::new(1, vec![owner.signer.writer()])?);
    seed(&mut group, &store, &owner.signer)?;
    let proposed = Receipt {
        scope,
        sequence: 1,
        pin: group.checkpoint().unwrap(),
    };
    let mut trusted = HostRecord::retain(proposed, &owner, 1, &kit, &key)?;
    IndexedGroup::open(&store, trusted.key(&kit)?, trusted.writers()?, proposed.pin)?;
    let initial = client.publish(&mut journal, &group, &store)?;
    assert_eq!(initial, proposed);
    trusted.accept(initial)?;
    let full = client.take_traffic();

    let reader = Device::sign_in()?;
    let enroll = reader.intent(&trusted, Operation::Enroll, Role::Reader)?;
    reader.authorize(enroll, Some(&owner), None)?;
    let recipient = DeviceKey::generate()?;
    let packet = group.for_device(&store, &recipient.public_key(), &owner.signer)?;
    let shared = recipient.receive(&packet, scope, initial.pin, owner.signer.writer())?;
    let peer = reader.connect(host)?;
    let copy = LogStore::open(Path::new("devices/reader.vault"))?;
    let downloaded = peer.restore(initial, shared.clone(), trusted.writers()?, &copy)?;
    verify(&downloaded, &copy, 0)?;
    let full_pull = peer.take_traffic();
    let mut peer_journal = Journal::create(Path::new("devices/reader"), scope, Some(initial))?;
    step("backup")?;

    edit(&mut group, &store, &owner.signer, 1)?;
    let next = Receipt {
        scope,
        sequence: 2,
        pin: group.checkpoint().unwrap(),
    };
    step("cutUpload")?;
    assert_eq!(client.publish(&mut journal, &group, &store), Err(IO));
    assert_eq!(journal.pending(), None);
    assert_eq!(client.observed(scope)?, Some(initial));

    step("holdCommit")?;
    assert_eq!(
        client.publish_with(&mut journal, &group, &store, |r| trusted.prepare(r)),
        Err(COMMIT_UNCERTAIN)
    );
    drop(journal);
    let mut journal = reopen(&client, initial, next, &trusted, &kit, false)?;
    assert_eq!(HostRecord::read("host/pending")?.receipt, next);
    std::fs::remove_file("host/pending").map_err(|_| IO)?;
    step("releaseCommit")?;
    assert_eq!(client.observed(scope)?, Some(initial));

    step("cutCommit")?;
    client.take_traffic();
    assert_eq!(
        client.publish_with(&mut journal, &group, &store, |r| trusted.prepare(r)),
        Err(COMMIT_UNCERTAIN)
    );
    drop(journal);
    let journal = reopen(&client, initial, next, &trusted, &kit, true)?;
    // Device loss can precede the final host write. Keep both protected choices for recovery.
    trusted = HostRecord::read("host/pending")?;
    assert_eq!(Some(trusted.receipt), journal.accepted());
    let delta = client.take_traffic();
    assert!(delta.uploaded_packets > 0 && delta.uploaded_packets < full.uploaded_packets);
    assert!(delta.uploaded_bytes < full.uploaded_bytes);
    step("pull")?;
    let pulled = peer.pull_next(&mut peer_journal, shared.clone(), trusted.writers()?, &copy)?;
    assert_eq!(peer_journal.accepted(), Some(next));
    verify(&pulled, &copy, 1)?;
    let diff = peer.take_traffic();
    assert_eq!(diff.downloaded_packets, delta.uploaded_packets);
    assert_eq!(diff.downloaded_bytes, delta.uploaded_bytes);
    assert!(diff.downloaded_bytes < full_pull.downloaded_bytes);

    step("restoreBackup")?;
    let historical = LogStore::open(Path::new("devices/historical.vault"))?;
    assert!(matches!(
        peer.restore(next, shared.clone(), trusted.writers()?, &historical),
        Err(STALE)
    ));
    assert!(matches!(
        peer.pull_next(&mut peer_journal, shared.clone(), trusted.writers()?, &copy),
        Err(STALE)
    ));
    assert_eq!(peer_journal.accepted(), Some(next));
    peer.restore(initial, shared.clone(), trusted.writers()?, &historical)?;
    let prior = peer.restore(initial, shared, trusted.writers()?, &historical)?;
    verify(&prior, &historical, 0)?;
    step("resumeSource")?;
    assert_eq!(peer.observed(scope)?, Some(next));

    let revoke = reader.intent(&trusted, Operation::Revoke, Role::Reader)?;
    reader.authorize(revoke, Some(&owner), None)?;
    assert_eq!(peer.observed(scope), Err(DENIED));
    verify(&pulled, &copy, 1)?;

    // Leave only a verified, delayed request at the host. The replacement never sees an old device key.
    step("holdOldRequest")?;
    assert_eq!(
        client.observed(Scope {
            generation: 2,
            ..scope
        }),
        Err(IO)
    );
    Ok(())
}

fn main() -> Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("original") => original(&Host::start()?)?,
        Some("recover") => recover::replace(&Host::start()?)?,
        _ => return Err("run through sync/server/check/lifecycle.mjs"),
    }
    step("done")
}
