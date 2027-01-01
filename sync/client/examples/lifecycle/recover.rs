//! A new process, no earlier device files and no remembered private key.
use super::{JOURNAL, WRITER_STORE, edit, reopen, verify};
use crate::fixture::{Device, Host, Record, load_kit, step};
use std::{fs, path::Path};
use vault::{
    INVALID, IO, Result,
    scoped::{LogStore, Writers},
};
use vault_sync::{
    COMMIT_UNCERTAIN, DENIED, Journal, Receipt,
    identity::{Intent, Operation, Role},
};

pub fn replace(host: &Host) -> Result<()> {
    let device = Device::sign_in()?;
    let accepted = Record::read("host/accepted")?;
    let mut old = Record::read("host/pending")?;
    assert_eq!(old.receipt.sequence, accepted.receipt.sequence + 1);
    assert_eq!(old.receipt.scope, accepted.receipt.scope);
    let prior = old.receipt;
    let recover = device.intent(&old, Operation::Recover, Role::Recovery)?;
    assert_ne!(recover.owner, Some(recover.proof));
    assert_ne!(recover.writer, prior.pin.writer());
    let client = device.connect(host)?;
    assert_eq!(device.authorize(recover, None, None), Err(DENIED));
    assert_eq!(client.observed(prior.scope), Err(DENIED));

    let kit = load_kit(prior.scope, old.kit)?;
    device.authorize(recover, None, Some(&kit))?;
    let source = LogStore::open(Path::new("devices/restored.vault"))?;
    let restored = client.restore(prior, old.key(&kit)?, old.writers()?, &source)?;
    verify(&restored, &source, 1)?;
    old.accept(prior)?;
    let mut journal = Journal::create(Path::new(JOURNAL), prior.scope, Some(prior))?;

    let revision = old.revision + 1;
    let rotate = |destination: &LogStore| {
        restored.rotate_into(
            &source,
            destination,
            Writers::new(revision, vec![recover.writer])?,
            &device.signer,
            |_| Ok(()),
            |prepared, key| {
                let receipt = Receipt {
                    scope: key.scope(),
                    sequence: prior.sequence + 1,
                    pin: prepared.candidate,
                };
                Record::retain(receipt, &device, revision, &kit, key)?.key(&kit)
            },
        )
    };

    // Both are real, signed successors of the same source. Only one receives kit approval.
    let other = LogStore::open(Path::new("devices/unapproved.vault"))?;
    let unapproved = rotate(&other)?;
    fs::rename("host/pending", "host/unapproved").map_err(|_| IO)?;
    assert_eq!(
        client.publish(&mut journal, &unapproved, &other),
        Err(DENIED)
    );
    let destination = LogStore::open(Path::new(WRITER_STORE))?;
    let mut chosen = rotate(&destination)?;
    let mut proposal = Record::read("host/pending")?;
    let next = proposal.receipt;
    assert_eq!(chosen.checkpoint(), Some(next.pin));
    assert_ne!(unapproved.checkpoint(), chosen.checkpoint());
    assert_eq!(next.scope.generation, prior.scope.generation + 1);
    let approve = Intent {
        op: Operation::Approve,
        next: Some(next.pin.digest()),
        ..recover
    };
    assert_eq!(
        client.publish_with(&mut journal, &unapproved, &other, |staged| {
            assert_ne!(staged.pin, next.pin);
            device.authorize(approve, None, Some(&kit))
        }),
        Err(DENIED)
    );
    assert_eq!(client.observed(prior.scope)?, Some(prior));
    assert_eq!(client.observed(next.scope), Err(DENIED));
    assert_eq!(journal.accepted(), Some(prior));
    assert_eq!(journal.pending(), None);

    step("cutCommit")?;
    let publication = client.publish_with(&mut journal, &chosen, &destination, |staged| {
        assert_eq!(staged, next);
        device.renew_approval(&client, approve, &kit)
    });
    assert_eq!(publication, Err(COMMIT_UNCERTAIN));
    drop(journal);
    let mut journal = reopen(&client, prior, next, &proposal, &kit, true)?;
    proposal.accept(journal.accepted().unwrap())?;
    assert_eq!(client.observed(prior.scope), Err(DENIED));
    assert_eq!(client.observed(next.scope)?, Some(next));
    step("releaseOldRequest")?;

    verify(&chosen, &destination, 1)?;
    edit(&mut chosen, &destination, &device.signer, 2)?;
    let latest =
        client.publish_with(&mut journal, &chosen, &destination, |r| proposal.prepare(r))?;
    assert_eq!(latest.sequence, prior.sequence + 2);
    proposal.accept(latest)?;
    drop(kit);

    let accepted = Record::read("host/accepted")?;
    let kit = load_kit(latest.scope, accepted.kit)?;
    let check = LogStore::open(Path::new("devices/check.vault"))?;
    assert!(matches!(
        client.restore(latest, old.key(&kit)?, old.writers()?, &check),
        Err(INVALID)
    ));
    let final_copy = client.restore(
        accepted.receipt,
        accepted.key(&kit)?,
        accepted.writers()?,
        &check,
    )?;
    verify(&final_copy, &check, 2)
}
