use super::*;
use vault::scoped::Id;
fn sample() -> Result<(tempfile::TempDir, Scope, Attempt)> {
    let dir = tempfile::tempdir().map_err(|_| INVALID)?;
    #[cfg(unix)]
    std::fs::set_permissions(dir.path(), private_mode()).map_err(|_| INVALID)?;
    let scope = Scope {
        owner: Id::random()?,
        vault: Id::random()?,
        group: Id::random()?,
        generation: 1,
    };
    let next = Receipt {
        scope,
        pin: Checkpoint::from_parts([1; 32], [2; 32]),
        sequence: 1,
    };
    Ok((
        dir,
        scope,
        Attempt {
            next,
            batch: Some(Id::random()?),
            proof: Some([3; 32]),
        },
    ))
}

#[cfg(unix)]
fn private_mode() -> std::fs::Permissions {
    use std::os::unix::fs::PermissionsExt;
    std::fs::Permissions::from_mode(0o700)
}

#[test]
fn intent_excludes_another_writer_and_survives_the_acknowledgement_gap() -> Result<()> {
    let (dir, scope, attempt) = sample()?;
    let mut journal = Journal::create(dir.path(), scope, None)?;
    assert_eq!(Journal::open(dir.path(), scope).err(), Some("journal_busy"));
    journal.storage.interrupt_before_sync = true;
    assert_eq!(journal.prepare(attempt), Err(COMMIT_UNCERTAIN));
    assert_eq!(journal.settled(), Err(COMMIT_UNCERTAIN));
    drop(journal);
    let mut resumed = Journal::open(dir.path(), scope)?;
    assert_eq!(resumed.pending(), Some(attempt.next));
    let mismatch = Receipt {
        sequence: 2,
        ..attempt.next
    };
    assert_eq!(resumed.finish(Some(mismatch)), Err(STALE));
    resumed.finish(Some(attempt.next))?;
    assert_eq!(resumed.settled()?, Some(attempt.next));
    drop(resumed);
    assert_eq!(
        Journal::open(dir.path(), scope)?.accepted(),
        Some(attempt.next)
    );
    Ok(())
}

#[test]
fn wrong_generation_and_screened_receipts_do_not_advance_trust() -> Result<()> {
    let (dir, scope, mut attempt) = sample()?;
    let mut journal = Journal::create(dir.path(), scope, None)?;
    attempt.next.sequence = 3;
    assert_eq!(journal.prepare(attempt), Err(INVALID));
    attempt.next.sequence = 1;
    attempt.next.scope.generation = 2;
    assert_eq!(journal.prepare(attempt), Err(INVALID));
    assert_eq!(journal.settled()?, None);
    drop(journal);
    let path = dir.path().join(storage::NAME);
    let mut data: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    data.as_object_mut().unwrap().remove("pending");
    std::fs::write(&path, serde_json::to_vec(&data).unwrap()).unwrap();
    assert_eq!(Journal::open(dir.path(), scope).err(), Some(INVALID));
    Ok(())
}
