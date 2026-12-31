use super::{
    testing::{Memory, keys},
    *,
};
use std::sync::Arc;
use vault_base::Result;

struct NoIo;
impl Store for NoIo {
    fn get(&self, _: &str) -> Result<Vec<u8>> {
        panic!("unexpected object read")
    }
    fn put(&self, _: &str, _: &[u8]) -> Result<()> {
        panic!("unexpected upload")
    }
    fn head(&self, _: &str) -> Result<Option<String>> {
        panic!("unexpected head read")
    }
    fn compare_exchange(&self, _: &str, _: Option<&str>, _: &str) -> Result<()> {
        panic!("unexpected publication")
    }
}

fn setup(
    store: &dyn Store,
    key: &GroupKey,
    writers: &Writers,
    signer: &SigningKey,
    name: &str,
) -> Result<(Checkpoint, Id, Id, Id)> {
    let mut group = Group::new(key.clone(), writers.clone());
    let mut record = Record::new(Search::new(name))?;
    let field = record.add_field("credential", name.as_bytes())?;
    let version = group.put(store, signer, &record)?;
    Ok((group.save(store, signer)?, record.id(), version, field))
}

#[test]
fn locking_one_group_drops_its_key_and_stops_all_routes_before_io() -> Result<()> {
    let store = Memory::default();
    let (dev, writers, signer) = keys()?;
    let scope = dev.scope();
    let prod = GroupKey::generate(scope.owner, scope.vault)?;
    let (dev_pin, dev_id, dev_version, dev_field) =
        setup(&store, &dev, &writers, &signer, "Development")?;
    let (prod_pin, prod_id, prod_version, _) =
        setup(&store, &prod, &writers, &signer, "Production")?;
    let mut session = Session::new(scope.owner, scope.vault)?;
    let d = session.unlock(&store, &dev, writers.clone(), dev_pin)?;
    let p = session.unlock(&store, &prod, writers.clone(), prod_pin)?;
    let dev_ref = Arc::downgrade(&session.access(d)?.key.key);
    let prod_ref = Arc::downgrade(&session.access(p)?.key.key);
    let stopped = session.lock(p)?;
    assert!(!stopped.had_unsaved_changes);
    assert!(prod_ref.upgrade().is_none());
    assert!(dev_ref.upgrade().is_some());
    assert_eq!(session.opened().collect::<Vec<_>>(), vec![d]);
    assert_eq!(session.access(p).err(), Some(LOCKED));
    assert_eq!(session.save(p, &NoIo, &signer), Err(LOCKED));
    assert_eq!(
        session.put(p, &NoIo, &signer, &Record::new(Search::new("x"))?),
        Err(LOCKED)
    );
    assert_eq!(session.resolve(p, &NoIo), Err(LOCKED));
    assert_eq!(
        session.restore(p, &NoIo, &signer, prod_id, prod_version, prod_version),
        Err(LOCKED)
    );
    assert!(session.access(d)?.search(&store, "Production")?.is_empty());
    assert_eq!(
        session.access(d)?.read(&store, prod_id).err(),
        Some("missing_record")
    );
    assert!(session.access(d)?.with_value(
        &store,
        dev_id,
        dev_version,
        dev_field,
        |value| value == b"Development"
    )?);
    let again = session.unlock(&store, &prod, writers, prod_pin)?;
    assert_ne!(again, p);
    assert_eq!(session.access(p).err(), Some(LOCKED));
    assert_eq!(session.lock(p).err(), Some(LOCKED));
    assert_eq!(
        session.access(again)?.current(&store, prod_id)?,
        prod_version
    );
    assert_eq!(session.lock_all().len(), 2);
    assert_eq!(session.opened().count(), 0);
    assert!(dev_ref.upgrade().is_none());
    Ok(())
}

#[test]
fn failed_unlock_keeps_the_grant_available_for_retry() -> Result<()> {
    let store = Memory::default();
    let (key, writers, signer) = keys()?;
    let scope = key.scope();
    let (pin, _, _, _) = setup(&store, &key, &writers, &signer, "synthetic")?;
    let mut other = Session::new(scope.owner, Id::random()?)?;
    assert_eq!(other.unlock(&NoIo, &key, writers.clone(), pin), Err(LOCKED));
    let mut session = Session::new(scope.owner, scope.vault)?;
    assert_eq!(
        session.unlock(&Memory::default(), &key, writers.clone(), pin),
        Err(vault_base::STALE)
    );
    assert_eq!(session.opened().count(), 0);
    let _ = session.unlock(&store, &key, writers.clone(), pin)?;
    let h = session.opened().next().unwrap();
    assert_eq!(
        session.unlock(&NoIo, &key, writers, pin),
        Err("already_open")
    );
    assert_eq!(session.access(h)?.checkpoint(), Some(pin));
    Ok(())
}

#[test]
fn closing_a_draft_is_explicit_and_preserves_last_accepted_version() -> Result<()> {
    let (key, writers, signer) = keys()?;
    let store = Memory::default();
    let (pin, id, revision, _) = setup(&store, &key, &writers, &signer, "Original")?;
    let mut session = Session::new(key.scope().owner, key.scope().vault)?;
    let handle = session.unlock(&store, &key, writers.clone(), pin)?;
    let mut row = session.access(handle)?.read(&store, id)?;
    row.set_search(Search::new("Changed"))?;
    session.put(handle, &store, &signer, &row)?;
    let report = session.lock(handle)?;
    assert!(report.had_unsaved_changes);
    assert_eq!(report.accepted, Some(pin));
    let again = session.unlock(&store, &key, writers, pin)?;
    assert_eq!(session.access(again)?.current(&store, id)?, revision);
    Ok(())
}

#[test]
fn one_touch_opens_only_the_selected_grants_and_a_retry_is_atomic() -> Result<()> {
    use std::cell::Cell;
    struct Counter(Cell<u8>);
    impl Hardware for Counter {
        fn respond(&self, challenge: &[u8; 32]) -> Result<zeroize::Zeroizing<Vec<u8>>> {
            self.0.set(self.0.get() + 1);
            Ok(zeroize::Zeroizing::new(
                challenge.iter().map(|v| v ^ 0x91).collect(),
            ))
        }
    }
    let token = Counter(Cell::new(0));
    let factors = Factors {
        hardware: Some(&token),
        ..Factors::password(b"public synthetic")
    };
    let store = Memory::default();
    let (first, writers, signer) = keys()?;
    let Scope { owner, vault, .. } = first.scope();
    let (personal, envelope) = PersonalKey::create(owner, vault, &factors)?;
    let mut stored = Vec::new();
    for key in [
        first,
        GroupKey::generate(owner, vault)?,
        GroupKey::generate(owner, vault)?,
    ] {
        let (pin, _, _, _) = setup(&store, &key, &writers, &signer, "Synthetic")?;
        stored.push((key.scope(), personal.wrap_group(&key)?, pin));
    }
    drop(personal);
    let mut grants = stored
        .iter()
        .map(|(scope, wrapped, pin)| LocalGrant {
            scope: *scope,
            wrapped,
            writers: &writers,
            checkpoint: *pin,
        })
        .collect::<Vec<_>>();
    let open = || PersonalKey::unlock(&envelope, owner, vault, &factors);
    let mut session = Session::new(owner, vault)?;
    token.0.set(0);
    let handles = session.unlock_selected(&store, open()?, &grants[..2])?;
    assert_eq!(token.0.get(), 1);
    assert_eq!(session.opened().count(), 2);
    assert!(!session.opened().any(|h| h.group() == stored[2].0.group));
    let _ = session.lock(handles[0])?;
    grants[1].scope = stored[2].0;
    assert!(
        session
            .unlock_selected(&store, open()?, &grants[..2])
            .is_err()
    );
    assert_eq!(session.opened().collect::<Vec<_>>(), &handles[1..]);
    assert_eq!(session.access(handles[0]).err(), Some(LOCKED));
    let again = session.unlock_selected(&store, open()?, &grants[..1])?;
    assert_ne!(again[0], handles[0]);
    assert_eq!(token.0.get(), 3);
    Ok(())
}

#[test]
fn session_can_journal_without_lending_the_group_key() -> Result<()> {
    let store = Memory::default();
    let (key, writers, signer) = keys()?;
    let (base, id, _, field) = setup(&store, &key, &writers, &signer, "old")?;
    let mut session = Session::new(key.scope().owner, key.scope().vault)?;
    let handle = session.unlock(&store, &key, writers.clone(), base)?;
    let mut row = session.access(handle)?.read(&store, id)?;
    row.set_value(field, b"new")?;
    let revision = session.put(handle, &store, &signer, &row)?;
    assert_eq!(
        session.save_with(handle, &store, &signer, |_| Err(vault_base::IO)),
        Err(vault_base::IO)
    );
    assert!(session.access(handle)?.is_dirty());
    assert_eq!(store.head(&key.scope().group.hex())?, Some(base.address()));
    let mut prepared = None;
    session.save_with(handle, &store, &signer, |p| {
        assert_eq!(p.base, Some(base));
        prepared = Some(p);
        Ok(())
    })?;
    drop(session);
    let saved = prepared.unwrap().observed(&store)?.unwrap();
    let reopened = Group::open(&store, key, writers, saved)?;
    assert!(reopened.with_value(&store, id, revision, field, |v| v == b"new")?);
    Ok(())
}
