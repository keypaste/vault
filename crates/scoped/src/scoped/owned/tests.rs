use super::*;
use crate::scoped::{Hardware, Record, Search, testing::Memory};
use std::cell::Cell;
use vault_base::IO;
use zeroize::Zeroizing;

#[derive(Default)]
struct Token(Cell<usize>);

impl Hardware for Token {
    fn respond(&self, _: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
        self.0.set(self.0.get() + 1);
        Ok(Zeroizing::new(vec![0x5a; 32]))
    }
}

#[test]
fn one_root_replaces_all_owned_keys_and_preserves_saved_contents() -> Result<()> {
    let store = Memory::default();
    let owner = Id::random()?;
    let id = Id::random()?;
    let token = Token::default();
    let old = Factors {
        password: Some(b"initial synthetic factors"),
        key_file: None,
        hardware: Some(&token),
    };
    let new = Factors {
        password: Some(b"updated synthetic factors"),
        ..old
    };
    let (mut vault, first) = OwnedVault::create(&store, owner, id, &old)?;
    assert_eq!(vault.checkpoint(), None);
    assert!(store.heads.borrow().is_empty());
    let original = vault.publish()?;
    assert_eq!(token.0.get(), 1);
    let stale = OwnedVault::open(&store, owner, id, original)?;
    let second = vault.add_group(&old)?;
    assert_eq!(stale.unlock(&old, &[first]).err(), Some(STALE));
    assert_eq!(vault.unlock(&old, &[first, first]).err(), Some(INVALID));
    assert_eq!(token.0.get(), 2);

    let (signer, mut groups) = vault.unlock(&old, &[second, first])?;
    assert_eq!(token.0.get(), 3);
    assert_eq!(groups[0].scope().group, second);
    let mut item = Record::new(Search::new("sample title"))?;
    let field = item.add_field("example", b"before")?;
    let file = groups[0].attach(&vault, &signer, &mut item, "sample", b"example file")?;
    groups[0].put(&vault, &signer, &item)?;
    assert_eq!(
        groups[0].save(&vault, &signer),
        Err("catalog_publication_required")
    );
    assert!(groups[0].is_dirty());
    vault.save(&mut groups[0], &signer)?;
    let mut item = groups[0].read(&vault, item.id())?;
    item.set_value(field, b"after")?;
    groups[0].put(&vault, &signer, &item)?;
    vault.save(&mut groups[0], &signer)?;
    let other = Record::new(Search::new("another group"))?;
    groups[1].put(&vault, &signer, &other)?;
    let saved = vault.save(&mut groups[1], &signer)?;
    let bytes = store.get(&saved.address())?;
    let wrong = Checkpoint::from_parts(crypto::sha256(&bytes)?, SigningKey::generate()?.writer());
    assert!(OwnedVault::open(&store, owner, id, wrong).is_err());
    for term in [
        &b"sample title"[..],
        b"another group",
        b"initial synthetic factors",
        signer.seed(),
    ] {
        assert!(!bytes.windows(term.len()).any(|part| part == term));
    }

    assert_eq!(vault.change_password(&old, &old), Err(INVALID));
    let mut originals = HashSet::new();
    let mut new_writers = HashSet::new();
    let rotated = vault.change_password_with(&old, &new, |pair| {
        assert_eq!(pair.previous.verify_author(pair.source)?, saved.writer());
        new_writers.insert(pair.replacement.verify_author(pair.destination)?);
        assert!(originals.insert(pair.previous.version()));
        Ok(())
    })?;
    assert_eq!(originals.len(), 4);
    assert_eq!(new_writers, HashSet::from([rotated.writer()]));
    assert_eq!(token.0.get(), 5);
    assert_ne!(rotated.writer(), saved.writer());
    assert_eq!(store.heads.borrow().len(), 1);
    assert_eq!(store.head(&id.hex())?, Some(rotated.address()));
    assert_eq!(vault.save(&mut groups[1], &signer), Err(STALE));
    assert_eq!(
        OwnedVault::open(&store, owner, id, saved).err(),
        Some(STALE)
    );
    assert!(OwnedVault::open(&store, Id::random()?, id, rotated).is_err());
    let mut reopened = OwnedVault::open(&store, owner, id, rotated)?;
    assert_eq!(token.0.get(), 5);
    assert!(reopened.unlock(&old, &[first]).is_err());
    let (replacement, mut fresh) = reopened.unlock(&new, &[second, first])?;
    assert_eq!(replacement.writer(), rotated.writer());
    for (before, after) in groups.iter().zip(&fresh) {
        assert_eq!(before.scope().group, after.scope().group);
        assert_eq!(before.scope().generation + 1, after.scope().generation);
        assert!(before.key.key.0.as_slice() != after.key.key.0.as_slice());
        assert_eq!(after.check_all(&reopened, |_| {})?.issues, 0);
    }
    let prior = fresh[0].history(&reopened, item.id())?;
    assert_eq!(prior.len(), 1);
    let row = fresh[0].read_version(&reopened, item.id(), prior[0])?;
    assert_eq!(row.value(field)?, b"before");
    assert_eq!(
        fresh[0].read_file(&reopened, &row, file)?.as_slice(),
        b"example file"
    );
    assert_eq!(fresh[0].read(&reopened, item.id())?.value(field)?, b"after");
    assert_eq!(fresh[1].records(&reopened, false)?, vec![other.id()]);
    let later = Record::new(Search::new("later"))?;
    assert!(fresh[1].put(&reopened, &signer, &later).is_err());
    fresh[1].put(&reopened, &replacement, &later)?;
    reopened.save(&mut fresh[1], &replacement)?;
    assert_eq!(groups[1].search(&reopened, "later").err(), Some(STALE));
    Ok(())
}

#[test]
fn a_valid_signature_cannot_authorize_ambiguous_catalogs() -> Result<()> {
    let signer = SigningKey::generate()?;
    let owner = Id::random()?;
    let vault = Id::random()?;
    let mut catalog = Catalog {
        format: Format::Scoped3,
        owner,
        vault,
        personal: Bytes([1; 128]),
        signer: Bytes([2; 72]),
        grants: vec![Grant {
            scope: GroupKey::generate(owner, vault)?.scope(),
            checkpoint: Checkpoint::from_parts([3; 32], signer.writer()),
            wrapped: Bytes([4; 72]),
        }],
    };
    let check = |body: Vec<u8>| {
        let mut bytes = PREFIX.to_vec();
        bytes.extend_from_slice(&body);
        let signature = signer.sign(&bytes)?;
        bytes.extend_from_slice(&signature);
        let pin = Checkpoint::from_parts(crypto::sha256(&bytes)?, signer.writer());
        Catalog::decode(&bytes, owner, vault, pin)
    };
    let mut encoded = serde_json::to_vec(&catalog).unwrap();
    encoded.push(b' ');
    assert_eq!(check(encoded).err(), Some(INVALID));
    catalog.grants.push(catalog.grants[0].clone());
    assert_eq!(
        check(serde_json::to_vec(&catalog).unwrap()).err(),
        Some(INVALID)
    );
    Ok(())
}

#[test]
fn signed_scoped5_catalogs_require_the_canonical_body_and_grant_order() -> Result<()> {
    let signer = SigningKey::generate()?;
    let owner = Id::from_bytes([1; 16])?;
    let vault = Id::from_bytes([2; 16])?;
    let check = |format: Format, body: &[u8]| {
        let mut packet = format.catalog().to_vec();
        packet.extend_from_slice(body);
        let signature = signer.sign(&packet)?;
        packet.extend_from_slice(&signature);
        let expected = Checkpoint::from_parts(crypto::sha256(&packet)?, signer.writer());
        Catalog::decode(&packet, owner, vault, expected)
    };
    let body = crate::scoped::testing::scoped5_vector::<367>("catalog")?;
    let catalog = check(Format::Scoped5, &body)?;
    assert_eq!(catalog.grants[0].scope.group.bytes(), &[3; 16]);
    assert_eq!(
        catalog.grants[0].checkpoint,
        Checkpoint::from_parts([8; 32], signer.writer())
    );
    assert_eq!(&wire::catalog::message(&catalog)?[8..], &body);
    let compact = check(Format::CompactLogin, &body)?;
    assert_eq!(compact.format, Format::CompactLogin);
    assert_eq!(&wire::catalog::message(&compact)?[8..], &body);
    assert!(check(Format::CborRecords, &body).is_err());
    assert!(check(Format::Scoped5, &serde_json::to_vec(&catalog).unwrap()).is_err());

    // The vector ends with one 127-byte grant, including a one-byte generation.
    let (prefix, last) = body.split_at(body.len() - 128);
    let grant = &last[1..];
    assert_eq!(&last[..3], &[0x81, 0x84, 0x50]);
    let mut later = grant.to_vec();
    later[2..18].fill(4);
    let two = [prefix, &[0x82], grant, &later].concat();
    assert_eq!(check(Format::Scoped5, &two)?.grants.len(), 2);
    for invalid in [
        [&body[..], &[0]].concat(),
        [prefix, &[0x80]].concat(),
        [prefix, &[0x98, 1], grant].concat(),
        [prefix, &[0x81], &grant[..18], &[0], &grant[19..]].concat(),
        [prefix, &[0x81], &grant[..18], &[0x18, 1], &grant[19..]].concat(),
        [prefix, &[0x82], grant, grant].concat(),
        [prefix, &[0x82], &later, grant].concat(),
    ] {
        assert_eq!(check(Format::Scoped5, &invalid).err(), Some(INVALID));
    }
    let truncated = [prefix, &[0x99, 0x10, 1]].concat();
    assert_eq!(check(Format::Scoped5, &truncated).err(), Some(INVALID));

    let mut full = [prefix, &[0x99, 0x10, 0]].concat();
    for group in 1..=MAX_GROUPS {
        full.extend_from_slice(&grant[..2]);
        full.extend_from_slice(&(group as u128).to_be_bytes());
        full.extend_from_slice(&grant[18..]);
    }
    assert_eq!(check(Format::Scoped5, &full)?.grants.len(), MAX_GROUPS);
    full[prefix.len() + 2] = 1;
    full.extend_from_slice(grant);
    assert_eq!(check(Format::Scoped5, &full).err(), Some(UNSUPPORTED));
    Ok(())
}

#[test]
fn a_cbor_body_does_not_make_different_catalog_and_group_profiles_compatible() -> Result<()> {
    check_catalog_mismatch(Format::CborRecords, Format::Scoped5)?;
    check_catalog_mismatch(Format::Scoped5, Format::CompactLogin)
}

fn check_catalog_mismatch(group_format: Format, catalog_format: Format) -> Result<()> {
    let store = Memory::default();
    let factors = Factors::password(b"synthetic format check");
    let owner = Id::random()?;
    let vault = Id::random()?;
    let (mut root, group) =
        OwnedVault::create_with_format(&store, owner, vault, &factors, group_format)?;
    let base = root.publish()?;
    let (writer, _) = root.unlock(&factors, &[group])?;
    let mut catalog = root.catalog.clone();
    catalog.format = catalog_format;
    let mixed = catalog.stage(&store, &writer)?;
    assert_eq!(root.catalog.check_replica(&catalog), Err(INVALID));
    store.compare_exchange(&vault.hex(), Some(&base.address()), &mixed.address())?;
    let reopened = OwnedVault::open(&store, owner, vault, mixed)?;
    assert_eq!(reopened.format(), catalog_format);
    assert_eq!(reopened.unlock(&factors, &[group]).err(), Some(INVALID));
    Ok(())
}

#[derive(Default)]
struct Interrupted {
    memory: Memory,
    fail_catalog: Cell<bool>,
    fail_flush: Cell<bool>,
    lose_reply: Cell<Option<bool>>,
}

impl Store for Interrupted {
    fn get(&self, id: &str) -> Result<Vec<u8>> {
        self.memory.get(id)
    }
    fn put(&self, id: &str, bytes: &[u8]) -> Result<()> {
        if Format::from_catalog(bytes).is_ok() && self.fail_catalog.take() {
            return Err(IO);
        }
        self.memory.put(id, bytes)
    }
    fn head(&self, group: &str) -> Result<Option<String>> {
        self.memory.head(group)
    }
    fn confirmed_head(&self, group: &str) -> Result<Option<String>> {
        if self.fail_flush.take() {
            return Err(COMMIT_UNCERTAIN);
        }
        self.head(group)
    }
    fn compare_exchange(&self, group: &str, expected: Option<&str>, next: &str) -> Result<()> {
        let interrupted = self.lose_reply.take();
        if interrupted != Some(false) {
            self.memory.compare_exchange(group, expected, next)?;
        }
        if interrupted.is_some() {
            return Err(COMMIT_UNCERTAIN);
        }
        Ok(())
    }
}

#[test]
fn failed_staging_and_lost_replies_preserve_a_single_recoverable_pin() -> Result<()> {
    check_interruption(Format::Scoped3)?;
    check_interruption(Format::Scoped5)?;
    check_interruption(Format::CompactLogin)
}

fn check_interruption(format: Format) -> Result<()> {
    let store = Interrupted::default();
    let old = Factors::password(b"old synthetic");
    let new = Factors::password(b"new synthetic");
    let owner = Id::random()?;
    let id = Id::random()?;
    let (mut vault, first) = OwnedVault::create_with_format(&store, owner, id, &old, format)?;
    store.lose_reply.set(Some(false));
    assert_eq!(vault.publish(), Err(COMMIT_UNCERTAIN));
    let staged = vault.pending().unwrap();
    assert_eq!(vault.publish(), Err(COMMIT_UNCERTAIN));
    assert!(!vault.resolve()?);
    assert_eq!(vault.publish()?, staged);
    let second = vault.add_group(&old)?;
    let saved = vault.checkpoint().unwrap();
    store.fail_catalog.set(true);
    assert_eq!(vault.change_password(&old, &new), Err(IO));
    assert_eq!(vault.pending(), None);
    assert_eq!(vault.checkpoint(), Some(saved));
    let reopened = OwnedVault::open(&store, owner, id, saved)?;
    assert_eq!(reopened.format(), format);
    let (copied, _) = reopened.credentials(&old)?;
    for grant in &reopened.catalog.grants {
        reopened.open_group(grant, &copied)?;
    }

    store.lose_reply.set(Some(true));
    assert_eq!(vault.change_password(&old, &new), Err(COMMIT_UNCERTAIN));
    let candidate = vault.pending().unwrap();
    assert_eq!(vault.checkpoint(), Some(saved));
    assert_eq!(vault.add_group(&old), Err(COMMIT_UNCERTAIN));
    let packet = store
        .memory
        .objects
        .borrow_mut()
        .remove(&candidate.address())
        .unwrap();
    assert_eq!(vault.resolve(), Err(IO));
    assert_eq!(vault.pending(), Some(candidate));
    store.put(&candidate.address(), &packet)?;
    store.fail_flush.set(true);
    assert_eq!(store.head(&id.hex())?, Some(candidate.address()));
    assert_eq!(vault.resolve(), Err(COMMIT_UNCERTAIN));
    assert_eq!(
        (vault.checkpoint(), vault.pending()),
        (Some(saved), Some(candidate))
    );
    assert!(vault.resolve()?);
    assert_eq!(vault.pending(), None);
    assert_eq!(vault.checkpoint(), Some(candidate));
    assert!(vault.groups().all(|scope| scope.generation == 2));
    for grant in &vault.catalog.grants {
        assert!(copied.open_group(&grant.wrapped.0, grant.scope).is_err());
    }
    assert!(
        copied
            .open_signer(&vault.catalog.signer.0, candidate.writer())
            .is_err()
    );
    assert_eq!(vault.unlock(&new, &[first, second])?.1.len(), 2);
    Ok(())
}

#[test]
fn an_actual_old_copy_and_password_do_not_open_new_records_or_attachments() -> Result<()> {
    let store = Memory::default();
    let owner = Id::random()?;
    let id = Id::random()?;
    let old = Factors::password(b"old sample only");
    let new = Factors::password(b"new sample only");
    let (mut vault, first) = OwnedVault::create(&store, owner, id, &old)?;
    let before = vault.publish()?;
    let backup = Memory::default();
    backup.objects.replace(store.objects.borrow().clone());
    backup.heads.replace(store.heads.borrow().clone());
    vault.change_password(&old, &new)?;
    let (writer, mut groups) = vault.unlock(&new, &[first])?;
    let live = &mut groups[0];
    let mut row = Record::new(Search::new("new entry"))?;
    row.add_field("Password", b"new synthetic value")?;
    live.attach(&vault, &writer, &mut row, "file.bin", b"new bytes")?;
    live.put(&vault, &writer, &row)?;
    vault.save(live, &writer)?;
    let copied = OwnedVault::open(&backup, owner, id, before)?;
    let (_, stale) = copied.unlock(&old, &[first])?;
    let mut old_key = stale[0].key.clone();
    old_key.scope = live.scope();
    let pin = live.checkpoint().unwrap();
    assert!(
        old_key
            .open_update(&pin.writer(), &store.get(&pin.address())?)
            .is_err()
    );
    assert!(old_key.version_key(&live.entry(row.id())?.current).is_err());
    assert!(old_key.version_key(&row.files()[0].ticket).is_err());
    Ok(())
}
