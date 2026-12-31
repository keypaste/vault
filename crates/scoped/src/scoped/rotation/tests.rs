use super::*;
use crate::scoped::{
    testing::{Memory, keys},
    *,
};

struct Sample {
    store: Memory,
    key: GroupKey,
    writers: Writers,
    publisher: SigningKey,
    group: Group,
    pin: Checkpoint,
    id: Id,
    field: Id,
    file: Id,
    first: Id,
    latest: Id,
    deleted: Id,
}

fn sample(format: Format) -> Result<Sample> {
    let store = Memory::default();
    let (key, writers, publisher) = keys()?;
    let mut group = Group::with_format(key.clone(), writers.clone(), format);
    let mut row = Record::new(Search::new("Synthetic item"))?;
    let id = row.id();
    let field = row.add_field("Earlier name", b"prior")?;
    let file = group.attach(&store, &publisher, &mut row, "demo", b"prior bytes")?;
    let first = group.put(&store, &publisher, &row)?;
    let mut row = group.read(&store, id)?;
    row.set_value(field, b"current")?;
    row.rename_field(field, "Current name")?;
    group.replace_file(&store, &publisher, &mut row, file, b"current bytes")?;
    let latest = group.put(&store, &publisher, &row)?;
    let mut row = Record::new(Search::new("In Trash"))?;
    let deleted = row.id();
    let mut info = Metadata::new(ItemKind::SecureNote);
    info.trash = Some(Trash {
        deleted_at: Some(111),
        original_folder: None,
    });
    row.set_metadata(info)?;
    group.put(&store, &publisher, &row)?;
    let pin = group.save(&store, &publisher)?;
    Ok(Sample {
        store,
        key,
        writers,
        publisher,
        group,
        pin,
        id,
        field,
        file,
        first,
        latest,
        deleted,
    })
}

#[test]
fn present_only_releases_no_older_revision_and_no_old_key_opens_a_successor() -> Result<()> {
    let s = sample(Format::Scoped3)?;
    let old_ticket = s.group.entry(s.id)?.current.clone();
    let old_file = s.group.read(&s.store, s.id)?.files()[0].ticket.clone();
    let old_record_key = s.key.version_key(&old_ticket)?;
    let old_file_key = s.key.version_key(&old_file)?;
    let writers = Writers::new(2, vec![s.publisher.writer()])?;
    let mut replacement = s.group.rotate(
        &s.store,
        &s.publisher,
        writers.clone(),
        Disclosure::default(),
    )?;
    let device = DeviceKey::generate()?;
    let approver = SigningKey::generate()?;
    assert_eq!(
        replacement
            .for_device(&s.store, &device.public_key(), &approver)
            .err(),
        Some("unpublished_rotation")
    );
    let (local, _) = PersonalKey::create(
        s.key.scope.owner,
        s.key.scope.vault,
        &Factors::password(b"test"),
    )?;
    let saved = replacement.wrap_local(&local)?;
    assert!(
        replacement
            .publish(&s.store, &s.publisher, &local, &[0; 72])
            .is_err()
    );
    assert_eq!(
        s.store.head(&s.key.scope.group.hex())?,
        Some(s.pin.address())
    );
    let pin = replacement.publish(&s.store, &s.publisher, &local, &saved)?;
    let packet = replacement.for_device(&s.store, &device.public_key(), &approver)?;
    assert_eq!(packet.len(), 1276);
    let grant = device.receive(&packet, replacement.scope(), pin, approver.writer())?;
    let mut group = Group::open(&s.store, grant.clone(), writers.clone(), pin)?;
    assert_eq!(group.scope().generation, 2);
    assert_eq!(group.records(&s.store, false)?, [s.id]);
    assert!(group.history(&s.store, s.id)?.is_empty());
    assert!(group.records(&s.store, true)?.is_empty());
    assert!(group.read(&s.store, s.deleted).is_err());
    assert!(group.read_version(&s.store, s.id, s.first).is_err());
    assert!(group.read_version(&s.store, s.id, s.latest).is_err());
    let mut now = group.read(&s.store, s.id)?;
    assert_eq!(now.value(s.field)?, b"current");
    assert_eq!(
        now.former_field_names(s.field),
        Err("field_name_history_withheld")
    );
    assert!(
        !wire::encode(format::Bodies::Json, &now)?
            .windows(12)
            .any(|s| s == b"Earlier name")
    );
    assert_eq!(
        group.read_file(&s.store, &now, s.file)?.as_slice(),
        b"current bytes"
    );
    assert_ne!(group.current(&s.store, s.id)?, s.latest);
    assert_ne!(now.files()[0].ticket.version(), old_file.version());
    assert!(grant.version_key(&old_ticket).is_err());
    assert!(grant.version_key(&old_file).is_err());
    assert!(
        grant
            .open_update(&s.pin.writer(), &s.store.get(&s.pin.address())?)
            .is_err()
    );
    let mut old = s.key.clone();
    old.scope = group.scope();
    assert!(Group::open(&s.store, old.clone(), writers.clone(), pin).is_err());
    assert!(old.version_key(&group.entry(s.id)?.current).is_err());
    assert!(old.version_key(&now.files()[0].ticket).is_err());
    assert!(s.group.read(&s.store, s.id).is_err());
    assert!(old_record_key.read(&s.store).is_ok());
    assert_eq!(old_file_key.read(&s.store)?.as_slice(), b"current bytes");
    now.set_value(s.field, b"new value")?;
    group.replace_file(&s.store, &s.publisher, &mut now, s.file, b"new file")?;
    group.put(&s.store, &s.publisher, &now)?;
    let later = group.save(&s.store, &s.publisher)?;
    assert!(Group::open(&s.store, old.clone(), writers, later).is_err());
    assert!(old.version_key(&group.entry(s.id)?.current).is_err());
    assert!(old.version_key(&now.files()[0].ticket).is_err());
    assert_eq!(
        replacement
            .for_device(&s.store, &device.public_key(), &approver)
            .err(),
        Some(STALE)
    );
    let prior = Archive::open(&s.store, s.key, s.writers, s.pin)?;
    assert_eq!(prior.versions(s.id)?, [s.first, s.latest]);
    assert_eq!(prior.read(s.id, s.first)?.value(s.field)?, b"prior");
    assert_eq!(
        prior.file(s.id, s.first, s.file)?.as_slice(),
        b"prior bytes"
    );
    Ok(())
}

#[test]
fn an_intentional_history_grant_names_exact_records_and_optional_file_versions() -> Result<()> {
    check_history_grant(Format::Scoped3)?;
    check_history_grant(Format::CompactLogin)
}

fn check_history_grant(format: Format) -> Result<()> {
    for include_file in [false, true] {
        let s = sample(format)?;
        let file = s.group.read_version(&s.store, s.id, s.first)?.files()[0]
            .ticket
            .version();
        let mut review = SelectedRevision {
            record: s.id,
            revision: s.first,
            files: vec![(s.file, Id::random()?)],
        };
        let rotate = |list: &[SelectedRevision]| {
            s.group.rotate(
                &s.store,
                &s.publisher,
                s.writers.clone(),
                Disclosure::Selected(list),
            )
        };
        assert_eq!(
            rotate(std::slice::from_ref(&review)).err(),
            Some("missing_file_version")
        );
        assert_eq!(s.group.checkpoint(), Some(s.pin));
        review.files = if include_file {
            vec![(s.file, file)]
        } else {
            vec![]
        };
        let mut staged = rotate(&[review])?;
        let (personal, _) = PersonalKey::create(
            s.key.scope.owner,
            s.key.scope.vault,
            &Factors::password(b"test"),
        )?;
        let grant = staged.wrap_local(&personal)?;
        let pin = staged.publish(&s.store, &s.publisher, &personal, &grant)?;
        let mut group = Group::open(
            &s.store,
            personal.open_group(&grant, staged.scope())?,
            s.writers,
            pin,
        )?;
        assert_eq!(group.format(), format);
        let history = group.history(&s.store, s.id)?;
        assert_eq!(history.len(), 1);
        let copy = group.read_version(&s.store, s.id, history[0])?;
        assert_eq!(copy.value(s.field)?, b"prior");
        assert_eq!(copy.attachments().count(), usize::from(include_file));
        let live = group.current(&s.store, s.id)?;
        group.restore(&s.store, &s.publisher, s.id, live, history[0])?;
        let mut restored = group.read(&s.store, s.id)?;
        assert!(restored.names_withheld());
        let mut info = FieldInfo::default();
        info.external_id = Some("reused".into());
        assert_eq!(
            restored.set_field_info(s.field, info),
            Err("external_id_history_withheld")
        );
        if include_file {
            assert_eq!(
                group.read_file(&s.store, &copy, s.file)?.as_slice(),
                b"prior bytes"
            );
            assert_ne!(copy.files()[0].ticket.version(), file);
        }
    }
    Ok(())
}

#[test]
fn selected_history_restore_requires_current_ownership_of_active_external_ids() -> Result<()> {
    let store = Memory::default();
    let (key, writers, signer) = keys()?;
    let mut group = Group::new(key, writers.clone());
    let mut row = Record::new(Search::new("Synthetic item"))?;
    let id = row.id();
    let stable = row.add_field("One", b"prior")?;
    let other = row.add_field("Two", b"")?;
    for (field, name) in [(stable, "stable"), (other, "retired")] {
        let mut info = FieldInfo::default();
        info.external_id = Some(name.into());
        row.set_field_info(field, info)?;
    }
    let before = group.put(&store, &signer, &row)?;
    let mut row = group.read(&store, id)?;
    row.set_field_info(other, FieldInfo::default())?;
    let after = group.put(&store, &signer, &row)?;
    let mut row = group.read(&store, id)?;
    row.set_value(stable, b"current")?;
    group.put(&store, &signer, &row)?;
    group.save(&store, &signer)?;

    let selected = [before, after].map(|revision| SelectedRevision {
        record: id,
        revision,
        files: vec![],
    });
    let access = Disclosure::Selected(&selected);
    let mut next = group.rotated(&store, &signer, writers, &signer, access)?;
    next.save(&store, &signer)?;
    let history = next.history(&store, id)?;
    let live = next.current(&store, id)?;
    let current = next.read(&store, id)?;
    assert!(current.names_withheld());
    assert!(current.metadata().retired_ids.is_empty());
    assert_eq!(
        next.restore(&store, &signer, id, live, history[0]),
        Err("external_id_history_withheld")
    );
    assert_eq!(next.current(&store, id)?, live);
    assert!(!next.is_dirty());

    next.restore(&store, &signer, id, live, history[1])?;
    let restored = next.read(&store, id)?;
    assert_eq!(restored.value(stable)?, b"prior");
    assert_eq!(
        restored.field_info(stable)?.external_id.as_deref(),
        Some("stable")
    );
    assert!(restored.field_info(other)?.external_id.is_none());
    Ok(())
}

#[test]
fn rewrapping_a_shared_grant_expressly_leaves_the_previous_group_key_usable() -> Result<()> {
    let mut s = sample(Format::Scoped3)?;
    let scope = s.key.scope();
    let (before, _) = PersonalKey::create(scope.owner, scope.vault, &Factors::password(b"first"))?;
    let (after, _) = PersonalKey::create(scope.owner, scope.vault, &Factors::password(b"second"))?;
    let packet = before.wrap_group(&s.key)?;
    let unchanged = before.retain_shared(&packet, scope, &after)?;
    assert_eq!(unchanged.scope, scope);
    assert!(UnchangedGrant::WARNING.contains("owner"));
    assert!(before.open_group(&unchanged.wrapped, scope).is_err());
    let mut row = s.group.read(&s.store, s.id)?;
    row.set_value(s.field, b"after local rewrap")?;
    s.group.put(&s.store, &s.publisher, &row)?;
    let pin = s.group.save(&s.store, &s.publisher)?;
    for key in [
        before.open_group(&packet, scope)?,
        after.open_group(&unchanged.wrapped, scope)?,
    ] {
        let still_open = Group::open(&s.store, key, s.writers.clone(), pin)?;
        assert_eq!(
            still_open.read(&s.store, s.id)?.value(s.field)?,
            b"after local rewrap"
        );
    }
    Ok(())
}

#[test]
fn personal_protection_binds_device_identity_and_cannot_substitute_a_writer() -> Result<()> {
    let owner = Id::random()?;
    let vault = Id::random()?;
    let (personal, packet) =
        PersonalKey::create(owner, vault, &Factors::password(b"public synthetic"))?;
    let device = DeviceKey::generate()?;
    let public = device.public_key();
    let saved = personal.wrap_device(&device)?;
    let signer = SigningKey::generate()?;
    drop((device, personal));
    let again = PersonalKey::unlock(
        &packet,
        owner,
        vault,
        &Factors::password(b"public synthetic"),
    )?;
    assert_eq!(again.open_device(&saved, &public)?.public_key(), public);
    assert!(
        again
            .open_device(&saved, &DeviceKey::generate()?.public_key())
            .is_err()
    );
    assert!(again.open_signer(&saved, signer.writer()).is_err());
    assert!(
        again
            .open_device(&again.wrap_signer(&signer)?, &public)
            .is_err()
    );
    Ok(())
}

#[test]
fn retained_tickets_identify_original_writers_after_a_full_rotation() -> Result<()> {
    let store = Memory::default();
    let (key, _, owner) = keys()?;
    let peer = SigningKey::generate()?;
    let old_writers = Writers::new(1, vec![owner.writer(), peer.writer()])?;
    let mut group = Group::with_format(key.clone(), old_writers.clone(), Format::CompactLogin);
    let mut row = Record::new(Search::new("Two writers"))?;
    let id = row.id();
    let file = group.attach(&store, &peer, &mut row, "example", b"same file")?;
    let first = group.put(&store, &peer, &row)?;
    let second = group.put(&store, &owner, &group.read(&store, id)?)?;
    let original = group.save(&store, &owner)?;
    let scope = group.scope();
    let writers = Writers::new(2, vec![owner.writer()])?;
    assert_eq!(
        group
            .rotate_all_with(&store, &owner, writers.clone(), |_| Err(vault_base::IO))
            .err(),
        Some(vault_base::IO)
    );
    assert_eq!(store.head(&scope.group.hex())?, Some(original.address()));
    let mut observed = HashMap::new();
    let mut rotation = group.rotate_all_with(&store, &owner, writers.clone(), |pair| {
        assert_eq!(pair.record, id);
        assert_eq!(pair.source, scope);
        assert_eq!(pair.destination.generation, scope.generation + 1);
        assert_eq!(pair.previous.id(), pair.replacement.id());
        assert_ne!(pair.previous.version(), pair.replacement.version());
        let previous = pair.previous.clone();
        assert!(
            observed
                .insert(previous.version(), (previous, pair.replacement.clone()))
                .is_none()
        );
        Ok(())
    })?;
    assert_eq!(observed.len(), 3);
    assert_eq!(store.head(&scope.group.hex())?, Some(original.address()));
    let (personal, _) =
        PersonalKey::create(scope.owner, scope.vault, &Factors::password(b"sample"))?;
    let grant = rotation.wrap_local(&personal)?;
    let current = rotation.publish(&store, &owner, &personal, &grant)?;
    let new_scope = rotation.scope();
    let opened = Group::open(
        &store,
        personal.open_group(&grant, new_scope)?,
        writers,
        current,
    )?;
    let archive = Archive::open(&store, key, old_writers, original)?;
    assert_eq!(archive.author(id, first)?, peer.writer());
    assert_eq!(archive.author(id, second)?, owner.writer());
    assert_eq!(archive.file_author(id, second, file)?, peer.writer());
    assert_eq!(opened.history(&store, id)?, [observed[&first].1.version()]);
    assert_eq!(opened.current(&store, id)?, observed[&second].1.version());
    assert_eq!(
        opened.file_author(&store, &opened.read(&store, id)?, file)?,
        owner.writer()
    );
    let peer_key = peer.writer();
    drop((archive, group, peer));
    for (version, (before, after)) in observed {
        let writer = before.verify_author(scope)?;
        assert_eq!(
            writer,
            if version == second {
                owner.writer()
            } else {
                peer_key
            }
        );
        assert_eq!(after.verify_author(new_scope)?, owner.writer());
        assert!(before.verify_author(new_scope).is_err());
    }
    Ok(())
}

#[test]
fn repeated_file_versions_are_reencrypted_once_per_distinct_ticket() -> Result<()> {
    let store = Memory::default();
    let (key, writers, writer) = keys()?;
    let mut group = Group::new(key, writers.clone());
    let mut row = Record::new(Search::new("Synthetic file"))?;
    let id = row.id();
    let field = row.add_field("Notes", b"first")?;
    let file = group.attach(&store, &writer, &mut row, "demo", b"payload")?;
    group.put(&store, &writer, &row)?;
    for i in 1..5u8 {
        let mut current = group.read(&store, id)?;
        current.set_value(field, &[i])?;
        if i == 3 {
            group.replace_file(&store, &writer, &mut current, file, b"payload")?;
        }
        group.put(&store, &writer, &current)?;
    }
    group.save(&store, &writer)?;
    let before = store.objects.borrow().len();
    let rotated = group.rotated(&store, &writer, writers, &writer, Disclosure::All)?;
    assert_eq!(store.objects.borrow().len() - before, 7);
    let mut file_ids = vec![];
    for version in rotated
        .history(&store, id)?
        .into_iter()
        .chain([rotated.current(&store, id)?])
    {
        let rev = rotated.read_version(&store, id, version)?;
        file_ids.push(rev.files()[0].ticket.version());
        assert_eq!(
            rotated.read_file(&store, &rev, file)?.as_slice(),
            b"payload"
        );
    }
    assert_eq!(file_ids[0..3], [file_ids[0]; 3]);
    assert_eq!(file_ids[3], file_ids[4]);
    assert_ne!(file_ids[0], file_ids[3]);
    Ok(())
}
