//! A portable counterpart of the synthetic KeePass fixture, plus typed relationships.
use super::{
    testing::{Memory, keys},
    *,
};
use vault_base::{INVALID, Result};

#[test]
fn portable_items_fields_and_files_survive_a_fresh_open() -> Result<()> {
    portable_roundtrip(Group::new)?;
    portable_roundtrip(Group::new_cbor)
}

fn portable_roundtrip(new_group: fn(GroupKey, Writers) -> Group) -> Result<()> {
    use ItemKind::*;
    let store = Memory::default();
    let (key, writers, signer) = keys()?;
    let mut group = new_group(key.clone(), writers.clone());
    let mut folder = None;
    for title in ["Root", "Credentials", "Empty"] {
        let mut row = Record::new(Search::new(title))?;
        let mut info = Metadata::new(Folder);
        info.folder = folder;
        row.set_metadata(info)?;
        group.put(&store, &signer, &row)?;
        if title != "Empty" {
            folder = Some(row.id());
        }
    }
    let mut expected = vec![];
    for (kind, title) in [
        (Unclassified, "Unclassified"),
        (Login, "Login"),
        (ApiKey, "API key"),
        (Database, "Database"),
        (Server, "Server"),
        (SecureNote, "Secure note"),
        (Card, "Card"),
        (Identity, "Identity"),
        (SshKey, "SSH key"),
        (Wifi, "Wi-Fi"),
        (Project, "Project"),
    ] {
        let mut search = Search::new(title);
        search.tags = vec!["one".into(), "two".into()];
        let mut row = Record::new(search)?;
        let mut meta = Metadata::new(kind);
        meta.folder = folder;
        meta.expires_at = Some(1_900_000_000);
        row.set_metadata(meta)?;
        for (name, value) in [
            ("UserName", "demo"),
            ("Password", "test only"),
            ("URL", "https://example.test"),
            ("Notes", ""),
            ("Empty", ""),
        ] {
            row.add_field(name, value.as_bytes())?;
        }
        if kind == Login {
            use FieldType::*;
            for (i, t) in [
                Text,
                Secret,
                Url,
                Email,
                Date,
                Note,
                Otp,
                Checkbox,
                File,
                Passkey,
                PrivateKey,
                Certificate,
                FieldType::Reference,
            ]
            .into_iter()
            .enumerate()
            {
                let id = row.add_field(&format!("Field {i}"), &[i as u8, 0, 255])?;
                let mut info = FieldInfo::new(t);
                info.protected = i % 2 == 0;
                info.inferred = i % 3 == 0;
                row.set_field_info(id, info)?;
            }
            group.attach(&store, &signer, &mut row, "sample.bin", &[0, 10, 255])?;
        }
        let revision = group.put(&store, &signer, &row)?;
        expected.push((
            row.id(),
            revision,
            wire::encode(format::Bodies::Json, &row)?,
        ));
    }
    let pin = group.save(&store, &signer)?;
    drop(group);
    let group = Group::open(&store, key, writers, pin)?;
    assert_eq!(group.len(), 14);
    for (id, revision, body) in expected {
        let row = group.read_version(&store, id, revision)?;
        assert_eq!(&wire::encode(format::Bodies::Json, &row)?[..], &body[..]);
        for (file, _, _, _) in row.attachments() {
            assert_eq!(&group.read_file(&store, &row, file)?[..], &[0, 10, 255]);
        }
    }
    Ok(())
}

#[test]
fn links_preserve_identity_across_a_rename_but_never_follow_a_replacement() -> Result<()> {
    links_roundtrip(Group::new)?;
    links_roundtrip(Group::new_cbor)
}

fn links_roundtrip(new_group: fn(GroupKey, Writers) -> Group) -> Result<()> {
    let store = Memory::default();
    let (key, writers, signer) = keys()?;
    let mut group = new_group(key.clone(), writers.clone());
    let mut item = Record::new(Search::new("Shared login"))?;
    let field = item.add_field("API_TOKEN", b"synthetic")?;
    let mut info = FieldInfo::new(FieldType::Secret);
    info.origin = Some(Origin {
        supplier: "Test helper".into(),
        supplied_at: 123,
    });
    item.set_field_info(field, info)?;
    group.put(&store, &signer, &item)?;
    let mut project = Record::new(Search::new("Shop"))?;
    let mut info = Metadata::new(ItemKind::ProjectDefinition);
    info.external_id = Some("shop0001".into());
    info.former_names.push("Store".into());
    info.retired_ids.push("old00001".into());
    project.set_metadata(info)?;
    let target = Reference {
        group: group.scope().group,
        record: item.id(),
        field: Some(field),
    };
    let variable = project.add_field("Service credential", b"")?;
    let mut link = FieldInfo::new(FieldType::Reference);
    link.external_id = Some("api00001".into());
    link.reference = Some(target);
    project.set_field_info(variable, link)?;
    group.put(&store, &signer, &project)?;
    for stage in ["Development", "Production"] {
        let mut row = Record::new(Search::new(stage))?;
        let mut info = Metadata::new(ItemKind::Environment);
        info.project = Some(project.id());
        row.set_metadata(info)?;
        let selection = row.add_field("SERVICE", b"")?;
        let mut choice = FieldInfo::new(FieldType::Reference);
        choice.reference = Some(Reference {
            group: group.scope().group,
            record: project.id(),
            field: Some(variable),
        });
        row.set_field_info(selection, choice)?;
        group.put(&store, &signer, &row)?;
    }
    let pin = group.save(&store, &signer)?;
    drop(group);
    let mut group = Group::open(&store, key, writers, pin)?;
    for stage in ["Development", "Production"] {
        let row = group.read(&store, group.search(&store, stage)?[0])?;
        let choice = row
            .field_info(row.fields().next().unwrap().0)?
            .reference
            .unwrap();
        let revision = group.check_reference(&store, choice)?;
        let p = group.read_version(&store, choice.record, revision)?;
        assert!(p.field_info(choice.field.unwrap())?.reference == Some(target));
        assert_eq!(p.metadata().retired_ids, ["old00001"]);
    }
    let wrong_group = Reference {
        group: Id::random()?,
        ..target
    };
    store.reads.borrow_mut().clear();
    assert_eq!(group.check_reference(&store, wrong_group), Err(LOCKED));
    assert!(store.reads.borrow().is_empty());
    let mut row = group.read(&store, item.id())?;
    row.rename_field(field, "TOKEN")?;
    assert!(row.field_info(field)?.origin.is_some());
    let revision = group.put(&store, &signer, &row)?;
    group.save(&store, &signer)?;
    assert_eq!(group.check_reference(&store, target)?, revision);
    let mut replacement = group.read(&store, item.id())?;
    replacement.set_value(field, b"synthetic")?;
    assert!(replacement.field_info(field)?.origin.is_none());
    let mut literal = group.read(&store, project.id())?;
    literal.set_value(variable, b"")?;
    assert!(literal.field_info(variable)?.reference.is_none());

    let mut row = group.read(&store, item.id())?;
    row.set_value(field, b"changed")?;
    assert!(row.field_info(field)?.origin.is_none());
    row.remove_field(field)?;
    let new = row.add_field("TOKEN", b"replacement")?;
    assert_ne!(field, new);
    group.put(&store, &signer, &row)?;
    group.save(&store, &signer)?;
    assert_eq!(group.check_reference(&store, target), Err("broken_field"));
    Ok(())
}

#[test]
fn trash_is_explicit_and_a_retired_variable_cannot_be_reassigned() -> Result<()> {
    let store = Memory::default();
    let (key, writers, signer) = keys()?;
    let mut group = Group::new(key, writers);
    let mut row = Record::new(Search::new("Discarded"))?;
    let field = row.add_field("x", b"example")?;
    let mut info = Metadata::new(ItemKind::ApiKey);
    info.trash = Some(Trash {
        deleted_at: Some(10),
        original_folder: Some(Id::random()?),
    });
    info.retired_ids.push("retired".into());
    row.set_metadata(info)?;
    let mut field_info = FieldInfo::default();
    field_info.external_id = Some("retired".into());
    assert_eq!(row.set_field_info(field, field_info), Err(INVALID));
    row.set_field_info(field, FieldInfo::default())?;
    let revision = group.put(&store, &signer, &row)?;
    group.save(&store, &signer)?;
    assert!(group.search(&store, "Discarded")?.is_empty());
    assert_eq!(group.records(&store, true)?, [row.id()]);
    assert_eq!(
        group.check_reference(
            &store,
            Reference {
                group: group.scope().group,
                record: row.id(),
                field: None
            }
        ),
        Err("record_in_trash")
    );
    assert_eq!(
        group.with_value(&store, row.id(), revision, field, |_| panic!()),
        Err("record_in_trash")
    );
    assert!(group.read(&store, row.id())?.metadata().trash == row.metadata().trash);
    Ok(())
}

#[test]
fn removing_a_field_or_changing_its_imported_id_keeps_a_tombstone() -> Result<()> {
    let mut row = Record::new(Search::new("Synthetic project"))?;
    let set = |id: &str| {
        let mut meta = FieldInfo::new(FieldType::Text);
        meta.external_id = Some(id.to_owned());
        meta
    };
    let first = row.add_field("One", b"")?;
    row.set_field_info(first, set("original"))?;
    row.set_field_info(first, set("next"))?;
    row.remove_field(first)?;
    assert_eq!(row.metadata().retired_ids, ["original", "next"]);
    let second = row.add_field("One", b"")?;
    assert_eq!(row.set_field_info(second, set("original")), Err(INVALID));
    assert_eq!(row.set_field_info(second, set("next")), Err(INVALID));
    assert_eq!(row.set_metadata(Metadata::default()), Err(INVALID));
    Ok(())
}

#[test]
fn exact_restore_refuses_to_silently_drop_a_retirement() -> Result<()> {
    let store = Memory::default();
    let (key, writers, signer) = keys()?;
    let mut group = Group::new(key, writers);
    let mut row = Record::new(Search::new("Project"))?;
    let field = row.add_field("old", b"")?;
    let mut info = FieldInfo::new(FieldType::Text);
    info.external_id = Some("stable".into());
    row.set_field_info(field, info)?;
    let before = group.put(&store, &signer, &row)?;
    let mut row = group.read(&store, row.id())?;
    row.remove_field(field)?;
    let after = group.put(&store, &signer, &row)?;
    group.save(&store, &signer)?;
    assert_eq!(
        group.restore(&store, &signer, row.id(), after, before),
        Err("external_id_conflict")
    );
    assert!(!group.is_dirty());
    assert_eq!(group.current(&store, row.id())?, after);
    Ok(())
}

#[test]
fn creation_and_former_spellings_survive_edit_reopen_and_restore() -> Result<()> {
    let store = Memory::default();
    let (key, writers, signer) = keys()?;
    let mut group = Group::new(key.clone(), writers.clone());
    let mut row = Record::new(Search::new("Synthetic"))?;
    let mut info = Metadata::new(ItemKind::Login);
    info.creator = Some(Origin {
        supplier: "Fixture helper".into(),
        supplied_at: 42,
    });
    row.set_metadata(info)?;
    let id = row.id();
    let field = row.add_field("old", b"one")?;
    let before = group.put(&store, &signer, &row)?;
    let mut row = group.read(&store, id)?;
    assert_eq!(
        row.set_metadata(Metadata::default()),
        Err("creator_changed")
    );
    row.rename_field(field, "middle")?;
    row.rename_field(field, "latest")?;
    row.set_value(field, b"two")?;
    row.set_field_info(field, FieldInfo::new(FieldType::Secret))?;
    let after = group.put(&store, &signer, &row)?;
    let pin = group.save(&store, &signer)?;
    drop(group);
    let mut group = Group::open(&store, key, writers, pin)?;
    assert_eq!(
        group.read(&store, id)?.former_field_names(field)?,
        ["old", "middle"]
    );
    group.restore(&store, &signer, id, after, before)?;
    let restored = group.read(&store, id)?;
    assert_eq!(restored.value(field)?, b"one");
    assert_eq!(restored.fields().next(), Some((field, "old")));
    assert_eq!(restored.former_field_names(field)?, ["middle", "latest"]);
    assert_eq!(
        restored.metadata().creator.as_ref().unwrap().supplier,
        "Fixture helper"
    );
    Ok(())
}

#[test]
fn a_deleted_field_retains_later_names_when_an_earlier_version_is_restored() -> Result<()> {
    let store = Memory::default();
    let (key, writers, signer) = keys()?;
    let mut group = Group::new(key, writers);
    let mut row = Record::new(Search::new("Synthetic"))?;
    let id = row.id();
    let field = row.add_field("first", b"one")?;
    let first = group.put(&store, &signer, &row)?;
    let mut renamed = group.read(&store, id)?;
    renamed.rename_field(field, "second")?;
    group.put(&store, &signer, &renamed)?;
    let mut removed = group.read(&store, id)?;
    removed.remove_field(field)?;
    let replacement = removed.add_field("second", b"replacement")?;
    assert!(removed.former_field_names(replacement)?.is_empty());
    let latest = group.put(&store, &signer, &removed)?;
    group.save(&store, &signer)?;
    store.reads.borrow_mut().clear();
    group.restore(&store, &signer, id, latest, first)?;
    let restored = group.read(&store, id)?;
    assert_eq!(restored.former_field_names(field)?, ["second"]);
    assert_eq!(restored.value(replacement), Err("broken_field"));
    Ok(())
}
