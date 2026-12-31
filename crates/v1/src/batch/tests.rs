use super::*;
use crate::model::{self, MAX_HISTORY};
use vault_base::{LIMIT, UNSUPPORTED};

fn secret<'a>(label: &'a str, value: &'a str) -> NewField<'a> {
    NewField {
        label,
        value,
        kind: FieldKind::Secret,
    }
}

#[test]
fn fifty_fields_import_without_history_and_rotate_with_one_exact_restore() -> Result<()> {
    let mut vault = Vault::new()?;
    let labels: Vec<_> = (0..50).map(|i| format!("Field {i}")).collect();
    let inputs: Vec<_> = labels
        .iter()
        .enumerate()
        .map(|(i, label)| NewField {
            label,
            kind: [FieldKind::Text, FieldKind::Secret, FieldKind::Note][i % 3],
            value: ["", "synthetic\0", " versión A\n"][i % 3],
        })
        .collect();
    let first = vault.create_record_with_fields("Imported", &inputs)?;
    let item = &vault.snapshot.vault.records[0];
    assert!(item.history.is_empty());
    assert_eq!(first.new_ids.len(), 50);
    assert!(vault.target(&first.target.owner)? == first.target);
    for (id, input) in first.new_ids.iter().zip(&inputs) {
        let read = vault.field_value(&first.target, id)?;
        assert!(read.kind() == input.kind && read.expose() == input.value);
    }
    let original = item.current.clone();
    let edits: Vec<_> = first
        .new_ids
        .iter()
        .map(|id| FieldEdit::Rotate {
            id,
            value: "synthetic-b",
        })
        .collect();
    let next = vault.edit_fields(&first.target, &edits)?;
    let item = &vault.snapshot.vault.records[0];
    assert!(item.history == std::slice::from_ref(&original));
    assert!(item.current.fields.iter().all(|f| f.value == "synthetic-b"));
    assert!(next.new_ids.is_empty());
    assert_ne!(first.target.current, next.target.current);
    let ticket = vault.review(&next.target, &first.target.current)?;
    vault.restore(&ticket)?;
    let item = &vault.snapshot.vault.records[0];
    assert!(item.current.fields == original.fields);
    assert_eq!(item.history.len(), 2);
    assert_eq!(item.history[0].id, next.target.current);
    assert!(item.history[1] == original);
    model::validate(&vault.snapshot.vault)
}

#[test]
fn ordered_steps_preserve_unrelated_data_and_do_not_reconnect_bindings() -> Result<()> {
    vault_base::crypto::init()?;
    let mut doc = crate::shop::shop();
    doc.records[0].current.attachments = doc.records[4].current.attachments.clone();
    doc.records[0].extras = doc.records[4].extras.clone();
    model::validate(&doc)?;
    let target = crate::shop::target(&doc, &doc.records[0]);
    let project = &doc.projects[0].id;
    let token = &doc.records[0].current.fields[0].id;
    let issuer = &doc.records[0].current.fields[1].id;
    let mut vault = Vault::from_document(doc.clone());
    let updated = vault.edit_fields(
        &target,
        &[
            FieldEdit::Rename {
                id: token,
                label: "Token",
            },
            FieldEdit::Rotate {
                id: token,
                value: "synthetic-b",
            },
        ],
    )?;
    assert_eq!(
        vault.lookup(project, "dev", "PAYMENTS_KEY")?.field_id,
        token
    );
    let changed = vault.edit_fields(
        &updated.target,
        &[
            FieldEdit::Delete { id: issuer },
            FieldEdit::Add(secret("Issuer", "synthetic-c")),
            FieldEdit::Replace {
                id: token,
                value: "synthetic-d",
            },
        ],
    )?;
    let after = &vault.snapshot.vault;
    let item = &after.records[0];
    assert_eq!(changed.new_ids.len(), 2);
    assert_eq!(item.current.fields[1].id, changed.new_ids[0]);
    assert_eq!(item.current.fields[0].id, changed.new_ids[1]);
    assert!(item.current.fields[0].label.as_ref() == "Token");
    assert!(item.current.fields[0].value == "synthetic-d");
    assert_eq!(
        vault.lookup(project, "dev", "PAYMENTS_KEY").err(),
        Some("broken_field")
    );
    assert_eq!(
        vault.review(&changed.target, &target.current).err(),
        Some("identity_change")
    );
    assert!(item.history[1] == doc.records[0].current);
    assert!(item.current.attachments == doc.records[0].current.attachments);
    assert!(item.extras == doc.records[0].extras);
    assert!(after.blobs == doc.blobs && after.extras == doc.extras);
    assert!(after.projects == doc.projects && after.records[1..] == doc.records[1..]);
    model::validate(after)
}

#[test]
fn late_errors_and_bad_targets_leave_the_whole_snapshot_unchanged() -> Result<()> {
    let mut vault = Vault::new()?;
    let input = secret("Token", "synthetic-a");
    assert_eq!(
        vault
            .create_record_with_fields("Duplicate", &[input, input])
            .err(),
        Some("name_conflict")
    );
    assert!(vault.snapshot.vault.records.is_empty());
    let first = vault.create_record_with_fields("Draft", &[input])?;
    let id = &first.new_ids[0];
    let target = &first.target;
    let before = vault.snapshot.vault.clone();
    let rotate = FieldEdit::Rotate {
        id,
        value: "synthetic-b",
    };
    let add = FieldEdit::Add(secret("Host", ""));
    for (edits, code) in [
        (&[][..], INVALID),
        (
            &[rotate, add, FieldEdit::Rename { id, label: "Host" }],
            "name_conflict",
        ),
        (
            &[
                rotate,
                add,
                FieldEdit::Rename {
                    id,
                    label: "bad\nname",
                },
            ],
            INVALID,
        ),
        (&[FieldEdit::Delete { id }, rotate], "broken_field"),
        (
            &[FieldEdit::Replace { id, value: "" }, rotate],
            "broken_field",
        ),
        (
            &[rotate, FieldEdit::Delete { id: "missing" }],
            "broken_field",
        ),
    ] {
        assert_eq!(vault.edit_fields(target, edits).err(), Some(code));
    }
    for (bad, code) in [
        (
            Target {
                vault: identifier(),
                ..target.clone()
            },
            "wrong_vault",
        ),
        (
            Target {
                owner: identifier(),
                ..target.clone()
            },
            "broken_item",
        ),
        (
            Target {
                current: identifier(),
                ..target.clone()
            },
            "stale_edit",
        ),
    ] {
        assert_eq!(vault.edit_fields(&bad, &[rotate]).err(), Some(code));
    }
    assert!(vault.snapshot.vault == before);
    Ok(())
}

#[test]
fn field_and_history_limits_never_truncate_or_prune() -> Result<()> {
    let mut vault = Vault::new()?;
    let labels: Vec<_> = (0..=MAX_FIELDS).map(|i| format!("Key {i}")).collect();
    let inputs: Vec<_> = labels.iter().map(|label| secret(label, "")).collect();
    assert_eq!(
        vault.create_record_with_fields("Too many", &inputs).err(),
        Some(INVALID)
    );
    let large = "x".repeat(LIMIT / MAX_FIELDS + 1);
    let oversized: Vec<_> = labels[..MAX_FIELDS]
        .iter()
        .map(|label| secret(label, &large))
        .collect();
    assert_eq!(
        vault
            .create_record_with_fields("Too large", &oversized)
            .err(),
        Some(UNSUPPORTED)
    );
    assert!(vault.snapshot.vault.records.is_empty());
    let full = vault.create_record_with_fields("Full", &inputs[..MAX_FIELDS])?;
    let extra = FieldEdit::Add(inputs[MAX_FIELDS]);
    assert_eq!(
        vault.edit_fields(&full.target, &[extra]).err(),
        Some(INVALID)
    );
    let empty = vault.create_record_with_fields("No fields", &[])?;
    let record = &mut vault.snapshot.vault.records[1];
    for _ in 0..MAX_HISTORY {
        record.history.push(model::Revision {
            id: identifier(),
            ..record.current.clone()
        });
    }
    vault.snapshot.changed();
    let before = vault.snapshot.vault.clone();
    assert_eq!(
        vault.edit_fields(&empty.target, &[extra]).err(),
        Some("history_full")
    );
    assert!(vault.snapshot.vault == before);
    model::validate(&before)?;
    // An ordinary edit can leave another record too large to encode.
    vault.edit(
        &full.target,
        &full.new_ids[0],
        crate::Edit::Rotate(&"\0".repeat(LIMIT / 6 + 1)),
    )?;
    assert_eq!(vault.snapshot.compact_size(), Err(UNSUPPORTED));
    assert_eq!(
        vault.edit_fields(&empty.target, &[extra]).err(),
        Some("history_full")
    );
    Ok(())
}

fn check_exact_size(
    mut vault: Vault,
    apply: impl Fn(&mut Vault, &str) -> Result<BatchResult>,
) -> Result<()> {
    let before = vault.snapshot.vault.clone();
    let mut probe = Vault::from_document(before.clone());
    apply(&mut probe, "")?;
    let space = LIMIT - encoded_size(&probe.snapshot.vault)?;
    // The final newline expands by one byte in JSON.
    let mut value = "x".repeat(space - 1);
    value.push('\n');
    assert_eq!(apply(&mut vault, &value).err(), Some(UNSUPPORTED));
    assert!(vault.snapshot.vault == before);
    value.pop();
    value.push('x');
    apply(&mut vault, &value)?;
    assert_eq!(encoded_size(&vault.snapshot.vault)?, LIMIT);
    Ok(())
}

#[test]
fn encoded_limit_counts_the_exact_record_or_history_separator() -> Result<()> {
    vault_base::crypto::init()?;
    let doc = crate::shop::shop();
    let create =
        |v: &mut Vault, value: &str| v.create_record_with_fields("Import", &[secret("Key", value)]);
    check_exact_size(Vault::new()?, create)?;
    check_exact_size(Vault::from_document(doc.clone()), create)?;
    for record in [&doc.records[0], &doc.records[4]] {
        let target = crate::shop::target(&doc, record);
        let id = &record.current.fields[0].id;
        check_exact_size(Vault::from_document(doc.clone()), |v, value| {
            v.edit_fields(&target, &[FieldEdit::Rotate { id, value }])
        })?;
    }
    Ok(())
}

#[test]
fn consecutive_batches_track_the_writer_and_other_edits_discard_the_count() -> Result<()> {
    fn check(vault: &Vault) -> Result<()> {
        let actual = vault_base::json::encode(&vault.snapshot.vault)?.len();
        assert_eq!(vault.snapshot.compact_size()?, actual);
        Ok(())
    }
    let mut vault = Vault::new()?;
    let project = vault.create_project("Project")?;
    let first = vault.create_record_with_fields("First", &[secret("Key", "value\0")])?;
    let id = &first.new_ids[0];
    check(&vault)?;
    vault.create_record_with_fields("Second", &[])?;
    check(&vault)?;
    let edits = [FieldEdit::Rotate {
        id,
        value: "line\nbreak",
    }];
    let next = vault.edit_fields(&first.target, &edits)?;
    check(&vault)?;
    vault.attach(&next.target, "Data", b"\x00\xff")?;
    check(&vault)?;
    let attached = vault.target(&next.target.owner)?;
    let latest = vault.edit_fields(&attached, &edits)?;
    check(&vault)?;
    let key = crate::BindingKey {
        vault: &first.target.vault,
        project: &project,
        stage: "test",
        variable: "KEY",
    };
    vault.bind(key, &latest.target, id)?;
    check(&vault)?;
    let bound = vault.edit_fields(&latest.target, &edits)?;
    check(&vault)?;
    vault
        .review_prune(&bound.target, &[&first.target.current])?
        .apply();
    check(&vault)?;
    let revised = vault.edit_fields(&bound.target, &edits)?;
    check(&vault)?;
    vault.edit(&revised.target, id, crate::Edit::Rotate("done"))?;
    check(&vault)
}
