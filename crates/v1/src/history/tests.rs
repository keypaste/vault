use super::*;
use crate::model::{Attachment, MAX_HISTORY, validate};
use crate::operations::new_blob;
use crate::{Edit, FieldKind, shop};
use vault_base::crypto::{identifier, init};

#[test]
fn a_full_record_can_be_edited_after_removing_exact_revisions() -> Result<()> {
    let mut vault = Vault::new()?;
    let first = vault.create_record("Start")?;
    for i in 0..MAX_HISTORY {
        vault.retitle(&vault.target(&first.owner)?, &format!("Draft {i}"))?;
    }
    let current = vault.target(&first.owner)?;
    let record = &mut vault.snapshot.vault.records[0];
    for row in &mut record.history {
        row.modified = record.current.modified;
    }
    let mut expected = record.clone();
    assert_eq!(vault.retitle(&current, "Ready"), Err("history_full"));
    assert!(vault.snapshot.vault.records[0] == expected);

    let middle = expected.history.remove(MAX_HISTORY / 2);
    let oldest = expected.history.pop().unwrap();
    let review = vault.review_prune(&current, &[&oldest.id, &middle.id])?;
    assert!(review.target() == &current);
    assert_eq!(review.remaining(), MAX_HISTORY - 2);
    assert_eq!(review.released_bytes(), 0);
    assert!(
        review
            .selected()
            .map(|row| row.id())
            .eq([&middle.id, &oldest.id])
    );
    review.apply();
    assert!(vault.snapshot.vault.records[0] == expected);
    vault.retitle(&current, "Ready")?;
    assert_eq!(
        vault.snapshot.vault.records[0].history[0].id,
        current.current
    );
    validate(&vault.snapshot.vault)
}

#[test]
fn rejected_and_canceled_selections_leave_the_whole_draft_intact() -> Result<()> {
    let mut vault = Vault::new()?;
    let first = vault.create_record("Notes")?;
    let field = vault.add_field(&first, FieldKind::Secret, "Key", " synthetic ")?;
    let prior = vault.target(&first.owner)?;
    vault.edit(&prior, &field, Edit::Delete)?;
    let current = vault.target(&first.owner)?;
    let other = vault.create_record("Other")?;
    vault.retitle(&other, "Another")?;
    let before = vault.snapshot.vault.clone();

    assert_eq!(
        vault.review(&current, &prior.current).err(),
        Some("identity_change")
    );
    let old = vault.historical(&current, &prior.current)?;
    assert_eq!(old.field_value(&field)?.kind(), FieldKind::Secret);
    assert_eq!(old.field_value(&field)?.expose(), " synthetic ");
    assert_eq!(old.field_value("missing").err(), Some("broken_field"));
    assert_eq!(old.attachment_bytes("missing").err(), Some("broken_file"));
    for id in [&current.current, &other.current] {
        assert_eq!(
            vault.historical(&current, id).err(),
            Some("missing_revision")
        );
    }

    let foreign = Target {
        vault: identifier(),
        ..current.clone()
    };
    let missing = Target {
        owner: identifier(),
        ..current.clone()
    };
    for (target, error) in [
        (&prior, "stale_edit"),
        (&foreign, "wrong_vault"),
        (&missing, "broken_item"),
    ] {
        assert_eq!(vault.historical(target, &first.current).err(), Some(error));
        assert_eq!(
            vault.review_prune(target, &[&first.current]).err(),
            Some(error)
        );
    }
    let one = first.current.as_str();
    for ids in [
        &[][..],
        &[one, one],
        &[one, &other.current],
        &[one, &current.current],
    ] {
        assert_eq!(
            vault.review_prune(&current, ids).err(),
            Some("invalid_selection")
        );
    }
    drop(vault.review_prune(&current, &[&prior.current])?);
    assert!(vault.snapshot.vault == before);
    vault.review_prune(&current, &[&prior.current])?.apply();
    assert_eq!(
        vault.review_prune(&current, &[&prior.current]).err(),
        Some("invalid_selection")
    );
    Ok(())
}

#[test]
fn only_unshared_bytes_and_the_selected_restore_source_disappear_after_reopen() -> Result<()> {
    init()?;
    let mut expected = shop::shop();
    let mut selected = expected.records[4].history.pop().unwrap();
    // Another record shares the same revision ID and blob. Its binding is broken.
    expected.records[0].history.push(selected.clone());
    expected.records[0].current.fields.remove(0);
    let mut kept = selected.clone();
    kept.id = identifier();
    let shared = new_blob(&expected.blobs, b"kept by history")?;
    kept.attachments[0].blob = shared.id.clone();
    expected.blobs.push(shared);
    expected.records[4].history.push(kept.clone());
    let mut draft = expected.clone();
    let released = new_blob(&draft.blobs, b"obsolete")?;
    for (name, blob) in [
        ("current", &expected.records[4].current.attachments[0].blob),
        ("retained", &kept.attachments[0].blob),
        ("old", &released.id),
        ("alias", &released.id),
    ] {
        selected.attachments.push(Attachment {
            id: identifier(),
            name: name.into(),
            blob: blob.clone(),
        });
    }
    let released_id = released.id.clone();
    draft.blobs.push(released);
    draft.records[4].history.push(selected.clone());
    validate(&draft)?;
    let target = shop::target(&draft, &draft.records[4]);
    let mut vault = Vault::from_document(draft);
    let removed_review = vault.review(&target, &selected.id)?;
    let kept_review = vault.review(&target, &kept.id)?;

    let review = vault.review_prune(&target, &[&selected.id])?;
    let row = review.selected().next().unwrap();
    assert_eq!(row.id(), selected.id);
    assert_eq!(row.modified(), kept.modified);
    assert_eq!(
        row.attachment_bytes(&selected.attachments[0].id)?.expose(),
        &[0, b'A', 10, 255]
    );
    assert_eq!(
        review.released_blobs().collect::<Vec<_>>(),
        [(released_id.as_str(), 8)]
    );
    assert_eq!(review.released_bytes(), 8);
    review.apply();
    assert!(vault.snapshot.vault == expected);

    let path = std::env::temp_dir().join(format!("vault-history-{}", vault.id()));
    vault.save_as(&path, shop::PASSWORD)?;
    let reopened = Vault::open(&path, shop::PASSWORD);
    std::fs::remove_file(path).unwrap();
    let mut reopened = reopened?;
    assert_eq!(reopened.restore(&removed_review), Err("review_again"));
    assert!(reopened.snapshot.vault == expected);
    assert_eq!(
        reopened
            .lookup(&expected.projects[0].id, "dev", "PAYMENTS_KEY")
            .err(),
        Some("broken_field")
    );
    reopened.restore(&kept_review)?;
    let current = reopened.target(&target.owner)?;
    assert_eq!(
        reopened
            .attachment_bytes(&current, &kept.attachments[0].id)?
            .expose(),
        b"kept by history"
    );
    Ok(())
}
