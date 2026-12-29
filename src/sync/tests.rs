use super::*;
use crate::{Edit, FieldKind, INVALID, UNSUPPORTED, crypto, shop};

fn fixture() -> Result<Vault> {
    crypto::init()?;
    Ok(Vault::from_document(shop::shop()))
}

fn copy(vault: &Vault) -> Vault {
    Vault::from_document(vault.snapshot.vault.clone())
}

fn merged(base: &Vault, a: &Vault, b: &Vault) -> Result<Vault> {
    let Merge::Merged(result) = merge(base, a, b)? else {
        panic!("unexpected conflict");
    };
    Ok(result)
}

fn conflicts<'a>(base: &'a Vault, a: &'a Vault, b: &'a Vault) -> Result<Vec<Conflict<'a>>> {
    let Merge::Conflicts(items) = merge(base, a, b)? else {
        panic!("unexpected merge");
    };
    Ok(items)
}

fn key<'a>(base: &'a Vault, stage: &'a str) -> BindingKey<'a> {
    BindingKey {
        vault: base.id(),
        project: &base.snapshot.vault.projects[0].id,
        stage,
        variable: "PAYMENTS_KEY",
    }
}

#[test]
fn independent_rotations_and_files_retain_ids_settings_and_all_bytes() -> Result<()> {
    let base = fixture()?;
    let doc = &base.snapshot.vault;
    let gateway = &doc.records[0];
    let note = &doc.records[4];
    let file = &note.current.attachments[0].id;
    let (mut a, mut b) = (copy(&base), copy(&base));
    a.edit(
        &base.target(&gateway.id)?,
        &gateway.current.fields[0].id,
        Edit::Rotate("next"),
    )?;
    let added = a.attach(&a.target(&gateway.id)?, "test.bin", b"new")?;
    b.edit(&base.target(&note.id)?, file, Edit::File(b"changed"))?;
    let snapshots = [copy(&base), copy(&a), copy(&b)];
    let result = merged(&base, &a, &b)?;
    let out = &result.snapshot.vault;
    assert!(out == &merged(&base, &b, &a)?.snapshot.vault);
    assert!(out.records[0] == a.snapshot.vault.records[0]);
    assert!(out.records[4] == b.snapshot.vault.records[4]);
    assert!(out.extras == doc.extras && out.projects == doc.projects);
    assert!(out.blobs.starts_with(&doc.blobs));
    let current = result.target(&note.id)?;
    assert_eq!(
        result.attachment_bytes(&current, file)?.expose(),
        b"changed"
    );
    assert_eq!(
        result
            .historical(&current, &note.current.id)?
            .attachment_bytes(file)?
            .expose(),
        b"\0B\n\xff"
    );
    assert_eq!(
        result
            .historical(&current, &note.history[0].id)?
            .attachment_bytes(file)?
            .expose(),
        b"\0A\n\xff"
    );
    assert_eq!(
        result
            .attachment_bytes(&result.target(&gateway.id)?, &added)?
            .expose(),
        b"new"
    );
    assert!(result.local_version.is_none());
    for (input, before) in [&base, &a, &b].into_iter().zip(snapshots) {
        assert!(input.snapshot.vault == before.snapshot.vault);
    }
    Ok(())
}

#[test]
fn accepts_identical_and_exactly_extended_revisions_but_never_picks_a_divergent_field() -> Result<()>
{
    let base = fixture()?;
    let item = &base.snapshot.vault.records[0];
    let first = base.target(&item.id)?;
    let mut a = copy(&base);
    a.edit(&first, &item.current.fields[0].id, Edit::Rotate("next"))?;
    a.snapshot.vault.records[0].current.modified = 50;
    assert!(merged(&base, &a, &a)?.snapshot.vault == a.snapshot.vault);
    let mut b = copy(&a);
    b.retitle(&a.target(&item.id)?, "Third")?;
    b.snapshot.vault.records[0].current.modified = 1;
    assert!(merged(&base, &a, &b)?.snapshot.vault == b.snapshot.vault);

    let mut other = copy(&base);
    other.edit(&first, &item.current.fields[1].id, Edit::Rotate("parallel"))?;
    other.snapshot.vault.records[0].current.modified = 50;
    assert!(conflicts(&base, &a, &other)? == [Conflict::Record(&item.id)]);
    assert!(conflicts(&base, &other, &b)? == [Conflict::Record(&item.id)]);
    assert_eq!(
        a.field_value(&a.target(&item.id)?, &item.current.fields[0].id)?
            .expose(),
        "next"
    );
    Ok(())
}

#[test]
fn removal_or_rewrite_of_base_evidence_is_a_conflict_even_with_matching_tips() -> Result<()> {
    let base = fixture()?;
    let doc = &base.snapshot.vault;
    let note = &doc.records[4];
    let mut pruned = copy(&base);
    pruned
        .review_prune(&base.target(&note.id)?, &[&note.history[0].id])?
        .apply();
    for other in [&base, &pruned] {
        let items = conflicts(&base, &pruned, other)?;
        assert!(items.contains(&Conflict::History(&note.id)));
        assert!(items.contains(&Conflict::Blob(&doc.blobs[0].id)));
    }
    let mut rewritten = copy(&base);
    rewritten.snapshot.vault.records[4].history[0].fields[0].value = "changed".into();
    assert!(conflicts(&base, &rewritten, &base)? == [Conflict::History(&note.id)]);
    let mut file = copy(&base);
    file.snapshot.vault.blobs[0].data = b"under the same ID".as_slice().into();
    assert!(conflicts(&base, &file, &file)? == [Conflict::Blob(&doc.blobs[0].id)]);
    let mut missing = copy(&base);
    missing.snapshot.vault.records.remove(0);
    assert!(conflicts(&base, &missing, &base)? == [Conflict::History(&doc.records[0].id)]);
    Ok(())
}

#[test]
fn merge_by_exact_binding_key_including_unbind_rebind_add_and_competing_assignment() -> Result<()> {
    let base = fixture()?;
    let doc = &base.snapshot.vault;
    let (dev, staging, extra) = (key(&base, "dev"), key(&base, "staging"), key(&base, "DEV"));
    let old = base.binding_target(dev)?;
    let prod = &doc.records[1];
    let target = base.target(&prod.id)?;
    let field = &prod.current.fields[0].id;
    let (mut a, mut b) = (copy(&base), copy(&base));
    a.unbind(dev, &old)?;
    b.rebind(staging, &old, &target, field)?;
    b.bind(extra, &target, field)?;
    let result = merged(&base, &a, &b)?;
    assert_eq!(result.binding_target(dev).err(), Some("missing_binding"));
    assert_eq!(result.binding_target(staging)?.field_id, *field);
    assert_eq!(result.binding_target(extra)?.field_id, *field);
    assert!(result.snapshot.vault.projects[0].extras == doc.projects[0].extras);

    b.rebind(dev, &old, &target, field)?;
    assert!(conflicts(&base, &a, &b)? == [Conflict::Binding(dev)]);
    a.bind(extra, &base.target(&old.owner)?, &old.field_id)?;
    assert!(conflicts(&base, &a, &b)? == [Conflict::Binding(dev), Conflict::Binding(extra)]);
    Ok(())
}

#[test]
fn preserves_broken_links_but_rejects_breaking_a_concurrent_new_assignment() -> Result<()> {
    let base = fixture()?;
    let (dev, extra) = (key(&base, "dev"), key(&base, "qa"));
    let old = base.binding_target(dev)?;
    let target = base.target(&old.owner)?;
    let (mut a, mut b) = (copy(&base), copy(&base));
    a.edit(&target, &old.field_id, Edit::Replace("same label"))?;
    let broken = merged(&base, &a, &base)?;
    assert!(broken.binding_target(dev)? == old);
    assert_eq!(
        broken.lookup(dev.project, dev.stage, dev.variable).err(),
        Some("broken_field")
    );
    assert!(merged(&broken, &broken, &broken)?.snapshot.vault == broken.snapshot.vault);
    b.bind(extra, &target, &old.field_id)?;
    assert!(conflicts(&base, &a, &b)? == [Conflict::Reference(extra)]);
    Ok(())
}

#[test]
fn a_longer_record_chain_cannot_hide_field_reuse_after_deletion() -> Result<()> {
    let base = fixture()?;
    let old = base.binding_target(key(&base, "dev"))?;
    let mut deleted = copy(&base);
    deleted.edit(&base.target(&old.owner)?, &old.field_id, Edit::Delete)?;
    let mut reused = copy(&deleted);
    reused.add_field(
        &deleted.target(&old.owner)?,
        FieldKind::Secret,
        "New",
        "synthetic",
    )?;
    reused.snapshot.vault.records[0]
        .current
        .fields
        .last_mut()
        .unwrap()
        .id = old.field_id;
    assert!(conflicts(&base, &deleted, &reused)? == [Conflict::History(&old.owner)]);
    Ok(())
}

#[test]
fn a_missing_owner_or_field_cannot_be_silently_claimed() -> Result<()> {
    let mut base = fixture()?;
    let reserved = crypto::identifier();
    base.snapshot.vault.projects[0].bindings[0]
        .owner
        .clone_from(&reserved);
    let mut other = copy(&base);
    other.create_record("Other")?;
    other.snapshot.vault.records.last_mut().unwrap().id = reserved;
    assert!(conflicts(&base, &base, &other)? == [Conflict::Reference(key(&base, "dev"))]);

    let mut base = fixture()?;
    let reserved = crypto::identifier();
    base.snapshot.vault.projects[0].bindings[0]
        .field_id
        .clone_from(&reserved);
    let mut other = copy(&base);
    let target = base.target(&base.snapshot.vault.records[0].id)?;
    other.add_field(&target, FieldKind::Secret, "New field", "other")?;
    other.snapshot.vault.records[0]
        .current
        .fields
        .last_mut()
        .unwrap()
        .id = reserved;
    assert!(conflicts(&base, &other, &base)? == [Conflict::Reference(key(&base, "dev"))]);
    Ok(())
}

#[test]
fn new_owners_and_shared_additions_are_ordered_consistently_and_owner_collisions_fail() -> Result<()>
{
    let base = Vault::new()?;
    let (mut a, mut b) = (copy(&base), copy(&base));
    let record = a.create_record("First")?;
    let id = a.add_field(&record, FieldKind::Text, "A", "value")?;
    let project = a.create_project("New")?;
    let key = BindingKey {
        vault: base.id(),
        project: &project,
        stage: "dev",
        variable: "A",
    };
    a.bind(key, &a.target(&record.owner)?, &id)?;
    b.create_record("Second")?;
    let result = merged(&base, &a, &b)?;
    assert!(result.snapshot.vault == merged(&base, &b, &a)?.snapshot.vault);
    assert!(result.snapshot.vault == merged(&base, &result, &a)?.snapshot.vault);
    assert_eq!(result.lookup(&project, "dev", "A")?.field_id, id);
    b.snapshot.vault.records[0].id.clone_from(&project);
    assert!(conflicts(&base, &a, &b)? == [Conflict::Project(&project)]);
    Ok(())
}

#[test]
fn opaque_settings_and_incompatible_order_are_never_discarded() -> Result<()> {
    let base = fixture()?;
    let mut a = copy(&base);
    a.snapshot.vault.extras.clear();
    a.snapshot.vault.records[4].extras.clear();
    assert!(
        conflicts(&base, &a, &base)?
            == [
                Conflict::Settings(None),
                Conflict::Settings(Some(&base.snapshot.vault.records[4].id))
            ]
    );
    let mut b = copy(&base);
    b.snapshot.vault.projects[0].extras.clear();
    assert!(conflicts(&base, &base, &b)? == [Conflict::Settings(Some(key(&base, "dev").project))]);
    let mut reordered = copy(&base);
    reordered.snapshot.vault.records.swap(0, 1);
    assert!(conflicts(&base, &reordered, &base)? == [Conflict::Order]);
    assert!(align([&[][..], &[1, 2], &[2, 1]], |n| *n).is_none());
    let rows = align([&[][..], &[3, 1], &[2, 1]], |n| *n).unwrap();
    assert!(rows.iter().map(|r| *r.item).eq([2, 3, 1]));
    Ok(())
}

#[test]
fn different_vaults_invalid_inputs_and_a_combined_size_overflow_return_no_draft() -> Result<()> {
    let base = Vault::new()?;
    assert_eq!(
        merge(&base, &base, &Vault::new()?).err(),
        Some("wrong_vault")
    );
    let mut invalid = copy(&base);
    invalid.create_record("Test")?;
    invalid.snapshot.vault.records[0].current.title = "".into();
    assert_eq!(merge(&base, &invalid, &base).err(), Some(INVALID));

    // JSON escapes each NUL as six bytes. Each side fits, their combination does not.
    let (mut a, mut b) = (copy(&base), copy(&base));
    let text = "\0".repeat(crate::LIMIT / 12);
    for side in [&mut a, &mut b] {
        let record = side.create_record("Test")?;
        side.add_field(&record, FieldKind::Text, "Field", &text)?;
        side.snapshot.compact_size()?;
    }
    assert_eq!(merge(&base, &a, &b).err(), Some(UNSUPPORTED));
    Ok(())
}
