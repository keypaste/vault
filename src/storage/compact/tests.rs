use super::codec::decode;
use super::*;
use crate::batch::FieldEdit;
use crate::buffer::Buffer;
use crate::crypto::HEADER;
use crate::storage::encoded_size;
use crate::{FieldKind, LIMIT, UNSUPPORTED, model::Binding, platform, shop};
use flate2::{Compression, write::ZlibEncoder};
use std::fs;
use std::io::Write;

fn encode(doc: &model::Vault) -> Result<Buffer> {
    codec::encode(doc, encoded_size(doc)?, Markers::Compare)
}

fn round_trip(vault: &CompactVault) -> Result<CompactVault> {
    let doc = &vault.inner.snapshot.vault;
    let body = codec::encode(doc, encoded_size(doc)?, vault.markers)?;
    if matches!(vault.markers, Markers::Initial) {
        assert!(body[..] == encode(doc)?[..]);
    }
    let restored = decode(body)?;
    assert!(restored.inner.snapshot.vault == *doc);
    assert_eq!(
        restored.inner.snapshot.compact_size()?,
        crate::storage::encoded_size(doc)?
    );
    Ok(restored)
}

#[test]
fn encrypted_conversion_preserves_the_complete_shop_document() -> Result<()> {
    let original = Path::new("example/Shop.vault");
    assert!(matches!(
        CompactVault::open(original, shop::PASSWORD),
        Err(UNSUPPORTED)
    ));
    let vault = CompactVault::convert(Vault::open(original, shop::PASSWORD)?);
    let dir = std::env::temp_dir().join(format!("compact-test-{}", crypto::identifier()));
    platform::create_test_dir(&dir);
    let output = dir.join("converted");
    vault.save_as(&output, shop::PASSWORD)?;
    assert_eq!(vault.save_as(&output, shop::PASSWORD), Err("output_exists"));
    assert!(matches!(
        Vault::open(&output, shop::PASSWORD),
        Err(UNSUPPORTED)
    ));
    let reopened = CompactVault::open(&output, shop::PASSWORD)?;
    assert!(reopened.inner.snapshot.vault == vault.inner.snapshot.vault);
    assert!(matches!(reopened.markers, Markers::Literal));
    assert!(matches!(
        CompactVault::open(&output, b"different"),
        Err("authentication_or_crypto_failed")
    ));
    let mut bytes = fs::read(&output).unwrap();
    assert!(bytes.starts_with(PREFIX));
    bytes[HEADER] ^= 1;
    fs::write(&output, bytes).unwrap();
    assert!(matches!(
        CompactVault::open(&output, shop::PASSWORD),
        Err("authentication_or_crypto_failed")
    ));
    fs::remove_file(output).unwrap();
    fs::remove_dir(dir).unwrap();
    Ok(())
}

#[test]
fn all_slots_use_the_decimal_recipe_and_first_half_of_the_digest() -> Result<()> {
    crypto::init()?;
    let owner = "0".repeat(32);
    assert_eq!(initial_id(&owner, 0)?, "b1f7249a6fe4cb8bcfdf3760cb4c92e0");
    assert_eq!(initial_id(&owner, 256)?, "fbe1c879d9e1d4043d100c5aa19ca71c");
    for slot in 0..=model::MAX_FIELDS {
        let full = crypto::fingerprint(format!("VLTCPX/1/{owner}/{slot}").as_bytes())?;
        assert_eq!(initial_id(&owner, slot)?, &full[..ID_LENGTH]);
    }
    Ok(())
}

#[test]
fn only_exact_initial_id_matches_use_markers_across_edits_and_history() -> Result<()> {
    crypto::init()?;
    let mut vault = CompactVault::convert(Vault::from_document(shop::shop()));
    let first = NewField {
        label: "first",
        value: "secret\0",
        kind: FieldKind::Secret,
    };
    let last = NewField {
        label: "last",
        value: "é\n🍋",
        kind: FieldKind::Note,
    };
    let before = vault.inner.snapshot.vault.clone();
    assert!(
        vault
            .create_record_with_fields("test", &[first, first])
            .is_err()
    );
    assert!(vault.inner.snapshot.vault == before);
    let created = vault.create_record_with_fields("test", &[first, last])?;
    let owner = &created.target.owner;
    assert_eq!(created.target.current, initial_id(owner, 0)?);
    assert_eq!(
        created.new_ids,
        [initial_id(owner, 1)?, initial_id(owner, 2)?]
    );
    let mut vault = round_trip(&vault)?;
    vault.inner.snapshot.vault.projects[0]
        .bindings
        .push(Binding {
            stage: "test".into(),
            variable: "synthetic".into(),
            owner: owner.clone(),
            field_id: created.new_ids[0].clone(),
            kind: model::Kind::Secret,
        });
    vault.inner.snapshot.changed();
    let next = vault.inner.edit_fields(
        &created.target,
        &[
            FieldEdit::Delete {
                id: &created.new_ids[0],
            },
            FieldEdit::Add(first),
        ],
    )?;
    assert_ne!(next.target.current, created.target.current);
    assert_ne!(next.new_ids[0], created.new_ids[0]);
    let doc = &vault.inner.snapshot.vault;
    let body = encode(doc)?;
    let (_, json) = codec::unpack(&body)?;
    let wire: model::Vault = serde_json::from_slice(&json).unwrap();
    let row = wire.records.last().unwrap();
    assert_eq!(row.current.id, "-");
    assert_eq!(row.current.fields[0].id, "-");
    assert_eq!(row.current.fields[1].id, "-");
    assert!(row.history[0].id.is_empty());
    assert!(
        row.history[0]
            .fields
            .iter()
            .all(|field| field.id.is_empty())
    );
    // The binding to the deleted field stays broken and its historical target survives.
    round_trip(&vault)?;
    Ok(())
}

#[test]
fn one_literal_field_prevents_assuming_a_whole_row_is_derived() -> Result<()> {
    let mut vault = CompactVault::new()?;
    vault.create_record_with_fields("other", &[])?;
    vault.create_record_with_fields(
        "mixed",
        &[NewField {
            kind: FieldKind::Text,
            label: "first",
            value: "text",
        }],
    )?;
    let mut doc = vault.inner.snapshot.vault;
    doc.records[1].current.fields[0].id = "000000000000000000000000000000ab".into();
    let mixed = decode(encode(&doc)?)?;
    assert!(matches!(mixed.markers, Markers::Compare));
    assert!(mixed.inner.snapshot.vault == doc);
    round_trip(&mixed)?;
    Ok(())
}

fn buffer(bytes: &[u8]) -> Result<Buffer> {
    let mut out = Buffer::new(bytes.len())?;
    out.copy_from_slice(bytes);
    Ok(out)
}

fn packed(ids: &[u8], json: &[u8]) -> Result<Buffer> {
    let mut encoded = ZlibEncoder::new(Vec::new(), Compression::fast());
    encoded.write_all(json).unwrap();
    let stream = encoded.finish().unwrap();
    buffer(
        &[
            &(json.len() as u32).to_be_bytes()[..],
            &(ids.len() as u32).to_be_bytes()[..],
            ids,
            &stream,
        ]
        .concat(),
    )
}

#[test]
fn the_table_and_restored_ids_must_match_the_projected_document() -> Result<()> {
    crypto::init()?;
    let body = encode(&shop::shop())?;
    let (ids, json) = codec::unpack(&body)?;
    for wrong in [&ids[1..], &ids[16..], &[ids, &[0; 16]].concat()] {
        assert!(decode(packed(wrong, &json)?).is_err());
    }
    let mut doc: model::Vault = serde_json::from_slice(&json).unwrap();
    for marker in ["", "bad"] {
        doc.records[0].id = marker.into();
        assert!(matches!(
            decode(packed(&ids[16..], &crate::storage::encode(&doc)?)?),
            Err(INVALID)
        ));
    }
    let mut doc = CompactVault::new()?;
    let created = doc.create_record_with_fields("title", &[])?;
    doc.inner.retitle(&created.target, "new title")?;
    let body = encode(&doc.inner.snapshot.vault)?;
    let (ids, json) = codec::unpack(&body)?;
    let mut projected: model::Vault = serde_json::from_slice(&json).unwrap();
    assert!(projected.records[0].history[0].id.is_empty());
    projected.records[0].current.id.clear();
    // Both revisions now reconstruct the same ID. The table still has the right length.
    assert!(matches!(
        decode(packed(&ids[..16], &crate::storage::encode(&projected)?)?),
        Err(INVALID)
    ));
    Ok(())
}

#[test]
fn one_complete_bounded_stream_or_raw_json_is_required() -> Result<()> {
    crypto::init()?;
    let duplicate=br#"{"id":"00000000000000000000000000000000","required":[],"required":[],"records":[],"projects":[],"blobs":[],"extras":[]}"#;
    assert!(matches!(decode(buffer(duplicate)?), Err(INVALID)));
    let doc = shop::shop();
    let raw = crate::storage::encode(&doc)?;
    let restored = decode(raw)?;
    assert!(restored.inner.snapshot.vault == doc);
    assert!(matches!(restored.markers, Markers::Literal));
    let body = encode(&doc)?;
    let length = u32::from_be_bytes(body[..4].try_into().unwrap());
    for wrong in [0, length - 1, length + 1, LIMIT as u32 + 1] {
        let mut bad = buffer(&body)?;
        bad[..4].copy_from_slice(&wrong.to_be_bytes());
        assert!(decode(bad).is_err());
    }
    for end in [1, 4, 8, body.len() - 1] {
        assert!(decode(buffer(&body[..end])?).is_err());
    }
    let (ids, _) = codec::unpack(&body)?;
    let joined = [&body[..], &body[8 + ids.len()..]].concat();
    assert!(decode(buffer(&joined)?).is_err());
    let mut bad = body;
    *bad.last_mut().unwrap() ^= 1;
    assert!(decode(bad).is_err());
    Ok(())
}

#[test]
fn compact_draft_selects_and_edits_through_its_own_interface() -> Result<()> {
    let mut vault = CompactVault::new()?;
    let initial = vault.create_record_with_fields(
        "test",
        &[NewField {
            kind: FieldKind::Secret,
            label: "token",
            value: "initial",
        }],
    )?;
    vault.create_record_with_fields("unchanged", &[])?;
    assert!(matches!(vault.markers, Markers::Initial));
    let mut vault = round_trip(&vault)?;
    assert!(matches!(vault.markers, Markers::Initial));
    let (target, mut fields) = vault.record_by_title("test")?;
    assert!(target == initial.target);
    assert_eq!(fields.next().unwrap().id, initial.new_ids[0]);
    drop(fields);
    let id = &initial.new_ids[0];
    vault.edit(&target, id, Edit::Rotate("updated"))?;
    let current = vault.target(&target.owner)?;
    assert_ne!(target.current, current.current);
    assert_eq!(vault.field_value(&current, id)?.expose(), "updated");
    let previous = vault.historical(&current, &target.current)?;
    assert_eq!(previous.field_value(id)?.expose(), "initial");
    let inspection = serde_json::to_value(vault.inspect()).unwrap();
    assert_eq!(inspection["records"][0]["current"]["id"], current.current);
    vault.edit(&current, id, Edit::Replace("replacement"))?;
    assert!(matches!(vault.markers, Markers::Initial));
    let reopened = round_trip(&vault)?;
    assert!(matches!(reopened.markers, Markers::Initial));
    let (latest, mut fields) = reopened.title_index().record_by_title("test")?;
    let replacement = fields.next().unwrap().id;
    assert_ne!(replacement, id);
    assert_eq!(
        reopened.field_value(&latest, replacement)?.expose(),
        "replacement"
    );
    assert!(matches!(
        reopened.field_value(&latest, id),
        Err("broken_field")
    ));
    let old = reopened.historical(&latest, &current.current)?;
    assert_eq!(old.field_value(id)?.expose(), "updated");
    round_trip(&reopened)?;
    Ok(())
}

#[test]
fn restored_ids_count_toward_the_exact_v1_size_limit() -> Result<()> {
    let mut vault = CompactVault::new()?;
    vault.create_record_with_fields(
        "test",
        &[NewField {
            kind: FieldKind::Text,
            label: "text",
            value: "",
        }],
    )?;
    let mut doc = vault.inner.snapshot.vault;
    let room = LIMIT - crate::storage::encoded_size(&doc)?;
    doc.records[0].id = "-".into();
    let row = &mut doc.records[0].current;
    row.id.clear();
    row.fields[0].id.clear();
    let value = &mut row.fields[0].value;
    value.reserve_exact(room + 1);
    value.extend(std::iter::repeat_n('x', room));
    let exact = crate::storage::encode(&doc)?;
    assert_eq!(exact.len(), LIMIT - 3 * ID_LENGTH + 1);
    let restored = decode(packed(&[7; 16], &exact)?)?;
    assert_eq!(
        crate::storage::encoded_size(&restored.inner.snapshot.vault)?,
        LIMIT
    );
    drop(restored);
    doc.records[0].current.fields[0].value.push('x');
    let oversized = crate::storage::encode(&doc)?;
    assert!(oversized.len() < LIMIT);
    assert!(matches!(
        decode(packed(&[7; 16], &oversized)?),
        Err(UNSUPPORTED)
    ));
    Ok(())
}
