use super::*;
use crate::scoped::{
    FieldInfo, FieldType, ItemKind, Metadata, Origin, Search, Trash,
    format::CborBody,
    record::{Contents, Names},
};
use vault_base::{LIMIT, UNSUPPORTED};

const FULL: Bodies = Bodies::Cbor(CborBody::Full);
const COMPACT: Bodies = Bodies::Cbor(CborBody::CompactLogin);

fn read(bytes: &[u8], id: Id) -> Result<Record> {
    decode(FULL, Zeroizing::new(bytes.to_vec()), id, Id::random()?)
}

fn read_compact(bytes: &[u8], id: Id) -> Result<Record> {
    decode(COMPACT, Zeroizing::new(bytes.to_vec()), id, Id::random()?)
}

fn login() -> Result<Record> {
    let mut search = Search::new("Login-00000");
    search.usernames.push("user00000@example.test".into());
    let mut row = Record::new(search)?;
    row.add_field("UserName", b"user00000@example.test")?;
    row.add_field("Password", &[0xff; 24])?;
    Ok(row)
}

#[test]
fn only_the_compact_profile_accepts_the_short_login_and_requires_it() -> Result<()> {
    let row = login()?;
    let id = row.id();
    let mut expected = vec![0x87, 0, 0x50];
    expected.extend(id.bytes());
    expected.extend(b"\x6bLogin-00000\x76user00000@example.test\x58\x18");
    expected.extend([0xff; 24]);
    for (field, _) in row.fields() {
        expected.push(0x50);
        expected.extend(field.bytes());
    }
    assert_eq!(expected.len(), 114);
    assert_eq!(&*encode(COMPACT, &row)?, expected);
    assert!(read_compact(&expected, id)?.contents() == row.contents());
    assert_eq!(read(&expected, id).err(), Some(INVALID));
    let full = encode(FULL, &row)?;
    assert!(read(&full, id)?.contents() == row.contents());
    assert_eq!(read_compact(&full, id).err(), Some(INVALID));
    Ok(())
}

#[test]
fn compact_logins_require_canonical_typed_values_and_valid_ids() -> Result<()> {
    let row = login()?;
    let id = row.id();
    let bytes = encode(COMPACT, &row)?;
    let invalid = |b: &[u8]| assert_eq!(read_compact(b, id).err(), Some(INVALID));
    for end in 0..bytes.len() {
        invalid(&bytes[..end]);
    }
    invalid(&[&bytes[..], &[0]].concat());
    invalid(&[&[0x87, 1], &bytes[2..]].concat());
    invalid(&[&[0x87, 0x18, 0], &bytes[2..]].concat());
    invalid(&[&[0x98, 7], &bytes[1..]].concat());
    invalid(&[&bytes[..3], &[0; 16], &bytes[19..]].concat());
    invalid(&[&bytes[..19], &[0x61, 0], &bytes[31..]].concat());
    invalid(&[&bytes[..31], &[0x61, 0xff], &bytes[54..]].concat());
    invalid(&[&bytes[..54], &[0x61, b'x'], &bytes[80..]].concat());
    invalid(&[&bytes[..97], &bytes[80..97]].concat());
    let oversize = [&bytes[..31], &[0x79, 0x10, 1], &[b'x'; 4097], &bytes[54..]].concat();
    assert_eq!(read_compact(&oversize, id).err(), Some(UNSUPPORTED));
    assert_eq!(read_compact(&bytes, Id::random()?).err(), Some(INVALID));
    Ok(())
}

#[test]
fn detailed_logins_retain_search_terms_metadata_and_field_hints() -> Result<()> {
    let row = login()?;
    let id = row.id();
    let edits: &[fn(&mut Contents)] = &[
        |r| r.search.sites.push("site".into()),
        |r| r.search.tags.push("tag".into()),
        |r| r.search.places.push("place".into()),
        |r| r.fields[0].info.inferred = true,
        |r| r.fields[1].info.protected = true,
        |r| r.metadata.kind = ItemKind::Login,
        |r| r.fields[1].info.kind = FieldType::Secret,
    ];
    for edit in edits {
        let mut data = row.contents().clone();
        edit(&mut data);
        let changed = Record::from_contents(data, id, Id::random()?)?;
        let bytes = encode(COMPACT, &changed)?;
        assert_eq!(&bytes[..2], &[0x87, 1]);
        let full = encode(FULL, &changed)?;
        assert!(bytes.len() < full.len());
        assert!(read_compact(&bytes, id)?.contents() == changed.contents());
        assert_eq!(read_compact(&full, id).err(), Some(INVALID));
        assert_eq!(read(&bytes, id).err(), Some(INVALID));
    }
    let plain = encode(COMPACT, &row)?;
    // The detailed form cannot be used to spell a simple login a second way.
    let noncanonical = [
        &[0x87, 1][..],
        &plain[2..19],
        &[0x85],
        &plain[19..31],
        &[0x80, 0x81],
        &plain[31..54],
        &[0x80, 0x80, 0x83, 0xf6, 0xf6, 0xf6],
        &plain[54..],
    ]
    .concat();
    assert_eq!(read_compact(&noncanonical, id).err(), Some(INVALID));
    Ok(())
}

#[test]
fn independent_typed_login_preserves_site_label_and_field_protection() -> Result<()> {
    let examples: serde_json::Value =
        serde_json::from_str(include_str!("../../../../../vectors/compact/examples.json")).unwrap();
    let encoded = vault_base::crypto::unhex::<151>(examples["typed-login"].as_str().unwrap())?;
    let id = Id::from_bytes([1; 16])?;
    let record = read_compact(&encoded, id)?;
    let row = record.contents();
    assert_eq!(row.search.sites, ["example.test"]);
    assert_eq!(row.search.tags, ["test"]);
    assert!(row.metadata.kind == ItemKind::Login);
    assert!(row.fields[1].info.kind == FieldType::Secret);
    assert!(row.fields[1].info.protected);
    assert_eq!(row.fields[1].id, Id::from_bytes([3; 16])?);
    assert_eq!(row.fields[1].value.as_bytes()[23], 0xff);
    assert_eq!(&*encode(COMPACT, &record)?, &encoded);
    let mut wrong = encoded;
    let kind = wrong.windows(2).position(|w| w == [0x8b, 1]).unwrap() + 1;
    wrong[kind] = 3;
    assert_eq!(read_compact(&wrong, id).err(), Some(INVALID));
    Ok(())
}

#[test]
fn every_non_reconstructible_login_uses_the_full_layout_losslessly() -> Result<()> {
    let mut row = login()?;
    let id = row.id();
    let check = |data: Contents| -> Result<()> {
        let changed = Record::from_contents(data, id, Id::random()?)?;
        let bytes = encode(COMPACT, &changed)?;
        assert_eq!(&*bytes, &*encode(FULL, &changed)?);
        assert!(read_compact(&bytes, id)?.contents() == changed.contents());
        Ok(())
    };
    let edits: &[fn(&mut Contents)] = &[
        |r| r.search.usernames.clear(),
        |r| r.search.usernames.push("another".into()),
        |r| r.search.usernames[0].make_ascii_uppercase(),
        |r| r.metadata.kind = ItemKind::Database,
        |r| r.fields.swap(0, 1),
        |r| r.fields[0].label = "Username".into(),
        |r| r.fields[1].label = "password".into(),
        |r| {
            r.names.push(Names {
                id: r.fields[0].id,
                labels: vec!["former".into()],
            })
        },
        |r| r.names_withheld = true,
    ];
    for edit in edits {
        let mut data = row.contents().clone();
        edit(&mut data);
        check(data)?;
    }
    let bytes = crate::scoped::testing::scoped5_vector::<382>("record")?;
    let file = read(&bytes, Id::from_bytes([1; 16])?)?;
    let mut data = row.contents().clone();
    data.files = file.files().to_vec();
    check(data)?;
    row.add_field("third", b"retained")?;
    check(row.contents().clone())
}

#[test]
fn scoped5_record_vector_retains_the_complete_file_ticket() -> Result<()> {
    let bytes = crate::scoped::testing::scoped5_vector::<382>("record")?;
    let record = read(&bytes, Id::from_bytes([1; 16])?)?;
    assert_eq!(record.search().title, "Café ☕");
    assert_eq!(record.files()[0].ticket.writer(), [6; 32]);
    assert_eq!(record.files()[0].ticket.length(), 0);
    assert_eq!(&*encode(FULL, &record)?, &bytes);
    Ok(())
}

#[test]
fn compact_defaults_have_one_spelling_and_never_switch_codecs() -> Result<()> {
    let row = Record::new(Search::new(""))?;
    let id = row.id();
    let mut expected = vec![0x87, 0x50];
    expected.extend_from_slice(id.bytes());
    expected.extend([
        0x85, 0x60, 0x80, 0x80, 0x80, 0x80, 0xf6, 0x80, 0x80, 0xf4, 0x80,
    ]);
    assert_eq!(&*encode(FULL, &row)?, expected);
    assert!(read(&expected, id)?.contents() == row.contents());
    assert!(read(&expected, Id::random()?).is_err());
    for n in 0..expected.len() {
        assert!(read(&expected[..n], id).is_err());
    }
    assert!(read(&encode(Bodies::Json, &row)?, id).is_err());
    assert!(
        decode(
            Bodies::Json,
            Zeroizing::new(expected.clone()),
            id,
            Id::random()?
        )
        .is_err()
    );
    let mut extra = expected.clone();
    extra.push(0);
    assert!(read(&extra, id).is_err());
    let mut default_meta = expected.clone();
    default_meta.splice(
        24..25,
        [
            0x8b, 0, 0xf6, 0xf6, 0xf6, 0xf6, 0xf6, 0xf6, 0xf6, 0xf6, 0x80, 0x80,
        ],
    );
    assert!(read(&default_meta, id).is_err());
    let mut fields = expected;
    fields.splice(25..26, [0x99, 1, 1]);
    fields.extend([0; 257]);
    assert_eq!(read(&fields, id).err(), Some(UNSUPPORTED));
    Ok(())
}

#[test]
fn round_trip_all_times_names_and_binary_fields() -> Result<()> {
    let mut row = Record::new(Search::new("Dates \u{2603}"))?;
    let field = row.add_field("earlier", &[0, 0xff])?;
    row.rename_field(field, "current")?;
    let mut meta = Metadata::new(ItemKind::SecureNote);
    meta.creator = Some(Origin {
        supplier: "Synthetic".into(),
        supplied_at: -100,
    });
    meta.created_at = Some(i64::MIN);
    meta.modified_at = Some(0);
    meta.expires_at = Some(i64::MAX);
    meta.trash = Some(Trash {
        deleted_at: Some(-1),
        original_folder: Some(Id::random()?),
    });
    meta.former_names = vec!["Before".into()];
    meta.retired_ids = vec!["retired".into()];
    row.set_metadata(meta)?;
    let mut details = FieldInfo::new(FieldType::Secret);
    details.origin = Some(Origin {
        supplier: "test".into(),
        supplied_at: i64::MIN,
    });
    details.protected = true;
    details.inferred = true;
    details.external_id = Some("portable".into());
    row.set_field_info(field, details)?;
    let bytes = encode(FULL, &row)?;
    let result = read(&bytes, row.id())?;
    assert!(row.contents() == result.contents());
    assert_eq!(&*encode(FULL, &result)?, &*bytes);
    Ok(())
}

#[test]
fn enforce_the_actual_encoded_body_limit() -> Result<()> {
    let mut row = Record::new(Search::new("large field"))?;
    let id = row.add_field("bytes", &vec![0; 6 * 1024 * 1024])?;
    assert_eq!(check_size(Bodies::Json, &row), Err(UNSUPPORTED));
    let overhead = body::size(CborBody::Full, row.contents())? - row.value(id)?.len();
    row.set_value(id, &vec![0; LIMIT - overhead])?;
    assert_eq!(encode(FULL, &row)?.len(), LIMIT);
    row.set_value(id, &vec![0; LIMIT - overhead + 1])?;
    assert_eq!(check_size(FULL, &row), Err(UNSUPPORTED));
    assert_eq!(encode(FULL, &row).err(), Some(UNSUPPORTED));
    Ok(())
}

#[test]
fn both_short_forms_apply_the_limit_to_the_complete_record() -> Result<()> {
    for kind in [ItemKind::Unclassified, ItemKind::Login] {
        let mut row = login()?;
        row.set_metadata(Metadata::new(kind))?;
        let password = row.fields().nth(1).unwrap().0;
        // Both this probe and the boundary value use a four-byte length.
        row.set_value(password, &vec![0; 65536])?;
        let overhead = encode(COMPACT, &row)?.len() - row.value(password)?.len();
        row.set_value(password, &vec![0x81; LIMIT - overhead])?;
        let bytes = encode(COMPACT, &row)?;
        assert_eq!(bytes.len(), LIMIT);
        assert_eq!(bytes[1], u8::from(kind == ItemKind::Login));
        assert!(read_compact(&bytes, row.id())?.contents() == row.contents());
        drop(bytes);
        row.set_value(password, &vec![0; LIMIT - overhead + 1])?;
        assert_eq!(check_size(COMPACT, &row), Err(UNSUPPORTED));
        assert_eq!(encode(COMPACT, &row).err(), Some(UNSUPPORTED));
    }
    Ok(())
}
