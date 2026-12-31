use super::*;
use vault_base::{STALE, crypto};

const PASSWORD: &[u8] = b"public synthetic collection";

fn rows(keys: &Keys) -> Result<Vec<Login>> {
    let mut rows = Vec::new();
    for i in 0..3 {
        let mut row = Login::new(
            Id::random()?,
            Id::random()?,
            Id::random()?,
            format!("row-{i}"),
            String::from("fake@example.test"),
        )?;
        keys.append(&mut row, Id::random()?, b"old synthetic password")?;
        rows.push(row);
    }
    rows.sort_unstable_by_key(|row| row.id);
    Ok(rows)
}

#[test]
fn restart_after_a_change_keeps_original_versions_and_needs_the_right_pin() -> Result<()> {
    check_restart(Profile::Raw)
}

#[cfg(vault_lab_zstd)]
#[test]
fn a_framed_index_survives_edit_receipt_reconstruction_and_reopen() -> Result<()> {
    check_restart(Profile::Framed)
}

#[cfg(not(vault_lab_zstd))]
#[test]
fn the_ordinary_lab_rejects_the_framed_index_before_unlocking() {
    assert_eq!(Profile::read(b"VLTSET\x01\x02").err(), Some(UNSUPPORTED));
}

fn check_restart(profile: Profile) -> Result<()> {
    let keys = Keys::create(profile, PASSWORD)?;
    let a = collection::save(&keys, &rows(&keys)?, None)?;
    let secret = b"old synthetic password";
    assert!(!a.bytes.windows(secret.len()).any(|s| s == secret));
    assert!(collection::unlock(&a.bytes, a.pin, b"different").is_err());
    let loaded = collection::unlock(&a.bytes, a.pin, PASSWORD)?;
    let mut first = collection::open(&loaded, &a.bytes, a.pin)?;
    let old_proof = first.checked_receipt(&loaded, 1)?;
    let old_id = first.rows[0].versions[0].id;
    let new_id = Id::random()?;
    loaded.append(&mut first.rows[0], new_id, b"replacement")?;
    let b = collection::save(&loaded, &first.rows, Some(first.pin))?;
    let other = collection::unlock(&b.bytes, b.pin, PASSWORD)?;
    assert_eq!(collection::open(&other, &b.bytes, a.pin).err(), Some(STALE));
    assert_eq!(collection::open(&other, &a.bytes, b.pin).err(), Some(STALE));
    let restored = collection::open(&other, &b.bytes, b.pin)?;
    let row = &restored.rows[0];
    assert_eq!([row.versions[0].id, row.versions[1].id], [old_id, new_id]);
    assert_eq!(
        other.password(row, 0)?.as_slice(),
        b"old synthetic password"
    );
    assert_eq!(other.password(row, 1)?.as_slice(), b"replacement");
    assert_ne!(restored.checked_receipt(&other, 1)?, old_proof);
    assert_eq!(
        first.rows[1].versions[0].sealed,
        restored.rows[1].versions[0].sealed
    );
    collection::open(&keys, &a.bytes, a.pin)?.check_all(&keys)
}

#[test]
fn no_unchecked_trailer_truncation_or_unrelated_corruption() -> Result<()> {
    let keys = Keys::create(Profile::Raw, PASSWORD)?;
    let snap = collection::save(&keys, &rows(&keys)?, None)?;
    let mut other = snap.pin;
    other.writer[3] ^= 1;
    assert!(collection::open(&keys, &snap.bytes, other).is_err());
    other = snap.pin;
    other.group = Id::random()?;
    assert!(collection::open(&keys, &snap.bytes, other).is_err());
    let mut bad = snap.bytes.clone();
    for i in 0..bad.len() {
        assert!(collection::open(&keys, &bad[..i], snap.pin).is_err());
        bad[i] ^= 1;
        assert!(collection::open(&keys, &bad, snap.pin).is_err());
        bad[i] ^= 1;
    }
    bad.push(0);
    assert!(collection::open(&keys, &bad, snap.pin).is_err());
    Ok(())
}

#[test]
fn a_signature_cannot_substitute_for_a_valid_index_or_record_binding() -> Result<()> {
    let keys = Keys::create(Profile::Raw, PASSWORD)?;
    let mut rows = rows(&keys)?;
    rows.swap(1, 2);
    let unordered = collection::save(&keys, &rows, None)?;
    assert_eq!(
        collection::open(&keys, &unordered.bytes, unordered.pin).err(),
        Some(INVALID)
    );
    rows.swap(1, 2);
    let second = rows[1].versions[0].id;
    rows[0].versions[0].id = second;
    let duplicate = collection::save(&keys, &rows, None)?;
    assert_eq!(
        collection::open(&keys, &duplicate.bytes, duplicate.pin).err(),
        Some(INVALID)
    );
    rows[0].versions[0].id = Id::random()?;
    let misplaced = collection::save(&keys, &rows, None)?;
    let got = collection::open(&keys, &misplaced.bytes, misplaced.pin)?;
    assert!(got.check_all(&keys).is_err());
    let path = env::temp_dir().join(format!("size-lab-{}", crypto::identifier()));
    assert!(files::publish(&path, &misplaced, &keys).is_err());
    assert!(!path.exists());
    Ok(())
}

#[test]
fn publishing_refuses_to_overwrite_and_preserves_an_exact_long_history() -> Result<()> {
    let keys = Keys::create(Profile::Raw, PASSWORD)?;
    let mut rows = rows(&keys)?;
    for i in 1..=257u32 {
        keys.append(&mut rows[2], Id::random()?, &i.to_be_bytes())?;
    }
    let snap = collection::save(&keys, &rows, None)?;
    let dest = env::temp_dir().join(format!("size-lab-{}", crypto::identifier()));
    files::publish(&dest, &snap, &keys)?;
    let result = files::publish(&dest, &snap, &keys);
    let bytes = files::read(&dest)?;
    std::fs::remove_file(&dest).map_err(|_| IO)?;
    assert_eq!(result, Err("output_exists"));
    assert_eq!(bytes, snap.bytes);
    let got = collection::open(&keys, &bytes, snap.pin)?;
    for i in 1..=257u32 {
        let value = keys.password(&got.rows[2], i as usize)?;
        assert_eq!(value.as_slice(), i.to_be_bytes());
    }
    Ok(())
}

#[test]
fn two_titles_keep_distinct_password_histories_after_restart() -> Result<()> {
    let keys = Keys::create(Profile::Raw, PASSWORD)?;
    let mut entries = rows(&keys)?;
    let mut sample = Sample {
        rows: vec![],
        prior: History::ByTitle(
            entries[..2]
                .iter()
                .map(|r| {
                    (
                        r.title.to_string(),
                        vec!["old synthetic password".to_owned()],
                    )
                })
                .collect(),
        ),
    };
    for (i, row) in entries.iter_mut().enumerate() {
        let current = if i < 2 {
            let next = format!("new value {i}");
            keys.append(row, Id::random()?, next.as_bytes())?;
            next
        } else {
            "old synthetic password".to_owned()
        };
        sample
            .rows
            .push((row.title.to_string(), row.user.to_string(), current));
    }
    let snap = collection::save(&keys, &entries, None)?;
    let loaded = collection::unlock(&snap.bytes, snap.pin, PASSWORD)?;
    let reopened = collection::open(&loaded, &snap.bytes, snap.pin)?;
    let ids = verify(&reopened, &loaded, sample)?;
    for entry in &entries {
        let versions = &ids[entry.title.as_str()].3;
        assert!(
            versions
                .iter()
                .copied()
                .eq(entry.versions.iter().map(|v| v.id))
        );
    }
    Ok(())
}
