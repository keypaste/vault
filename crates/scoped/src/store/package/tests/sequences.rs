use super::*;
use keypaste_cbor::Encoder;

#[test]
fn every_committed_packet_becomes_one_canonical_byte_string() -> Result<()> {
    let path = Fixture::new()?;
    let backup = path.0.with_extension("sequence");
    let restored = path.0.with_extension("restored");
    let store = FileStore::open(&path.0)?;
    let head = put(&store, b"abc")?;
    assert_eq!(store.export_sequence(&backup), Err(IO));
    for len in [1, 23, 24, 255, 256, 65535, 65536] {
        put(&store, &vec![7; len])?;
    }
    store.compare_exchange(GROUP, None, &head)?;
    let draft = put(&store, b"unpublished")?;
    store.export_sequence(&backup)?;
    let original = fs::read(&path.0).unwrap();
    let index = Index::read(original.as_slice(), original.len() as u64, None)?;
    let mut expected = b"VLTSEQ\x01\x01".to_vec();
    expected.extend_from_slice(&original[8..125]);
    for (_, span) in &index.objects {
        let offset = span.offset as usize;
        let packet = &original[offset..offset + span.size as usize];
        let mut bytes = vec![0; packet.len() + 5];
        let mut encoder = Encoder::new(&mut bytes);
        encoder.bytes(packet).unwrap();
        let len = encoder.finish().unwrap();
        expected.extend_from_slice(&bytes[..len]);
    }
    assert_eq!(fs::read(&backup).unwrap(), expected);
    assert!(FileStore::open(&backup).is_err());
    FileStore::restore_sequence(&backup, &restored)?;
    assert_eq!(fs::read(&restored).unwrap(), original);
    assert_eq!(FileStore::open(&restored)?.get(&draft), Err(IO));
    assert_eq!(store.get(&draft)?, b"unpublished");
    #[cfg(unix)]
    for file in [&backup, &restored] {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(file).unwrap().permissions().mode() & 0o077, 0);
    }
    Ok(())
}

#[test]
fn malformed_sequences_leave_the_source_intact_and_no_staged_output() -> Result<()> {
    let path = Fixture::new()?;
    let backup = path.0.with_extension("sequence");
    let restored = path.0.with_extension("restored");
    let store = FileStore::open(&path.0)?;
    let head = put(&store, b"abc")?;
    store.compare_exchange(GROUP, None, &head)?;
    store.export_sequence(&backup)?;
    let original = fs::read(&backup).unwrap();
    assert_eq!(&original[125..], b"\x43abc");
    let reject = |damaged: &[u8]| {
        fs::write(&backup, damaged).unwrap();
        assert!(FileStore::restore_sequence(&backup, &restored).is_err());
        assert!(!restored.exists());
        assert_eq!(fs::read(&backup).unwrap(), damaged);
    };
    // The file length admits one item but its CBOR length prefix stops halfway through.
    fs::write(&backup, [&original[..125], b"\x59\x01"].concat()).unwrap();
    assert_eq!(
        FileStore::restore_sequence(&backup, &restored),
        Err(INVALID)
    );
    assert!(!restored.exists());
    for len in [0, 124, 125, 126, 128] {
        reject(&original[..len]);
    }
    for offset in [0, 7, 8, 60, 92, 128] {
        let mut bytes = original.clone();
        bytes[offset] ^= 1;
        reject(&bytes);
    }
    for count in [0, 2, MAX_OBJECTS as u32 + 1, u32::MAX] {
        let mut bytes = original.clone();
        bytes[40..44].copy_from_slice(&count.to_be_bytes());
        reject(&bytes);
    }
    for body in [
        &b"\x40\x40"[..],
        b"\x63abc",
        b"\x58\x03abc",
        b"\x59\x00\x03abc",
        b"\x5a\x00\x00\x00\x03abc",
        b"\x5b\x00\x00\x00\x00\x00\x00\x00\x03abc",
        b"\x5a\x00\x80\x00\x81",
        b"\x5f\x43abc\xff",
        b"\x43abc\x41x",
        b"\x43abc\x00",
    ] {
        reject(&[&original[..125], body].concat());
    }

    // A matching checksum cannot legitimize duplicate or reversed rows, or missing heads.
    let a = crypto::sha256(b"a")?;
    let b = crypto::sha256(b"b")?;
    assert!(a > b);
    for (ids, body, offset) in [
        ([a, a], b"\x41a\x41a", None),
        ([a, b], b"\x41a\x41b", None),
        ([b, a], b"\x41b\x41a", Some(60)),
        ([b, a], b"\x41b\x41a", Some(93)),
    ] {
        let mut dir = format::encode(
            namespace(GROUP)?,
            a,
            Some(ids[0]),
            2,
            ids.iter().map(|id| (id, 1)),
        )?;
        dir[..8].copy_from_slice(&original[..8]);
        if let Some(offset) = offset {
            dir[offset] ^= 1;
            let digest = crypto::sha256(&dir[40..])?;
            dir[8..40].copy_from_slice(&digest);
        }
        reject(&[&dir[..125], body].concat());
    }
    assert!(
        fs::read_dir(path.0.parent().unwrap())
            .unwrap()
            .all(|entry| {
                entry
                    .unwrap()
                    .path()
                    .extension()
                    .is_none_or(|ext| ext != "pending")
            })
    );
    Ok(())
}

#[test]
fn neither_direction_overwrites_an_existing_path_or_follows_links() -> Result<()> {
    let path = Fixture::new()?;
    let backup = path.0.with_extension("sequence");
    let other = path.0.with_extension("other");
    let store = FileStore::open(&path.0)?;
    let head = put(&store, b"original")?;
    store.compare_exchange(GROUP, None, &head)?;
    store.export_sequence(&backup)?;
    let package = fs::read(&path.0).unwrap();
    let bytes = fs::read(&backup).unwrap();
    assert_eq!(store.export_sequence(&path.0), Err("output_exists"));
    assert_eq!(
        FileStore::restore_sequence(&backup, &path.0),
        Err("output_exists")
    );
    assert_eq!(
        FileStore::restore_sequence(&backup, &backup),
        Err("output_exists")
    );
    assert_eq!(fs::read(&path.0).unwrap(), package);
    assert_eq!(fs::read(&backup).unwrap(), bytes);
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&backup, &other).unwrap();
        assert_eq!(store.export_sequence(&other), Err("output_exists"));
        assert!(FileStore::restore_sequence(&other, &path.0.with_extension("copy")).is_err());
        assert!(other.is_symlink());
        fs::remove_file(&other).unwrap();
    }
    fs::hard_link(&backup, &other).unwrap();
    assert!(FileStore::restore_sequence(&backup, &path.0.with_extension("copy")).is_err());
    Ok(())
}

#[cfg(unix)]
#[test]
fn restore_can_restart_at_a_fresh_name_after_interrupted_link_cleanup() -> Result<()> {
    let fixture = Fixture::new()?;
    let store = FileStore::open(&fixture.0)?;
    let head = put(&store, b"committed")?;
    store.compare_exchange(GROUP, None, &head)?;
    let backup = fixture.0.with_extension("sequence");
    let pending = fixture.0.with_extension("pending");
    let destination = fixture.0.with_extension("interrupted");
    let fresh = fixture.0.with_extension("fresh");
    store.export_sequence(&backup)?;
    FileStore::restore_sequence(&backup, &pending)?;
    // Recreate the two directory entries left by a stop between link and unlink.
    fs::hard_link(&pending, &destination).unwrap();
    assert_eq!(FileStore::open(&destination).err(), Some("unsafe_file"));
    assert_eq!(
        FileStore::restore_sequence(&backup, &destination),
        Err("output_exists")
    );
    FileStore::restore_sequence(&backup, &fresh)?;
    assert_eq!(FileStore::open(&fresh)?.head(GROUP)?, Some(head));
    assert_eq!(fs::read(&fresh).unwrap(), fs::read(&fixture.0).unwrap());
    Ok(())
}
