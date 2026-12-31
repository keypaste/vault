mod sequences;

use super::*;
use crate::store::{backup::Backup, common::MAX_OBJECT};
use std::{fs, process::Command, sync::Barrier};

const GROUP: &str = "11111111111111111111111111111111";

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Result<Self> {
        crypto::init()?;
        Self::create(&crypto::identifier())
    }

    fn path(id: &str) -> Result<PathBuf> {
        namespace(id)?;
        Ok(std::env::temp_dir()
            .join(format!("vault-package-{id}"))
            .join("sample.vault"))
    }

    fn create(id: &str) -> Result<Self> {
        let path = Self::path(id)?;
        crate::test_dir::create_test_dir(path.parent().unwrap());
        Ok(Self(path))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(self.0.parent().unwrap()).unwrap();
    }
}

fn put(store: &FileStore, bytes: &[u8]) -> Result<String> {
    let id = crypto::fingerprint(bytes)?;
    store.put(&id, bytes)?;
    Ok(id)
}

#[test]
fn one_object_package_has_fixed_bytes_and_private_staging() -> Result<()> {
    let path = Fixture::new()?;
    let store = FileStore::open(&path.0)?;
    assert_eq!(store.head(GROUP)?, None);
    assert_eq!(store.usage()?, PackageUsage::default());
    let id = put(&store, b"abc")?;
    store.put(&id, b"abc")?;
    assert_eq!(
        store.usage()?,
        PackageUsage {
            committed_bytes: 0,
            committed_objects: 0,
            staging_bytes: 3,
            projected_bytes: 164,
            projected_objects: 1,
        }
    );
    assert_eq!(store.get(&id)?, b"abc");
    assert!(!path.0.exists());
    assert_eq!(FileStore::open(&path.0)?.get(&id), Err(IO));
    assert_eq!(
        store.compare_exchange(GROUP, None, &"00".repeat(32)),
        Err(IO)
    );
    assert!(!path.0.exists());
    store.compare_exchange(GROUP, None, &id)?;
    let published = store.usage()?;
    assert_eq!(published.committed_bytes, 164);
    assert_eq!(published.projected_bytes, published.committed_bytes);
    assert_eq!(published.committed_objects, 1);
    assert_eq!(published.staging_bytes, 0);
    assert!(store.backup(GROUP)?.is_none());
    drop(store);

    // Independently encoded using Python struct.pack('>I', n) and hashlib.sha256.
    let expected = concat!(
        "564c54504b470101",
        "1779c452a9b2ec3de0a41c87d44a374ca44c3e82fca4696a66cc3de286205c73",
        "0000000111111111111111111111111111111111",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "000000000000000000000000000000000000000000000000000000000000000000",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "00000003616263"
    );
    assert_eq!(crypto::hex(&fs::read(&path.0).unwrap()), expected);
    let reopened = FileStore::open(&path.0)?;
    assert_eq!(reopened.confirmed_head(GROUP)?, Some(id.clone()));
    assert_eq!(reopened.get(&id)?, b"abc");
    assert_eq!(reopened.head(&"22".repeat(16)), Err(STALE));
    assert_eq!(reopened.head(&"00".repeat(16)), Err(INVALID));
    assert_eq!(reopened.get(&"A".repeat(64)), Err(INVALID));
    assert_eq!(reopened.put(&id, b"wrong"), Err(INVALID));
    assert_eq!(reopened.put(&id, b""), Err(INVALID));
    assert_eq!(reopened.compare_exchange(GROUP, None, &id), Err(STALE));
    Ok(())
}

#[test]
fn usage_counts_a_partial_upload_without_publishing_the_tail() -> Result<()> {
    let path = Fixture::new()?;
    let store = FileStore::open(&path.0)?;
    let head = put(&store, b"abc")?;
    {
        let mut state = store.state()?;
        let pending = state.pending.as_mut().unwrap();
        pending.file.seek(SeekFrom::Start(pending.end)).unwrap();
        pending.file.write_all(&[0; 128]).unwrap();
    }
    let usage = store.usage()?;
    assert_eq!(usage.staging_bytes, 131);
    assert_eq!(usage.projected_bytes, 164);
    store.compare_exchange(GROUP, None, &head)?;
    assert_eq!(fs::metadata(&path.0).unwrap().len(), 164);
    assert_eq!(store.usage()?.staging_bytes, 0);
    Ok(())
}

#[test]
fn damaged_directory_cannot_hide_behind_a_valid_checksum() -> Result<()> {
    crypto::init()?;
    let sizes = BTreeMap::from([([1; 32], 3), ([2; 32], 4)]);
    let original = format::encode(
        [1; 16],
        [2; 32],
        Some([1; 32]),
        sizes.len(),
        sizes.iter().map(|(id, &size)| (id, size)),
    )?;
    let length = (original.len() + 7) as u64;
    let checked = Index::read(original.as_slice(), length, None)?;
    let cached = Index::read(&original[..125], length, Some(&checked))?;
    assert!(Arc::ptr_eq(&cached, &checked));
    assert!(Index::read(original.as_slice(), length - 1, None).is_err());
    assert!(Index::read(original.as_slice(), length + 1, None).is_err());
    assert!(Index::read(&original[..124], length, None).is_err());
    let mut damaged = original.clone();
    damaged[8] ^= 1;
    assert!(Index::read(damaged.as_slice(), length, None).is_err());

    let reject = |offset: usize, replacement: &[u8]| -> Result<()> {
        let mut bytes = original.clone();
        bytes[offset..offset + replacement.len()].copy_from_slice(replacement);
        let digest = crypto::sha256(&bytes[40..])?;
        bytes[8..40].copy_from_slice(&digest);
        assert!(
            Index::read(bytes.as_slice(), length, None).is_err(),
            "at {offset}"
        );
        Ok(())
    };
    reject(0, b"UNKNOWN!")?;
    reject(40, &u32::MAX.to_be_bytes())?;
    reject(40, &0u32.to_be_bytes())?;
    reject(44, &[0; 16])?;
    reject(60, &[3; 32])?;
    reject(92, &[0])?;
    reject(92, &[2])?;
    reject(93, &[3; 32])?;
    reject(125, &[2; 32])?;
    reject(125, &[3; 32])?;
    reject(157, &0u32.to_be_bytes())?;
    for size in [MAX_OBJECT as u32, MAX_OBJECT as u32 + 1] {
        let sizes = BTreeMap::from([([1; 32], size)]);
        let bytes = format::encode(
            [1; 16],
            [1; 32],
            None,
            sizes.len(),
            sizes.iter().map(|(id, &size)| (id, size)),
        )?;
        let length = bytes.len() as u64 + u64::from(size);
        assert_eq!(
            Index::read(bytes.as_slice(), length, None).is_ok(),
            size == MAX_OBJECT as u32
        );
    }
    Ok(())
}

#[test]
fn backup_is_pinned_and_earlier_unreferenced_objects_survive_rewrites() -> Result<()> {
    let path = Fixture::new()?;
    let store = FileStore::open(&path.0)?;
    let first = put(&store, b"first")?;
    let other = put(&store, b"unreferenced")?;
    store.compare_exchange(GROUP, None, &first)?;
    let initial = fs::read(&path.0).unwrap();
    let second = put(&store, b"second")?;
    assert_eq!(fs::read(&path.0).unwrap(), initial);
    store.compare_exchange(GROUP, Some(&first), &second)?;
    fn transferable<T: Send + Sync>() {}
    transferable::<Backup<'static>>();
    let third = put(&store, b"third")?;
    let prior = store.backup(GROUP)?.ok_or(IO)?;
    assert_eq!(store.get(&third)?, b"third");
    assert_eq!(prior.get(&third), Err(IO));
    store.compare_exchange(GROUP, Some(&second), &third)?;
    assert_eq!(prior.get(&third), Err(IO));
    assert_eq!(prior.get(&first)?, b"first");
    assert!(prior.historical());
    assert_eq!(prior.head(GROUP)?, Some(first.clone()));
    assert!(prior.put(&first, b"first").is_err());
    let copy = path.0.with_extension("copy");
    fs::rename(&path.0, &copy).unwrap();
    let reopened = FileStore::open(&copy)?;
    assert_eq!(reopened.head(GROUP)?, Some(third));
    assert_eq!(
        reopened.backup(GROUP)?.ok_or(IO)?.head(GROUP)?,
        Some(second)
    );
    assert_eq!(reopened.get(&first)?, b"first");
    assert_eq!(reopened.get(&other)?, b"unreferenced");
    assert_eq!(store.compare_exchange(GROUP, None, &first), Err(STALE));
    assert!(!path.0.exists());
    Ok(())
}

#[test]
fn damaged_pending_and_committed_objects_cannot_be_published() -> Result<()> {
    let path = Fixture::new()?;
    let store = FileStore::open(&path.0)?;
    let id = put(&store, b"base")?;
    let older = put(&store, b"archive")?;
    store.compare_exchange(GROUP, None, &id)?;
    let original = fs::read(&path.0).unwrap();
    let next = put(&store, b"candidate")?;
    store
        .state()?
        .pending
        .as_ref()
        .unwrap()
        .file
        .set_len(0)
        .unwrap();
    assert!(store.compare_exchange(GROUP, Some(&id), &next).is_err());
    assert_eq!(fs::read(&path.0).unwrap(), original);
    drop(store);

    let index = Index::read(original.as_slice(), original.len() as u64, None)?;
    let mut damaged = original;
    damaged[index.span(&crypto::unhex(&older)?).unwrap().offset as usize] ^= 1;
    fs::write(&path.0, &damaged).unwrap();
    let reopened = FileStore::open(&path.0)?;
    assert_eq!(reopened.get(&id)?, b"base");
    assert_eq!(reopened.get(&older), Err(INVALID));
    assert_eq!(reopened.confirmed_head(GROUP), Err(INVALID));
    let sequence = path.0.with_extension("sequence");
    assert_eq!(reopened.export_sequence(&sequence), Err(INVALID));
    assert!(!sequence.exists());
    let next = put(&reopened, b"replacement")?;
    assert_eq!(
        reopened.compare_exchange(GROUP, Some(&id), &next),
        Err(INVALID)
    );
    assert_eq!(fs::read(&path.0).unwrap(), damaged);
    damaged[index.span(&crypto::unhex(&id)?).unwrap().offset as usize] ^= 1;
    fs::write(&path.0, damaged).unwrap();
    assert!(FileStore::open(&path.0).is_err());
    Ok(())
}

#[test]
fn confirmation_preserves_unpublished_work_and_releases_a_replaced_draft() -> Result<()> {
    let path = Fixture::new()?;
    let store = FileStore::open(&path.0)?;
    let id = put(&store, b"candidate")?;
    assert_eq!(store.confirmed_head(GROUP)?, None);
    let (staged, _) =
        store
            .state()?
            .stage(&path.0, None, namespace(GROUP)?, crypto::unhex(&id)?)?;
    // Stop between a successful rename and its final flush.
    staged.replace(&path.0).unwrap();
    assert!(store.state()?.pending.is_some());
    let visible = store.usage()?;
    assert_eq!(visible.committed_bytes, visible.projected_bytes);
    assert_eq!(visible.committed_objects, 1);
    assert_eq!(visible.projected_objects, 1);
    assert_eq!(visible.staging_bytes, b"candidate".len() as u64);
    assert_eq!(store.confirmed_head(GROUP)?, Some(id.clone()));
    assert!(store.state()?.pending.is_none());
    assert_eq!(store.usage()?.staging_bytes, 0);
    assert_eq!(store.get(&id)?, b"candidate");
    Ok(())
}

#[test]
fn merge_duplicate_packets_checks_both_sources_and_emits_each_once() -> Result<()> {
    for damaged in [false, true] {
        let path = Fixture::new()?;
        let current = FileStore::open(&path.0)?;
        let draft = FileStore::open(&path.0)?;
        let common = vec![9; 9001];
        let shared = put(&draft, &common)?;
        let next = put(&draft, b"new head")?;
        let old = put(&current, b"old head")?;
        put(&current, &common)?;
        let retained = put(&current, b"retained")?;
        current.compare_exchange(GROUP, None, &old)?;
        let usage = draft.usage()?;
        assert_eq!(usage.committed_objects, 3);
        assert_eq!(usage.projected_objects, 4);
        assert_eq!(
            usage.staging_bytes,
            (common.len() + b"new head".len()) as u64
        );
        assert_eq!(
            usage.projected_bytes,
            usage.committed_bytes + 36 + b"new head".len() as u64
        );
        if damaged {
            let state = draft.state()?;
            let mut file = &state.pending.as_ref().unwrap().file;
            file.seek(SeekFrom::Start(common.len() as u64 - 1)).unwrap();
            file.write_all(&[0]).unwrap();
            drop(state);
            assert_eq!(
                draft.compare_exchange(GROUP, Some(&old), &next),
                Err(INVALID)
            );
            assert_eq!(current.confirmed_head(GROUP)?, Some(old));
            continue;
        }
        draft.compare_exchange(GROUP, Some(&old), &next)?;
        assert_eq!(draft.usage()?.committed_bytes, usage.projected_bytes);
        let saved = Package::open(&path.0, None)?;
        assert_eq!(saved.index.objects.len(), 4);
        assert_eq!(saved.get(&crypto::unhex(&shared)?)?, common);
        assert_eq!(saved.get(&crypto::unhex(&retained)?)?, b"retained");
        assert_eq!(current.confirmed_head(GROUP)?, Some(next));
        assert_eq!(current.backup(GROUP)?.unwrap().head(GROUP)?, Some(old));
    }
    Ok(())
}

#[test]
fn competing_writers_publish_only_the_winners_new_objects() -> Result<()> {
    let path = Fixture::new()?;
    let first = FileStore::open(&path.0)?;
    let second = FileStore::open(&path.0)?;
    let old = put(&first, b"initial")?;
    first.compare_exchange(GROUP, None, &old)?;
    let left = put(&first, b"left")?;
    let right = put(&second, b"right")?;
    let barrier = Barrier::new(2);
    let compete = |store: &FileStore, next: &str| {
        barrier.wait();
        store.compare_exchange(GROUP, Some(&old), next)
    };
    let results = std::thread::scope(|scope| {
        let writer = scope.spawn(|| compete(&first, &left));
        let other = compete(&second, &right);
        (writer.join().unwrap(), other)
    });
    let (winner, loser) = match results {
        (Ok(()), Err(STALE)) => (left, right),
        (Err(STALE), Ok(())) => (right, left),
        _ => panic!("unexpected publication results {results:?}"),
    };
    assert_eq!(first.head(GROUP)?, Some(winner.clone()));
    assert_eq!(second.head(GROUP)?, Some(winner.clone()));
    drop((first, second));
    let reopened = FileStore::open(&path.0)?;
    assert_eq!(reopened.confirmed_head(GROUP)?, Some(winner));
    assert_eq!(reopened.get(&old)?, b"initial");
    assert_eq!(reopened.get(&loser), Err(IO));
    assert!(
        fs::read_dir(path.0.parent().unwrap())
            .unwrap()
            .all(|entry| {
                let name = entry.unwrap().file_name();
                name == "sample.vault" || cfg!(windows) && name == ".vault.lock"
            })
    );
    Ok(())
}

#[test]
fn unexpected_destination_never_becomes_a_fresh_store() -> Result<()> {
    let path = Fixture::new()?;
    let store = FileStore::open(&path.0)?;
    let id = put(&store, b"new")?;
    for contents in [&b""[..], b"unrelated file"] {
        fs::write(&path.0, contents).unwrap();
        assert!(FileStore::open(&path.0).is_err());
        assert!(store.compare_exchange(GROUP, None, &id).is_err());
        assert_eq!(fs::read(&path.0).unwrap(), contents);
    }
    fs::remove_file(&path.0).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("missing", &path.0).unwrap();
        assert!(store.compare_exchange(GROUP, None, &id).is_err());
        assert!(path.0.is_symlink());
        fs::remove_file(&path.0).unwrap();
    }
    store.compare_exchange(GROUP, None, &id)?;
    fs::hard_link(&path.0, path.0.with_extension("link")).unwrap();
    assert!(FileStore::open(&path.0).is_err());
    assert!(store.compare_exchange(GROUP, Some(&id), &id).is_err());
    Ok(())
}

#[test]
fn a_damaged_head_allows_only_explicit_predecessor_recovery() -> Result<()> {
    let path = Fixture::new()?;
    let store = FileStore::open(&path.0)?;
    let old = put(&store, b"previous")?;
    store.compare_exchange(GROUP, None, &old)?;
    assert!(FileStore::open_backup(&path.0, GROUP)?.is_none());
    let next = put(&store, b"next")?;
    store.compare_exchange(GROUP, Some(&old), &next)?;
    drop(store);

    let mut bytes = fs::read(&path.0).unwrap();
    let index = Index::read(bytes.as_slice(), bytes.len() as u64, None)?;
    bytes[index.span(&index.head).unwrap().offset as usize] ^= 1;
    fs::write(&path.0, &bytes).unwrap();
    assert!(FileStore::open(&path.0).is_err());
    let prior = FileStore::open_backup(&path.0, GROUP)?.ok_or(IO)?;
    assert!(prior.historical());
    assert_eq!(prior.head(GROUP)?, Some(old.clone()));
    assert_eq!(prior.get(&old)?, b"previous");
    assert_eq!(prior.get(&next), Err(INVALID));
    assert!(prior.compare_exchange(GROUP, Some(&old), &next).is_err());
    assert_eq!(fs::read(&path.0).unwrap(), bytes);
    bytes[index.span(&index.previous.unwrap()).unwrap().offset as usize] ^= 1;
    fs::write(&path.0, bytes).unwrap();
    assert!(FileStore::open_backup(&path.0, GROUP).is_err());
    Ok(())
}

#[test]
fn admission_counts_distinct_packets_across_concurrent_publication() -> Result<()> {
    let path = Fixture::new()?;
    let first = FileStore::open(&path.0)?;
    let second = FileStore::open(&path.0)?;
    let shared = put(&first, b"shared")?;
    put(&first, b"private")?;
    put(&second, b"shared")?;
    let published = put(&second, b"published")?;
    second.compare_exchange(GROUP, None, &published)?;
    assert_eq!(first.head(GROUP)?, Some(published));
    let end = {
        let mut state = first.state()?;
        assert_eq!(state.object_count(), 3);
        let pending = state.pending.as_mut().unwrap();
        // Exercise admission at capacity without writing a quarter million objects.
        pending.unpublished = MAX_OBJECTS - 2;
        pending.end
    };
    first.put(&shared, b"shared")?;
    assert_eq!(put(&first, b"excess"), Err(UNSUPPORTED));
    assert_eq!(first.state()?.pending.as_ref().unwrap().end, end);
    Ok(())
}

#[test]
fn interruption_leaves_one_complete_package() -> Result<()> {
    const POINTS: [&str; 4] = [
        "package object staged",
        "package read back",
        "package replace",
        "control",
    ];
    const TEST: &str = "store::package::tests::interruption_leaves_one_complete_package";
    crypto::init()?;
    let old = crypto::fingerprint(b"base")?;
    let next = crypto::fingerprint(b"replacement")?;
    if let Ok(id) = std::env::var("VAULT_PACKAGE_CHILD") {
        let step: usize = std::env::var("VAULT_PACKAGE_STEP")
            .unwrap()
            .parse()
            .unwrap();
        let store = FileStore::open(&Fixture::path(&id)?)?;
        assert_eq!(store.head(GROUP)?, Some(old.clone()));
        crate::interruption::stop_at(POINTS[step]);
        put(&store, b"replacement")?;
        return store.compare_exchange(GROUP, Some(&old), &next);
    }
    for (step, point) in POINTS.iter().enumerate() {
        let id = crypto::identifier();
        let path = Fixture::create(&id)?;
        let store = FileStore::open(&path.0)?;
        let prior = put(&store, b"previous")?;
        store.compare_exchange(GROUP, None, &prior)?;
        put(&store, b"base")?;
        store.compare_exchange(GROUP, Some(&prior), &old)?;
        drop(store);

        let result = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST])
            .env("VAULT_PACKAGE_CHILD", id)
            .env("VAULT_PACKAGE_STEP", step.to_string())
            .output()
            .unwrap();
        let expected = if *point == "control" {
            0
        } else {
            crate::interruption::EXIT_CODE
        };
        assert_eq!(result.status.code(), Some(expected), "{point}: {result:?}");

        let reopened = FileStore::open(&path.0)?;
        let replaced = matches!(*point, "package replace" | "control");
        let (head, previous) = if replaced {
            (&next, &old)
        } else {
            (&old, &prior)
        };
        assert_eq!(reopened.confirmed_head(GROUP)?.as_ref(), Some(head));
        assert_eq!(
            reopened.backup(GROUP)?.ok_or(IO)?.head(GROUP)?.as_ref(),
            Some(previous)
        );
        assert_eq!(reopened.get(&old)?, b"base");
        assert_eq!(reopened.get(&prior)?, b"previous");
        if replaced {
            assert_eq!(reopened.get(&next)?, b"replacement");
        } else {
            assert_eq!(reopened.get(&next), Err(IO));
        }
    }
    Ok(())
}
