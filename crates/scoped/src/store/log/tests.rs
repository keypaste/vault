use super::*;
use std::fs;
use std::process::Command;
use std::sync::Barrier;

const GROUP: &str = "11111111111111111111111111111111";
const OTHER: &str = "22222222222222222222222222222222";

struct Fixture(PathBuf);

impl Fixture {
    fn path(id: &str) -> Result<PathBuf> {
        namespace(id)?;
        Ok(std::env::temp_dir()
            .join(format!("vault-log-{id}"))
            .join("sample.log"))
    }

    fn create(id: &str) -> Result<Self> {
        let path = Self::path(id)?;
        crate::test_dir::create_test_dir(path.parent().unwrap());
        Ok(Self(path))
    }

    fn new() -> Result<Self> {
        crypto::init()?;
        Self::create(&crypto::identifier())
    }

    fn read(&self) -> Vec<u8> {
        fs::read(&self.0).unwrap()
    }

    fn write(&self, bytes: &[u8]) {
        fs::write(&self.0, bytes).unwrap();
    }

    fn damage(&self, packet: &[u8]) {
        let mut bytes = self.read();
        let offset = bytes
            .windows(packet.len())
            .position(|w| w == packet)
            .unwrap();
        bytes[offset] ^= 1;
        self.write(&bytes);
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(self.0.parent().unwrap()).unwrap();
    }
}

fn put(store: &LogStore, bytes: &[u8]) -> Result<String> {
    let id = crypto::fingerprint(bytes)?;
    store.put(&id, bytes)?;
    Ok(id)
}

fn save(store: &LogStore, expected: Option<&str>, bytes: &[u8]) -> Result<String> {
    let id = put(store, bytes)?;
    store.compare_exchange(GROUP, expected, &id)?;
    Ok(id)
}

#[test]
fn fixed_first_publication_excludes_drafts_and_rejects_bad_ids() -> Result<()> {
    let path = Fixture::new()?;
    let store = LogStore::open(&path.0)?;
    let id = put(&store, b"abc")?;
    store.put(&id, b"abc")?;
    assert_eq!(store.get(&id)?, b"abc");
    assert_eq!(store.get_published(&id), Err(IO));
    assert_eq!(LogStore::open(&path.0)?.get(&id), Err(IO));
    assert_eq!(store.confirmed_head(GROUP)?, None);
    assert_eq!(store.head(&"00".repeat(16)), Err(INVALID));
    assert_eq!(store.get(&"A".repeat(64)), Err(INVALID));
    assert_eq!(store.put(&id, b""), Err(INVALID));
    assert_eq!(store.put(&id, b"wrong"), Err(INVALID));
    assert_eq!(
        store.compare_exchange(GROUP, None, &"22".repeat(32)),
        Err(IO)
    );
    assert!(!path.0.exists());
    store.compare_exchange(GROUP, None, &id)?;
    assert_eq!(store.get_published(&id)?, b"abc");
    assert_eq!(store.head(OTHER), Err(STALE));
    assert!(store.backup(GROUP)?.is_none());
    assert_eq!(store.compare_exchange(GROUP, None, &id), Err(STALE));
    // Encoded independently using Python struct.pack with big-endian integers and hashlib.sha256.
    let bytes = path.read();
    assert_eq!(bytes.len(), 8392);
    assert_eq!(
        crypto::fingerprint(&bytes)?,
        "48182a883751e8e5421d9ef4f20c81141dcb2dfbac42245663f1af8c8856b1b7"
    );
    LogStore::open(&path.0)?.inspect()
}

#[test]
fn incremental_changes_keep_prior_bytes_and_full_inspection_finds_unrelated_damage() -> Result<()> {
    let path = Fixture::new()?;
    let store = LogStore::open(&path.0)?;
    let archive = put(&store, b"untouched archived object")?;
    for i in 0u32..4096 {
        put(&store, &i.to_be_bytes())?;
    }
    let first = save(&store, None, b"initial head")?;
    let original = path.read();
    let second = save(&store, Some(&first), b"second head")?;
    let updated = path.read();
    assert_eq!(&original[..4096], &updated[..4096]);
    assert_eq!(&original[8192..], &updated[8192..original.len()]);
    assert!(updated.len() - original.len() < 16 * 1024);
    store.inspect()?;
    for i in [0u32, 1, 213, 501, 4095] {
        let bytes = i.to_be_bytes();
        assert_eq!(store.get(&crypto::fingerprint(&bytes)?)?, bytes);
    }

    path.damage(b"untouched archived object");
    let reopened = LogStore::open(&path.0)?;
    assert_eq!(reopened.get(&archive), Err(INVALID));
    let third = save(&reopened, Some(&second), b"third head")?;
    assert_eq!(reopened.confirmed_head(GROUP)?, Some(third.clone()));
    assert_eq!(reopened.inspect(), Err(INVALID));
    put(&reopened, b"untouched archived object")?;
    let fourth = put(&reopened, b"duplicate cannot repair a damaged original")?;
    assert_eq!(
        reopened.compare_exchange(GROUP, Some(&third), &fourth),
        Err(INVALID)
    );
    assert_eq!(reopened.head(GROUP)?, Some(third));
    Ok(())
}

#[test]
fn predecessor_is_pinned_read_only_and_excludes_later_packets() -> Result<()> {
    let path = Fixture::new()?;
    let store = LogStore::open(&path.0)?;
    let first = save(&store, None, b"first head")?;
    let second = save(&store, Some(&first), b"second head")?;
    let pinned = store.backup(GROUP)?.ok_or(IO)?;
    let third = save(&store, Some(&second), b"third head")?;
    assert!(pinned.historical());
    assert_eq!(pinned.head(GROUP)?, Some(first.clone()));
    assert_eq!(pinned.get(&first)?, b"first head");
    assert_eq!(pinned.get(&second), Err(IO));
    assert_eq!(pinned.get(&third), Err(IO));
    assert!(pinned.head(OTHER).is_err());
    assert!(
        pinned
            .compare_exchange(GROUP, Some(&first), &second)
            .is_err()
    );
    assert!(pinned.put(&first, b"first head").is_err());

    path.damage(b"third head");
    assert!(LogStore::open(&path.0).is_err());
    let recovery = LogStore::open_backup(&path.0, GROUP)?.ok_or(IO)?;
    assert_eq!(recovery.head(GROUP)?, Some(second));
    assert_eq!(recovery.get(&third), Err(IO));
    let before = path.read();
    let next = put(&store, b"future head")?;
    assert_eq!(
        store.compare_exchange(GROUP, Some(&third), &next),
        Err(INVALID)
    );
    assert_eq!(path.read(), before);
    path.damage(b"second head");
    assert!(LogStore::open_backup(&path.0, GROUP).is_err());
    Ok(())
}

#[test]
fn damaged_latest_manifest_allows_only_explicit_pinned_recovery() -> Result<()> {
    for truncate in [false, true] {
        let path = Fixture::new()?;
        let store = LogStore::open(&path.0)?;
        let first = save(&store, None, b"first head")?;
        assert!(LogStore::recover_backup(&path.0, GROUP, &first).is_err());
        // Exercise both slot positions, including a backup with its own predecessor.
        let previous = if truncate {
            save(&store, Some(&first), b"second head")?
        } else {
            first.clone()
        };
        let prior_length = path.read().len();
        let latest = save(&store, Some(&previous), b"latest head")?;
        let mut damaged = path.read();
        if truncate {
            damaged.truncate(prior_length);
        } else {
            *damaged.last_mut().unwrap() ^= 1;
        }
        path.write(&damaged);

        assert!(matches!(LogStore::open(&path.0), Err(INVALID)));
        assert!(matches!(
            LogStore::open_backup(&path.0, GROUP),
            Err(INVALID)
        ));
        assert!(matches!(store.backup(GROUP), Err(INVALID)));
        assert_eq!(store.confirmed_head(GROUP), Err(INVALID));
        assert_eq!(
            store.compare_exchange(GROUP, Some(&latest), &first),
            Err(INVALID)
        );
        for (group, head, error) in [
            (OTHER, previous.as_str(), STALE),
            (GROUP, latest.as_str(), STALE),
            (GROUP, "bad address", INVALID),
            ("bad group", previous.as_str(), INVALID),
        ] {
            assert_eq!(
                LogStore::recover_backup(&path.0, group, head).err(),
                Some(error)
            );
        }
        let backup = LogStore::recover_backup(&path.0, GROUP, &previous)?;
        assert!(backup.historical());
        assert_eq!(backup.head(GROUP)?.as_ref(), Some(&previous));
        assert_eq!(backup.get_published(&first)?, b"first head");
        assert_eq!(backup.get(&latest), Err(IO));
        assert_eq!(backup.put(&latest, b"latest head"), Err("read_only_backup"));
        assert_eq!(
            backup.compare_exchange(GROUP, Some(&previous), &latest),
            Err("read_only_backup")
        );
        assert_eq!(path.read(), damaged);
    }
    Ok(())
}

#[test]
fn recovery_requires_intact_slots_and_checks_the_entire_backup() -> Result<()> {
    let path = Fixture::new()?;
    let store = LogStore::open(&path.0)?;
    put(&store, b"unrelated archive")?;
    let first = save(&store, None, b"first head")?;
    let first_end = path.read().len();
    let backup = save(&store, Some(&first), b"backup head")?;
    let backup_end = path.read().len();
    save(&store, Some(&backup), b"latest head")?;
    let mut damaged = path.read();
    damaged.truncate(backup_end);
    let reject = || {
        let before = path.read();
        assert!(LogStore::recover_backup(&path.0, GROUP, &backup).is_err());
        assert_eq!(path.read(), before);
    };
    for offset in [0, 4096, first_end - 1, backup_end - 1] {
        let mut broken = damaged.clone();
        broken[offset] ^= 1;
        path.write(&broken);
        reject();
    }
    for packet in [b"unrelated archive".as_slice(), b"backup head"] {
        path.write(&damaged);
        path.damage(packet);
        reject();
    }
    // A checksummed but nonconsecutive pair does not identify a predecessor.
    damaged[8..16].copy_from_slice(&5u64.to_be_bytes());
    let checksum = crypto::sha256(&damaged[..56])?;
    damaged[56..88].copy_from_slice(&checksum);
    path.write(&damaged);
    reject();
    Ok(())
}

#[test]
fn independent_handles_publish_exactly_one_successor_and_check_duplicates() -> Result<()> {
    let path = Fixture::new()?;
    let first = LogStore::open(&path.0)?;
    let second = LogStore::open(&path.0)?;
    let old = save(&first, None, b"old")?;
    let shared = put(&first, b"shared")?;
    put(&second, b"shared")?;
    let left = put(&first, b"left")?;
    let right = put(&second, b"right")?;
    let barrier = Barrier::new(2);
    let race = |store: &LogStore, next: &str| {
        barrier.wait();
        store.compare_exchange(GROUP, Some(&old), next)
    };
    let result = std::thread::scope(|scope| {
        let other = scope.spawn(|| race(&first, &left));
        let mine = race(&second, &right);
        (other.join().unwrap(), mine)
    });
    let (winner, loser, retry) = match result {
        (Ok(()), Err(STALE)) => (left, right, second),
        (Err(STALE), Ok(())) => (right, left, first),
        _ => panic!("unexpected publication results {result:?}"),
    };
    assert_eq!(retry.head(GROUP)?.as_ref(), Some(&winner));
    assert_eq!(retry.get_published(&loser), Err(IO));
    assert!(retry.get(&loser).is_ok());
    retry.compare_exchange(GROUP, Some(&winner), &loser)?;
    let reopened = LogStore::open(&path.0)?;
    assert_eq!(reopened.confirmed_head(GROUP)?, Some(loser.clone()));
    assert_eq!(reopened.get(&shared)?, b"shared");
    assert_eq!(
        path.read().windows(6).filter(|w| *w == b"shared").count(),
        1
    );
    reopened.compare_exchange(GROUP, Some(&loser), &old)?;
    assert_eq!(reopened.head(GROUP)?, Some(old));
    reopened.inspect()
}

#[test]
fn interrupted_pointer_write_keeps_a_complete_predecessor_and_never_reuses_the_suffix() -> Result<()>
{
    let path = Fixture::new()?;
    let store = LogStore::open(&path.0)?;
    let first = save(&store, None, b"original")?;
    let second = save(&store, Some(&first), b"previous")?;
    let base = path.read();
    let candidate = save(&store, Some(&second), b"abandoned")?;
    let mut torn = path.read();
    torn[37..88].copy_from_slice(&base[37..88]);
    path.write(&torn);
    assert_eq!(store.head(GROUP), Err(STALE));
    let reopened = LogStore::open(&path.0)?;
    assert_eq!(reopened.confirmed_head(GROUP)?, Some(second.clone()));
    assert_eq!(reopened.backup(GROUP)?.ok_or(IO)?.head(GROUP)?, Some(first));
    assert_eq!(reopened.get(&candidate), Err(IO));
    let next = save(&reopened, Some(&second), b"retry")?;
    let retried = path.read();
    assert_eq!(&torn[88..], &retried[88..torn.len()]);
    assert_eq!(reopened.head(GROUP)?, Some(next));
    reopened.inspect()?;
    path.write(&retried[..retried.len() - 1]);
    assert!(LogStore::open(&path.0).is_err());
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn refused_file_growth_keeps_the_prior_commit_and_a_retryable_draft() -> Result<()> {
    const CHILD: &str = "VAULT_LOG_GROWTH_TEST";
    const TEST: &str =
        "store::log::tests::refused_file_growth_keeps_the_prior_commit_and_a_retryable_draft";
    if std::env::var_os(CHILD).is_none() {
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--test-threads=1"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(child.status.success(), "{child:?}");
        assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
        return Ok(());
    }

    let mut normal = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: only this single-test child changes its own signal disposition and soft file limit.
    unsafe {
        assert_eq!(libc::getrlimit(libc::RLIMIT_FSIZE, &mut normal), 0);
        assert_ne!(libc::signal(libc::SIGXFSZ, libc::SIG_IGN), libc::SIG_ERR);
    }
    let path = Fixture::new()?;
    let store = LogStore::open(&path.0)?;
    let mut prior = None;
    for payload in [b"first packet".as_slice(), b"second packet"] {
        let id = put(&store, payload)?;
        let append = if prior.is_some() {
            path.read().len().next_multiple_of(FIRST_BYTE as usize / 2)
        } else {
            FIRST_BYTE as usize
        };
        let constrained = libc::rlimit {
            rlim_cur: (append + 4).try_into().unwrap(),
            ..normal
        };
        assert!(constrained.rlim_cur < normal.rlim_cur);
        // SAFETY: both limits are initialized and the hard limit stays unchanged.
        let set_limit = |value: &libc::rlimit| unsafe {
            assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, value), 0);
        };
        set_limit(&constrained);
        let result = store.compare_exchange(GROUP, prior.as_deref(), &id);
        set_limit(&normal);
        assert_eq!(result, Err(IO));
        let reopened = LogStore::open(&path.0)?;
        assert_eq!(reopened.confirmed_head(GROUP)?, prior);
        assert_eq!(reopened.get(&id), Err(IO));
        assert_eq!(store.get(&id)?, payload);
        if let Some(old) = prior.as_deref() {
            assert_eq!(reopened.get(old)?, b"first packet");
            assert_eq!(&path.read()[append..], &payload[..4]);
            reopened.inspect()?;
        } else {
            assert!(!path.0.exists());
        }
        store.compare_exchange(GROUP, prior.as_deref(), &id)?;
        let saved = LogStore::open(&path.0)?;
        assert_eq!(saved.confirmed_head(GROUP)?.as_ref(), Some(&id));
        assert_eq!(saved.get(&id)?, payload);
        saved.inspect()?;
        prior = Some(id);
    }
    Ok(())
}

#[test]
fn damaged_staging_never_advances_the_head() -> Result<()> {
    let path = Fixture::new()?;
    let store = LogStore::open(&path.0)?;
    let old = save(&store, None, b"old")?;
    let next = put(&store, b"candidate")?;
    store
        .state()?
        .pending
        .as_mut()
        .unwrap()
        .reader()?
        .set_len(0)
        .unwrap();
    assert!(store.compare_exchange(GROUP, Some(&old), &next).is_err());
    assert_eq!(store.confirmed_head(GROUP)?, Some(old));
    assert_eq!(store.get_published(&next), Err(IO));
    Ok(())
}

#[test]
fn malformed_or_aliased_paths_and_disappearing_files_are_not_fresh_stores() -> Result<()> {
    let path = Fixture::new()?;
    let store = LogStore::open(&path.0)?;
    let id = put(&store, b"first")?;
    for bytes in [&b""[..], b"unrelated", &[0; 9000]] {
        path.write(bytes);
        assert!(LogStore::open(&path.0).is_err());
        assert!(store.compare_exchange(GROUP, None, &id).is_err());
        assert_eq!(path.read(), bytes);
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
    let other = path.0.with_extension("link");
    fs::hard_link(&path.0, &other).unwrap();
    assert!(LogStore::open(&path.0).is_err());
    assert!(store.compare_exchange(GROUP, Some(&id), &id).is_err());
    fs::remove_file(&path.0).unwrap();
    assert_eq!(store.compare_exchange(GROUP, None, &id), Err(STALE));
    assert!(!path.0.exists());
    Ok(())
}

#[test]
fn process_exit_on_each_publication_boundary_preserves_a_complete_commit() -> Result<()> {
    const CASES: &[(bool, &str, bool)] = &[
        (true, "log slot sync", false),
        (true, "log first replace", true),
        (false, "log object staged", false),
        (false, "log append", false),
        (false, "log data sync", false),
        (false, "log read back", false),
        (false, "log slot write", true),
        (false, "log slot sync", true),
        (false, "control", true),
    ];
    const TEST: &str =
        "store::log::tests::process_exit_on_each_publication_boundary_preserves_a_complete_commit";
    crypto::init()?;
    if let Ok(id) = std::env::var("VAULT_LOG_CHILD") {
        let step: usize = std::env::var("VAULT_LOG_STEP").unwrap().parse().unwrap();
        let store = LogStore::open(&Fixture::path(&id)?)?;
        let old = store.head(GROUP)?;
        crate::interruption::stop_at(CASES[step].1);
        save(&store, old.as_deref(), b"candidate")?;
        return Ok(());
    }
    for (step, &(fresh, point, published)) in CASES.iter().enumerate() {
        let id = crypto::identifier();
        let path = Fixture::create(&id)?;
        let (old, prior) = if fresh {
            (None, None)
        } else {
            let store = LogStore::open(&path.0)?;
            let prior = save(&store, None, b"prior")?;
            (Some(save(&store, Some(&prior), b"old")?), Some(prior))
        };
        let result = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST])
            .env("VAULT_LOG_CHILD", id)
            .env("VAULT_LOG_STEP", step.to_string())
            .output()
            .unwrap();
        let expected = if point == "control" {
            0
        } else {
            crate::interruption::EXIT_CODE
        };
        assert_eq!(result.status.code(), Some(expected), "{point}: {result:?}");
        let reopened = LogStore::open(&path.0)?;
        let candidate = crypto::fingerprint(b"candidate")?;
        let (head, previous) = if published {
            (Some(candidate.clone()), old)
        } else {
            assert_eq!(reopened.get(&candidate), Err(IO));
            (old, prior)
        };
        assert_eq!(reopened.confirmed_head(GROUP)?, head, "{point}");
        assert_eq!(
            reopened
                .backup(GROUP)?
                .map(|b| b.head(GROUP))
                .transpose()?
                .flatten(),
            previous
        );
        if head.is_some() {
            reopened.inspect()?;
        }
    }
    Ok(())
}

#[test]
fn intact_checksums_do_not_override_bounds_or_structural_checks() -> Result<()> {
    let path = Fixture::new()?;
    let first = LogStore::open(&path.0)?;
    save(&first, None, b"abc")?;
    let original = path.read();
    let manifest = original.len() - 152;
    let leaf = 8192 + 3;
    let reject = |offset: usize, replacement: &[u8]| -> Result<()> {
        let mut changed = original.clone();
        changed[offset..offset + replacement.len()].copy_from_slice(replacement);
        let page_digest = crypto::sha256(&changed[leaf..manifest])?;
        changed[manifest + 68..manifest + 100].copy_from_slice(&page_digest);
        let manifest_digest = crypto::sha256(&changed[manifest..])?;
        changed[24..56].copy_from_slice(&manifest_digest);
        let slot_digest = crypto::sha256(&changed[..56])?;
        changed[56..88].copy_from_slice(&slot_digest);
        path.write(&changed);
        assert!(LogStore::open(&path.0).is_err(), "offset {offset}");
        assert_eq!(path.read(), changed);
        Ok(())
    };
    reject(0, b"UNKNOWN!")?;
    reject(8, &0u64.to_be_bytes())?;
    reject(16, &u64::MAX.to_be_bytes())?;
    reject(manifest + 8, &[0; 16])?;
    reject(manifest + 56, &u64::MAX.to_be_bytes())?;
    reject(manifest + 64, &u32::MAX.to_be_bytes())?;
    reject(manifest + 100, &0u32.to_be_bytes())?;
    reject(
        manifest + 100,
        &(LogStore::BULK_LIMIT as u32 + 1).to_be_bytes(),
    )?;
    reject(manifest + 104, &8193u64.to_be_bytes())?;
    reject(manifest + 112, &8192u64.to_be_bytes())?;
    reject(leaf, &[2])?;
    reject(leaf + 33, &u64::MAX.to_be_bytes())?;
    reject(leaf + 33, &(leaf as u64).to_be_bytes())?;
    reject(leaf + 41, &0u32.to_be_bytes())?;
    reject(leaf + 41, &u32::MAX.to_be_bytes())?;
    Ok(())
}

#[test]
fn bulk_inserts_split_existing_leaves_and_preserve_pending_reads() -> Result<()> {
    let path = Fixture::new()?;
    let store = LogStore::open(&path.0)?;
    let mut previous = None;
    for count in [40u32, 127, 1024, 1600] {
        for i in 0..count {
            put(&store, &i.to_be_bytes())?;
        }
        let middle = (count / 2).to_be_bytes();
        assert_eq!(store.get(&crypto::fingerprint(&middle)?)?, middle);
        let last = save(&store, previous.as_deref(), &count.to_be_bytes())?;
        previous = Some(last);
    }
    store.inspect()?;
    for i in [0u32, 19, 41, 91, 127, 501, 1025, 1600] {
        let bytes = i.to_be_bytes();
        assert_eq!(store.get_published(&crypto::fingerprint(&bytes)?)?, bytes);
    }
    Ok(())
}

#[test]
fn readers_observe_a_complete_snapshot_across_writes() -> Result<()> {
    let path = Fixture::new()?;
    let writer = LogStore::open(&path.0)?;
    save(&writer, None, &[0])?;
    let reader = LogStore::open(&path.0)?;
    let barrier = Barrier::new(2);
    std::thread::scope(|scope| -> Result<()> {
        let publisher = scope.spawn(|| -> Result<()> {
            barrier.wait();
            for n in 1..=8 {
                let expected = crypto::fingerprint(&[n - 1])?;
                save(&writer, Some(&expected), &[n])?;
            }
            Ok(())
        });
        barrier.wait();
        let mut prior = 0;
        for _ in 0..24 {
            let head = reader.head(GROUP)?.ok_or(IO)?;
            let payload = reader.get_published(&head)?;
            assert_eq!(payload.len(), 1);
            assert!((prior..=8).contains(&payload[0]));
            prior = payload[0];
        }
        publisher.join().unwrap()
    })?;
    assert_eq!(reader.head(GROUP)?, Some(crypto::fingerprint(&[8])?));
    reader.inspect()
}

#[test]
fn confirmation_releases_only_the_selected_draft() -> Result<()> {
    for published in [false, true] {
        let path = Fixture::new()?;
        let store = LogStore::open(&path.0)?;
        let old = save(&store, None, b"old head")?;
        let next = put(&store, b"proposed head")?;
        {
            let mut state = store.state()?;
            let _lock = store.directory.lock()?;
            let prior = state.current(&path.0)?.ok_or(IO)?;
            let (file, length) = platform::writable_regular(&path.0)?;
            let candidate = Commit::append(
                &file,
                length,
                Some((&prior.file, prior.commit)),
                state.pending.as_mut(),
                namespace(GROUP)?,
                crypto::unhex(&next)?,
            )?;
            // Model a lost result on either side of the slot write.
            state.uncertain = Some(candidate);
            if published {
                candidate.publish(&file)?;
            }
            platform::close(file)?;
        }
        let selected = if published { &next } else { &old };
        assert_eq!(store.confirmed_head(GROUP)?.as_ref(), Some(selected));
        assert_eq!(store.state()?.pending.is_some(), !published);
        assert!(store.state()?.uncertain.is_none());
        if !published {
            assert_eq!(store.get_published(&next), Err(IO));
            store.compare_exchange(GROUP, Some(&old), &next)?;
        }
        assert_eq!(store.get_published(&next)?, b"proposed head");
        store.inspect()?;
    }
    Ok(())
}

fn small_bulk(path: &Path, rows: usize) -> Result<LogStore> {
    let store = LogStore::create_bulk(path)?;
    store.state()?.bulk_run = Some(rows);
    Ok(store)
}

fn temporary_files(path: &Fixture) -> Vec<PathBuf> {
    fs::read_dir(path.0.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|name| name.extension().is_some_and(|ext| ext == "pending"))
        .collect()
}

#[test]
fn bulk_creation_spills_only_after_a_full_run_and_matches_ordinary_bytes() -> Result<()> {
    let path = Fixture::new()?;
    let ordinary = Fixture::new()?;
    let bulk = small_bulk(&path.0, 257)?;
    let normal = LogStore::open(&ordinary.0)?;
    let first = put(&bulk, &0u32.to_be_bytes())?;
    for i in 1u32..257 {
        put(&bulk, &i.to_be_bytes())?;
    }
    put(&bulk, &0u32.to_be_bytes())?;
    assert!(!bulk.state()?.pending.as_ref().unwrap().has_runs());
    put(&bulk, &257u32.to_be_bytes())?;
    {
        let state = bulk.state()?;
        let pending = state.pending.as_ref().unwrap();
        assert!(pending.has_runs());
        assert_eq!(pending.objects.len(), 1);
        assert_eq!(pending.len(), 258);
    }
    for i in 258u32..2000 {
        put(&bulk, &i.to_be_bytes())?;
    }
    for i in (0u32..2000).rev() {
        let bytes = i.to_be_bytes();
        let id = put(&normal, &bytes)?;
        assert_eq!(bulk.get(&id)?, bytes);
    }
    assert_eq!(bulk.get_published(&first), Err(IO));
    put(&bulk, &0u32.to_be_bytes())?;
    assert_eq!(bulk.state()?.pending.as_ref().unwrap().len(), 2000);
    assert!(!path.0.exists());
    normal.compare_exchange(GROUP, None, &first)?;
    bulk.compare_exchange(GROUP, None, &first)?;
    assert_eq!(path.read(), ordinary.read());
    assert!(temporary_files(&path).is_empty());
    assert!(bulk.state()?.bulk_run.is_none());
    assert!(bulk.backup(GROUP)?.is_none());
    let next = save(&bulk, Some(&first), b"ordinary follow-up")?;
    let reopened = LogStore::open(&path.0)?;
    assert_eq!(reopened.confirmed_head(GROUP)?, Some(next.clone()));
    let backup = reopened.backup(GROUP)?.ok_or(IO)?;
    assert_eq!(backup.head(GROUP)?, Some(first));
    assert_eq!(backup.get(&next), Err(IO));
    reopened.inspect()
}

#[test]
#[ignore = "stages 262,145 packets and verifies every packet after reopening"]
fn bulk_spill_at_production_limit_round_trips_every_packet() -> Result<()> {
    let path = Fixture::new()?;
    let store = LogStore::create_bulk(&path.0)?;
    let limit = LogStore::STAGING_LIMIT as u32;
    let packet = |i: u32| {
        let [_, a, b, c] = i.to_be_bytes();
        [a, b, c]
    };
    for i in 0..limit {
        put(&store, &packet(i))?;
    }
    assert!(!store.state()?.pending.as_ref().unwrap().has_runs());
    let head = put(&store, &packet(limit))?;
    {
        let state = store.state()?;
        let pending = state.pending.as_ref().unwrap();
        assert!(pending.has_runs());
        assert_eq!(pending.len(), LogStore::STAGING_LIMIT + 1);
        assert_eq!(pending.objects.len(), 1);
    }
    store.compare_exchange(GROUP, None, &head)?;
    drop(store);
    assert!(temporary_files(&path).is_empty());
    let reopened = LogStore::open(&path.0)?;
    assert_eq!(reopened.head(GROUP)?, Some(head));
    reopened.inspect()?;
    // Check every address through one captured index, avoiding a fresh file open per packet.
    let snapshot = reopened.snapshot()?.ok_or(IO)?;
    for i in 0..=limit {
        let bytes = packet(i);
        let id = crypto::sha256(&bytes)?;
        assert_eq!(
            snapshot.commit.get(&snapshot.file, &id)?,
            bytes,
            "packet {i}"
        );
    }
    Ok(())
}

#[test]
fn bulk_capacity_counts_distinct_packets_and_rejection_preserves_all_runs() -> Result<()> {
    assert_eq!(LogStore::STAGING_LIMIT, 262_144);
    assert_eq!(LogStore::BULK_LIMIT, 33_554_432);
    let path = Fixture::new()?;
    let store = small_bulk(&path.0, 2)?;
    for i in 0u32..256 {
        put(&store, &i.to_be_bytes())?;
    }
    assert_eq!(put(&store, b"excess"), Err(vault_base::UNSUPPORTED));
    let first = put(&store, &0u32.to_be_bytes())?;
    put(&store, &255u32.to_be_bytes())?;
    assert_eq!(store.state()?.pending.as_ref().unwrap().len(), 256);
    store.compare_exchange(GROUP, None, &first)?;
    assert_eq!(store.get(&first)?, 0u32.to_be_bytes());
    assert!(temporary_files(&path).is_empty());
    store.inspect()
}

#[test]
fn a_bulk_writer_cannot_append_to_a_destination_claimed_by_another_handle() -> Result<()> {
    let path = Fixture::new()?;
    let draft = small_bulk(&path.0, 1)?;
    let next = put(&draft, b"draft")?;
    put(&draft, b"spill")?;
    let live = LogStore::open(&path.0)?;
    let old = save(&live, None, b"winner")?;
    let before = path.read();
    assert!(matches!(LogStore::create_bulk(&path.0), Err(STALE)));
    for expected in [None, Some(old.as_str())] {
        assert_eq!(draft.compare_exchange(GROUP, expected, &next), Err(STALE));
    }
    assert_eq!(live.get(&next), Err(IO));
    assert_eq!(path.read(), before);
    drop(draft);
    assert!(temporary_files(&path).is_empty());
    Ok(())
}

#[test]
fn damaged_spill_blocks_or_payloads_prevent_the_first_publication() -> Result<()> {
    for damage_index in [true, false] {
        let path = Fixture::new()?;
        let store = small_bulk(&path.0, 257)?;
        for i in 0u32..257 {
            put(&store, &i.to_be_bytes())?;
        }
        let next = put(&store, b"candidate")?;
        store.state()?.pending.as_mut().unwrap().reader()?;
        if damage_index {
            let metadata = temporary_files(&path)
                .into_iter()
                .find(|path| fs::metadata(path).unwrap().len() == 257 * 44)
                .unwrap();
            let mut bytes = fs::read(&metadata).unwrap();
            *bytes.last_mut().unwrap() ^= 1;
            fs::write(metadata, bytes).unwrap();
        } else {
            store
                .state()?
                .pending
                .as_mut()
                .unwrap()
                .reader()?
                .set_len(0)
                .unwrap();
        }
        assert!(store.compare_exchange(GROUP, None, &next).is_err());
        assert!(!path.0.exists());
        assert_eq!(store.confirmed_head(GROUP)?, None);
        drop(store);
        assert!(temporary_files(&path).is_empty());
    }
    Ok(())
}

#[test]
fn verified_copy_and_rotation_reread_spilled_packets_before_publication() -> Result<()> {
    use crate::scoped::{GroupKey, Id, IndexedGroup, Record, Search, SigningKey, Writers};

    let source_path = Fixture::new()?;
    let copy_path = Fixture::new()?;
    let rotated_path = Fixture::new()?;
    let source = LogStore::open(&source_path.0)?;
    let key = GroupKey::generate(Id::random()?, Id::random()?)?;
    let owner = SigningKey::generate()?;
    let writers = Writers::new(1, vec![owner.writer()])?;
    let mut group = IndexedGroup::new(key.clone(), writers.clone());
    let mut row = Record::new(Search::new("Synthetic bulk copy"))?;
    let field = row.add_field("field", b"synthetic value")?;
    group.put(&source, &owner, &row)?;
    let pin = group.save(&source, &owner)?;

    let copy = small_bulk(&copy_path.0, 2)?;
    assert_eq!(group.copy_verified(&source, &copy)?.records, 1);
    copy.inspect()?;
    let copied = IndexedGroup::open(&copy, key, writers, pin)?;
    let destination = small_bulk(&rotated_path.0, 2)?;
    let next = SigningKey::generate()?;
    let rotated = copied.rotate_into(
        &copy,
        &destination,
        Writers::new(2, vec![next.writer()])?,
        &next,
        |_| Ok(()),
        |_, key| Ok(key.clone()),
    )?;
    destination.inspect()?;
    assert_eq!(rotated.scope().generation, 2);
    assert_eq!(
        rotated.read(&destination, row.id())?.value(field)?,
        b"synthetic value"
    );
    assert_eq!(rotated.check_all(&destination, |_| panic!())?.issues, 0);
    Ok(())
}
