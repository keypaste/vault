use super::*;
use crate::shop::PASSWORD;
use std::fs::TryLockError;
use std::os::unix::fs::{DirBuilderExt, symlink};
use std::process::{self, Command};
use std::sync::Barrier;

struct Fixture {
    root: PathBuf,
    current: PathBuf,
    backup: PathBuf,
}

impl Fixture {
    fn new() -> Result<Self> {
        let vault = Vault::new()?;
        let root = std::env::temp_dir().join(format!("vault-recovery-{}", vault.id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let fixture = Self {
            current: root.join("current"),
            backup: root.join("backup"),
            root,
        };
        vault.save_as(&fixture.current, PASSWORD)?;
        Ok(fixture)
    }

    fn open(&self) -> Result<LocalVault> {
        LocalVault::open(&self.current, PASSWORD)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
fn repeated_saves_retain_distinct_copies_and_recovery_pins_the_reviewed_bytes() -> Result<()> {
    let f = Fixture::new()?;
    let mut editor = f.open()?;
    let initial = fs::read(&f.current).unwrap();
    let record = editor.vault_mut().create_record("First edit")?;
    assert_eq!(editor.version(), crypto::fingerprint(&initial)?);
    editor.commit(&f.backup, PASSWORD)?;
    let first = fs::read(&f.current).unwrap();
    assert_eq!(editor.version(), crypto::fingerprint(&first)?);
    editor.vault_mut().retitle(&record, "Second edit")?;
    assert_eq!(editor.commit(&f.backup, PASSWORD), Err("output_exists"));
    let second_backup = f.root.join("second-backup");
    editor.commit(&second_backup, PASSWORD)?;
    drop(editor);
    assert_eq!(fs::read(&f.backup).unwrap(), initial);
    assert_eq!(fs::read(&second_backup).unwrap(), first);
    let current = fs::read(&f.current).unwrap();
    assert_ne!(current, first);
    assert_ne!(
        f.open()?.vault().target(&record.owner)?.current,
        record.current
    );

    let review = LocalVault::open(&second_backup, PASSWORD)?;
    assert_eq!(
        review.vault().target(&record.owner)?.current,
        record.current
    );
    let version = review.version().to_owned();
    let other = f.root.join("same-document");
    review.vault().save_as(&other, PASSWORD)?;
    drop(review);
    let output = f.root.join("recovered");
    assert_eq!(recover(&other, &version, &output, PASSWORD), Err(STALE));
    let mut damaged = first.clone();
    damaged[crypto::HEADER] ^= 1;
    fs::write(&other, &damaged).unwrap();
    assert_eq!(
        recover(&other, &crypto::fingerprint(&damaged)?, &output, PASSWORD),
        Err("authentication_or_crypto_failed")
    );
    assert!(!output.exists());
    assert_eq!(
        recover(&second_backup, &version, &f.current, PASSWORD),
        Err("output_exists")
    );
    recover(&second_backup, &version, &output, PASSWORD)?;
    assert_eq!(fs::read(&output).unwrap(), first);
    assert_eq!(fs::read(&f.current).unwrap(), current);
    for path in [&f.current, &f.backup, &second_backup, &output] {
        let meta = fs::metadata(path).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
        assert_eq!(meta.nlink(), 1);
    }
    Ok(())
}

#[test]
fn rejects_password_and_vault_switches_aliases_and_unrelated_directories() -> Result<()> {
    let f = Fixture::new()?;
    let initial = fs::read(&f.current).unwrap();
    let mut editor = f.open()?;
    let alias = f.root.join("alias");
    symlink(&f.current, &alias).unwrap();
    assert_eq!(
        LocalVault::open(&alias, PASSWORD).err(),
        Some("unsafe_file")
    );
    assert_eq!(editor.commit(&alias, PASSWORD), Err("output_exists"));
    assert!(alias.is_symlink());
    fs::remove_file(&alias).unwrap();
    fs::hard_link(&f.current, &alias).unwrap();
    assert_eq!(f.open().err(), Some("unsafe_file"));
    assert_eq!(editor.commit(&f.backup, PASSWORD), Err("unsafe_file"));
    fs::remove_file(&alias).unwrap();
    fs::create_dir(&alias).unwrap();
    assert_eq!(
        editor.commit(&alias.join("before"), PASSWORD),
        Err("different_backup_directory")
    );
    assert_eq!(
        editor.commit(&f.backup, b"unintended change"),
        Err("authentication_or_crypto_failed")
    );
    *editor.vault_mut() = Vault::new()?;
    assert_eq!(editor.commit(&f.backup, PASSWORD), Err("wrong_vault"));
    assert_eq!(fs::read(&f.current).unwrap(), initial);
    assert!(!f.backup.exists());
    Ok(())
}

#[test]
fn late_backup_collision_and_damaged_stage_never_replace_the_original() -> Result<()> {
    let f = Fixture::new()?;
    let initial = fs::read(&f.current).unwrap();
    let mut editor = f.open()?;
    editor.vault_mut().create_record("Pending")?;
    let collision = editor.commit_with(&f.backup, PASSWORD, |step| {
        if step == Step::Staged {
            fs::write(&f.backup, b"existing").unwrap();
        }
        Ok(())
    });
    assert_eq!(collision, Err("output_exists"));
    assert_eq!(fs::read(&f.backup).unwrap(), b"existing");
    fs::remove_file(&f.backup).unwrap();
    let damaged = editor.commit_with(&f.backup, PASSWORD, |step| {
        if step == Step::BackedUp {
            let stage = fs::read_dir(&f.root)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .find(|path| path.extension().is_some_and(|ext| ext == "replacement"))
                .unwrap();
            fs::write(stage, b"damaged").unwrap();
        }
        Ok(())
    });
    assert_eq!(damaged, Err(STALE));
    assert_eq!(fs::read(&f.current).unwrap(), initial);
    assert_eq!(fs::read(&f.backup).unwrap(), initial);
    assert_eq!(fs::read_dir(&f.root).unwrap().count(), 2);
    Ok(())
}

#[test]
fn concurrent_editors_have_one_winner_even_for_unrelated_edits() -> Result<()> {
    let f = Fixture::new()?;
    let initial = fs::read(&f.current).unwrap();
    let barrier = Barrier::new(2);
    let mut left = f.open()?;
    let mut right = f.open()?;
    let left_record = left.vault_mut().create_record("Left")?;
    let right_record = right.vault_mut().create_record("Right")?;
    let other = f.root.join("other");
    let (a, b) = std::thread::scope(|scope| {
        let first = scope.spawn(|| {
            barrier.wait();
            left.commit(&f.backup, PASSWORD)
        });
        barrier.wait();
        let second = right.commit(&other, PASSWORD);
        (first.join().unwrap(), second)
    });
    let (winner, saved, unused) = match (a, b) {
        (Ok(()), Err(STALE)) => (left_record, &f.backup, &other),
        (Err(STALE), Ok(())) => (right_record, &other, &f.backup),
        result => panic!("unexpected writer results {result:?}"),
    };
    assert_eq!(fs::read(saved).unwrap(), initial);
    assert!(!unused.exists());
    let reopened = f.open()?;
    assert_eq!(
        reopened.vault().target(&winner.owner)?.current,
        winner.current
    );
    assert_eq!(reopened.vault().snapshot.vault.records.len(), 1);
    Ok(())
}

#[test]
fn swapping_in_an_older_draft_of_the_same_vault_fails_before_staging() -> Result<()> {
    let f = Fixture::new()?;
    let mut editor = f.open()?;
    let mut older = f.open()?;
    editor.vault_mut().create_record("Published")?;
    older.vault_mut().create_record("Stale")?;
    editor.commit(&f.backup, PASSWORD)?;
    let published = fs::read(&f.current).unwrap();
    std::mem::swap(editor.vault_mut(), older.vault_mut());
    let backup = f.root.join("unused");
    let result = editor.commit_with(&backup, PASSWORD, |_| panic!("staged a stale draft"));
    assert_eq!(result, Err(STALE));
    assert_eq!(fs::read(&f.current).unwrap(), published);
    assert!(!backup.exists());
    Ok(())
}

#[test]
fn error_after_rename_requires_reopening() -> Result<()> {
    let f = Fixture::new()?;
    let mut editor = f.open()?;
    let before = editor.version().to_owned();
    let record = editor.vault_mut().create_record("Already published")?;
    let result = editor.commit_with(&f.backup, PASSWORD, |step| {
        if step == Step::Renamed {
            Err(IO)
        } else {
            Ok(())
        }
    });
    assert_eq!(result, Err(COMMIT_UNCERTAIN));
    assert_eq!(editor.version(), before);
    assert_eq!(editor.commit(&f.backup, PASSWORD), Err(COMMIT_UNCERTAIN));
    assert_eq!(LocalVault::open(&f.backup, PASSWORD)?.version(), before);
    assert_eq!(
        f.open()?.vault().target(&record.owner)?.current,
        record.current
    );
    Ok(())
}

// Exit without running Rust destructors. A separate process probes the lock at each boundary.
#[test]
fn interrupted_commits() -> Result<()> {
    const POINT: &str = "VAULT_RECOVERY_TEST_POINT";
    let child = |root: &Path, point: &str, code| {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "recovery::tests::interrupted_commits"])
            .current_dir(root)
            .env(POINT, point)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{output:?}");
    };
    if let Ok(point) = std::env::var(POINT) {
        let root = std::env::current_dir().unwrap();
        let temp = fs::canonicalize(std::env::temp_dir()).unwrap();
        let id = root
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix("vault-recovery-"))
            .ok_or("invalid_test_directory")?;
        if root.parent() != Some(&temp)
            || id.len() != 32
            || !id.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("invalid_test_directory");
        }
        let stop = match point.as_str() {
            "Staged" => Step::Staged,
            "BackedUp" => Step::BackedUp,
            "Renamed" => Step::Renamed,
            "probe" => {
                let dir = File::open(".").unwrap();
                assert!(matches!(dir.try_lock(), Err(TryLockError::WouldBlock)));
                process::exit(71);
            }
            _ => return Err("invalid_test_point"),
        };
        let mut editor = LocalVault::open(Path::new("current"), PASSWORD)?;
        assert_eq!(editor.vault().id(), id);
        editor.vault_mut().create_record("Edited")?;
        editor.commit_with(Path::new("backup"), PASSWORD, |step| {
            if step == stop {
                child(Path::new("."), "probe", 71);
                process::exit(72);
            }
            Ok(())
        })?;
        panic!("missed interruption");
    }

    for step in [Step::Staged, Step::BackedUp, Step::Renamed] {
        let f = Fixture::new()?;
        let initial = fs::read(&f.current).unwrap();
        child(&f.root, &format!("{step:?}"), 72);
        File::open(&f.root).unwrap().try_lock().unwrap();
        let reopened = f.open()?;
        if step == Step::Renamed {
            assert_eq!(reopened.vault().snapshot.vault.records.len(), 1);
            let output = f.root.join("restored");
            recover(
                &f.backup,
                &crypto::fingerprint(&initial)?,
                &output,
                PASSWORD,
            )?;
            assert_eq!(fs::read(output).unwrap(), initial);
        } else {
            assert_eq!(fs::read(&f.current).unwrap(), initial);
        }
        if step == Step::Staged {
            assert!(!f.backup.exists());
        } else {
            assert_eq!(fs::read(&f.backup).unwrap(), initial);
        }
    }
    Ok(())
}
