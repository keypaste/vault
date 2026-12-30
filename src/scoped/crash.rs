//! Terminate a real child writer between syscalls. Nothing in this module is present in a library build.
use super::{Checkpoint, DirectoryStore, Factors, Id, OwnedVault, Prepared, Record, Search, Store};
use crate::{IO, Result, platform};
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
use std::{
    cell::Cell,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

thread_local! {static REMAINING: Cell<Option<usize>> = const {Cell::new(None)};}

#[cfg(unix)]
fn interrupt(point: &str) -> ! {
    // SAFETY: this isolated child terminates only itself without running Rust destructors.
    unsafe {
        libc::kill(libc::getpid(), libc::SIGKILL);
    }
    panic!("failed to stop at {point}");
}

#[cfg(windows)]
const INTERRUPTED: i32 = 73;

#[cfg(windows)]
fn interrupt(_: &str) -> ! {
    // Skip Rust destructors and distinguish this stop from a test failure.
    std::process::exit(INTERRUPTED)
}

pub(crate) fn hit(point: &str) {
    if let Some(n) = REMAINING.get() {
        if n == 1 {
            interrupt(point);
        }
        REMAINING.set(Some(n - 1));
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Fixture {
    owner: Id,
    vault: Id,
    group: Id,
    record: Id,
    field: Id,
    file: Id,
    first: Checkpoint,
    old: Checkpoint,
}

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn factors() -> Factors<'static> {
    Factors::password(b"Invented for the process restart test")
}

fn fixture(store: &dyn Store) -> Result<Fixture> {
    let owner = Id::random()?;
    let vault = Id::random()?;
    let (mut root, group) = OwnedVault::create(store, owner, vault, &factors())?;
    let first = root.publish()?;
    let (writer, mut groups) = root.unlock(&factors(), &[group])?;
    let mut row = Record::new(Search::new("original"))?;
    let record = row.id();
    let field = row.add_field("value", b"original")?;
    let file = groups[0].attach(&root, &writer, &mut row, "file", b"original")?;
    groups[0].put(&root, &writer, &row)?;
    let old = root.save(&mut groups[0], &writer)?;
    Ok(Fixture {
        owner,
        vault,
        group,
        record,
        field,
        file,
        first,
        old,
    })
}

fn child(path: &Path, at: usize) -> Result<()> {
    let src: Fixture = serde_json::from_slice(&fs::read(path.join("fixture")).unwrap()).unwrap();
    let store = DirectoryStore::open(&path.join("vault"))?;
    let journal = |prepared: Prepared| {
        let final_path = path.join("proposal");
        let bytes = serde_json::to_vec(&prepared).unwrap();
        let staged = crate::storage::stage(&final_path, &bytes)?;
        assert_eq!(fs::read(&staged.path).unwrap(), bytes);
        hit("checked proposal");
        staged.replace(&final_path).map_err(|_| IO)?;
        hit("published proposal");
        #[cfg(unix)]
        fs::File::open(path)
            .and_then(|d| d.sync_all())
            .map_err(|_| IO)?;
        #[cfg(windows)]
        assert_eq!(fs::read(&final_path).unwrap(), bytes);
        hit("saved proposal");
        Ok(())
    };
    let mut root = OwnedVault::open(&store, src.owner, src.vault, src.old)?;
    root.journal(&journal);
    let (writer, mut groups) = root.unlock(&factors(), &[src.group])?;
    let group = &mut groups[0];
    let mut row = group.read(&root, src.record)?;
    row.set_value(src.field, b"changed")?;
    row.set_search(Search::new("changed"))?;
    REMAINING.set(Some(at));
    group.replace_file(&root, &writer, &mut row, src.file, b"changed")?;
    group.put(&root, &writer, &row)?;
    root.save(group, &writer)?;
    assert_eq!(REMAINING.take(), Some(1));
    Ok(())
}

fn verify(s: &dyn Store, src: &Fixture, pin: Checkpoint) -> Result<()> {
    let root = OwnedVault::open(s, src.owner, src.vault, pin)?;
    let (_, groups) = root.unlock(&factors(), &[src.group])?;
    let group = &groups[0];
    if pin == src.first {
        assert!(group.is_empty());
    } else {
        let expected = if pin == src.old {
            "original"
        } else {
            "changed"
        };
        assert_eq!(group.search(&root, expected)?, vec![src.record]);
        let row = group.read(&root, src.record)?;
        assert_eq!(row.value(src.field)?, expected.as_bytes());
        assert_eq!(
            group.read_file(&root, &row, src.file)?.as_slice(),
            expected.as_bytes()
        );
        if s.historical() {
            assert_eq!(
                group.with_value(
                    &root,
                    src.record,
                    row.revision().unwrap(),
                    src.field,
                    |_| ()
                ),
                Err(crate::recovery::STALE)
            );
        }
        let checked = group.check_all(&root, |issue| panic!("{issue:?}"))?;
        let count = if pin == src.old { 1 } else { 2 };
        assert_eq!(
            (checked.records, checked.revisions, checked.files),
            (1, count, count)
        );
    }
    Ok(())
}

#[test]
fn whole_save_survives_each_process_termination() -> Result<()> {
    // Replacement precedes directory sync on Unix and destination readback on Windows.
    const STEPS: usize = 6;
    // File, record, index and catalog precede the journal, backup and head.
    const JOURNAL_REPLACED: usize = 5 * STEPS - 1;
    const BACKUP_REPLACED: usize = 6 * STEPS - 1;
    const HEAD_REPLACED: usize = 7 * STEPS - 1;
    const CUTS: usize = 7 * STEPS;
    let directory = |id: Id| std::env::temp_dir().join(format!("save-{}", id.hex()));
    if let Ok(writer) = std::env::var("VAULT_TEST_WRITER") {
        let at: usize = std::env::var("VAULT_TEST_BOUNDARY")
            .unwrap()
            .parse()
            .unwrap();
        assert!((1..=CUTS + 1).contains(&at));
        return child(&directory(Id::parse(&writer)?).join(at.to_string()), at);
    }
    let id = Id::random()?;
    let dir = Scratch(directory(id));
    platform::create_test_dir(&dir.0);
    let original = dir.0.join("original");
    platform::create_test_dir(&original);
    let src = fixture(&DirectoryStore::open(&original)?)?;
    for boundary in 1..=CUTS + 1 {
        let trial = dir.0.join(boundary.to_string());
        let path = trial.join("vault");
        platform::create_test_dir(&trial);
        platform::create_test_dir(&path);
        fs::write(trial.join("fixture"), serde_json::to_vec(&src).unwrap()).unwrap();
        for entry in fs::read_dir(&original).unwrap() {
            let entry = entry.unwrap();
            fs::copy(entry.path(), path.join(entry.file_name())).unwrap();
        }
        let run = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "scoped::crash::whole_save_survives_each_process_termination",
                "--test-threads=1",
            ])
            .env("VAULT_TEST_WRITER", id.hex())
            .env("VAULT_TEST_BOUNDARY", boundary.to_string())
            .output()
            .unwrap();
        if boundary <= CUTS {
            #[cfg(unix)]
            assert_eq!(
                run.status.signal(),
                Some(libc::SIGKILL),
                "cut {boundary}: {run:?}"
            );
            #[cfg(windows)]
            assert_eq!(
                run.status.code(),
                Some(INTERRUPTED),
                "cut {boundary}: {run:?}"
            );
        } else {
            assert!(run.status.success(), "{run:?}");
        }

        let store = DirectoryStore::open(&path)?;
        let proposal = trial.join("proposal");
        let published = proposal.try_exists().unwrap();
        assert_eq!(published, boundary >= JOURNAL_REPLACED, "cut {boundary}");
        let pin = if published {
            let prepared: Prepared = serde_json::from_slice(&fs::read(proposal).unwrap()).unwrap();
            assert_eq!(
                (prepared.namespace, prepared.base),
                (src.vault, Some(src.old))
            );
            assert!(![src.first, src.old].contains(&prepared.candidate));
            prepared.observed(&store)?.unwrap()
        } else {
            src.old
        };
        assert_eq!(pin == src.old, boundary < HEAD_REPLACED, "cut {boundary}");
        verify(&store, &src, pin)?;
        let backup = store.backup(&src.vault.hex())?.ok_or(IO)?;
        let previous = if boundary >= BACKUP_REPLACED {
            src.old
        } else {
            src.first
        };
        verify(&backup, &src, previous)?;
        fs::remove_dir_all(&trial).unwrap();
    }
    Ok(())
}

#[test]
fn portable_root_opens_in_a_clean_reader_process() -> Result<()> {
    if let Some(path) = std::env::var_os("VAULT_TEST_CLEAN_COPY") {
        let path = PathBuf::from(path);
        let src: Fixture = serde_json::from_slice(&fs::read(path.join("ids")).unwrap()).unwrap();
        let imported = DirectoryStore::open(&path.join("destination"))?;
        assert!(imported.get(&src.first.address()).is_err());
        return verify(&imported, &src, src.old);
    }
    let dir = Scratch(std::env::temp_dir().join(format!("copy-{}", Id::random()?.hex())));
    platform::create_test_dir(&dir.0);
    let destination = dir.0.join("destination");
    platform::create_test_dir(&destination);
    {
        let source = super::testing::Memory::default();
        let src = fixture(&source)?;
        let root = OwnedVault::open(&source, src.owner, src.vault, src.old)?;
        let imported = DirectoryStore::open(&destination)?;
        assert_eq!(root.copy_to(&imported, &factors())?, src.old);
        fs::write(dir.0.join("ids"), serde_json::to_vec(&src).unwrap()).unwrap();
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "scoped::crash::portable_root_opens_in_a_clean_reader_process",
            "--test-threads=1",
        ])
        .env("VAULT_TEST_CLEAN_COPY", &dir.0)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    Ok(())
}
