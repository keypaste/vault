//! Terminate a real child writer between syscalls. Nothing in this module is present in a library build.
use super::{
    Checkpoint, DirectoryStore, Factors, Group, Id, OwnedVault, Prepared, Record, Search,
    SigningKey, Store,
};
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

#[derive(serde::Serialize, serde::Deserialize, PartialEq, Eq)]
enum Operation {
    Save,
    ChangePassword,
}

const VALUES: [[&str; 2]; 2] = [["original", "changed"], ["second before", "second after"]];

#[derive(serde::Serialize, serde::Deserialize)]
struct Item {
    group: Id,
    record: Id,
    field: Id,
    file: Id,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Fixture {
    operation: Operation,
    owner: Id,
    vault: Id,
    items: Vec<Item>,
    previous: Checkpoint,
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

fn replacement() -> Factors<'static> {
    Factors::password(b"Replacement for the process restart test")
}

fn attachment(value: &str) -> Vec<u8> {
    format!("file for {value}").into_bytes()
}

fn edit(
    root: &mut OwnedVault<'_>,
    group: &mut Group,
    writer: &SigningKey,
    item: &Item,
    value: &str,
) -> Result<Checkpoint> {
    let mut row = group.read(root, item.record)?;
    row.set_value(item.field, value.as_bytes())?;
    row.set_search(Search::new(value))?;
    group.replace_file(root, writer, &mut row, item.file, &attachment(value))?;
    group.put(root, writer, &row)?;
    root.save(group, writer)
}

fn fixture(store: &dyn Store, operation: Operation) -> Result<Fixture> {
    let owner = Id::random()?;
    let vault = Id::random()?;
    let (mut root, group) = OwnedVault::create(store, owner, vault, &factors())?;
    let mut previous = root.publish()?;
    let mut ids = vec![group];
    if operation == Operation::ChangePassword {
        ids.push(root.add_group(&factors())?);
    }
    let (writer, groups) = root.unlock(&factors(), &ids)?;
    let mut items = Vec::new();
    for (mut group, [before, after]) in groups.into_iter().zip(VALUES) {
        let mut row = Record::new(Search::new(before))?;
        let item = Item {
            group: group.scope().group,
            record: row.id(),
            field: row.add_field("value", before.as_bytes())?,
            file: group.attach(&root, &writer, &mut row, "file", &attachment(before))?,
        };
        group.put(&root, &writer, &row)?;
        let saved = root.save(&mut group, &writer)?;
        if operation == Operation::ChangePassword {
            previous = saved;
            edit(&mut root, &mut group, &writer, &item, after)?;
        }
        items.push(item);
    }
    assert_eq!(items.len(), ids.len());
    Ok(Fixture {
        operation,
        owner,
        vault,
        items,
        previous,
        old: root.checkpoint().unwrap(),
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
    REMAINING.set(Some(at));
    let saved = match src.operation {
        Operation::Save => {
            let item = &src.items[0];
            let (writer, mut groups) = root.unlock(&factors(), &[item.group])?;
            edit(&mut root, &mut groups[0], &writer, item, VALUES[0][1])?
        }
        Operation::ChangePassword => root.change_password(&factors(), &replacement())?,
    };
    assert_eq!(REMAINING.take(), Some(1));
    let proposal: Prepared =
        serde_json::from_slice(&fs::read(path.join("proposal")).unwrap()).unwrap();
    assert_eq!(saved, proposal.candidate);
    assert_eq!(root.checkpoint(), Some(saved));
    Ok(())
}

fn verify(s: &dyn Store, src: &Fixture, pin: Checkpoint) -> Result<()> {
    let root = OwnedVault::open(s, src.owner, src.vault, pin)?;
    let ids: Vec<_> = src.items.iter().map(|item| item.group).collect();
    assert_eq!(root.groups().count(), ids.len());
    let rotated =
        src.operation == Operation::ChangePassword && ![src.previous, src.old].contains(&pin);
    let (accepted, rejected) = if rotated {
        (replacement(), factors())
    } else {
        (factors(), replacement())
    };
    if src.operation == Operation::ChangePassword {
        assert!(root.unlock(&rejected, &ids).is_err());
    }
    let (writer, groups) = root.unlock(&accepted, &ids)?;
    assert_eq!(writer.writer(), pin.writer());
    assert_eq!(groups.len(), ids.len());
    for (i, (group, item)) in groups.iter().zip(&src.items).enumerate() {
        assert_eq!(group.scope().group, item.group);
        assert_eq!(group.scope().generation, if rotated { 2 } else { 1 });
        let count = match src.operation {
            Operation::Save if pin == src.previous => {
                assert!(group.is_empty());
                continue;
            }
            Operation::Save if pin == src.old => 1,
            // The predecessor predates just the second group's final edit.
            Operation::ChangePassword if pin == src.previous && i == 1 => 1,
            _ => 2,
        };
        let history = group.history(&root, item.record)?;
        assert_eq!(history.len(), count - 1);
        let check = |row: &Record, expected: &str| -> Result<()> {
            assert_eq!(row.value(item.field)?, expected.as_bytes());
            assert_eq!(
                group.read_file(&root, row, item.file)?.as_slice(),
                attachment(expected)
            );
            Ok(())
        };
        if let Some(&prior) = history.first() {
            check(
                &group.read_version(&root, item.record, prior)?,
                VALUES[i][0],
            )?;
        }
        let current = VALUES[i][count - 1];
        assert_eq!(group.search(&root, current)?, vec![item.record]);
        let row = group.read(&root, item.record)?;
        check(&row, current)?;
        if s.historical() {
            assert_eq!(
                group.with_value(
                    &root,
                    item.record,
                    row.revision().unwrap(),
                    item.field,
                    |_| ()
                ),
                Err(crate::recovery::STALE)
            );
        }
        let checked = group.check_all(&root, |issue| panic!("{issue:?}"))?;
        assert_eq!(
            (checked.records, checked.revisions, checked.files),
            (1, count, count)
        );
    }
    Ok(())
}

#[test]
fn whole_save_survives_each_process_termination() -> Result<()> {
    restarts(
        "scoped::crash::whole_save_survives_each_process_termination",
        Operation::Save,
    )
}

#[test]
fn password_change_survives_process_termination_across_groups() -> Result<()> {
    restarts(
        "scoped::crash::password_change_survives_process_termination_across_groups",
        Operation::ChangePassword,
    )
}

fn restarts(test: &str, operation: Operation) -> Result<()> {
    // Replacement precedes directory sync on Unix and destination readback on Windows.
    const STEPS: usize = 6;
    // A password change stages two files, two records and one index per group.
    const STAGED_GROUP: usize = 5 * STEPS;
    let catalog = match operation {
        Operation::Save => 4 * STEPS,
        Operation::ChangePassword => 2 * STAGED_GROUP + STEPS,
    };
    let journal = catalog + STEPS - 1;
    let backup = journal + STEPS;
    let head = backup + STEPS;
    let control = head + 2;
    let directory = |id: Id| std::env::temp_dir().join(format!("save-{}", id.hex()));
    if let Ok(writer) = std::env::var("VAULT_TEST_WRITER") {
        let at: usize = std::env::var("VAULT_TEST_BOUNDARY")
            .unwrap()
            .parse()
            .unwrap();
        assert!((1..=control).contains(&at));
        return child(&directory(Id::parse(&writer)?).join(at.to_string()), at);
    }
    let id = Id::random()?;
    let dir = Scratch(directory(id));
    platform::create_test_dir(&dir.0);
    let original = dir.0.join("original");
    platform::create_test_dir(&original);
    // The save covers each hook. For rotation, stop during group renewal and at publication boundaries.
    let cuts: Vec<_> = match operation {
        Operation::Save => (1..control).collect(),
        Operation::ChangePassword => vec![STAGED_GROUP, catalog, journal, backup, head, head + 1],
    };
    let src = fixture(&DirectoryStore::open(&original)?, operation)?;
    for boundary in cuts.into_iter().chain([control]) {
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
            .args(["--exact", test, "--test-threads=1"])
            .env("VAULT_TEST_WRITER", id.hex())
            .env("VAULT_TEST_BOUNDARY", boundary.to_string())
            .output()
            .unwrap();
        if boundary < control {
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
            assert!(String::from_utf8_lossy(&run.stdout).contains("1 passed"));
        }

        let store = DirectoryStore::open(&path)?;
        let proposal = trial.join("proposal");
        let published = proposal.try_exists().unwrap();
        assert_eq!(published, boundary >= journal, "cut {boundary}");
        let pin = if published {
            let prepared: Prepared = serde_json::from_slice(&fs::read(proposal).unwrap()).unwrap();
            assert_eq!(
                (prepared.namespace, prepared.base),
                (src.vault, Some(src.old))
            );
            assert!(![src.previous, src.old].contains(&prepared.candidate));
            assert_eq!(
                prepared.candidate.writer() != src.old.writer(),
                src.operation == Operation::ChangePassword
            );
            store.get(&prepared.candidate.address())?;
            let (expected, stale) = if boundary < head {
                (src.old, prepared.candidate)
            } else {
                (prepared.candidate, src.old)
            };
            assert_eq!(prepared.observed(&store)?, Some(expected), "cut {boundary}");
            assert_eq!(
                OwnedVault::open(&store, src.owner, src.vault, stale).err(),
                Some(crate::recovery::STALE)
            );
            expected
        } else {
            src.old
        };
        verify(&store, &src, pin)?;
        let previous = if boundary >= backup {
            src.old
        } else {
            src.previous
        };
        let backup = store.backup(&src.vault.hex())?.ok_or(IO)?;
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
        assert!(imported.get(&src.previous.address()).is_err());
        return verify(&imported, &src, src.old);
    }
    let dir = Scratch(std::env::temp_dir().join(format!("copy-{}", Id::random()?.hex())));
    platform::create_test_dir(&dir.0);
    let destination = dir.0.join("destination");
    platform::create_test_dir(&destination);
    {
        let source = super::testing::Memory::default();
        let src = fixture(&source, Operation::Save)?;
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
