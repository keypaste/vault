//! Save boundaries differ between per-object publication and a single package replacement.
use super::{Fixture, Operation, child, factors, fixture, verify};
use crate::{
    scoped::{
        Checkpoint, DirectoryStore, FileStore, Id, OwnedVault, Prepared, Store,
        testing::{LocalTarget as Target, Memory},
    },
    test_dir,
};
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};
use vault_base::{IO, Result};

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

struct Boundaries {
    points: Vec<&'static str>,
    cuts: Vec<usize>,
    journal: usize,
    backup: usize,
    head: usize,
}

impl Target {
    fn copy(self, original: &Path, path: &Path) {
        if self == Self::CompactFile {
            fs::copy(original, path).unwrap();
        } else {
            self.prepare(path);
            for entry in fs::read_dir(original).unwrap() {
                let entry = entry.unwrap();
                fs::copy(entry.path(), path.join(entry.file_name())).unwrap();
            }
        }
    }

    fn verify_backup(self, path: &Path, src: &Fixture, pin: Checkpoint) -> Result<()> {
        let namespace = src.vault.hex();
        let directory;
        let backup = if self == Self::CompactFile {
            FileStore::open_backup(path, &namespace)?
        } else {
            directory = DirectoryStore::open(path)?;
            directory.backup(&namespace)?
        }
        .ok_or(IO)?;
        assert!(backup.historical());
        verify(&backup, src, pin, self.format())
    }

    fn boundaries(self, operation: &Operation) -> Boundaries {
        // Replacement precedes directory sync on Unix and destination readback on Windows.
        let directory = [
            "create",
            "write",
            "file sync",
            "read back",
            "replace",
            #[cfg(unix)]
            "directory sync",
            #[cfg(windows)]
            "destination read back",
        ];
        let package = [
            "package create",
            "package write",
            "package file sync",
            "package read back",
            "package replace",
            #[cfg(unix)]
            "directory sync",
            #[cfg(windows)]
            "package destination read back",
        ];
        let object = if self == Self::CompactFile {
            &["package object staged"][..]
        } else {
            &directory[..]
        };
        // Each edit writes one file and its record. Compact groups also write a login and three pages.
        // Rotation renews both versions of every file and record before writing the group root.
        let group = match (self, operation) {
            (Self::Scoped3, Operation::Save) => 3,
            (Self::Scoped3, Operation::ChangePassword) => 5,
            (_, Operation::Save) => 7,
            (_, Operation::ChangePassword) => 10,
        };
        let groups = if *operation == Operation::Save { 1 } else { 2 };
        let mut points = object.repeat(groups * group + 1);
        let catalog = points.len();
        points.extend([
            "create",
            "write",
            "file sync",
            "checked proposal",
            "published proposal",
            "saved proposal",
        ]);
        let journal = points.len() - 1;
        // The package publishes the predecessor and head together.
        if self != Self::CompactFile {
            points.extend(directory);
        }
        let before_publication = points.len() - 1;
        points.extend(if self == Self::CompactFile {
            package
        } else {
            directory
        });
        let head = points.len() - 1;
        let backup = if self == Self::CompactFile {
            head
        } else {
            before_publication
        };
        // Only the successful control leaves this sentinel unconsumed.
        points.push("control");
        let stage = object.len();
        let cuts = match (self, operation) {
            (Self::Scoped3, Operation::Save) => (1..=head + 1).collect(),
            (_, Operation::ChangePassword) => {
                let before_head = if self == Self::CompactFile {
                    head - 1
                } else {
                    backup
                };
                vec![group * stage, catalog, journal, before_head, head, head + 1]
            }
            // Stop after both edits, their history pages, the current page and the catalog.
            (_, Operation::Save) => {
                let mut cuts = vec![
                    3 * stage,
                    5 * stage,
                    6 * stage,
                    catalog,
                    journal - 1,
                    journal,
                ];
                if self == Self::CompactFile {
                    // Cover each step of building and publishing the replacement package.
                    cuts.extend(journal + 2..=head + 1);
                } else {
                    cuts.extend([backup, head - 1, head, head + 1]);
                }
                cuts
            }
        };
        Boundaries {
            points,
            cuts,
            journal,
            backup,
            head,
        }
    }

    pub(super) fn restarts(self, test: &str, operation: Operation) -> Result<()> {
        let Boundaries {
            points,
            cuts,
            journal,
            backup,
            head,
        } = self.boundaries(&operation);
        let control = points.len();
        let directory = |id: Id| std::env::temp_dir().join(format!("save-{}", id.hex()));
        if let Ok(writer) = std::env::var("VAULT_TEST_WRITER") {
            let at: usize = std::env::var("VAULT_TEST_BOUNDARY")
                .unwrap()
                .parse()
                .unwrap();
            assert!((1..=control).contains(&at));
            let trial = directory(Id::parse(&writer)?).join(at.to_string());
            return child(
                self.open(&trial.join("vault"))?.as_ref(),
                &trial,
                &points[..at],
            );
        }
        let id = Id::random()?;
        let dir = Scratch(directory(id));
        test_dir::create_test_dir(&dir.0);
        let original = dir.0.join("original");
        self.prepare(&original);
        let src = fixture(self.open(&original)?.as_ref(), operation, self.format())?;
        // The hosted desktop suite also stops inside each repeated object write.
        let cuts = if std::env::var("VAULT_TEST_ALL_STOPS").as_deref() == Ok("1") {
            (1..control).collect()
        } else {
            cuts
        };
        let total = cuts.len();
        for boundary in cuts.into_iter().chain([control]) {
            let trial = dir.0.join(boundary.to_string());
            let path = trial.join("vault");
            test_dir::create_test_dir(&trial);
            self.copy(&original, &path);
            fs::write(trial.join("fixture"), serde_json::to_vec(&src).unwrap()).unwrap();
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
                    Some(crate::interruption::EXIT_CODE),
                    "cut {boundary}: {run:?}"
                );
            } else {
                assert!(run.status.success(), "{run:?}");
                assert!(String::from_utf8_lossy(&run.stdout).contains("1 passed"));
            }

            if self == Self::CompactFile && boundary < head {
                assert!(
                    fs::read(&original).unwrap() == fs::read(&path).unwrap(),
                    "package changed before replacement at cut {boundary}"
                );
            }
            let store = self.open(&path)?;
            let proposal = trial.join("proposal");
            let published = proposal.try_exists().unwrap();
            assert_eq!(published, boundary >= journal, "cut {boundary}");
            let pin = if published {
                let prepared: Prepared =
                    serde_json::from_slice(&fs::read(proposal).unwrap()).unwrap();
                assert_eq!(
                    (prepared.namespace, prepared.base),
                    (src.vault, Some(src.old))
                );
                assert!(![src.previous, src.old].contains(&prepared.candidate));
                assert_eq!(
                    prepared.candidate.writer() != src.old.writer(),
                    src.operation == Operation::ChangePassword
                );
                let packet = store.get_published(&prepared.candidate.address());
                if self == Self::CompactFile && boundary < head {
                    assert_eq!(packet, Err(IO));
                } else {
                    packet?;
                }
                let (expected, stale) = if boundary < head {
                    (src.old, prepared.candidate)
                } else {
                    (prepared.candidate, src.old)
                };
                assert_eq!(
                    prepared.observed(store.as_ref())?,
                    Some(expected),
                    "cut {boundary}"
                );
                assert_eq!(
                    OwnedVault::open(store.as_ref(), src.owner, src.vault, stale).err(),
                    Some(vault_base::STALE)
                );
                expected
            } else {
                src.old
            };
            verify(store.as_ref(), &src, pin, self.format())?;
            let previous = if boundary >= backup {
                src.old
            } else {
                src.previous
            };
            self.verify_backup(&path, &src, previous)?;
            fs::remove_dir_all(&trial).unwrap();
        }
        println!("Verified {total} process stops and one control for {test}");
        Ok(())
    }

    pub(super) fn portable(self, test: &str) -> Result<()> {
        if let Some(path) = std::env::var_os("VAULT_TEST_CLEAN_COPY") {
            let path = PathBuf::from(path);
            let src: Fixture =
                serde_json::from_slice(&fs::read(path.join("ids")).unwrap()).unwrap();
            let imported = self.open(&path.join("destination"))?;
            assert_eq!(imported.get(&src.previous.address()), Err(IO));
            return verify(imported.as_ref(), &src, src.old, self.format());
        }
        let dir = Scratch(std::env::temp_dir().join(format!("copy-{}", Id::random()?.hex())));
        test_dir::create_test_dir(&dir.0);
        let destination = dir.0.join("destination");
        self.prepare(&destination);
        {
            let source = Memory::default();
            // The two-group fixture has already saved edits and history before the password change.
            let operation = if self == Self::Scoped3 {
                Operation::Save
            } else {
                Operation::ChangePassword
            };
            let src = fixture(&source, operation, self.format())?;
            let root = OwnedVault::open(&source, src.owner, src.vault, src.old)?;
            let imported = self.open(&destination)?;
            assert_eq!(root.copy_to(imported.as_ref(), &factors())?, src.old);
            fs::write(dir.0.join("ids"), serde_json::to_vec(&src).unwrap()).unwrap();
        }
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--test-threads=1"])
            .env("VAULT_TEST_CLEAN_COPY", &dir.0)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        Ok(())
    }
}
