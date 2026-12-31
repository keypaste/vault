//! Terminate a real child writer between syscalls. Nothing in this module is present in a library build.
use super::testing::LocalTarget as Target;
use super::{
    Checkpoint, Factors, Format, Group, Id, OwnedVault, Prepared, Record, Search, SigningKey, Store,
};
use crate::interruption::{self, hit};
use std::{fs, path::Path};
use vault_base::{IO, Result};

mod restart;

#[derive(serde::Serialize, serde::Deserialize, PartialEq, Eq)]
enum Operation {
    Save,
    ChangePassword,
}

const VALUES: [[&str; 2]; 2] = [["original", "changed"], ["second before", "second after"]];

#[derive(serde::Serialize, serde::Deserialize)]
struct Login {
    record: Id,
    username: Id,
    password: Id,
}

impl Login {
    // The site changes the simple login to the detailed form while the file stays on a full record.
    fn search(edited: bool) -> Search {
        let mut search = Search::new("login");
        search.usernames.push("reader".into());
        if edited {
            search.sites.push("login.example".into());
        }
        search
    }

    fn verify(&self, root: &OwnedVault<'_>, group: &Group, values: &[&str]) -> Result<()> {
        let mut versions = group.history(root, self.record)?;
        versions.push(group.current(root, self.record)?);
        assert_eq!(versions.len(), values.len());
        for (i, (version, expected)) in versions.into_iter().zip(values).enumerate() {
            let row = group.read_version(root, self.record, version)?;
            assert_eq!(row.value(self.username)?, b"reader");
            assert_eq!(row.value(self.password)?, expected.as_bytes());
            assert!(row.search() == &Self::search(i != 0));
        }
        assert_eq!(group.search(root, "reader")?, [self.record]);
        Ok(())
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Item {
    group: Id,
    record: Id,
    field: Id,
    file: Id,
    login: Option<Login>,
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
    if let Some(login) = &item.login {
        let mut row = group.read(root, login.record)?;
        row.set_value(login.password, value.as_bytes())?;
        row.set_search(Login::search(true))?;
        group.put(root, writer, &row)?;
    }
    root.save(group, writer)
}

fn fixture(store: &dyn Store, operation: Operation, format: Format) -> Result<Fixture> {
    let owner = Id::random()?;
    let vault = Id::random()?;
    let (mut root, group) =
        OwnedVault::create_with_format(store, owner, vault, &factors(), format)?;
    let mut previous = root.publish()?;
    let mut ids = vec![group];
    if operation == Operation::ChangePassword {
        ids.push(root.add_group(&factors())?);
    }
    let (writer, groups) = root.unlock(&factors(), &ids)?;
    let mut items = Vec::new();
    for (mut group, [before, after]) in groups.into_iter().zip(VALUES) {
        let login = if format == Format::CompactLogin {
            let mut row = Record::new(Login::search(false))?;
            let login = Login {
                record: row.id(),
                username: row.add_field("UserName", b"reader")?,
                password: row.add_field("Password", before.as_bytes())?,
            };
            group.put(&root, &writer, &row)?;
            Some(login)
        } else {
            None
        };
        let mut row = Record::new(Search::new(before))?;
        let item = Item {
            group: group.scope().group,
            record: row.id(),
            field: row.add_field("value", before.as_bytes())?,
            file: group.attach(&root, &writer, &mut row, "file", &attachment(before))?,
            login,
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

fn child(store: &dyn Store, path: &Path, points: &[&'static str]) -> Result<()> {
    let src: Fixture = serde_json::from_slice(&fs::read(path.join("fixture")).unwrap()).unwrap();
    let journal = |prepared: Prepared| {
        let final_path = path.join("proposal");
        let bytes = serde_json::to_vec(&prepared).unwrap();
        let staged = vault_base::staging::stage_with(&final_path, &bytes, hit)?;
        assert_eq!(fs::read(staged.path()).unwrap(), bytes);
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
    let mut root = OwnedVault::open(store, src.owner, src.vault, src.old)?;
    root.journal(&journal);
    interruption::stop_after(points);
    let saved = match src.operation {
        Operation::Save => {
            let item = &src.items[0];
            let (writer, mut groups) = root.unlock(&factors(), &[item.group])?;
            edit(&mut root, &mut groups[0], &writer, item, VALUES[0][1])?
        }
        Operation::ChangePassword => root.change_password(&factors(), &replacement())?,
    };
    assert_eq!(interruption::remaining(), Some(1));
    let proposal: Prepared =
        serde_json::from_slice(&fs::read(path.join("proposal")).unwrap()).unwrap();
    assert_eq!(saved, proposal.candidate);
    assert_eq!(root.checkpoint(), Some(saved));
    Ok(())
}

fn verify(s: &dyn Store, src: &Fixture, pin: Checkpoint, format: Format) -> Result<()> {
    let root = OwnedVault::open(s, src.owner, src.vault, pin)?;
    assert_eq!(root.format(), format);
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
        assert_eq!(group.format(), format);
        assert_eq!(group.checkpoint().unwrap().writer(), pin.writer());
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
        if let Some(login) = &item.login {
            login.verify(&root, group, &VALUES[i][..count])?;
        }
        if s.historical() {
            assert_eq!(
                group.with_value(
                    &root,
                    item.record,
                    row.revision().unwrap(),
                    item.field,
                    |_| ()
                ),
                Err(vault_base::STALE)
            );
        }
        let records = if format == Format::CompactLogin { 2 } else { 1 };
        let checked = group.check_all(&root, |issue| panic!("{issue:?}"))?;
        assert_eq!(
            (checked.records, checked.revisions, checked.files),
            (records, records * count, count)
        );
    }
    Ok(())
}

#[test]
fn whole_save_survives_each_process_termination() -> Result<()> {
    Target::Scoped3.restarts(
        "scoped::crash::whole_save_survives_each_process_termination",
        Operation::Save,
    )
}

#[test]
fn password_change_survives_process_termination_across_groups() -> Result<()> {
    Target::Scoped3.restarts(
        "scoped::crash::password_change_survives_process_termination_across_groups",
        Operation::ChangePassword,
    )
}

#[test]
fn compact_directory_edit_survives_process_termination() -> Result<()> {
    Target::CompactDirectory.restarts(
        "scoped::crash::compact_directory_edit_survives_process_termination",
        Operation::Save,
    )
}

#[test]
fn compact_file_edit_survives_process_termination() -> Result<()> {
    Target::CompactFile.restarts(
        "scoped::crash::compact_file_edit_survives_process_termination",
        Operation::Save,
    )
}

#[test]
fn compact_directory_password_change_survives_process_termination_across_groups() -> Result<()> {
    Target::CompactDirectory.restarts(
        "scoped::crash::compact_directory_password_change_survives_process_termination_across_groups",
        Operation::ChangePassword,
    )
}

#[test]
fn compact_file_password_change_survives_process_termination_across_groups() -> Result<()> {
    Target::CompactFile.restarts(
        "scoped::crash::compact_file_password_change_survives_process_termination_across_groups",
        Operation::ChangePassword,
    )
}

#[test]
fn portable_root_opens_in_a_clean_reader_process() -> Result<()> {
    Target::Scoped3.portable("scoped::crash::portable_root_opens_in_a_clean_reader_process")
}

#[test]
fn compact_directory_copy_opens_in_a_clean_reader_process() -> Result<()> {
    Target::CompactDirectory
        .portable("scoped::crash::compact_directory_copy_opens_in_a_clean_reader_process")
}

#[test]
fn compact_file_copy_opens_in_a_clean_reader_process() -> Result<()> {
    Target::CompactFile.portable("scoped::crash::compact_file_copy_opens_in_a_clean_reader_process")
}
