//! Private, disposable test files only. The parent supplies synthetic pins and checks every save.
#[path = "../../examples/support/memory.rs"]
mod memory;
use super::observe;
use memory::Memory;
use serde::{Deserialize, Serialize};
use std::{
    env,
    io::{self, Write},
    path::Path,
    time::Instant,
};
use vault::{IO, Result, scoped::*};

type Login = (String, String, String);

#[derive(Deserialize)]
struct Sample<T = String> {
    rows: Vec<Login>,
    prior: Vec<T>,
}

#[derive(Serialize, Deserialize, Clone, Copy)]
struct Identity {
    owner: Id,
    vault: Id,
    group: Id,
    pin: Checkpoint,
}

fn input<T: serde::de::DeserializeOwned>() -> T {
    serde_json::from_str(&line()).expect("synthetic JSON from the benchmark driver")
}

fn line() -> String {
    let mut s = String::new();
    io::stdin().read_line(&mut s).expect("synthetic input");
    s.trim_end().to_owned()
}

fn field(row: &Record, name: &str) -> Id {
    row.fields().find(|(_, label)| *label == name).unwrap().0
}

// The same draft seeds all encodings so record IDs, field IDs and payloads match.
fn populate(
    sample: Sample<Vec<u8>>,
    targets: &mut [(OwnedVault<'_>, SigningKey, Group)],
) -> Result<()> {
    for (i, (title, user, password)) in sample.rows.into_iter().enumerate() {
        let mut search = Search::new(title);
        search.usernames.push(user.clone());
        let mut row = Record::new(search)?;
        row.add_field("UserName", user.as_bytes())?;
        let secret = row.add_field("Password", password.as_bytes())?;
        if i == 0 && !sample.prior.is_empty() {
            row.set_value(secret, &sample.prior[0])?;
        }
        for (root, writer, group) in targets.iter_mut() {
            group.put(root, writer, &row)?;
            if i == 0 && !sample.prior.is_empty() {
                for value in sample.prior[1..]
                    .iter()
                    .map(Vec::as_slice)
                    .chain([password.as_bytes()])
                {
                    let mut next = group.read(root, row.id())?;
                    next.set_value(secret, value)?;
                    group.put(root, writer, &next)?;
                }
            }
        }
    }
    Ok(())
}

fn build(dir: &Path, factors: &Factors<'_>, sample: Sample<Vec<u8>>, action: &str) -> Result<()> {
    // The original pair shares signed versions through migration. New encodings sign fresh ones.
    let formats: &[&str] = match action {
        "seed" => &["json"],
        "seed-records" => &["cbor", "records"],
        "seed-matched" => &["json", "records", "scoped5"],
        "seed-designs" => &["scoped5", "compact"],
        "seed-compact-pages" | "seed-history-frames" => &["compact"],
        #[cfg(vault_lab_zstd)]
        "seed-compression" => &["scoped5", "compact", "compact_zstd"],
        #[cfg(vault_lab_zstd)]
        "seed-zstd-pages" => &["compact_zstd"],
        "seed-stores" | "seed-pages" => &["scoped5"],
        _ => return Err("unknown_fixture"),
    };
    let (owner, vault) = (Id::random()?, Id::random()?);
    let sources: Vec<_> = formats.iter().map(|_| Memory::default()).collect();
    let mut targets = Vec::new();
    for (&format, source) in formats.iter().zip(&sources) {
        let profile = match format {
            "json" => Format::Scoped3,
            "cbor" => Format::Scoped4,
            "records" => Format::CborRecords,
            "scoped5" => Format::Scoped5,
            "compact" => Format::CompactLogin,
            #[cfg(vault_lab_zstd)]
            "compact_zstd" => Format::CompactZstd,
            _ => unreachable!(),
        };
        let (mut root, id) =
            OwnedVault::create_with_format(source, owner, vault, factors, profile)?;
        root.publish()?;
        let (writer, mut drafts) = root.unlock(factors, &[id])?;
        let draft = drafts.pop().expect("one synthetic group");
        assert_eq!(root.format(), profile);
        assert_eq!(draft.format(), profile);
        targets.push((root, writer, draft));
    }
    populate(sample, &mut targets)?;
    let mut pins = Vec::new();
    for (&format, (mut root, writer, mut draft)) in formats.iter().zip(targets) {
        root.save(&mut draft, &writer)?;
        let file = FileStore::open(&dir.join(format!("{format}.vault")))?;
        let pin = root.copy_to(&file, factors)?;
        let identity = Identity {
            owner,
            vault,
            group: draft.scope().group,
            pin,
        };
        pins.push(identity);
        if format == "json" {
            let paged = FileStore::open(&dir.join("cbor.vault"))?;
            let pin = root.migrate_to_paged(&paged, factors)?.publish()?;
            pins.push(Identity { pin, ..identity });
        }
        if action == "seed-stores" {
            let directory = DirectoryStore::open(&dir.join("scoped5.directory"))?;
            assert_eq!(root.copy_to(&directory, factors)?, pin);
        }
    }
    println!("{}", serde_json::to_string(&pins).unwrap());
    Ok(())
}

fn check(row: &Record, title: &str, user: &str, expected: &str) -> Result<()> {
    assert_eq!(row.search().title, title);
    assert_eq!(row.search().usernames, [user]);
    assert_eq!(row.fields().count(), 2);
    assert_eq!(row.value(field(row, "UserName"))?, user.as_bytes());
    assert_eq!(row.value(field(row, "Password"))?, expected.as_bytes());
    Ok(())
}

fn verify(root: &OwnedVault<'_>, group: &Group, sample: Sample) -> Result<()> {
    let mut expected = std::collections::BTreeMap::new();
    for (i, (title, user, password)) in sample.rows.into_iter().enumerate() {
        assert!(expected.insert(title, (i, user, password)).is_none());
    }
    assert_eq!(group.len(), expected.len());
    let mut identities = std::collections::BTreeMap::new();
    for id in group.records(root, false)? {
        let row = group.read(root, id)?;
        let title = &row.search().title;
        let (i, user, secret) = expected.remove(title).expect("expected title");
        check(&row, title, &user, &secret)?;
        let history = group.history(root, id)?;
        assert_eq!(history.len(), if i == 0 { sample.prior.len() } else { 0 });
        let mut versions = history.clone();
        versions.push(row.revision().unwrap());
        identities.insert(
            title.clone(),
            (
                id,
                field(&row, "UserName"),
                field(&row, "Password"),
                versions,
            ),
        );
        for (version, old) in history.into_iter().zip(&sample.prior) {
            check(&group.read_version(root, id, version)?, title, &user, old)?;
        }
    }
    assert!(expected.is_empty());
    println!("{}", serde_json::to_string(&identities).unwrap());
    Ok(())
}

fn find(root: &OwnedVault<'_>, group: &Group, title: &str) -> Result<Record> {
    let hits = group.search(root, title)?;
    let [id] = hits.as_slice() else {
        return Err("expected_one_login");
    };
    group.read(root, *id)
}

fn print_password(row: &Record) -> Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(row.value(field(row, "Password"))?)
        .map_err(|_| IO)?;
    writeln!(out).map_err(|_| IO)
}

fn session(root: &OwnedVault<'_>, group: &Group) -> Result<()> {
    loop {
        println!("ready");
        io::stdout().flush().map_err(|_| IO)?;
        let title = line();
        if title.is_empty() {
            break;
        }
        print_password(&find(root, group, &title)?)?;
    }
    Ok(())
}

pub fn run() -> Result<()> {
    let args: Vec<_> = env::args().collect();
    let action = args[1].as_str();
    let path = Path::new(&args[2]);
    if matches!(action, "sequence-export" | "sequence-restore") {
        let destination = Path::new(args.get(3).ok_or("missing_destination")?);
        return if action == "sequence-export" {
            FileStore::open(path)?.export_sequence(destination)
        } else {
            FileStore::restore_sequence(path, destination)
        };
    }
    let password = line();
    let factors = Factors::password(password.as_bytes());
    if action == "seed-history-frames" {
        return build(path, &factors, input(), action);
    }
    if action.starts_with("seed") {
        let Sample { rows, prior } = input::<Sample>();
        let prior = prior.into_iter().map(String::into_bytes).collect();
        return build(path, &factors, Sample { rows, prior }, action);
    }
    let who: Identity = input();
    let replacement = matches!(action, "edit" | "store-edit").then(line);
    let directory;
    let file;
    let store: &dyn Store = if path.is_dir() {
        directory = observe("directory", || DirectoryStore::open(path))?;
        &directory
    } else {
        file = observe("package", || FileStore::open(path))?;
        &file
    };
    let mut root = observe("catalog", || {
        OwnedVault::open(store, who.owner, who.vault, who.pin)
    })?;
    if action == "copy-current" {
        let dest = Path::new(args.get(3).ok_or("missing_destination")?);
        let copy = FileStore::open(dest)?;
        if root.copy_to(&copy, &factors)? != who.pin {
            return Err("unexpected_checkpoint");
        }
        return Ok(());
    }
    let (writer, mut unlocked) = observe("unlock", || root.unlock(&factors, &[who.group]))?;
    let draft = &mut unlocked[0];
    match action {
        "unlock" => Ok(()),
        "verify" => verify(&root, draft, input()),
        "check-pages" => {
            // A single traversal avoids revalidating every history page for each old revision.
            let checked = draft.check_all(&root, |issue| panic!("{issue:?}"))?;
            println!("[{},{}]", checked.records, checked.revisions);
            Ok(())
        }
        "session" => session(&root, draft),
        "read" => print_password(&find(&root, draft, &args[3])?),
        "history" => {
            let row = find(&root, draft, &args[3])?;
            let history = observe("history", || draft.history(&root, row.id()))?;
            if let Some(&first) = history.first() {
                let old = observe("oldest", || draft.read_version(&root, row.id(), first))?;
                print_password(&old)?;
            }
            Ok(())
        }
        "edit" | "store-edit" => {
            let mut row = observe("read", || find(&root, draft, &args[3]))?;
            let secret = field(&row, "Password");
            let start = (action == "store-edit").then(Instant::now);
            observe("edit", || {
                row.set_value(secret, replacement.as_ref().unwrap().as_bytes())?;
                draft.put(&root, &writer, &row)
            })?;
            let publication = start.map(|_| Instant::now());
            let pin = observe("save", || root.save(draft, &writer))?;
            let updated = Identity { pin, ..who };
            let output = if let (Some(begin), Some(save)) = (start, publication) {
                let write_ns = save.elapsed().as_nanos();
                let stage_ns = save.duration_since(begin).as_nanos();
                serde_json::to_string(&(updated, stage_ns, write_ns))
            } else {
                serde_json::to_string(&updated)
            };
            println!("{}", output.unwrap());
            Ok(())
        }
        _ => Err("unknown_benchmark_operation"),
    }
}
