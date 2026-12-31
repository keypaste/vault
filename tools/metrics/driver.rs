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
};
use vault::{IO, Result, scoped::*};

type Login = (String, String, String);

#[derive(Deserialize)]
struct Sample {
    rows: Vec<Login>,
    prior: Vec<String>,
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

fn build(dir: &Path, factors: &Factors<'_>, sample: Sample) -> Result<()> {
    let temp = Memory::default();
    let (owner, vault) = (Id::random()?, Id::random()?);
    let (mut root, group) = OwnedVault::create(&temp, owner, vault, factors)?;
    root.publish()?;
    let (writer, mut drafts) = root.unlock(factors, &[group])?;
    let draft = &mut drafts[0];
    for (i, (title, user, password)) in sample.rows.into_iter().enumerate() {
        let mut search = Search::new(title);
        search.usernames.push(user.clone());
        let mut row = Record::new(search)?;
        row.add_field("UserName", user.as_bytes())?;
        let secret = row.add_field("Password", password.as_bytes())?;
        let id = row.id();
        if i == 0 {
            for old in &sample.prior {
                row.set_value(secret, old.as_bytes())?;
                draft.put(&root, &writer, &row)?;
                row = draft.read(&root, id)?;
            }
            row.set_value(secret, password.as_bytes())?;
        }
        draft.put(&root, &writer, &row)?;
    }
    root.save(draft, &writer)?;
    let original = FileStore::open(&dir.join("json.vault"))?;
    let paged = FileStore::open(&dir.join("cbor.vault"))?;
    let pin = root.copy_to(&original, factors)?;
    let json = Identity {
        owner,
        vault,
        group,
        pin,
    };
    let pin = root.migrate_to_paged(&paged, factors)?.publish()?;
    let cbor = Identity { pin, ..json };
    println!("{}", serde_json::to_string(&[json, cbor]).unwrap());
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
    let password = line();
    let factors = Factors::password(password.as_bytes());
    if action == "seed" {
        return build(path, &factors, input());
    }
    let who: Identity = input();
    let replacement = (action == "edit").then(line);
    let store = observe("package", || FileStore::open(path))?;
    let mut root = observe("catalog", || {
        OwnedVault::open(&store, who.owner, who.vault, who.pin)
    })?;
    let (writer, mut unlocked) = observe("unlock", || root.unlock(&factors, &[who.group]))?;
    let draft = &mut unlocked[0];
    match action {
        "verify" => verify(&root, draft, input()),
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
        "edit" => {
            let mut row = observe("read", || find(&root, draft, &args[3]))?;
            let secret = field(&row, "Password");
            observe("edit", || {
                row.set_value(secret, replacement.as_ref().unwrap().as_bytes())?;
                draft.put(&root, &writer, &row)
            })?;
            let pin = observe("save", || root.save(draft, &writer))?;
            println!(
                "{}",
                serde_json::to_string(&Identity { pin, ..who }).unwrap()
            );
            Ok(())
        }
        _ => Err("unknown_benchmark_operation"),
    }
}
