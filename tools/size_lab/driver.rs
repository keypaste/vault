//! Private synthetic fixture commands. No path converts or opens an existing vault.
mod collection;
mod files;
mod index;
mod keys;
mod profile;
mod proof;
mod sodium;
#[cfg(test)]
mod tests;

use super::observe;
use collection::{Opened, Pin};
use index::Login;
use keys::Keys;
use profile::Profile;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    env,
    io::{self, BufRead, Read, Write},
    path::Path,
};
use vault::scoped::Id;
use vault_base::{INVALID, IO, Result, UNSUPPORTED};
use zeroize::Zeroizing;

type Identity = (Id, Id, Id, Vec<Id>);
type Identities = BTreeMap<String, Identity>;

#[derive(Deserialize)]
struct Sample {
    rows: Vec<(String, String, String)>,
    prior: History,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum History {
    First(Vec<String>),
    ByTitle(BTreeMap<String, Vec<String>>),
}

impl Sample {
    fn histories(&self) -> Result<BTreeMap<&str, &[String]>> {
        if !(1..=index::MAX_RECORDS).contains(&self.rows.len()) {
            return Err(UNSUPPORTED);
        }
        let histories: BTreeMap<_, _> = match &self.prior {
            History::First(values) => {
                BTreeMap::from([(self.rows[0].0.as_str(), values.as_slice())])
            }
            History::ByTitle(map) => map
                .iter()
                .map(|(s, v)| (s.as_str(), v.as_slice()))
                .collect(),
        };
        if histories.values().any(|values| values.len() > 65_535)
            || histories.values().map(|v| v.len()).sum::<usize>() + self.rows.len()
                > proof::MAX_LEAVES
        {
            return Err(UNSUPPORTED);
        }
        Ok(histories)
    }
}

fn line() -> Result<Zeroizing<String>> {
    let mut s = Zeroizing::new(String::new());
    io::stdin()
        .lock()
        .take(collection::MAX_FILE as u64)
        .read_line(&mut s)
        .map_err(|_| IO)?;
    if s.pop() != Some('\n') {
        return Err(INVALID);
    }
    Ok(s)
}

fn input<T: serde::de::DeserializeOwned>() -> Result<T> {
    serde_json::from_str(&line()?).map_err(|_| INVALID)
}

fn output(value: &impl Serialize) -> Result<()> {
    let mut stdout = io::stdout().lock();
    serde_json::to_writer(&mut stdout, value).map_err(|_| IO)?;
    writeln!(stdout).map_err(|_| IO)
}

fn seed(
    profile: Profile,
    path: &Path,
    password: &[u8],
    sample: Sample,
    mut ids: Identities,
) -> Result<()> {
    let mut histories = sample.histories()?;
    let keys = Keys::create(profile, password)?;
    let mut rows = Vec::with_capacity(sample.rows.len());
    for (title, user, value) in &sample.rows {
        let (id, uid, pid, versions) = ids.remove(title).ok_or(INVALID)?;
        let mut row = Login::new(id, uid, pid, title.clone(), user.clone())?;
        let history = histories.remove(title.as_str()).unwrap_or_default();
        if versions.len() != 1 + history.len() {
            return Err(INVALID);
        }
        for (version, secret) in versions.into_iter().zip(history.iter().chain([value])) {
            keys.append(&mut row, version, secret.as_bytes())?;
        }
        rows.push(row);
    }
    if !ids.is_empty() || !histories.is_empty() {
        return Err(INVALID);
    }
    rows.sort_unstable_by_key(|r| r.id);
    let snap = collection::save(&keys, &rows, None)?;
    files::publish(path, &snap, &keys)?;
    output(&snap.pin)
}

fn verify(opened: &Opened, keys: &Keys, sample: Sample) -> Result<Identities> {
    let mut histories = sample.histories()?;
    let by_title: BTreeMap<_, _> = opened.rows.iter().map(|r| (r.title.as_str(), r)).collect();
    if by_title.len() != sample.rows.len() || by_title.len() != opened.rows.len() {
        return Err(INVALID);
    }
    let mut ids = Identities::new();
    for (title, user, secret) in &sample.rows {
        let row = by_title.get(title.as_str()).ok_or(INVALID)?;
        let prior = histories.remove(title.as_str()).unwrap_or_default();
        if &*row.user != user || row.versions.len() != 1 + prior.len() {
            return Err(INVALID);
        }
        for (ordinal, password) in prior.iter().chain([secret]).enumerate() {
            if keys.password(row, ordinal)?.as_slice() != password.as_bytes() {
                return Err(INVALID);
            }
        }
        let versions = row.versions.iter().map(|v| v.id).collect();
        if ids
            .insert(
                title.clone(),
                (row.id, row.user_field, row.secret_field, versions),
            )
            .is_some()
        {
            return Err(INVALID);
        }
    }
    if !histories.is_empty() {
        return Err(INVALID);
    }
    Ok(ids)
}

fn write_value(value: &[u8]) -> Result<()> {
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(value)
        .and_then(|_| writeln!(stdout))
        .map_err(|_| IO)
}

fn read(opened: &Opened, keys: &Keys, title: &str) -> Result<(usize, Zeroizing<Vec<u8>>)> {
    let index = opened.find(title)?;
    let row = &opened.rows[index];
    Ok((index, keys.password(row, row.versions.len() - 1)?))
}

fn session(opened: &Opened, keys: &Keys) -> Result<()> {
    loop {
        println!("ready");
        io::stdout().flush().map_err(|_| IO)?;
        let title = line()?;
        if title.is_empty() {
            return Ok(());
        }
        write_value(&read(opened, keys, &title)?.1)?;
    }
}

pub fn run() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let arg = |i: usize| args.get(i).map(String::as_str).ok_or("missing_argument");
    let action = arg(0)?;
    let path = Path::new(arg(1)?);
    let password = line()?;
    if action == "seed" {
        return seed(Profile::Raw, path, password.as_bytes(), input()?, input()?);
    }
    if action == "seed-zstd" {
        #[cfg(vault_lab_zstd)]
        return seed(
            Profile::Framed,
            path,
            password.as_bytes(),
            input()?,
            input()?,
        );
        #[cfg(not(vault_lab_zstd))]
        return Err("build_size_lab_with_vault_lab_zstd");
    }
    let pin: Pin = input()?;
    let data = observe("package", || files::read(path))?;
    let keys = observe("unlock", || {
        collection::unlock(&data, pin, password.as_bytes())
    })?;
    drop(password);
    let mut opened = observe("catalog", || collection::open(&keys, &data, pin))?;
    drop(data);
    match action {
        "unlock" => Ok(()),
        "session" => session(&opened, &keys),
        "verify" => output(&verify(&opened, &keys, input()?)?),
        "read" => write_value(&read(&opened, &keys, arg(2)?)?.1),
        "receipt" => {
            let idx = opened.find(arg(2)?)?;
            let proof = opened.checked_receipt(&keys, idx)?;
            io::stdout().write_all(&proof).map_err(|_| IO)
        }
        "history" => {
            let row = &opened.rows[opened.find(arg(2)?)?];
            let ids = observe("history", || {
                row.versions[..row.versions.len() - 1]
                    .iter()
                    .map(|v| v.id)
                    .collect::<Vec<_>>()
            });
            if !std::hint::black_box(ids.as_slice()).is_empty() {
                let oldest = observe("oldest", || keys.password(row, 0))?;
                write_value(&oldest)?;
            }
            Ok(())
        }
        "edit" => {
            let dest = Path::new(arg(3)?);
            let replacement = line()?;
            let (idx, _) = observe("read", || read(&opened, &keys, arg(2)?))?;
            observe("edit", || {
                keys.append(&mut opened.rows[idx], Id::random()?, replacement.as_bytes())
            })?;
            let next = observe("save", || {
                let snap = collection::save(&keys, &opened.rows, Some(pin))?;
                files::publish(dest, &snap, &keys)?;
                Ok::<_, &'static str>(snap.pin)
            })?;
            output(&next)
        }
        _ => Err("unknown_lab_operation"),
    }
}
