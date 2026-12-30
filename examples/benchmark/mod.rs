//! Synthetic subprocess for tools/compare.py. All passwords arrive on standard input.
use super::Vault;
use serde_json::Value;
use std::error::Error;
use std::io::{self, BufRead};
use std::path::Path;
use vault::batch::NewField;
use vault::{Edit, FieldKind, Target};

const PUBLIC_KEY: &str = "public-synthetic-comparison-only";
type Login = [String; 3];

fn field_ids(revision: &Value) -> vault::Result<(&str, &str)> {
    let fields = revision["fields"].as_array().ok_or("missing fields")?;
    let [user, password] = fields.as_slice() else {
        return Err("wrong field count");
    };
    if user["label"] != "UserName"
        || user["kind"] != "text"
        || password["label"] != "Password"
        || password["kind"] != "secret"
    {
        return Err("unexpected login fields");
    }
    Ok((
        user["id"].as_str().ok_or("missing username ID")?,
        password["id"].as_str().ok_or("missing password ID")?,
    ))
}

fn password_field<'a>(vault: &'a Vault, title: &str) -> vault::Result<(Target, &'a str)> {
    let (target, mut fields) = vault.record_by_title(title)?;
    let (Some(user), Some(password), None) = (fields.next(), fields.next(), fields.next()) else {
        return Err("wrong field count");
    };
    if user.label != "UserName"
        || user.kind()? != FieldKind::Text
        || password.label != "Password"
        || password.kind()? != FieldKind::Secret
    {
        return Err("unexpected login fields");
    }
    Ok((target, password.id))
}

fn create(path: &Path, key: &[u8], rows: Vec<Login>) -> vault::Result<()> {
    let mut vault = Vault::new()?;
    for [title, user, password] in rows {
        vault.create_record_with_fields(
            &title,
            &[
                NewField {
                    kind: FieldKind::Text,
                    label: "UserName",
                    value: &user,
                },
                NewField {
                    kind: FieldKind::Secret,
                    label: "Password",
                    value: &password,
                },
            ],
        )?;
    }
    vault.save_as(path, key)
}

fn verify(
    vault: &Vault,
    records: &[Value],
    expected: Vec<(Login, Vec<Login>)>,
) -> vault::Result<()> {
    if records.len() != expected.len() {
        return Err("wrong record count");
    }
    for (record, ([title, user, password], history)) in records.iter().zip(expected) {
        let target = vault.target(record["id"].as_str().ok_or("missing record ID")?)?;
        let current = &record["current"];
        let (user_id, pass_id) = field_ids(current)?;
        let previous = record["history"].as_array().ok_or("missing history")?;
        if current["title"] != title
            || vault.field_value(&target, user_id)?.expose() != user
            || vault.field_value(&target, pass_id)?.expose() != password
            || previous.len() != history.len()
        {
            return Err("wrong current login or history count");
        }
        for (revision, [title, user, password]) in previous.iter().zip(history) {
            let old = vault.historical(
                &target,
                revision["id"].as_str().ok_or("missing revision ID")?,
            )?;
            if field_ids(revision)? != (user_id, pass_id)
                || old.title() != title
                || old.field_value(user_id)?.expose() != user
                || old.field_value(pass_id)?.expose() != password
            {
                return Err("wrong historical login");
            }
        }
    }
    Ok(())
}

type Convert = fn(&Path, &Path, &[u8]) -> Result<(), Box<dyn Error>>;

pub fn run(convert: Option<Convert>) -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let command = args.next().ok_or("use tools/compare.py")?;
    if command == "--version" {
        println!("{}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let path = args.next().ok_or("missing path")?;
    let mut input = io::stdin().lock().lines();
    let mut line = || {
        input
            .next()
            .unwrap_or_else(|| Err(io::ErrorKind::UnexpectedEof.into()))
    };
    let key = line()?;
    if key != PUBLIC_KEY {
        return Err("requires the public synthetic key".into());
    }
    if command == "convert" {
        let convert = convert.ok_or("use the compact helper for conversion")?;
        let destination = args.next().ok_or("missing destination")?;
        return convert(Path::new(&path), Path::new(&destination), key.as_bytes());
    }
    if command == "create" {
        let rows = serde_json::from_str(&line()?).map_err(|_| "invalid fixture")?;
        create(Path::new(&path), key.as_bytes(), rows)?;
        return Ok(());
    }

    let mut vault = Vault::open(Path::new(&path), key.as_bytes())?;
    if command == "verify" {
        let metadata = serde_json::to_value(vault.inspect())?;
        let records = metadata["records"].as_array().ok_or("missing records")?;
        verify(
            &vault,
            records,
            serde_json::from_str(&line()?).map_err(|_| "invalid fixture")?,
        )?;
        return Ok(());
    }

    let title = args.next().ok_or("missing title")?;
    let (target, id) = password_field(&vault, &title)?;
    match command.as_str() {
        "show" => println!("{}", vault.field_value(&target, id)?.expose()),
        "edit" => {
            let id = id.to_owned();
            vault.edit(&target, &id, Edit::Rotate(&line()?))?;
            vault.save_as(
                Path::new(&args.next().ok_or("missing destination")?),
                key.as_bytes(),
            )?;
        }
        _ => return Err("unknown benchmark operation".into()),
    }
    Ok(())
}
