//! Subprocess for tools/measure_scale.py. Synthetic records, one group in memory at a time.
#[path = "grouped_support/fixture.rs"]
mod fixture;
#[path = "grouped_support/pack.rs"]
mod pack;

use fixture::{NEW, PASSWORD, old, populate, select};
use pack::Pack;
use serde_json::json;
use std::{env, path::Path, time::Instant};
use vault::{
    Edit, INVALID, Result,
    grouped::{Group, Keyring},
};

// Give every title the same length, including the last one in a million-record scan.
fn title(index: usize) -> String {
    format!("Login {index:07}")
}

fn create(dir: &Path, count: usize, size: usize) -> Result<()> {
    let mut keys = Keyring::new()?;
    let mut build = 0;
    let mut commit = 0;
    let mut objects = 0;
    let mut bytes = 0;
    for i in 0..count / size {
        let id = keys.add_group(&format!("Group {i}"))?;
        let mut group = Group::new(&keys, &id)?;
        let store = Pack::new(&id);
        let start = Instant::now();
        populate(&mut group, i * size + 1..=(i + 1) * size)?;
        build += start.elapsed().as_nanos();

        let start = Instant::now();
        let result = group.commit(&store)?;
        assert_eq!(result.changed_records, size);
        assert_eq!(result.written_objects, size + 4);
        store.save(&dir.join(&id), result.written_objects, result.written_bytes)?;
        commit += start.elapsed().as_nanos();
        objects += result.written_objects;
        bytes += result.written_bytes;
    }
    keys.save_as(&dir.join("keys"), PASSWORD)?;
    println!(
        "{}",
        json!({
            "records": count, "objects": objects, "object_bytes": bytes,
            "build_ns": build, "commit_ns": commit
        })
    );
    Ok(())
}

fn run(dir: &Path, task: &str, count: usize, size: usize) -> Result<()> {
    let start = Instant::now();
    let keys = Keyring::open(&dir.join("keys"), PASSWORD)?;
    let unlock = start.elapsed().as_nanos();
    let mut loaded = 0;
    let mut opened = 0;
    let mut lookup = 0;
    let mut saved = 0;
    let mut released = 0;
    let mut changed = 0;
    let mut visited = 0;
    let last = count / size - 1;
    let mut found = false;
    for (i, (id, _)) in keys.groups().enumerate() {
        if task != "scan" && i != last {
            continue;
        }
        let start = Instant::now();
        let mut store = Pack::new(id);
        store.load(&dir.join(id), size + 4)?;
        loaded += start.elapsed().as_nanos();
        let start = Instant::now();
        let mut group = Group::open(&keys, id, &store)?;
        opened += start.elapsed().as_nanos();
        assert_eq!(store.reads(), size + 4);
        visited += 1;

        let start = Instant::now();
        if i != last {
            if !matches!(
                group.vault().record_by_title(&title(count)),
                Err("missing_title")
            ) {
                return Err(INVALID);
            }
            lookup += start.elapsed().as_nanos();
        } else {
            let (before, field) = select(group.vault(), count, &old(count))?;
            lookup += start.elapsed().as_nanos();
            found = true;
            if task == "edit" {
                let start = Instant::now();
                group.vault_mut().edit(&before, &field, Edit::Rotate(NEW))?;
                let result = group.commit(&store)?;
                assert_eq!((result.changed_records, result.written_objects), (1, 2));
                store.save(&dir.join("edited"), 2, result.written_bytes)?;
                saved = start.elapsed().as_nanos();
                changed = result.written_bytes + 64;
            } else if task == "verify" {
                store.load(&dir.join("edited"), 2)?;
                let updated = Group::open(&keys, id, &store)?;
                let (after, new_field) = select(updated.vault(), count, NEW)?;
                assert_eq!((&before.owner, &field), (&after.owner, &new_field));
                assert_ne!(before.current, after.current);
                let prior = updated.vault().historical(&after, &before.current)?;
                assert_eq!(prior.field_value(&field)?.expose(), old(count));
                return Ok(());
            }
        }
        let start = Instant::now();
        drop(group);
        drop(store);
        released += start.elapsed().as_nanos();
    }
    if !found || visited != if task == "scan" { last + 1 } else { 1 } {
        return Err(INVALID);
    }
    println!(
        "{}",
        json!({
            "groups": visited, "records": visited * size, "changed_bytes": changed,
            "unlock_ns": unlock, "load_ns": loaded, "open_ns": opened,
            "lookup_ns": lookup, "save_ns": saved, "release_ns": released
        })
    );
    Ok(())
}

fn main() -> Result<()> {
    let mut args = env::args().skip(1);
    let task = args.next().ok_or(INVALID)?;
    let folder = args.next().ok_or(INVALID)?;
    let dir = Path::new(&folder);
    let mut number = || {
        args.next()
            .ok_or(INVALID)?
            .parse::<usize>()
            .map_err(|_| INVALID)
    };
    let count = number()?;
    let size = number()?;
    if !(1..=1_000_000).contains(&count)
        || !(1..=4096).contains(&size)
        || !count.is_multiple_of(size)
        || count / size > 4096
        || args.next().is_some()
    {
        return Err(INVALID);
    }
    match task.as_str() {
        "create" => create(dir, count, size),
        "read" | "scan" | "edit" | "verify" => run(dir, &task, count, size),
        _ => Err(INVALID),
    }
}
