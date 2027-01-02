//! Saves that stop at any step, and processes that save at the same time.
#![allow(
    unsafe_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::unwrap_used
)]
use std::fs;
use std::io::Read;
use std::path::Path;
use steps::{Folder, kill_at, start, stop_at};
use vault::contract::{Error, Hash, HeadName, Result};
use vault::crypto;
use vault::store::{Store, Writer};

mod steps;

const HEAD: HeadName = HeadName::Section(Hash([7; 32]));

/// One state of the test vault. Its number is in the head, and its blocks follow from it.
fn blocks(number: u8) -> Vec<Vec<u8>> {
    [100, 5_000, 40_000].map(|size| vec![number; size]).to_vec()
}

fn change(from: Option<u8>, to: u8) -> impl Fn(&Writer<'_>) -> Result<()> {
    move |writer| {
        for data in from.map(blocks).unwrap_or_default() {
            writer.remove_block(crypto::sha256(&[&data]))?;
        }
        for data in blocks(to) {
            writer.add_block(&data)?;
        }
        writer.set_head(HEAD, from.map(|n| vec![n; 32]), Some(vec![to; 32]))
    }
}

/// Requires one whole state and returns its number.
fn state(store: &Store) -> u8 {
    store
        .read(|view| {
            let number = view.head(HEAD)?.unwrap()[0];
            let expected = blocks(number)
                .iter()
                .map(|data| crypto::sha256(&[data]))
                .collect();
            assert_eq!(view.addresses()?, expected);
            for address in expected {
                view.block(address)?;
            }
            Ok(number)
        })
        .unwrap()
}

#[test]
fn a_save_that_is_killed_at_any_step_leaves_the_old_or_the_new_state() {
    let folder = Folder::new();
    let file = folder.0.join("a.vault");
    Store::create(&file, change(None, 1)).unwrap();
    let first = fs::read(&file).unwrap();
    let mut found = Vec::new();
    while kill_at(found.len() as u32, "save", &file) {
        let store = Store::open(&file).unwrap();
        found.push(state(&store));
        store.close().unwrap();
        assert_eq!(fs::read_dir(&folder.0).unwrap().count(), 1);
        Store::open_import(&file).unwrap();
        fs::write(&file, &first).unwrap();
    }
    assert!(found.is_sorted(), "{found:?}");
    assert!(found.contains(&1) && found.contains(&2), "{found:?}");
    println!("{} steps", found.len());
}

#[test]
fn a_first_save_that_is_killed_at_any_step_leaves_a_whole_vault_or_none() {
    let folder = Folder::new();
    let file = folder.0.join("a.vault");
    let (mut step, mut finished) = (0, 0);
    while kill_at(step, "create", &file) {
        match Store::create(&file, change(None, 1)) {
            Ok((store, ())) => assert_eq!(state(&store), 1),
            Err(error) => {
                assert_eq!(error, Error::InvalidInput);
                assert_eq!(state(&Store::open(&file).unwrap()), 1);
                finished += 1;
            }
        }
        fs::remove_file(&file).unwrap();
        step += 1;
    }
    assert!(finished > 0 && finished < step);
    println!("{step} steps");
}

#[test]
fn processes_that_save_at_once_lose_nothing() {
    let folder = Folder::new();
    let file = folder.0.join("a.vault");
    Store::create(&file, change(None, 0)).unwrap();
    let children = [(); 3].map(|()| start("count 12", &file));
    for mut child in children {
        let mut output = String::new();
        child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut output)
            .unwrap();
        assert!(child.wait().unwrap().success(), "{output}");
    }
    assert_eq!(state(&Store::open_import(&file).unwrap()), 36);
}

#[test]
#[ignore = "only the other tests start it"]
fn child() {
    let Some((task, file)) = steps::task() else {
        return;
    };
    let file = file.as_path();
    let (task, number) = task.split_once(' ').unwrap();
    let number = number.parse().unwrap();
    match task {
        "save" => {
            stop_at(number);
            let mut store = Store::open(file).unwrap();
            store.save(change(Some(1), 2)).unwrap();
        }
        "create" => {
            stop_at(number);
            Store::create(file, change(None, 1)).unwrap();
        }
        _ => {
            for _ in 0..number {
                count(file).unwrap();
            }
        }
    }
}

fn count(file: &Path) -> Result<()> {
    let mut store = Store::open(file)?;
    loop {
        let number = state(&store);
        match store.save(change(Some(number), number + 1)) {
            Err(Error::OutOfDate) => {}
            result => return result,
        }
    }
}
