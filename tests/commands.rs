//! Each changing command of a vault, killed at every step.
#![allow(
    unsafe_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]
use std::fs;
use std::path::{Path, PathBuf};
use steps::{Folder, kill_at, stop_at};
use vault::contract::{Error, Hash, HeadName, Id, VersionId};
use vault::crypto::Cost;
use vault::item::{Item, ItemKind};
use vault::record::RecoveryCode;
use vault::store::Store;
use vault::vault::{
    AcceptedBy, Backup, Changes, Edit, LastSeen, ListedSection, NewLock, NewVault, OwnerChange,
    Section, ServiceHeads, Unlock, Vault,
};
use vault::wire::{Factors, UnlockBox};

mod steps;

const PASSWORD: &str = "invented password";

fn lock(password: &str) -> NewLock<'_> {
    NewLock {
        factors: Factors {
            password: Some(password),
            ..Factors::default()
        },
        cost: Cost::new(3, 65_536).unwrap(),
        challenge: None,
    }
}

/// The code opens without the slow function of a password.
fn unlock(file: &Path, code: &str) -> Vault {
    let code = Unlock::Code(RecoveryCode::parse(code).unwrap());
    Vault::unlock(file, LastSeen::FirstUse, code, AcceptedBy::ThisFile)
        .unwrap()
        .value
}

fn note(text: &str) -> Item {
    let mut note = Item::new(ItemKind::Note).unwrap();
    note.summary.title = Some(text.to_owned());
    note
}

fn open_section(vault: &mut Vault, section: Hash) -> Section {
    vault.open_section(section).unwrap().value.0
}

fn open_home(vault: &mut Vault) -> Section {
    let home = vault.home();
    open_section(vault, home)
}

/// The sections besides home, in the order of their sizes.
fn others(vault: &mut Vault) -> Vec<Section> {
    let all = vault.sections().unwrap();
    let all = all.into_iter().filter(|one| !one.is_home);
    let mut all: Vec<_> = all.map(|one| open_section(vault, one.section)).collect();
    all.sort_by_key(|section| vault.items(section).unwrap().items.len());
    all
}

fn first_item(vault: &Vault, section: &Section) -> (Id, VersionId) {
    let items = vault.items(section).unwrap().items;
    let item = items.iter().find(|item| !item.is_deleted()).unwrap();
    (item.id, item.versions[0].id)
}

/// A vault in which every command has something to do. Home has one item, one section is empty
/// and the largest one has a history, a file and an unused block.
fn furnished(folder: &Path) -> (PathBuf, String) {
    let file = folder.join("a.vault");
    let new = NewVault::prepare();
    let code = new.code().print().text().to_owned();
    let mut vault = new.create(&file, &code, &lock(PASSWORD)).unwrap().value;
    let home = open_home(&mut vault);
    let _ = vault.save(&home, vec![Edit::add(note("home"))]).unwrap();
    let _ = vault.create_section().unwrap();
    let large = vault.create_section().unwrap().value;
    let section = open_section(&mut vault, large);
    let mut source: &[u8] = &[7; 5_000];
    let edit = Edit::add(note("0")).with_file("a.bin", &mut source);
    let (item, mut version) = vault.save(&section, vec![edit]).unwrap().value[0];
    for text in ["1", "2"] {
        let edit = Edit::replace(item, vec![version], note(text));
        version = vault.save(&section, vec![edit]).unwrap().value[0].1;
    }
    let review = vault.review(large).unwrap();
    let _ = vault.sign_check(review).unwrap();
    vault.lock().unwrap();
    (file, code)
}

/// Runs one command in a child process.
fn command(name: &str, file: &Path, code: &str) {
    let mut vault = unlock(file, code);
    if name == "give-up" {
        let sections = vault.sections().unwrap();
        let bad = sections.iter().find(|one| one.state.is_err()).unwrap();
        let loss = vault.loss(bad.section).unwrap().unwrap();
        let _ = vault.give_up(&loss).unwrap();
        return;
    }
    if name == "leave" {
        let first = vault.sections().unwrap()[1].section;
        let _ = vault.leave(first).unwrap();
        return;
    }
    // The owner record, its votes and the first section change in one step.
    if name == "owners" {
        let all = others(&mut vault);
        let mut all = all.iter();
        let first = all.find(|one| vault.who_has_access(one).unwrap().is_organization);
        let first = first.unwrap().id();
        let (next, none) = (OwnerChange::default(), |_| Err(Error::Missing));
        let mut proposal = vault.propose_owners(first, &next, &none).unwrap();
        vault.vote(first, &mut proposal).unwrap();
        let _ = vault.change_owners(first, &proposal).unwrap();
        return;
    }
    let home = open_home(&mut vault);
    let large = &others(&mut vault)[1];
    let (item, version) = first_item(&vault, large);
    match name {
        "save" => {
            let mut source: &[u8] = &[8; 5_000];
            let edit = Edit::replace(item, vec![version], note("3"));
            let edits = vec![edit.with_file("b.bin", &mut source), Edit::add(note("new"))];
            let _ = vault.save(large, edits).unwrap();
        }
        "move" => {
            let _ = vault.move_item(large, item, version, &home).unwrap();
        }
        "section" => {
            let _ = vault.create_section().unwrap();
        }
        "limit" => {
            let _ = vault.change_history_limit(large, 1).unwrap();
        }
        "check" => {
            let review = vault.review(home.id()).unwrap();
            let _ = vault.sign_check(review).unwrap();
        }
        "back" => {
            let kept = vault.kept_saves(home.id()).unwrap();
            let _ = vault.go_back(&kept[1], &[]).unwrap();
        }
        "clean" => assert!(vault.clean_up().unwrap().deleted > 0),
        "keys" => {
            let _ = vault.change_keys(&lock("next"), None).unwrap();
        }
        "cost" => {
            let cost = Cost::new(4, 65_536).unwrap();
            let _ = vault.raise_cost(lock(PASSWORD).factors, cost).unwrap();
        }
        "organization" => {
            let _ = vault.create_organization().unwrap();
        }
        "accepted" => {
            let given = vault.give(&accepted_saves(&vault)).unwrap();
            let upload = given[0].uploads.as_ref().unwrap()[0].clone();
            let _ = vault.accepted(&upload).unwrap();
        }
        // The list changes, and the unsent edit is joined in the same step.
        "finish" => {
            let heads = accepted_saves(&vault);
            let change = |vault: &mut Vault| vault.change_history_limit(large, 1);
            let pending = vault.prepare(&heads, change).unwrap();
            let heads = ServiceHeads::from([(pending.upload.section, pending.upload.save)]);
            let changes = Changes {
                heads: &heads,
                block: &|_| Err(Error::Missing),
                votes: &|_| Err(Error::Missing),
            };
            let _ = vault.finish(&pending, &changes).unwrap();
        }
        other => panic!("{other}"),
    }
}

/// The accepted save of each section, as an ordering service would name it.
fn accepted_saves(vault: &Vault) -> ServiceHeads {
    let all = vault.sections().unwrap().into_iter();
    all.map(|one| (one.section, one.state.unwrap().point.save))
        .collect()
}

/// Everything that a person can tell apart, without the random IDs.
fn seen(file: &Path, code: &str) -> Vec<String> {
    let mut vault = unlock(file, code);
    let faults = vault.check_vault(None).unwrap();
    assert!(faults.is_empty(), "{faults:?}");
    let keys = vault.ways_in();
    let mut all = vec![format!("{keys:?}")];
    for one in vault.sections().unwrap() {
        let state = one.state.unwrap();
        let (revision, checked) = (state.point.revision, state.last_check);
        let section = open_section(&mut vault, one.section);
        let mut items = Vec::new();
        for item in vault.items(&section).unwrap().items {
            // A member can be without the key of the history.
            let Ok(history) = vault.history(&section, item.id) else {
                items.push("no history".to_owned());
                continue;
            };
            let mut titles = Vec::new();
            for (version, is_deleted) in history.current.iter().chain(&history.earlier) {
                let item = || vault.item(&section, item.id, Some(*version)).unwrap();
                titles.push(
                    (!is_deleted).then(|| (item().summary.title, item().details.files.len())),
                );
            }
            items.push(format!("{titles:?} {}", history.erased.len()));
        }
        items.sort();
        all.push(format!("{} {revision} {checked} {items:?}", one.is_home));
    }
    all.sort();
    let stored = Store::open(file).unwrap().read(|view| {
        let unlock_box = view.head(HeadName::UnlockBox)?.unwrap();
        let cost = UnlockBox::read(&unlock_box)?.cost();
        Ok(format!("{} blocks, {cost:?}", view.addresses()?.len()))
    });
    all.push(stored.unwrap());
    all
}

/// Kills the command at each step. The file then has the old or the new state, and nothing is
/// beside it.
fn killed_at_every_step(name: &str) {
    killed(name, |_, _| {});
}

fn killed(name: &str, prepare: impl FnOnce(&Path, &str)) {
    let folder = Folder::new();
    let (file, code) = furnished(&folder.0);
    prepare(&file, &code);
    killed_in(name, &folder, &file, &code);
}

fn killed_in(name: &str, folder: &Folder, file: &Path, code: &str) {
    let first = fs::read(file).unwrap();
    let task = format!("{name} {code}");
    let state = || {
        if name != "give-up" {
            return seen(file, code);
        }
        // Its damage is there until the whole command is done.
        let mut vault = unlock(file, code);
        let sections = vault.sections().unwrap();
        let opens = |one: &ListedSection| vault.open_section(one.section).is_ok().to_string();
        sections.iter().map(opens).collect()
    };
    let old = state();
    assert!(!kill_at(u32::MAX, &task, file));
    let new = state();
    assert_ne!(old, new);
    let (mut killed_before, mut step, mut ended) = (0, 0, 0);
    // The random addresses of the blocks change the number of steps a little from run to run.
    while ended < 8 {
        fs::write(file, &first).unwrap();
        let is_killed = kill_at(step, &task, file);
        let state = state();
        assert_eq!(fs::read_dir(&folder.0).unwrap().count(), 1);
        assert!(state == old || state == new, "{name} {step}: {state:?}");
        assert!(is_killed || state == new, "{name} {step}");
        killed_before += u32::from(is_killed && state == old);
        ended += u32::from(!is_killed);
        step += 1;
    }
    assert!(killed_before > 0, "{name}");
    println!("{name}: {step} steps");
}

#[test]
fn a_killed_save_changes_all_or_nothing() {
    killed_at_every_step("save");
}

#[test]
fn a_killed_move_keeps_the_item_in_exactly_one_section() {
    killed_at_every_step("move");
}

#[test]
fn a_killed_section_or_limit_change_is_whole_or_absent() {
    killed_at_every_step("section");
    killed_at_every_step("limit");
}

#[test]
fn a_killed_change_of_an_organization_is_whole_or_absent() {
    killed_at_every_step("organization");
    killed("owners", |file, code| {
        let mut vault = unlock(file, code);
        let _ = vault.create_organization().unwrap();
        vault.lock().unwrap();
    });
}

#[test]
fn a_killed_check_or_cleanup_loses_nothing() {
    killed_at_every_step("check");
    killed_at_every_step("clean");
}

#[test]
fn a_killed_exchange_keeps_the_draft_or_what_became_of_it() {
    for name in ["accepted", "finish"] {
        killed(name, |file, code| {
            let mut vault = unlock(file, code);
            vault.use_service();
            let large = others(&mut vault).remove(1);
            let edit = vec![Edit::add(note("unsent"))];
            let _ = vault.save(&large, edit).unwrap();
            vault.lock().unwrap();
        });
    }
}

#[test]
fn a_killed_return_is_whole_or_absent() {
    killed_at_every_step("back");
}

#[test]
fn a_killed_key_change_leaves_the_old_or_the_new_ways_in() {
    killed_at_every_step("keys");
}

#[test]
fn a_killed_change_of_the_cost_keeps_the_password() {
    killed_at_every_step("cost");
}

#[test]
fn a_killed_leave_keeps_the_shared_section_or_drops_it() {
    let folder = Folder::new();
    let file = folder.0.join("a.vault");
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("model/examples/member.vault");
    fs::copy(example, &file).unwrap();
    let code = "ELA7RRTSLPIFKEQF24FUUWMG4I E33RXA4XFW4BETTVRIXAI2B4SODLFYR63LFQTLCPIXNI3Q55DZ4A";
    killed_in("leave", &folder, &file, code);
}

#[test]
fn a_killed_give_up_drops_the_section_or_keeps_its_damage() {
    killed("give-up", |file, code| {
        let mut vault = unlock(file, code);
        let empty = others(&mut vault).remove(0).id();
        let save = vault.sections().unwrap();
        let save = save.iter().find(|one| one.section == empty).unwrap();
        let save = save.state.as_ref().unwrap().point.save;
        vault.lock().unwrap();
        let connection = rusqlite::Connection::open(file).unwrap();
        let removed = connection.execute("DELETE FROM block WHERE hash = ?1", [save.0]);
        assert_eq!(removed, Ok(1));
    });
}

/// Kills a copy at each step. A file that opens then has everything that the source has.
fn killed_copy(name: &str) {
    let folder = Folder::new();
    let (file, code) = furnished(&folder.0);
    let first = fs::read(&file).unwrap();
    let expected = seen(&file, &code);
    let copy = file.with_extension("copy");
    let (mut step, mut whole) = (0, Vec::new());
    while kill_at(step, &format!("{name} {code}"), &file) {
        assert_eq!(fs::read(&file).unwrap(), first);
        let unlock = Unlock::Code(RecoveryCode::parse(&code).unwrap());
        whole.push(copy.exists() && Backup::open(&copy, unlock).is_ok());
        if *whole.last().unwrap() {
            assert_eq!(seen(&copy, &code), expected);
        }
        for left in fs::read_dir(&folder.0).unwrap() {
            let left = left.unwrap().path();
            if left != file {
                fs::remove_file(left).unwrap();
            }
        }
        step += 1;
    }
    assert!(whole.is_sorted() && whole.contains(&false), "{whole:?}");
    println!("{name}: {step} steps");
}

#[test]
fn a_killed_backup_or_restore_keeps_its_source_and_never_passes_as_complete() {
    killed_copy("back-up");
    killed_copy("restore");
}

#[test]
fn a_killed_first_vault_opens_with_its_code_or_is_no_vault() {
    let folder = Folder::new();
    let file = folder.0.join("a.vault");
    let (mut step, mut finished) = (0, 0);
    while kill_at(step, "create with a", &file) {
        let unlock = Unlock::Factors(lock(PASSWORD).factors);
        let found = Vault::unlock(&file, LastSeen::FirstUse, unlock, AcceptedBy::ThisFile);
        if let Ok(mut done) = found {
            assert!(done.value.sections().unwrap()[0].state.is_ok());
            let _ = open_home(&mut done.value);
            finished += 1;
        } else {
            // The next attempt takes the place of one that stopped.
            let new = NewVault::prepare();
            let typed = new.code().print();
            let again = new.create(&file, typed.text(), &lock(PASSWORD));
            assert!(again.is_ok(), "{step}");
        }
        fs::remove_file(&file).unwrap();
        step += 1;
    }
    assert!(finished > 0 && finished < step);
    println!("create: {step} steps");
}

#[test]
#[ignore = "only the other tests start it"]
fn child() {
    let Some((task, file)) = steps::task() else {
        return;
    };
    let parts: Vec<_> = task.split(' ').collect();
    let [name, finder, secret, step] = parts[..] else {
        panic!("{task}")
    };
    stop_at(step.parse().unwrap());
    let (code, copy) = (format!("{finder} {secret}"), file.with_extension("copy"));
    let by_code = || Unlock::Code(RecoveryCode::parse(&code).unwrap());
    match name {
        "back-up" => {
            let vault = unlock(&file, &code);
            vault.back_up(&copy, by_code()).unwrap();
        }
        "restore" => {
            let backup = Backup::open(&file, by_code()).unwrap();
            let _ = backup.restore(&copy).unwrap();
        }
        "create" => {
            let new = NewVault::prepare();
            let typed = new.code().print();
            let _ = new.create(&file, typed.text(), &lock(PASSWORD)).unwrap();
        }
        _ => command(name, &file, &code),
    }
}
