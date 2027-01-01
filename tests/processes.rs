//! Saves that stop at any step, and processes that save at the same time.
//!
//! Each child process is this test program again. It runs only the test `child`.
#![allow(
    unsafe_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::unwrap_used
)]
use rusqlite::ffi;
use std::ffi::{c_char, c_int, c_void};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::{env, fs, ptr, thread};
use vault::contract::{Error, Hash, HeadName, Result};
use vault::crypto;
use vault::store::{Change, Store};

const HEAD: HeadName = HeadName::Section(Hash([7; 32]));
const TASK: &str = "VAULT_TEST_TASK";
const FILE: &str = "VAULT_TEST_FILE";
const STOPPED: &str = "stopped";

struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        let name = format!("vault-{:?}", Hash(crypto::random()));
        let path = env::temp_dir().join(name);
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// One state of the test vault. Its number is in the head, and its blocks follow from it.
fn blocks(number: u8) -> Vec<Vec<u8>> {
    [100, 5_000, 40_000].map(|size| vec![number; size]).to_vec()
}

fn change(from: Option<u8>, to: u8) -> Change {
    let mut change = Change::default();
    for data in blocks(to) {
        change.add_block(data).unwrap();
    }
    for data in from.map(blocks).unwrap_or_default() {
        change.remove_block(crypto::sha256(&[&data]));
    }
    change
        .set_head(HEAD, from.map(|n| vec![n; 32]), Some(vec![to; 32]))
        .unwrap();
    change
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

fn start(task: &str, file: &Path) -> Child {
    Command::new(env::current_exe().unwrap())
        .args(["child", "--exact", "--ignored", "--nocapture"])
        .env(TASK, task)
        .env(FILE, file)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap()
}

/// Kills the child at its step. Returns false if the child ended before that step.
fn kill_at(step: u32, task: &str, file: &Path) -> bool {
    let mut child = start(&format!("{task} {step}"), file);
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    while output.read_line(&mut line).unwrap() != 0 {
        if line.contains(STOPPED) {
            child.kill().unwrap();
            child.wait().unwrap();
            return true;
        }
        line.clear();
    }
    assert!(child.wait().unwrap().success());
    false
}

#[test]
fn a_save_that_is_killed_at_any_step_leaves_the_old_or_the_new_state() {
    let folder = Folder::new();
    let file = folder.0.join("a.vault");
    Store::create(&file, &change(None, 1), |_| Ok(())).unwrap();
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
        match Store::create(&file, &change(None, 1), |_| Ok(())) {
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
    Store::create(&file, &change(None, 0), |_| Ok(())).unwrap();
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
    let (Ok(task), Some(file)) = (env::var(TASK), env::var_os(FILE)) else {
        return;
    };
    let file = Path::new(&file);
    let (task, number) = task.split_once(' ').unwrap();
    let number = number.parse().unwrap();
    match task {
        "save" => {
            stop_at(number);
            let mut store = Store::open(file).unwrap();
            store.save(&change(Some(1), 2), |_| Ok(())).unwrap();
        }
        "create" => {
            stop_at(number);
            Store::create(file, &change(None, 1), |_| Ok(())).unwrap();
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
        match store.save(&change(Some(number), number + 1), |_| Ok(())) {
            Err(Error::OutOfDate) => {}
            result => return result,
        }
    }
}

// Every change of a file passes through these functions. Each one is a step. A write has a second
// step in its middle, and a deletion one after it.
static STEP: AtomicU32 = AtomicU32::new(0);
static LAST: AtomicU32 = AtomicU32::new(0);

fn step() {
    if STEP.fetch_add(1, Ordering::SeqCst) == LAST.load(Ordering::SeqCst) {
        println!("{STOPPED}");
        loop {
            thread::park();
        }
    }
}

#[repr(C)]
struct Methods {
    changed: ffi::sqlite3_io_methods,
    original: *const ffi::sqlite3_io_methods,
}

fn original_vfs() -> *mut ffi::sqlite3_vfs {
    // SAFETY: SQLite keeps its built-in file systems for the whole process.
    unsafe {
        let first = ffi::sqlite3_vfs_find(ptr::null());
        if (*first).zName == NAME.as_ptr() {
            (*first).pNext
        } else {
            first
        }
    }
}

const NAME: &std::ffi::CStr = c"steps";

fn stop_at(number: u32) {
    LAST.store(number, Ordering::SeqCst);
    // SAFETY: the copy lives as long as the process and uses the files of the original.
    unsafe {
        let mut vfs = *original_vfs();
        vfs.zName = NAME.as_ptr();
        vfs.xOpen = Some(open);
        vfs.xDelete = Some(delete);
        assert_eq!(ffi::sqlite3_vfs_register(Box::leak(Box::new(vfs)), 1), 0);
    }
}

unsafe extern "C" fn open(
    _: *mut ffi::sqlite3_vfs,
    name: ffi::sqlite3_filename,
    file: *mut ffi::sqlite3_file,
    flags: c_int,
    found: *mut c_int,
) -> c_int {
    step();
    // SAFETY: SQLite gave all pointers for this call, and the original fills the file.
    unsafe {
        let vfs = original_vfs();
        let result = (*vfs).xOpen.unwrap()(vfs, name, file, flags, found);
        let original = (*file).pMethods;
        if !original.is_null() {
            let mut changed = *original;
            changed.xWrite = Some(write);
            changed.xTruncate = Some(truncate);
            changed.xSync = Some(sync);
            (*file).pMethods =
                ptr::from_ref(Box::leak(Box::new(Methods { changed, original }))).cast();
        }
        result
    }
}

unsafe extern "C" fn delete(
    _: *mut ffi::sqlite3_vfs,
    name: *const c_char,
    sync_folder: c_int,
) -> c_int {
    step();
    // SAFETY: SQLite gave the name for this call.
    unsafe {
        let vfs = original_vfs();
        let result = (*vfs).xDelete.unwrap()(vfs, name, sync_folder);
        step();
        result
    }
}

/// The functions that `open` replaced.
unsafe fn original(file: *mut ffi::sqlite3_file) -> ffi::sqlite3_io_methods {
    // SAFETY: `open` gave each file a pointer to `Methods`.
    unsafe { *(*(*file).pMethods.cast::<Methods>()).original }
}

unsafe extern "C" fn write(
    file: *mut ffi::sqlite3_file,
    data: *const c_void,
    length: c_int,
    offset: ffi::sqlite3_int64,
) -> c_int {
    step();
    // SAFETY: SQLite gave all arguments, and the half is inside the data.
    unsafe {
        let write = original(file).xWrite.unwrap();
        let half = write(file, data, length / 2, offset);
        assert_eq!(half, ffi::SQLITE_OK);
        step();
        write(file, data, length, offset)
    }
}

unsafe extern "C" fn truncate(file: *mut ffi::sqlite3_file, size: ffi::sqlite3_int64) -> c_int {
    step();
    // SAFETY: SQLite gave both arguments.
    unsafe { original(file).xTruncate.unwrap()(file, size) }
}

unsafe extern "C" fn sync(file: *mut ffi::sqlite3_file, flags: c_int) -> c_int {
    step();
    // SAFETY: SQLite gave both arguments.
    unsafe { original(file).xSync.unwrap()(file, flags) }
}
