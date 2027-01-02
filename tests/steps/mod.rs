//! Child processes of a test that stop at a chosen step of a save.
//!
//! Each child process is the same test program again. It runs only the test `child`.
use rusqlite::ffi;
use std::ffi::{c_char, c_int, c_void};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::{env, fs, ptr, thread};
use vault::contract::Hash;
use vault::crypto;

const TASK: &str = "VAULT_TEST_TASK";
const FILE: &str = "VAULT_TEST_FILE";
const STOPPED: &str = "stopped";

pub struct Folder(pub PathBuf);

impl Folder {
    pub fn new() -> Self {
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

pub fn start(task: &str, file: &Path) -> Child {
    Command::new(env::current_exe().unwrap())
        .args(["child", "--exact", "--ignored", "--nocapture"])
        .env(TASK, task)
        .env(FILE, file)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap()
}

/// Kills the child at its step. Returns false if the child ended before that step.
pub fn kill_at(step: u32, task: &str, file: &Path) -> bool {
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

/// The task and the file of a child, or nothing if a person runs the test `child`.
pub fn task() -> Option<(String, PathBuf)> {
    Some((env::var(TASK).ok()?, env::var_os(FILE)?.into()))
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

pub fn stop_at(number: u32) {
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
