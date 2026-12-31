//! Drop the publication reply on either side of a real local store's commit.
use super::*;
use crate::{vlt_edit, vlt_lock, vlt_open, vlt_open_file, vlt_refresh, vlt_save};
use std::{ffi::c_void, fs, path::PathBuf, ptr};
use vault_scoped::scoped::{FieldInfo, Format, Origin, Search};

const VLT_OK: i32 = 0;
const VLT_LOCKED: i32 = 2;
const VLT_STALE: i32 = 3;
const VLT_UNCERTAIN: i32 = 14;
const PASSWORD: &[u8] = b"synthetic recovery test";

struct LostReply {
    disk: Box<dyn Store + Send>,
    commit: bool,
}

impl Store for LostReply {
    fn get(&self, id: &str) -> Result<Vec<u8>> {
        self.disk.get(id)
    }

    fn get_published(&self, id: &str) -> Result<Vec<u8>> {
        self.disk.get_published(id)
    }

    fn put(&self, id: &str, bytes: &[u8]) -> Result<()> {
        self.disk.put(id, bytes)
    }

    fn head(&self, id: &str) -> Result<Option<String>> {
        self.disk.head(id)
    }

    fn confirmed_head(&self, id: &str) -> Result<Option<String>> {
        self.disk.confirmed_head(id)
    }

    fn compare_exchange(&self, id: &str, expected: Option<&str>, next: &str) -> Result<()> {
        if self.commit {
            self.disk.compare_exchange(id, expected, next)?;
        }
        Err(COMMIT_UNCERTAIN)
    }
}

type Pin = [u8; 64];
type Selection = [u8; 96];
type Journal = Vec<(Pin, Pin)>;

unsafe extern "C" fn retain(context: *mut c_void, base: *const u8, candidate: *const u8) -> i32 {
    // SAFETY: the caller lends one journal and vlt_save supplies both pins for this call.
    unsafe {
        let journal = &mut *context.cast::<Journal>();
        journal.push((base.cast::<Pin>().read(), candidate.cast::<Pin>().read()));
    }
    0
}

fn refresh(handle: u64, saved: &Selection, expected: i32) -> Selection {
    let mut current = [0xa5; 96];
    // SAFETY: both selections are disjoint 96-byte arrays.
    let code = unsafe { vlt_refresh(handle, saved.as_ptr(), current.as_mut_ptr()) };
    assert_eq!(code, expected);
    current
}

fn interrupt_save(handle: u64, saved: &Selection) -> (Selection, Pin, Pin) {
    let mut value = *b"new";
    let mut draft = [0; 96];
    // SAFETY: the value and the two selections are separate, correctly sized arrays.
    let status = unsafe {
        vlt_edit(
            handle,
            saved.as_ptr(),
            value.as_mut_ptr(),
            value.len() as u32,
            draft.as_mut_ptr(),
        )
    };
    assert_eq!(status, VLT_OK);
    let mut journal = Journal::new();
    for _ in 0..2 {
        let mut pin = [0xa5; 64];
        let context = ptr::from_mut(&mut journal).cast();
        // SAFETY: the callback borrows the journal synchronously, separately from pin.
        let status = unsafe { vlt_save(handle, Some(retain), context, pin.as_mut_ptr()) };
        assert_eq!(status, VLT_UNCERTAIN);
        assert_eq!(pin, [0; 64]);
        assert_eq!(journal.len(), 1);
    }
    assert_eq!(refresh(handle, saved, VLT_UNCERTAIN), [0; 96]);
    assert_eq!(vlt_lock(handle), VLT_OK);
    assert_eq!(refresh(handle, saved, VLT_LOCKED), [0; 96]);

    let (previous, candidate) = journal[0];
    (draft, previous, candidate)
}

fn exercise(path: &Path, storage: Storage) -> Result<()> {
    let disk = || -> Result<Box<dyn Store + Send>> {
        match storage {
            Storage::Directory => Ok(Box::new(DirectoryStore::open(path)?)),
            Storage::File => Ok(Box::new(FileStore::open(path)?)),
        }
    };
    let store = disk()?;
    let owner = Id::random()?;
    let vault = Id::random()?;
    let factors = Factors::password(PASSWORD);
    let (mut root, group) = OwnedVault::create_with_format(
        store.as_ref(),
        owner,
        vault,
        &factors,
        Format::CompactLogin,
    )?;
    root.publish()?;
    let (writer, mut groups) = root.unlock(&factors, &[group])?;
    let mut search = Search::new("Example");
    search.usernames.push("old".into());
    let mut login = Record::new(search)?;
    let user = login.add_field("UserName", b"old")?;
    let secret = login.add_field("Password", b"untouched")?;
    let mut info = FieldInfo::new(FieldType::Text);
    info.origin = Some(Origin {
        supplier: "fixture".into(),
        supplied_at: 1,
    });
    login.set_field_info(user, info)?;
    let original = groups[0].put(&root, &writer, &login)?;
    let base = pin_bytes(root.save(&mut groups[0], &writer)?);

    let reopen = |pin: Pin, expected| {
        let open = match storage {
            Storage::Directory => vlt_open,
            Storage::File => vlt_open_file,
        };
        let path = path.to_str().unwrap().as_bytes();
        let mut scope = [0; 112];
        scope[..16].copy_from_slice(owner.bytes());
        scope[16..32].copy_from_slice(vault.bytes());
        scope[32..48].copy_from_slice(group.bytes());
        scope[48..].copy_from_slice(&pin);
        let mut password = PASSWORD.to_vec();
        let mut handle = u64::MAX;
        // SAFETY: path, scope, mutable password and handle are disjoint and live through open.
        let code = unsafe {
            open(
                path.as_ptr(),
                path.len() as u32,
                scope.as_ptr(),
                password.as_mut_ptr(),
                password.len() as u32,
                &mut handle,
            )
        };
        assert_eq!(code, expected);
        assert_eq!(handle != 0, expected == VLT_OK);
        handle
    };

    // Retry the edit on the recovered base after the first interruption.
    let mut handle = reopen(base, VLT_OK);
    for commit in [false, true] {
        let saved = access(handle, |slot| {
            slot.store = Box::new(LostReply {
                disk: disk()?,
                commit,
            });
            slot.find("old", "UserName")
        })?;
        let (draft, previous, candidate) = interrupt_save(handle, &saved);
        assert_eq!(previous, base);
        assert_ne!(candidate, previous);
        let (accepted, rejected) = if commit {
            (candidate, previous)
        } else {
            (previous, candidate)
        };
        reopen(rejected, VLT_STALE);
        handle = reopen(accepted, VLT_OK);
        assert_eq!(
            refresh(handle, &saved, VLT_OK),
            if commit { draft } else { saved }
        );
        access(handle, |slot| {
            let root = slot.root()?;
            let group = &slot.group;
            assert_eq!(root.format(), Format::CompactLogin);
            assert_eq!(group.format(), Format::CompactLogin);
            let history = group.history(&root, login.id())?;
            assert_eq!(history, if commit { vec![original] } else { vec![] });
            let prior = group.read_version(&root, login.id(), original)?;
            assert_eq!(prior.value(user)?, b"old");
            assert!(prior.field_info(user)?.origin.is_some());
            let current = group.read(&root, login.id())?;
            assert_eq!(current.value(user)?, if commit { b"new" } else { b"old" });
            assert_eq!(current.field_info(user)?.origin.is_none(), commit);
            assert_eq!(current.value(secret)?, b"untouched");
            assert_eq!(current.search().usernames, ["old"]);
            Ok(())
        })?;
    }
    assert_eq!(vlt_lock(handle), VLT_OK);
    Ok(())
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn lost_reply_requires_lock_and_reopen_with_the_published_pin() -> Result<()> {
    let path = std::env::temp_dir().join(format!("vault-abi-{}", Id::random()?.hex()));
    let create = &mut fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        create.mode(0o700);
    }
    create.create(&path).unwrap();
    let scratch = Scratch(path);
    exercise(&scratch.0, Storage::Directory)?;
    exercise(&scratch.0.join("store.vlt"), Storage::File)
}
