//! Looks for secrets in memory that is given back.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
// An allocator is the only place that sees the bytes of freed memory.
#![allow(unsafe_code)]
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use vault::contract::{Error, Hash, Id, VersionId};
use vault::crypto::{Cost, Key, SecretBytes, SecretText, random};
use vault::item::{Field, FieldType, FieldValue, Item, ItemKind};
use vault::record::RecoveryCode;
use vault::tree::{Content, CurrentRow, Node, Path, Pointer, Version};
use vault::vault::{Changes, DraftFate, Edit, NewLock, NewVault, ServiceHeads};
use vault::wire::Factors;

/// Secrets in this test repeat this byte. No other memory does.
const SECRET: [u8; 30] = [b'~'; 30];
static FOUND: AtomicUsize = AtomicUsize::new(0);

struct Watching;

#[global_allocator]
static WATCHING: Watching = Watching;

// SAFETY: every call goes to the system allocator unchanged.
unsafe impl GlobalAlloc for Watching {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller gives a valid layout. Zero bytes make each later read defined.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: the block is still allocated with this layout, and `alloc` initialized it.
        let freed = unsafe { std::slice::from_raw_parts(pointer, layout.size()) };
        if freed.windows(SECRET.len()).any(|part| part == SECRET) {
            FOUND.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: the pointer came from `alloc` with this layout.
        unsafe { System.dealloc(pointer, layout) }
    }
}

fn found() -> usize {
    FOUND.swap(0, Ordering::Relaxed)
}

// One test, because the allocator counts for the whole process.
#[test]
fn freed_memory_holds_no_secret() {
    drop(SECRET.to_vec());
    assert_eq!(found(), 1, "the allocator sees a secret");

    let secret = Key::from_slice(&[b'~'; 32]).unwrap();
    let code = RecoveryCode::new(&vault::contract::Hash([1; 32]), secret);
    let printed = code.print();
    let mut wrong = printed.text().to_owned();
    assert!(RecoveryCode::parse(&wrong).is_ok());
    // The first one is no letter of a code. The second one has unused bits that are not zero.
    for last in ["1", "7"] {
        wrong.replace_range(wrong.len() - 1.., last);
        assert!(RecoveryCode::parse(&wrong).is_err());
    }
    assert_eq!(found(), 0, "a recovery code stays in memory");

    let pointer = Pointer {
        address: vault::contract::Hash([2; 32]),
        key: Key::from_slice(&[b'~'; 32]).unwrap(),
    };
    let version = Version {
        id: VersionId::new([3; 24]).unwrap(),
        content: Some(Content {
            summary: pointer.clone(),
            details: pointer,
        }),
    };
    let row = CurrentRow {
        item: Id::new([4; 16]).unwrap(),
        versions: vec![version; 16],
    };
    for (rows, fits) in [(1, true), (16, false)] {
        let node = Node::Leaf(vec![row.clone(); rows]).encode(&Path::default());
        assert_eq!(node.is_ok(), fits);
        assert!(fits || node.err() == Some(Error::TooLarge));
    }
    assert_eq!(found(), 0, "the keys of a list stay in memory");
    use_a_vault();
    assert_eq!(found(), 0, "a password or value stays in memory");
}

/// Makes a vault in which the password, the key file and each value are secrets that the test
/// can find.
fn use_a_vault() {
    let folder = std::env::temp_dir().join(format!("vault-{:?}", Hash(random())));
    std::fs::create_dir(&folder).unwrap();
    let path = folder.join("a.vault");
    let (password, file) = ("~".repeat(40), [b'~'; 50]);
    let factors = Factors {
        password: Some(&password),
        file: Some(&file),
        hardware: None,
    };
    let lock = NewLock {
        factors,
        cost: Cost::new(3, 65_536).unwrap(),
        challenge: None,
    };
    let new = NewVault::prepare();
    let typed = new.code().print();
    let mut vault = new.create(&path, typed.text(), &lock).unwrap().value;
    let home = vault.home();
    let home = vault.open_section(home).unwrap().value.0;
    let mut item = Item::new(ItemKind::Login).unwrap();
    let id = Id::new([5; 16]).unwrap();
    for (number, value) in [
        FieldValue::Text(SecretText::new("~".repeat(60))),
        FieldValue::Bytes(SecretBytes::new(vec![b'~'; 60])),
    ]
    .into_iter()
    .enumerate()
    {
        item.details.fields.push(Field {
            id: if number == 0 { id } else { item.summary.item },
            name: "Secret".into(),
            kind: FieldType::Secret,
            value,
            hidden: true,
            issuer: None,
            other_id: None,
            other: Vec::new(),
        });
    }
    item.details.notes = Some(SecretText::new("~".repeat(60)));
    let mut source = file.as_slice();
    let edit = Edit::add(item).with_file("a.bin", &mut source);
    let item = vault.save(&home, vec![edit]).unwrap().value[0].0;
    vault.value(&home, item, None, id).unwrap();
    let files = vault.item(&home, item, None).unwrap().details.files;
    let read = |_: &[u8]| Err(Error::Storage);
    let stopped = vault.read_file(&home, item, None, files[0].id, read);
    assert_eq!(stopped, Err(Error::Storage));
    let wrong = NewLock {
        challenge: Some([0; 32]),
        ..lock
    };
    assert!(vault.change_keys(&wrong, None).is_err());
    let _ = vault.change_keys(&lock, None).unwrap();
    // An unsent copy of the item is joined with an accepted change of the list.
    vault.use_service();
    let seen = vault.history(&home, item).unwrap().current[0].0;
    let content = vault.item(&home, item, None).unwrap();
    let edit = Edit::replace(item, vec![seen], content);
    let _ = vault.save(&home, vec![edit]).unwrap();
    let accepted = vault.sections().unwrap()[0]
        .state
        .clone()
        .unwrap()
        .point
        .save;
    let service = ServiceHeads::from([(home.id(), accepted)]);
    let pending = vault.prepare(&service, |vault| vault.change_keys(&lock, None));
    let pending = pending.unwrap();
    let service = ServiceHeads::from([(home.id(), pending.upload.save)]);
    let changes = Changes {
        heads: &service,
        block: &|_| Err(Error::Missing),
        votes: &|_| Err(Error::Missing),
    };
    let taken = vault.finish(&pending, &changes).unwrap().value;
    let change = taken.sections[0].change.as_ref().unwrap();
    assert_eq!(change.draft, DraftFate::Joined);
    vault.lock().unwrap();
    std::fs::remove_dir_all(&folder).unwrap();
    // The caller owns the password and wipes it.
    std::mem::forget(password);
}
