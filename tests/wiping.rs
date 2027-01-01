//! Looks for secrets in memory that is given back.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
// An allocator is the only place that sees the bytes of freed memory.
#![allow(unsafe_code)]
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use vault::contract::{Error, Id, VersionId};
use vault::crypto::Key;
use vault::record::RecoveryCode;
use vault::tree::{Content, CurrentRow, Node, Path, Pointer, Version};

/// Secrets in this test repeat this byte. No other memory does.
const SECRET: [u8; 30] = [0xA7; 30];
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

    let secret = Key::from_slice(&[0xA7; 32]).unwrap();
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
        key: Key::from_slice(&[0xA7; 32]).unwrap(),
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
}
