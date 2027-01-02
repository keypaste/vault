//! The cost of a save does not grow with the section.
use super::*;
use crate::crypto::{Key, random};
use crate::tree::{Content, Pointer};
use std::time::{Duration, Instant};

/// A section with one real item and a list with this many rows. The other rows name objects that
/// are not there, which a save of the real item never notices.
fn filled(count: usize) -> (Mine, Section, Id) {
    let mut mine = made();
    let side = mine.vault.side();
    let item = mine.vault.add(&side, "first");
    let pointer = || Pointer {
        address: Hash(random()),
        key: Key::random(),
    };
    let id = VersionId::new(std::array::from_fn(|at| u8::from(at > 6))).unwrap();
    let row = |_| CurrentRow {
        item: Id::new(random()).unwrap(),
        versions: vec![Version {
            id,
            content: Some(Content {
                summary: pointer(),
                details: pointer(),
            }),
        }],
    };
    let rows = (1..count).map(row).collect();
    mine.vault
        .forge(side.id(), |change, open| with_rows(change, open, rows));
    (mine, side, item)
}

fn stored_bytes(vault: &Vault) -> usize {
    let sizes = vault.store.read(|view| {
        let blocks = view.addresses()?;
        let sizes = blocks.iter().map(|block| Ok(view.block(*block)?.len()));
        sizes.sum::<Result<usize>>()
    });
    sizes.unwrap()
}

/// The bytes that one save adds, and the shortest time of some saves.
fn cost_of_a_save(count: usize) -> (usize, Duration) {
    let (mut mine, side, item) = filled(count);
    let before = stored_bytes(&mine.vault);
    mine.vault.set(&side, item, "next").unwrap();
    let bytes = stored_bytes(&mine.vault) - before;
    let time = (0..8).map(|_| {
        let started = Instant::now();
        mine.vault.set(&side, item, "again").unwrap();
        started.elapsed()
    });
    (bytes, time.min().unwrap())
}

#[test]
fn a_save_costs_about_the_same_at_any_size() {
    let small = cost_of_a_save(1_000);
    let large = cost_of_a_save(100_000);
    println!("{small:?} {large:?}");
    assert!(large.0 < 3 * small.0);
    // A machine that does other work at the same time changes a short time the most.
    assert!(large.1 < 5 * small.1 + Duration::from_millis(50));
}
