use super::*;
use crate::scoped::{Conflict, paged::BLOCK};
use wire::{Edge, LEVELS, Node, Path, route};

fn stage_successor(
    group: &IndexedGroup,
    store: &Memory,
    signer: &SigningKey,
    edge: Edge,
) -> Result<Checkpoint> {
    Root {
        parent: group.checkpoint(),
        tree: Some(edge),
        ..Root::default()
    }
    .stage(store, &group.key, &group.writers, signer)
}

#[test]
fn moving_a_leaf_below_a_new_branch_preserves_the_row_and_its_next_edit() -> Result<()> {
    let (key, writers, signer) = keys()?;
    let store = Memory::default();
    let mut group = IndexedGroup::new(key.clone(), writers.clone());
    let row = Record::new(Search::new("Original"))?;
    let id = row.id();
    let first = group.put(&store, &signer, &row)?;
    let base = group.save(&store, &signer)?;

    // Stage the shape after a split without requiring a large population of related IDs.
    let mut path = Path::default();
    let hash = route(id)?;
    let mut ancestors = Vec::new();
    for _ in 0..=LEVELS {
        let slot = path.slot(hash)?;
        ancestors.push((path, slot));
        path = path.child(slot)?;
    }
    let mut edge = Node::Leaf(group.record(&store, id)?.rows).stage(&store, &key, path)?;
    for (parent, slot) in ancestors.into_iter().rev() {
        edge = Node::Branch([(slot, edge)].into()).stage(&store, &key, parent)?;
    }
    let split = stage_successor(&group, &store, &signer, edge)?;
    let view = group.published(&store, split);
    let candidate = IndexedGroup::open(&view, key.clone(), writers.clone(), split)?;
    assert_eq!(
        candidate.check_change(&view, Some((&store, base)))?.records,
        0
    );
    store.compare_exchange(
        &group.scope().group.hex(),
        Some(&base.address()),
        &split.address(),
    )?;
    let mut group = candidate;
    let mut edit = group.read(&store, id)?;
    edit.set_search(Search::new("Changed"))?;
    let next = group.put(&store, &signer, &edit)?;
    let pin = group.save(&store, &signer)?;
    let saved = IndexedGroup::open(&store, key, writers, pin)?;
    let delta = saved.check_change(&store, Some((&store, split)))?;
    assert_eq!((delta.records, delta.revisions), (1, 1));
    assert_eq!(saved.current(&store, id)?, next);
    assert_eq!(saved.history(&store, id)?, [first]);
    assert_eq!(saved.search(&store, "Changed")?, [id]);
    Ok(())
}

#[test]
fn a_valid_snapshot_with_the_same_count_cannot_replace_an_existing_record() -> Result<()> {
    let (key, writers, signer) = keys()?;
    let store = Memory::default();
    let mut group = IndexedGroup::new(key.clone(), writers.clone());
    let original = Record::new(Search::new("Original"))?;
    group.put(&store, &signer, &original)?;
    let base = group.save(&store, &signer)?;
    let other = Record::new(Search::new("Other"))?;
    group.put(&store, &signer, &other)?;
    // Build a one-record snapshot from the insertion alone, omitting the committed row.
    let edge = group
        .tree(&store)
        .replace(None, group.changes.clone())?
        .unwrap();
    let candidate = stage_successor(&group, &store, &signer, edge)?;
    let view = group.published(&store, candidate);
    let next = IndexedGroup::open(&view, key, writers, candidate)?;
    assert_eq!(next.check_all(&view, |_| panic!())?.records, 1);
    assert_eq!(next.records(&view, false)?, [other.id()]);
    assert_eq!(next.check_change(&view, Some((&store, base))), Err(INVALID));
    Ok(())
}

#[test]
fn edits_crossing_a_partial_history_block_keep_both_sides_restorable() -> Result<()> {
    let (key, writers, signer) = keys()?;
    let store = Memory::default();
    let mut group = IndexedGroup::new(key.clone(), writers.clone());
    let mut row = Record::new(Search::new("Counter"))?;
    let id = row.id();
    let field = row.add_field("number", &[0])?;
    let mut versions = vec![group.put(&store, &signer, &row)?];
    for i in 1..BLOCK {
        let mut edit = group.read(&store, id)?;
        edit.set_value(field, &[i as u8])?;
        versions.push(group.put(&store, &signer, &edit)?);
    }
    let base = group.save(&store, &signer)?;
    let mut group = IndexedGroup::open(&store, key.clone(), writers.clone(), base)?;
    for i in BLOCK..BLOCK + 2 {
        let mut edit = group.read(&store, id)?;
        edit.set_value(field, &[i as u8])?;
        versions.push(group.put(&store, &signer, &edit)?);
    }
    let pin = group.save(&store, &signer)?;
    let mut group = IndexedGroup::open(&store, key.clone(), writers.clone(), pin)?;
    assert_eq!(
        group.check_change(&store, Some((&store, base)))?.revisions,
        2
    );
    assert_eq!(group.history(&store, id)?, versions[..=BLOCK]);
    for i in [BLOCK - 1, BLOCK] {
        let current = *versions.last().unwrap();
        versions.push(group.restore(&store, &signer, id, current, versions[i])?);
        assert_eq!(group.read(&store, id)?.value(field)?, [i as u8]);
    }
    let pin = group.save(&store, &signer)?;
    let group = IndexedGroup::open(&store, key, writers, pin)?;
    assert_eq!(group.current(&store, id)?, versions.pop().unwrap());
    assert_eq!(group.history(&store, id)?, versions);
    Ok(())
}

#[test]
fn signed_successors_cannot_relabel_a_version_or_drop_its_history() -> Result<()> {
    let (key, writers, signer) = keys()?;
    let store = Memory::default();
    let mut group = IndexedGroup::new(key, writers);
    let row = Record::new(Search::new("Original"))?;
    let id = row.id();
    let old = group.put(&store, &signer, &row)?;
    let mut edit = group.read(&store, id)?;
    edit.set_search(Search::new("Current"))?;
    group.put(&store, &signer, &edit)?;
    let base = group.save(&store, &signer)?;
    let mut relabeled = group.record(&store, id)?.rows.pop().unwrap();
    let mut truncated = relabeled.clone();
    relabeled.search = Search::new("Unrelated");
    truncated.prior = Default::default();
    for successor in [relabeled, truncated] {
        group.changes.insert(id, successor);
        assert_eq!(group.save_with(&store, &signer, |_| panic!()), Err(INVALID));
        assert_eq!(
            store.head(&group.scope().group.hex())?,
            Some(base.address())
        );
    }
    let saved = IndexedGroup::open(&store, group.key, group.writers, base)?;
    assert_eq!(saved.search(&store, "Current")?, [id]);
    assert_eq!(saved.history(&store, id)?, [old]);
    Ok(())
}

#[test]
fn conflict_order_survives_reopen_and_partial_resolution() -> Result<()> {
    let (key, writers, signer) = keys()?;
    let left = Memory::default();
    let right = Memory::default();
    let mut a = IndexedGroup::new(key.clone(), writers.clone());
    let mut ids = Vec::new();
    // Fixed IDs make traversal order differ from the order shown for review.
    for n in 1..=4 {
        let id = Id::from_bytes([n; 16])?;
        let mut data = Record::new(Search::new("Shared"))?.contents().clone();
        data.id = id;
        let mut row = Record::from_contents(data, id, Id::random()?)?;
        row.for_generation(None, true);
        a.put(&left, &signer, &row)?;
        ids.push(id);
    }
    let base = a.save(&left, &signer)?;
    a.copy_verified(&left, &right)?;
    let mut b = IndexedGroup::open(&right, key.clone(), writers.clone(), base)?;
    let mut expected = Vec::new();
    for id in ids {
        let mut revisions = Vec::new();
        for (group, store, title) in [(&mut a, &left, "Left"), (&mut b, &right, "Right")] {
            let mut edit = group.read(store, id)?;
            edit.set_search(Search::new(title))?;
            revisions.push(group.put(store, &signer, &edit)?);
        }
        revisions.sort_unstable();
        expected.push(Conflict {
            record: id,
            revisions,
        });
    }
    a.save(&left, &signer)?;
    let incoming = b.save(&right, &signer)?;
    let report = a.merge_saved(&left, base, &right, incoming)?;
    assert_eq!(report.conflicts, expected);
    let pin = a.save(&left, &signer)?;
    let mut a = IndexedGroup::open(&left, key.clone(), writers.clone(), pin)?;
    assert_eq!(a.conflicts(&left)?, expected);
    let reviewed = expected.remove(1);
    a.resolve_conflict(&left, &signer, &reviewed, reviewed.revisions[0])?;
    assert_eq!(a.review(&left)?.conflicts, expected);
    let pin = a.save(&left, &signer)?;
    let saved = IndexedGroup::open(&left, key, writers, pin)?;
    assert_eq!(saved.conflicts(&left)?, expected);
    assert_eq!(saved.review(&left)?.conflicts, expected);
    Ok(())
}
