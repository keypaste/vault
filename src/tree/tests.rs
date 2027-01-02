#![allow(clippy::arithmetic_side_effects)]
use super::*;
use crate::contract::Source;
use crate::testing::{Memory, Numbers, refused, sealer};
use std::cell::RefCell;
use std::collections::BTreeMap;

const SECTION: Hash = Hash([7; 32]);

fn pointer(numbers: &mut Numbers) -> Pointer {
    Pointer {
        address: Hash(numbers.bytes()),
        key: Key::from_slice(&numbers.bytes::<32>()).unwrap(),
    }
}

fn version(numbers: &mut Numbers, step: u64) -> Version {
    let mut id: [u8; 24] = numbers.bytes();
    id[..8].copy_from_slice(&step.to_be_bytes());
    Version {
        id: VersionId::new(id).unwrap(),
        content: numbers.maybe(|numbers| Content {
            summary: pointer(numbers),
            details: pointer(numbers),
        }),
    }
}

fn row(numbers: &mut Numbers) -> CurrentRow {
    let count = 1 + numbers.below(3) as u64;
    CurrentRow {
        item: Id::new(numbers.bytes()).unwrap(),
        versions: (1..=count).map(|step| version(numbers, step)).collect(),
    }
}

fn rows(count: usize) -> Vec<CurrentRow> {
    let mut numbers = Numbers::new(11);
    let mut rows: Vec<_> = (0..count).map(|_| row(&mut numbers)).collect();
    rows.sort_by_key(Row::item);
    rows
}

fn opener(memory: &Memory) -> impl Fn(ObjectKind, &Pointer) -> Result<SecretBytes> {
    |kind, pointer| {
        open_object(
            &SECTION,
            kind,
            &pointer.key,
            &memory.block(pointer.address)?,
        )
    }
}

fn same(a: &[CurrentRow], b: &[CurrentRow]) {
    assert!(a == b);
}

#[test]
fn an_object_opens_only_with_its_key_kind_and_section() {
    let (block, pointer) = seal_object(&SECTION, ObjectKind::Details, b"content").unwrap();
    let open = |section: &Hash, kind, key: &Key, block: &[u8]| {
        open_object(section, kind, key, block).map(|content| content.bytes().to_vec())
    };
    let kind = ObjectKind::Details;
    assert_eq!(
        open(&SECTION, kind, &pointer.key, &block).unwrap(),
        b"content"
    );
    let damaged = Some(Error::Damaged(Place::Input));
    assert_eq!(
        open(&Hash([8; 32]), kind, &pointer.key, &block).err(),
        damaged
    );
    assert_eq!(
        open(&SECTION, ObjectKind::Summary, &pointer.key, &block).err(),
        damaged
    );
    assert_eq!(open(&SECTION, kind, &Key::random(), &block).err(), damaged);
    for at in [0, 4, 40, block.len() - 1] {
        let mut changed = block.clone();
        changed[at] ^= 1;
        assert_eq!(open(&SECTION, kind, &pointer.key, &changed).err(), damaged);
    }
    assert_eq!(
        open(&SECTION, kind, &pointer.key, &block[..20]).err(),
        damaged
    );
}

#[test]
fn a_top_opens_only_for_its_list_and_kind() {
    let key = Key::random();
    let root = Some(Edge {
        count: 3,
        pointer: pointer(&mut Numbers::new(1)),
    });
    let (list, other) = (Hash([1; 32]), Hash([2; 32]));
    for root in [root, None] {
        let locked = seal_top(Top::Current, &key, &SECTION, &list, &root).unwrap();
        assert!(open_top(Top::Current, &key, &SECTION, &list, &locked).unwrap() == root);
        assert!(open_top(Top::History, &key, &SECTION, &list, &locked).is_err());
        assert!(open_top(Top::Current, &key, &SECTION, &other, &locked).is_err());
        assert!(open_top(Top::Current, &key, &other, &list, &locked).is_err());
    }
}

#[test]
fn a_list_of_any_size_gives_all_rows_and_each_one() {
    for count in [0, 1, 64, 65, 700] {
        let rows = rows(count);
        let mut memory = Memory::default();
        let root = memory.tree(&SECTION, rows.clone());
        assert_eq!(root.as_ref().map_or(0, |root| root.count as usize), count);
        let open = opener(&memory);
        let mut found = walk::<CurrentRow>(&root, &open).whole().unwrap();
        found.sort_by_key(Row::item);
        same(&found, &rows);
        for row in rows.iter().step_by(50) {
            memory.reads.borrow_mut().clear();
            assert!(lookup(&root, &row.item, &open).unwrap().as_ref() == Some(row));
            assert!(memory.reads.borrow().len() <= 4);
        }
        let absent = Id::new([9; 16]).unwrap();
        assert!(
            lookup::<CurrentRow>(&root, &absent, &open)
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn changes_gives_exactly_the_rows_that_differ() {
    let old = rows(300);
    for (from, to) in [
        (0, 300),
        (300, 0),
        (300, 300),
        (60, 300),
        (300, 60),
        (299, 300),
    ] {
        let mut memory = Memory::default();
        let before = old[..from].to_vec();
        let mut after = old[..to].to_vec();
        for row in after.iter_mut().step_by(90) {
            row.versions.pop();
            row.versions.push(version(&mut Numbers::new(99), 50));
        }
        let (a, b) = (
            memory.tree(&SECTION, before.clone()),
            memory.tree(&SECTION, after.clone()),
        );
        let open = opener(&memory);
        let map = |rows: Vec<CurrentRow>| -> BTreeMap<Id, CurrentRow> {
            rows.into_iter().map(|row| (row.item, row)).collect()
        };
        let (before, after) = (map(before), map(after));
        let mut ids: Vec<_> = before.keys().chain(after.keys()).copied().collect();
        ids.sort();
        ids.dedup();
        ids.retain(|id| before.get(id) != after.get(id));
        let mut found = Vec::new();
        for (old, new) in changes::<CurrentRow>(&a, &b, &open, &open).unwrap() {
            let id = old.as_ref().or(new.as_ref()).unwrap().item;
            assert!(before.get(&id) == old.as_ref() && after.get(&id) == new.as_ref());
            found.push(id);
        }
        found.sort();
        assert_eq!(found, ids);
    }
}

#[test]
fn an_update_writes_only_the_way_to_its_row() {
    let mut memory = Memory::default();
    let all = rows(2_000);
    let (first, rest) = all.split_at(70);
    let mut root = None;
    // Each part splits leaves that the one before wrote.
    for part in std::iter::once(first).chain(rest.chunks(700)) {
        let blocks = RefCell::default();
        let seal = sealer(&SECTION, &blocks);
        root = update(&root, part.to_vec(), &opener(&memory), &seal).unwrap();
        memory.blocks.append(&mut blocks.take());
    }
    let mut found = walk::<CurrentRow>(&root, &opener(&memory)).whole().unwrap();
    found.sort_by_key(Row::item);
    same(&found, &all);

    let changed = CurrentRow {
        item: all[5].item,
        versions: all[6].versions.clone(),
    };
    let blocks = RefCell::default();
    let seal = sealer(&SECTION, &blocks);
    let next = update(&root, vec![changed.clone()], &opener(&memory), &seal).unwrap();
    assert!(blocks.borrow().len() <= 4);
    memory.blocks.append(&mut blocks.take());
    let open = opener(&memory);
    let found = changes::<CurrentRow>(&root, &next, &open, &open).unwrap();
    assert!(found == [(Some(all[5].clone()), Some(changed))]);
}

#[test]
fn equal_subtrees_are_not_read() {
    let mut memory = Memory::default();
    let root = memory.tree(&SECTION, rows(300));
    let open = opener(&memory);
    memory.reads.borrow_mut().clear();
    assert!(
        changes::<CurrentRow>(&root, &root, &open, &open)
            .unwrap()
            .is_empty()
    );
    assert!(memory.reads.borrow().is_empty());
}

#[test]
fn a_damaged_node_hides_only_its_own_rows() {
    let mut memory = Memory::default();
    let rows = rows(300);
    let root = memory.tree(&SECTION, rows.clone());
    let top = root.clone().unwrap();
    let node = opener(&memory)(ObjectKind::CurrentNode, &top.pointer).unwrap();
    let node = Node::<CurrentRow>::decode(node.bytes(), &Path::default(), top.count).unwrap();
    let Node::Branch(edges) = node else {
        panic!("a leaf of 300 rows")
    };
    let lost = edges.iter().flatten().next().unwrap();
    memory.blocks.insert(lost.pointer.address, vec![0]);
    let open = opener(&memory);
    let listing = walk::<CurrentRow>(&root, &open);
    assert_eq!(listing.faults.len(), 1);
    assert_eq!(listing.faults[0].0.depth(), 1);
    assert_eq!(listing.rows.len(), rows.len() - lost.count as usize);
    let hidden = rows
        .iter()
        .filter(|row| lookup::<CurrentRow>(&root, &row.item, &open).is_err());
    assert_eq!(hidden.count(), lost.count as usize);
    assert!(listing.whole().is_err());
}

/// Encodes a node, changes its bytes and requires one form for each that is still accepted.
#[test]
fn a_node_has_one_encoded_form() {
    let mut numbers = Numbers::new(17);
    let mut accepted = 0;
    for count in [1, 3, 8] {
        let rows = rows(count);
        let path = Path::default();
        let bytes = Node::Leaf(rows).encode(&path).unwrap();
        for _ in 0..2_000 {
            let changed = numbers.change(bytes.bytes());
            if let Ok(node) = Node::<CurrentRow>::decode(&changed, &path, count as u32) {
                assert_eq!(node.encode(&path).unwrap().bytes(), changed);
                accepted += 1;
            }
        }
    }
    assert!(accepted > 0);
}

#[test]
fn each_rule_of_a_node_refuses() {
    let mut numbers = Numbers::new(23);
    let here = Path::default();
    let one = row(&mut numbers);
    let decode = |node: Node<CurrentRow>, path: &Path, count| {
        let bytes = node.encode(path).unwrap();
        Node::<CurrentRow>::decode(bytes.bytes(), path, count)
    };
    assert!(decode(Node::Leaf(vec![one.clone()]), &here, 1).is_ok());
    refused(
        "leaf count",
        decode(Node::Leaf(vec![one.clone()]), &here, 2),
    );
    refused(
        "item order",
        decode(Node::Leaf(vec![one.clone(), one.clone()]), &here, 2),
    );
    let side = Path::of(&one.item, 1).unwrap();
    assert!(decode(Node::Leaf(vec![one.clone()]), &side, 1).is_ok());
    let wrong = (0..16)
        .map(|side| here.child(side).unwrap())
        .find(|path| *path != side)
        .unwrap();
    refused(
        "misplaced item",
        decode(Node::Leaf(vec![one.clone()]), &wrong, 1),
    );
    let bytes = Node::Leaf(vec![one.clone()]).encode(&side).unwrap();
    refused(
        "wrong list depth or prefix",
        Node::<CurrentRow>::decode(bytes.bytes(), &wrong, 1),
    );

    let edge = |count| {
        Some(Edge {
            count,
            pointer: pointer(&mut Numbers::new(2)),
        })
    };
    let branch = |edges| Node::<CurrentRow>::Branch(edges);
    let mut edges = vec![None; 16];
    edges[3] = edge(5);
    assert!(decode(branch(edges.clone()), &here, 5).is_ok());
    refused("child counts", decode(branch(edges.clone()), &here, 6));
    refused("child counts", decode(branch(vec![None; 16]), &here, 1));
    refused(
        "branch shape",
        decode(branch(edges[..15].to_vec()), &here, 5),
    );
    let deepest = Path::of(&one.item, 16).unwrap();
    refused("branch shape", decode(branch(edges.clone()), &deepest, 5));
    edges[4] = edge(0);
    refused("list count", decode(branch(edges), &here, 5));

    let with = |versions: Vec<Version>| {
        Node::Leaf(vec![CurrentRow {
            item: one.item,
            versions,
        }])
    };
    let first = version(&mut numbers, 1);
    refused("versions", decode(with(Vec::new()), &here, 1));
    refused("versions", decode(with(vec![first.clone(); 17]), &here, 1));
    refused(
        "version order",
        decode(with(vec![first.clone(), first]), &here, 1),
    );
}

#[test]
fn a_path_has_the_half_bytes_of_the_hashed_id() {
    let id = Id::new(*b"example item 001").unwrap();
    let hash = sha256(&[id.bytes()]).0;
    for depth in 0..=16 {
        let path = Path::of(&id, depth).unwrap();
        let prefix = path.prefix();
        assert_eq!(prefix.len(), usize::from(depth).div_ceil(2));
        let full = usize::from(depth / 2);
        assert_eq!(prefix[..full], hash[..full]);
        if depth % 2 == 1 {
            assert_eq!(prefix[full], hash[full] & 0xf0);
        }
    }
    assert!(Path::of(&id, 17).is_none());
}
