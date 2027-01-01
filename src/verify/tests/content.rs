//! Comparison, retention and the keep set.
use super::super::*;
use super::world::*;
use crate::contract::{HeadName, Id, Source, VersionId};
use crate::item::{FileName, FileRecord};
use crate::record::*;
use crate::testing::{Memory, refused};
use crate::tree::{CurrentRow, HistoryRow, ObjectKind, Version};

fn current(item: Id, versions: &[&Version]) -> CurrentRow {
    let mut versions: Vec<_> = versions.iter().map(|version| (*version).clone()).collect();
    versions.sort_by_key(|version| version.id);
    CurrentRow { item, versions }
}

fn deletion(world: &mut World, line: &Line, item: Id, step: u64) -> Version {
    Version {
        content: None,
        ..world.version(&line.section, item, step, "gone")
    }
}

/// Compares the newest save with its base.
fn compared(world: &World, line: &Line, ring: &Keyring) -> Result<Losses> {
    let reader = Reader::new(&world.memory);
    let head = line.head()?;
    let (base, is_return) = line.base(head).unwrap();
    match compare(&reader, base, head, is_return, ring)? {
        Comparison::Follows(losses) => Ok(losses),
        // The reason says which rule broke.
        Comparison::Breaks => Err(Error::Clash),
    }
}

struct Edited {
    me: Keyring,
    line: Line,
    item: Id,
    /// Five versions of one item. The newest is current.
    versions: Vec<Version>,
}

/// A vault with a history limit, and one item with four earlier versions.
fn edited(world: &mut World, limit: u64) -> Edited {
    let me = ring();
    let line = world.private(&me);
    let next = Next {
        limit,
        ..Next::new(line.vault, &me)
    };
    let line = world
        .change(line.vault, Some(&line), &next, NO_EDIT)
        .unwrap();
    let item = item_id(1);
    let versions: Vec<_> = (1..=5)
        .map(|step| world.version(&line.section, item, step, "note"))
        .collect();
    let earlier = [&versions[3], &versions[2], &versions[1], &versions[0]];
    let row = world.past(&line.section, item, &earlier, &[]);
    let line = world
        .write(&line, &me, vec![current(item, &[&versions[4]])], vec![row])
        .unwrap();
    Edited {
        me,
        line,
        item,
        versions,
    }
}

#[test]
fn a_save_loses_nothing_unseen() {
    let world = &mut World::default();
    let Edited {
        me,
        line,
        item,
        versions: v,
    } = edited(world, 10);
    let next = world.version(&line.section, item, 6, "next");
    let try_row =
        |world: &mut World, now: &[&Version], earlier: &[&Version], erased: &[VersionId]| {
            let row = world.past(&line.section, item, earlier, erased);
            let line = world
                .write(&line, &me, vec![current(item, now)], vec![row])
                .unwrap();
            compared(world, &line, &me)
        };
    let all = [&v[4], &v[3], &v[2], &v[1], &v[0]];
    let losses = try_row(world, &[&next], &all, &[]).unwrap();
    assert_eq!((losses.deleted, losses.erased), (0, 0));
    refused(
        "version disappeared",
        try_row(world, &[&next], &all[1..], &[]),
    );
    let erased = [v[0].id];
    refused(
        "erased within the history limit",
        try_row(world, &[&next], &all[..4], &erased),
    );
    let changed = world.version(&line.section, item, 4, "false");
    let changed = Version {
        id: v[3].id,
        ..changed
    };
    let with_change = [&v[4], &changed, &v[2], &v[1], &v[0]];
    refused(
        "version content changed",
        try_row(world, &[&next], &with_change, &[]),
    );
    let back = [&v[4], &v[2], &v[1], &v[0]];
    refused(
        "replaced version returned",
        try_row(world, &[&v[3]], &back, &[]),
    );
    let far = world.version(&line.section, item, 7, "far");
    refused("version step", try_row(world, &[&far], &all, &[]));
    let gone = deletion(world, &line, item, 6);
    assert_eq!(try_row(world, &[&gone], &all, &[]).unwrap().deleted, 1);

    let empty = world.write(&line, &me, Vec::new(), Vec::new()).unwrap();
    refused("item disappeared", compared(world, &empty, &me));
}

#[test]
fn the_history_limit_decides_what_can_be_erased() {
    let world = &mut World::default();
    let Edited {
        me,
        line,
        item,
        versions: v,
    } = edited(world, 2);
    let next = world.version(&line.section, item, 6, "next");
    let try_row = |world: &mut World,
                   line: &Line,
                   now: &Version,
                   earlier: &[&Version],
                   erased: &[VersionId]| {
        let row = world.past(&line.section, item, earlier, erased);
        world
            .write(line, &me, vec![current(item, &[now])], vec![row])
            .unwrap()
    };
    let old = [v[2].id, v[1].id, v[0].id];
    let good = try_row(world, &line, &next, &[&v[4], &v[3]], &old);
    assert_eq!(compared(world, &good, &me).unwrap().erased, 3);
    let long = try_row(world, &line, &next, &[&v[4], &v[3], &v[2]], &old[1..]);
    refused("history above the limit", compared(world, &long, &me));
    let again = try_row(world, &good, &next, &[&v[4], &v[3], &v[2]], &old[1..]);
    refused("erased version returned", compared(world, &again, &me));

    // A version that was current until now stays for one more save, also beyond the limit.
    let one = item_id(2);
    let [a, b, c, d] = [1, 1, 1, 1].map(|step| world.version(&line.section, one, step, "clash"));
    let clash = world.write(
        &line,
        &me,
        vec![current(one, &[&a, &b, &c, &d])],
        Vec::new(),
    );
    let clash = clash.unwrap();
    let chosen = world.version(&line.section, one, 2, "chosen");
    let mut old = [&a, &b, &c, &d];
    old.sort_by_key(|version| std::cmp::Reverse(version.id));
    let choose = |world: &mut World, earlier: &[&Version], erased: &[VersionId]| {
        let row = world.past(&clash.section, one, earlier, erased);
        let line = world
            .write(&clash, &me, vec![current(one, &[&chosen])], vec![row])
            .unwrap();
        compared(world, &line, &me)
    };
    assert!(choose(world, &old, &[]).is_ok());
    refused(
        "current value erased at once",
        choose(world, &old[..3], &[old[3].id]),
    );
}

#[test]
fn a_return_keeps_the_source_or_lists_what_is_gone() {
    let world = &mut World::default();
    let Edited {
        me,
        line,
        item,
        versions: v,
    } = edited(world, 10);
    let source = line.head().unwrap().clone();
    let bad = world.write(&line, &me, Vec::new(), Vec::new()).unwrap();
    let back_with = |world: &mut World, rows: Vec<CurrentRow>, past: Vec<HistoryRow>| {
        let roots = (
            world.memory.tree(&line.section, rows),
            world.memory.tree(&line.section, past),
        );
        let next = Next {
            source: Some(source.address),
            ..Next::new(line.vault, &me)
        };
        let (list, keys) = world.list(line.vault, Some(&bad), &next, NO_EDIT);
        let save = world.save(Some(&bad), (list, &keys), &me, &roots);
        world.line_to(line.vault, Some(&bad), list, save).unwrap()
    };
    let back = |world: &mut World, now: &Version, earlier: &[&Version]| {
        let row = world.past(&line.section, item, earlier, &[]);
        back_with(world, vec![current(item, &[now])], vec![row])
    };
    let again = world.version(&line.section, item, 6, "note");
    let all = [&v[4], &v[3], &v[2], &v[1], &v[0]];
    let good = back(world, &again, &all);
    assert!(compared(world, &good, &me).unwrap().given_up.is_empty());
    let same_id = back(world, &v[4], &all[1..]);
    refused(
        "restored version needs a new ID",
        compared(world, &same_id, &me),
    );
    let shorter = back(world, &again, &all[..4]);
    let losses = compared(world, &shorter, &me).unwrap();
    assert_eq!(losses.given_up, [GivenUp::Version(item, v[0].id)]);

    // What is missing excuses no other fault.
    let other = world.version(&line.section, item, 4, "false");
    let changed = Version {
        id: v[3].id,
        ..other
    };
    let changed = back(world, &again, &[&v[4], &changed, &v[2], &v[1]]);
    refused("version content changed", compared(world, &changed, &me));
    let far = world.version(&line.section, item, u64::MAX, "far");
    let jump = back(world, &far, &all[..4]);
    refused("version step", compared(world, &jump, &me));
    let erased = world.past(&line.section, item, &all[..3], &[v[1].id]);
    let erased = back_with(world, vec![current(item, &[&again])], vec![erased]);
    refused(
        "erased within the history limit",
        compared(world, &erased, &me),
    );
    let new = item_id(2);
    let far = world.version(&line.section, new, u64::MAX, "far");
    let whole = world.past(&line.section, item, &all, &[]);
    let rows = vec![current(item, &[&again]), current(new, &[&far])];
    let jump = back_with(world, rows, vec![whole]);
    refused("version step", compared(world, &jump, &me));

    let nothing = back_with(world, Vec::new(), Vec::new());
    let reader = Reader::new(&world.memory);
    let losses = follow(&reader, &nothing, &me, 0).unwrap().losses;
    let [(revision, lost)] = &losses[..] else {
        panic!("one save with a loss")
    };
    assert_eq!(*revision, nothing.head().unwrap().save.revision);
    assert_eq!(lost.given_up, [GivenUp::Item(item)]);

    // The undone save between them is not used for anything.
    let reader = Reader::new(&world.memory);
    let found = follow(&reader, &good, &me, 0).unwrap();
    assert_eq!(found.shown.address, good.head().unwrap().address);
    let found = follow(&reader, &bad, &me, 0).unwrap();
    assert_eq!(found.shown.address, source.address);
}

#[test]
fn a_broken_save_and_everything_after_it_are_not_shown() {
    let world = &mut World::default();
    let Edited {
        me,
        line,
        item,
        versions,
    } = edited(world, 10);
    let bad = world.write(&line, &me, Vec::new(), Vec::new()).unwrap();
    let after = world
        .write(&bad, &me, vec![current(item, &[&versions[4]])], Vec::new())
        .unwrap();
    let shown = |world: &World, line: &Line, seen| {
        let reader = Reader::new(&world.memory);
        let found = follow(&reader, line, &me, seen).unwrap();
        (found.shown.save.revision, found.not_compared)
    };
    assert_eq!(shown(world, &after, 0), (3, None));
    assert_eq!(shown(world, &after, 3), (3, None));
    let checked = world.check(&after, &me, |_| {}).unwrap();
    assert_eq!(shown(world, &checked, 0), (6, None));

    // Damage in an earlier save leaves the comparison open and closes nothing.
    let mut damaged = world.memory.clone();
    damaged
        .blocks
        .insert(line.head().unwrap().save.current_top, vec![0]);
    let reader = Reader::new(&damaged);
    let found = follow(&reader, &line, &me, 0).unwrap();
    assert_eq!(found.shown.save.revision, 3);
    assert!(matches!(found.not_compared, Some(Error::Damaged(_))));
}

#[test]
fn a_holder_without_history_compares_only_the_items() {
    let world = &mut World::default();
    let Edited {
        me,
        line,
        item,
        versions: v,
    } = edited(world, 10);
    let rob = world.person();
    let rows = vec![Row {
        person: &rob,
        role: Role::Reader,
        history: false,
    }];
    let line = world.enroll(&line, &me, rows);
    let reader = Reader::new(&world.memory);
    let contents = Contents::open(&reader, line.head().unwrap(), &rob.ring).unwrap();
    assert_eq!(contents.rows().rows.len(), 1);
    refused("history locked", contents.history(&item));
    let lost = world
        .write(&line, &me, vec![current(item, &[&v[4]])], Vec::new())
        .unwrap();
    assert!(compared(world, &lost, &rob.ring).is_ok());
    refused("version disappeared", compared(world, &lost, &me));
    let empty = world.write(&line, &me, Vec::new(), Vec::new()).unwrap();
    refused("item disappeared", compared(world, &empty, &rob.ring));
}

#[test]
fn a_version_belongs_to_one_item_and_one_place() {
    let world = &mut World::default();
    let Edited {
        me,
        line,
        item,
        versions: v,
    } = edited(world, 10);
    let other = item_id(2);
    let rows = vec![current(item, &[&v[4]]), current(other, &[&v[3]])];
    let orphan = world.past(&line.section, item_id(3), &[&v[0]], &[]);
    let twice = world.past(&line.section, item, &[&v[4]], &[]);
    let line = world.write(&line, &me, rows, vec![orphan, twice]).unwrap();
    let reader = Reader::new(&world.memory);
    let contents = Contents::open(&reader, line.head().unwrap(), &me).unwrap();
    assert!(contents.item(&item, &v[4]).is_ok());
    refused("version identity", contents.item(&other, &v[3]));
    refused("orphan history", contents.history(&item_id(3)));
    refused("retired version", contents.history(&item));
}

/// A file with pieces of these sizes, and the item that names it.
fn with_file(world: &mut World, line: &Line, size: u64, pieces: &[usize]) -> (Version, FileName) {
    let id = item_id(7);
    let section = &line.section;
    let pieces = pieces.iter().map(|&length| {
        world
            .memory
            .object(section, ObjectKind::Piece, &vec![5; length])
    });
    let record = FileRecord {
        id,
        size,
        pieces: pieces.collect(),
    };
    let record = record.encode().unwrap();
    let file = world
        .memory
        .object(section, ObjectKind::File, record.bytes());
    let name = || FileName {
        id,
        name: "file".into(),
        file: file.clone(),
    };
    let plain = world.version(section, item_id(1), 1, "file");
    let mut item = note(item_id(1), plain.id, "file");
    item.summary.has_files = true;
    item.details.files = vec![name()];
    (world.version_of(section, &item), name())
}

#[test]
fn a_file_opens_piece_by_piece_with_exact_lengths() {
    let world = &mut World::default();
    let me = ring();
    let line = world.private(&me);
    let mut read = |size, pieces: &[usize]| {
        let (_, file) = with_file(world, &line, size, pieces);
        let reader = Reader::new(&world.memory);
        let contents = Contents::open(&reader, line.head().unwrap(), &me).unwrap();
        let mut lengths = Vec::new();
        contents.read_file(&file, |piece| {
            lengths.push(piece.len());
            Ok(())
        })?;
        Ok(lengths)
    };
    assert_eq!(read(262_147, &[262_144, 3]), Ok(vec![262_144, 3]));
    assert_eq!(read(0, &[]), Ok(Vec::new()));
    refused("piece", read(6, &[5]));
    refused("piece", read(262_147, &[262_143, 4]));
    refused("file size", read(262_147, &[262_144]));
}

/// The heads of a private vault whose home is this line.
fn heads(world: &mut World, me: &Keyring, line: &Line) -> Heads {
    let mut record = world.identity_record(me, None);
    record.home = Home {
        vault: line.vault,
        section: line.section,
    };
    let record = world.add(me, &record);
    let save = line.head().unwrap().address;
    [
        (HeadName::Identity, record),
        (HeadName::Owner(line.vault), line.vault),
        (HeadName::Section(line.section), save),
    ]
    .map(|(name, value)| (name, value.0.to_vec()))
    .into()
}

fn cleaned(world: &World, heads: &Heads, rings: &[Keyring]) -> (Vec<Hash>, Vec<HeadName>) {
    let reader = Reader::new(&world.memory);
    let stored = world.memory.blocks.keys().copied().collect();
    let (gone, kept) = removable(&reader, heads, rings, &stored, Default::default()).unwrap();
    (
        gone.into_iter().collect(),
        kept.waiting.into_iter().collect(),
    )
}

#[test]
fn cleanup_removes_only_what_no_kept_save_reaches() {
    let world = &mut World::default();
    let me = ring();
    let line = world.private(&me);
    let (version, file) = with_file(world, &line, 3, &[3]);
    let item = item_id(1);
    let line = world
        .write(&line, &me, vec![current(item, &[&version])], Vec::new())
        .unwrap();
    let old_top = line.head().unwrap().save.current_top;
    let gone = deletion(world, &line, item, 2);
    let erased = world.past(&line.section, item, &[], &[version.id]);
    let line = world
        .write(&line, &me, vec![current(item, &[&gone])], vec![erased])
        .unwrap();
    let before = heads(world, &me, &line);
    let rings = [me.clone()];
    let unnamed = cleaned(world, &before, &rings).0;
    assert!(!unnamed.contains(&old_top) && !unnamed.contains(&file.file.address));

    let line = world.check(&line, &me, |_| {}).unwrap();
    let newest = heads(world, &me, &line);
    let (removed, waiting) = cleaned(world, &newest, &rings);
    assert!(waiting.is_empty());
    assert!(removed.contains(&old_top) && removed.contains(&file.file.address));
    for block in &removed {
        world.memory.blocks.remove(block);
    }
    // Every signature is still there, and the newest save opens.
    let save = line.head().unwrap();
    let line = world
        .line_to(line.vault, None, line.section, save.address)
        .unwrap();
    let reader = Reader::new(&world.memory);
    let contents = Contents::open(&reader, line.head().unwrap(), &me).unwrap();
    assert!(contents.history(&item).is_ok());
    assert!(cleaned(world, &newest, &rings).0.is_empty());
}

#[test]
fn a_section_that_waits_keeps_its_blocks_and_stops_no_other() {
    let world = &mut World::default();
    let me = ring();
    let home = world.private(&me);
    let item = item_id(1);
    let secret = world.version(&home.section, item, 1, "erased");
    let home = world
        .write(&home, &me, vec![current(item, &[&secret])], Vec::new())
        .unwrap();
    let gone = deletion(world, &home, item, 2);
    let erased = world.past(&home.section, item, &[], &[secret.id]);
    let home = world
        .write(&home, &me, vec![current(item, &[&gone])], vec![erased])
        .unwrap();
    let home = world.check(&home, &me, |_| {}).unwrap();

    let other = world
        .change(home.vault, None, &Next::new(home.vault, &me), NO_EDIT)
        .unwrap();
    let value = world.version(&other.section, item, 1, "kept");
    let other = world
        .write(&other, &me, vec![current(item, &[&value])], Vec::new())
        .unwrap();
    let other = world.check(&other, &me, |_| {}).unwrap();
    let details = value.content.as_ref().unwrap().details.address;
    world.memory.blocks.insert(details, vec![0]);

    let mut heads = heads(world, &me, &home);
    let name = HeadName::Section(other.section);
    heads.insert(name, other.head().unwrap().address.0.to_vec());
    let (removed, waiting) = cleaned(world, &heads, &[me]);
    assert_eq!(waiting, [name]);
    let secret = secret.content.unwrap();
    assert!(removed.contains(&secret.details.address));
    assert!(!removed.contains(&details));
    let first = other.at(1).unwrap().save.current_top;
    assert!(!removed.contains(&first));
}

/// A source whose storage fails for one block.
struct Failing<'a> {
    memory: &'a Memory,
    block: Hash,
}

impl Source for Failing<'_> {
    fn block(&self, address: Hash) -> Result<Vec<u8>> {
        ensure(address != self.block, Error::Storage, "storage")?;
        self.memory.block(address)
    }

    fn head(&self, name: HeadName) -> Result<Option<Vec<u8>>> {
        self.memory.head(name)
    }
}

// The damaged version still names its file, so nobody can tell that the file is needed.
#[test]
fn a_damaged_older_version_keeps_its_files() {
    let world = &mut World::default();
    let me = ring();
    let line = world.private(&me);
    let (version, file) = with_file(world, &line, 3, &[3]);
    let item = item_id(1);
    let line = world
        .write(&line, &me, vec![current(item, &[&version])], Vec::new())
        .unwrap();
    let next = world.version(&line.section, item, 2, "next");
    let past = world.past(&line.section, item, &[&version], &[]);
    let line = world
        .write(&line, &me, vec![current(item, &[&next])], vec![past])
        .unwrap();
    let line = world.check(&line, &me, |_| {}).unwrap();
    let heads = heads(world, &me, &line);
    let rings = [me];
    let details = version.content.unwrap().details.address;

    let failing = Failing {
        memory: &world.memory,
        block: details,
    };
    let result = keep_set(&Reader::new(&failing), &heads, &rings);
    assert_eq!(result.err(), Some(Error::Storage));

    world.memory.blocks.insert(details, vec![0]);
    let (removed, waiting) = cleaned(world, &heads, &rings);
    assert_eq!(waiting, [HeadName::Section(line.section)]);
    assert!(!removed.contains(&file.file.address));
}

#[test]
fn the_order_of_the_keyrings_has_no_meaning() {
    let world = &mut World::default();
    let (entity, boss) = (ring(), world.person());
    let record = world.organization(&entity, None, &[&boss], 1);
    let vault = world.add_voted(&entity, &record, &[&boss]);
    let team = world
        .change(vault, None, &Next::new(vault, &entity), NO_EDIT)
        .unwrap();
    let item = item_id(1);
    let first = world.version(&team.section, item, 1, "first");
    let rows = vec![current(item, &[&first])];
    let team = world
        .write_as(&team, (&entity, &boss.ring), rows, Vec::new())
        .unwrap();
    let old_top = team.head().unwrap().save.current_top;

    // Now the owner also has a row, without history.
    let own = Row {
        person: &boss,
        role: Role::Reader,
        history: false,
    };
    let team = world.enroll_by(&boss, &team, &entity, vec![own]);
    let next = world.version(&team.section, item, 2, "next");
    let past = world.past(&team.section, item, &[&first], &[]);
    let page = past.first_page.address;
    let team = world
        .write_as(
            &team,
            (&entity, &boss.ring),
            vec![current(item, &[&next])],
            vec![past],
        )
        .unwrap();
    let home = world.private(&boss.ring);
    let mut heads = heads(world, &boss.ring, &home);
    heads.insert(HeadName::Owner(vault), vault.0.to_vec());
    let head = team.head().unwrap();
    heads.insert(HeadName::Section(team.section), head.address.0.to_vec());
    let orders = [
        [boss.ring.clone(), entity.clone()],
        [entity.clone(), boss.ring.clone()],
    ];
    for rings in orders {
        let (removed, waiting) = cleaned(world, &heads, &rings);
        assert!(waiting.is_empty());
        assert!(!removed.contains(&old_top) && !removed.contains(&page));
    }
}

#[test]
fn the_comparison_of_a_return_reads_each_part_of_a_list_once() {
    let world = &mut World::default();
    let me = ring();
    let line = world.private(&me);
    let items = (1..=200).map(|number| Id::new([number; 16]).unwrap());
    let (mut before, mut after) = ((Vec::new(), Vec::new()), (Vec::new(), Vec::new()));
    for item in items {
        let [a, b, c] = [1, 2, 3].map(|step| world.version(&line.section, item, step, "note"));
        before.0.push(current(item, &[&b]));
        before.1.push(world.past(&line.section, item, &[&a], &[]));
        after.0.push(current(item, &[&c]));
        after
            .1
            .push(world.past(&line.section, item, &[&b, &a], &[]));
    }
    let base = world.write(&line, &me, before.0, before.1).unwrap();
    let next = world.write(&base, &me, after.0, after.1).unwrap();
    world.memory.reads.take();
    let reader = Reader::new(&world.memory);
    let (base, save) = (base.head().unwrap(), next.head().unwrap());
    let found = compare(&reader, base, save, true, &me).unwrap();
    assert!(matches!(found, Comparison::Follows(losses) if losses.given_up.is_empty()));
    let mut reads = world.memory.reads.take();
    let count = reads.len();
    reads.sort();
    reads.dedup();
    assert_eq!(count, reads.len());
}
