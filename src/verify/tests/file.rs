//! A whole file: what opens beside a fault, and what is read for it.
use super::super::*;
use super::world::*;
use crate::contract::{HeadName, Id, Place, SectionId};
use crate::crypto::SecretBytes;
use crate::item::{Imported, ItemKind, bookmark_id};
use crate::record::*;
use crate::testing::{Memory, refused};
use crate::tree::{CurrentRow, Version};
use crate::wire::{SignLabel, encode};

/// A private vault in memory. Its second section has a bookmark.
struct File {
    world: World,
    me: Keyring,
    home: Line,
    side: Line,
    /// Items 1 to 80 of the second section.
    notes: Vec<Version>,
    bookmark: CurrentRow,
}

fn rows(versions: &[Version]) -> Vec<CurrentRow> {
    let row = |(number, version): (u8, &Version)| CurrentRow {
        item: item_id(number),
        versions: vec![version.clone()],
    };
    (1..).zip(versions).map(row).collect()
}

fn bookmark(world: &mut World, home: &SectionId, line: &Line) -> CurrentRow {
    let item = Id::new(bookmark_id(&line.section)).unwrap();
    let version = world.version(home, item, 1, "");
    let mut content = note(item, version.id, "Second");
    let head = line.head().unwrap();
    let bytes = |hash: Hash| Imported::Bytes(SecretBytes::new(hash.0.to_vec()));
    content.summary.kind = ItemKind::Bookmark;
    content.details.imported = vec![
        (1, bytes(line.vault)),
        (2, bytes(line.section)),
        (3, Imported::Number(head.save.revision)),
        (4, bytes(head.address)),
    ];
    let versions = vec![world.version_of(home, &content)];
    CurrentRow { item, versions }
}

impl File {
    fn new() -> Self {
        let mut world = World::default();
        let me = ring();
        let home = world.private(&me);
        let vault = home.vault;
        let side = world
            .change(vault, None, &Next::new(vault, &me), NO_EDIT)
            .unwrap();
        let notes: Vec<_> = (1..=80)
            .map(|number| world.version(&side.section, item_id(number), 1, "note"))
            .collect();
        let side = world.write(&side, &me, rows(&notes), Vec::new()).unwrap();
        let mark = bookmark(&mut world, &home.section, &side);
        let home = world
            .write(&home, &me, vec![mark.clone()], Vec::new())
            .unwrap();
        let code = RecoveryCode::new(&me.id, crate::crypto::Key::from_slice(&[3; 32]).unwrap());
        let recovery = seal_recovery_box(&code.keys(), &me).unwrap();
        let mut record = world.identity_record(&me, None);
        record.home = Home {
            vault,
            section: home.section,
        };
        record.recovery_box = world.memory.add(recovery);
        let record = world.add(&me, &record);
        world
            .memory
            .heads
            .insert(HeadName::UnlockBox, unlock_box(&me));
        let mut file = Self {
            world,
            me,
            home,
            side,
            notes,
            bookmark: mark,
        };
        file.set(HeadName::Identity, record);
        file.set(HeadName::Owner(vault), vault);
        let (home, side) = (file.home.clone(), file.side.clone());
        file.set_line(&home);
        file.set_line(&side);
        file
    }

    fn set(&mut self, name: HeadName, value: Hash) {
        self.world.memory.heads.insert(name, value.0.to_vec());
    }

    fn set_line(&mut self, line: &Line) {
        self.set(
            HeadName::Section(line.section),
            line.head().unwrap().address,
        );
    }

    fn head(&self, name: HeadName) -> Hash {
        Hash(self.world.memory.heads[&name].clone().try_into().unwrap())
    }

    fn damage(&mut self, address: Hash) {
        self.world.memory.blocks.insert(address, vec![0]);
    }

    /// Opens the file and looks at it.
    fn open<T>(&self, last_seen: LastSeen<'_>, look: impl FnOnce(&OpenFile<'_>) -> T) -> Result<T> {
        let reader = Reader::new(&self.world.memory);
        OpenFile::open(&reader, last_seen, Unlock::Factors(PASSWORD)).map(|file| look(&file))
    }

    fn first<T>(&self, look: impl FnOnce(&OpenFile<'_>) -> T) -> Result<T> {
        self.open(LastSeen::FirstUse, look)
    }

    fn side_result(&self) -> (Option<Error>, Vec<Warning>) {
        let side = self.side.section;
        self.first(|file| {
            let section = file.section(side);
            (section.contents.err(), section.warnings)
        })
        .unwrap()
    }

    fn remembered(&self) -> Remembered {
        self.remembered_by(LastSeen::FirstUse)
    }

    fn remembered_after(&self, known: &Remembered) -> Remembered {
        self.remembered_by(LastSeen::Known(known))
    }

    fn remembered_by(&self, last_seen: LastSeen<'_>) -> Remembered {
        let names: Vec<_> = self.world.memory.heads.keys().copied().collect();
        self.open(last_seen, |file| file.remember(names).unwrap())
            .unwrap()
    }
}

fn reads(memory: &Memory) -> Vec<Hash> {
    std::mem::take(&mut memory.reads.borrow_mut())
}

#[test]
fn a_section_and_a_value_open_without_reading_others() {
    let file = File::new();
    let memory = &file.world.memory;
    let blocks_of = |line: &Line| {
        line.saves()
            .iter()
            .flat_map(|save| {
                [
                    save.address,
                    save.save.list,
                    save.save.current_top,
                    save.save.history_top,
                ]
            })
            .collect::<Vec<_>>()
    };
    let (home, side) = (blocks_of(&file.home), blocks_of(&file.side));
    let note_blocks: Vec<_> = file
        .notes
        .iter()
        .filter_map(|note| note.content.as_ref())
        .flat_map(|content| [content.summary.address, content.details.address])
        .collect();
    reads(memory);
    file.first(|opened| {
        let first = reads(memory);
        assert!(
            !first
                .iter()
                .any(|block| side.contains(block) || note_blocks.contains(block))
        );

        let section = opened.section(file.side.section);
        let contents = section.contents.unwrap();
        let second = reads(memory);
        assert!(
            !second
                .iter()
                .any(|block| home.contains(block) || note_blocks.contains(block))
        );

        // The root, one leaf, the summary and the details.
        let item = item_id(40);
        let row = contents.row(&item).unwrap().unwrap();
        contents.item(&item, &row.versions[0]).unwrap();
        let third = reads(memory);
        assert_eq!(third.len(), 4);
        let read = third.iter().filter(|block| note_blocks.contains(block));
        assert_eq!(read.count(), 2);

        // A summary alone leaves the secret part closed.
        contents.summary(&item, &row.versions[0]).unwrap();
        assert_eq!(reads(memory).len(), 1);
    })
    .unwrap();
}

#[test]
fn each_way_in_needs_only_its_own_box() {
    let mut file = File::new();
    let me = file.me.id;
    let by_code = |file: &File, secret: u8| {
        let reader = Reader::new(&file.world.memory);
        let code = RecoveryCode::new(&me, crate::crypto::Key::from_slice(&[secret; 32]).unwrap());
        OpenFile::open(&reader, LastSeen::FirstUse, Unlock::Code(code)).map(|file| file.unlock_box)
    };
    assert_eq!(by_code(&file, 3), Ok(Ok(())));
    assert_eq!(by_code(&file, 4).err(), Some(Error::DidNotOpen));
    let good = file.world.memory.heads[&HeadName::UnlockBox].clone();
    file.world.memory.heads.insert(HeadName::UnlockBox, vec![0]);
    assert!(matches!(by_code(&file, 3), Ok(Err(Error::Damaged(_)))));
    assert!(file.first(|_| ()).is_err());

    file.world.memory.heads.insert(HeadName::UnlockBox, good);
    let record = file.head(HeadName::Identity);
    let record = Reader::new(&file.world.memory)
        .identity(record)
        .unwrap()
        .body
        .recovery_box;
    file.damage(record);
    assert!(by_code(&file, 3).is_err());
    assert!(matches!(
        file.first(|file| file.recovery_box),
        Ok(Err(Error::Damaged(_)))
    ));
    file.world
        .memory
        .heads
        .insert(HeadName::UnlockBox, unlock_box(&ring()));
    refused("keyring commitment", file.first(|_| ()));
}

#[test]
fn a_recovery_box_has_room_for_a_lock() {
    let mut file = File::new();
    let address = file.head(HeadName::Identity);
    let record = Reader::new(&file.world.memory).identity(address).unwrap();
    for (length, whole) in [(1_193, true), (1_192, false)] {
        let recovery = file.world.memory.add(vec![1; length]);
        let record = IdentityRecord {
            recovery_box: recovery,
            ..record.body.clone()
        };
        let record = file.world.add(&file.me.clone(), &record);
        file.set(HeadName::Identity, record);
        let damaged = Error::Damaged(Place::Block(recovery));
        let expected = if whole { Ok(()) } else { Err(damaged) };
        assert_eq!(file.first(|file| file.recovery_box), Ok(expected));
    }
}

#[test]
fn damage_in_one_section_closes_no_other() {
    let mut file = File::new();
    assert_eq!(file.side_result(), (None, Vec::new()));
    let good = file.world.memory.clone();
    let save = &file.side.head().unwrap().save;
    for block in [
        save.current_top,
        save.list,
        file.side.head().unwrap().address,
    ] {
        file.damage(block);
        assert!(matches!(file.side_result().0, Some(Error::Damaged(_))));
        assert_eq!(
            file.first(|file| file.home.warnings.clone()),
            Ok(Vec::new())
        );
        file.world.memory = good.clone();
    }
    file.world
        .memory
        .heads
        .remove(&HeadName::Section(file.side.section));
    assert_eq!(file.side_result().0, Some(Error::Missing));
    assert!(
        file.first(|open| open.sections([]))
            .unwrap()
            .contains(&file.side.section)
    );
    file.world.memory = good.clone();

    // Without home, the other section still opens. Nothing confirms it.
    file.damage(file.home.head().unwrap().save.current_top);
    assert!(file.first(|file| file.home.contents.is_err()).unwrap());
    assert_eq!(
        file.side_result(),
        (None, vec![Warning::NotConfirmedByHome])
    );
}

#[test]
fn a_bookmark_is_a_lower_bound_of_its_section() {
    let mut file = File::new();
    let (older, me) = (file.side.at(1).unwrap().address, file.me.clone());
    file.set(HeadName::Section(file.side.section), older);
    refused(
        "older than last seen",
        file.side_result().0.map_or(Ok(()), Err),
    );
    let line = file.side.clone();
    let base = Reader::new(&file.world.memory)
        .line(line.vault, line.section, older)
        .unwrap();
    let rival = file
        .world
        .write(&base, &me, Vec::new(), Vec::new())
        .unwrap();
    file.set_line(&rival);
    assert_eq!(file.side_result().0, Some(Error::DoesNotMatchLastSeen));
    let later = file.world.check(&line, &me, |_| {}).unwrap();
    file.set_line(&later);
    assert_eq!(file.side_result(), (None, Vec::new()));
}

#[test]
fn an_older_or_another_file_does_not_pass_as_the_remembered_one() {
    let mut file = File::new();
    let known = file.remembered();
    let bytes = known.encode().unwrap();
    assert_eq!(Remembered::decode(&bytes), Ok(known.clone()));
    let open = |file: &File, known: &Remembered| {
        file.open(LastSeen::Known(known), |file| {
            file.home.contents.as_ref().err().copied()
        })
    };
    assert_eq!(open(&file, &known), Ok(None));
    let older = file.home.at(1).unwrap().address;
    file.set(HeadName::Section(file.home.section), older);
    assert_eq!(open(&file, &known), Ok(Some(Error::OlderThanLastSeen)));
    let mut other = known.clone();
    other.identity_record = Hash([9; 32]);
    assert_eq!(open(&file, &other), Err(Error::DoesNotMatchLastSeen));
    let mut other = known.clone();
    other.owners[0].1 = Hash([9; 32]);
    assert_eq!(open(&file, &other), Err(Error::DoesNotMatchLastSeen));
    let mut unsorted = known;
    unsorted.sections.reverse();
    refused(
        "remembered order",
        Remembered::decode(&unsorted.encode().unwrap()),
    );
}

#[test]
fn what_is_refused_or_missing_keeps_its_remembered_point() {
    let mut file = File::new();
    let (me, home, side) = (file.me.clone(), file.home.clone(), file.side.clone());
    let known = file.remembered();
    let good = file.world.memory.clone();

    let reader = Reader::new(&good);
    let older = home.at(1).unwrap().address;
    let older = reader.line(home.vault, home.section, older).unwrap();
    let rival = file.world.write(&older, &me, Vec::new(), Vec::new());
    file.set_line(&rival.unwrap());
    assert_eq!(file.remembered_after(&known), known);
    file.world.memory = good.clone();

    file.world
        .memory
        .heads
        .remove(&HeadName::Section(side.section));
    assert_eq!(file.remembered_after(&known), known);
    file.world.memory = good.clone();

    // Damage in one section does not stop the others.
    let later = file.world.check(&home, &me, |_| {}).unwrap();
    file.set_line(&later);
    file.damage(side.head().unwrap().address);
    let mut expected = known.clone();
    for point in &mut expected.sections {
        if point.section == home.section {
            (point.revision, point.save) = (3, later.head().unwrap().address);
        }
    }
    assert_eq!(file.remembered_after(&known), expected);
    file.world.memory = good;

    let old = me;
    change_keys(&mut file);
    let known = file.remembered();
    let late = file.world.check(&side, &old, |_| {}).unwrap();
    file.set_line(&late);
    assert_eq!(file.remembered_after(&known), known);
}

#[test]
fn a_section_that_home_gave_up_is_forgotten() {
    let mut file = File::new();
    let (me, home) = (file.me.clone(), file.home.clone());
    let known = file.remembered();
    let [version] = &file.bookmark.versions[..] else {
        panic!("one bookmark")
    };
    let gone = Version {
        content: None,
        ..file
            .world
            .version(&home.section, file.bookmark.item, 2, "gone")
    };
    let past = file
        .world
        .past(&home.section, file.bookmark.item, &[version], &[]);
    let row = CurrentRow {
        item: file.bookmark.item,
        versions: vec![gone],
    };
    let home = file.world.write(&home, &me, vec![row], vec![past]).unwrap();
    file.set_line(&home);
    let side = HeadName::Section(file.side.section);
    file.world.memory.heads.remove(&side);
    let next = file.remembered_after(&known);
    let sections: Vec<_> = next.sections.iter().map(|point| point.section).collect();
    assert_eq!(sections, [home.section]);
}

#[test]
fn an_opened_section_lists_what_a_return_gave_up() {
    let mut file = File::new();
    let (me, side) = (file.me.clone(), file.side.clone());
    let next = Next {
        source: Some(side.head().unwrap().address),
        ..Next::new(side.vault, &me)
    };
    let world = &mut file.world;
    let (list, keys) = world.list(side.vault, Some(&side), &next, NO_EDIT);
    let save = world.save(Some(&side), (list, &keys), &me, &(None, None));
    file.set(HeadName::Section(side.section), save);
    let losses = file.first(|file| {
        let open = file.section(side.section);
        assert_eq!(open.contents.unwrap().rows().rows.len(), 0);
        open.losses
    });
    let losses = losses.unwrap();
    assert_eq!(losses.len(), 1);
    assert_eq!((losses[0].0, losses[0].1.given_up.len()), (3, 80));
}

#[test]
fn an_item_in_a_damaged_part_of_the_source_is_not_new() {
    let mut file = File::new();
    let (me, side, item) = (file.me.clone(), file.side.clone(), item_id(40));
    let reader = Reader::new(&file.world.memory);
    let contents = Contents::open(&reader, side.head().unwrap(), &me).unwrap();
    reads(&file.world.memory);
    contents.row(&item).unwrap();
    let leaf = *reads(&file.world.memory).last().unwrap();

    let again = file.world.version(&side.section, item, 2, "note");
    let row = CurrentRow {
        item,
        versions: vec![again],
    };
    let past = file
        .world
        .past(&side.section, item, &[&file.notes[39]], &[]);
    let roots = (
        file.world.memory.tree(&side.section, vec![row]),
        file.world.memory.tree(&side.section, vec![past]),
    );
    let next = Next {
        source: Some(side.head().unwrap().address),
        ..Next::new(side.vault, &me)
    };
    let (list, keys) = file.world.list(side.vault, Some(&side), &next, NO_EDIT);
    let save = file.world.save(Some(&side), (list, &keys), &me, &roots);
    file.set(HeadName::Section(side.section), save);
    let warnings = |file: &File| {
        file.first(|file| file.section(side.section).warnings)
            .unwrap()
    };
    assert_eq!(warnings(&file), []);
    file.damage(leaf);
    // The save before the source is the one that cannot be compared.
    assert_eq!(warnings(&file), [Warning::CannotBeCompared]);
    file.first(|file| {
        let losses = file.section(side.section).losses;
        assert!(losses[0].1.given_up.contains(&GivenUp::Item(item)));
    })
    .unwrap();
}

#[test]
fn damage_names_the_block_or_head_that_has_it() {
    let mut file = File::new();
    let (me, side) = (file.me.clone(), file.side.clone());
    let item = item_id(1);
    let good = file.world.memory.clone();

    let mut bad = file.world.version(&side.section, item, 2, "note");
    let other = file.world.version(&side.section, item, 2, "note");
    let (Some(content), Some(wrong)) = (&mut bad.content, other.content) else {
        panic!("a version with content")
    };
    content.summary = wrong.summary;
    let now = content.summary.address;
    let past = file
        .world
        .past(&side.section, item, &[&file.notes[0]], &[bad.id]);
    let page = past.first_page.address;
    let row = CurrentRow {
        item,
        versions: vec![bad.clone()],
    };
    let line = file.world.write(&side, &me, vec![row], vec![past]).unwrap();
    let reader = Reader::new(&file.world.memory);
    let contents = Contents::open(&reader, line.head().unwrap(), &me).unwrap();
    let damaged = |address| Some(Error::Damaged(Place::Block(address)));
    assert_eq!(contents.item(&item, &bad).err(), damaged(now));
    assert_eq!(contents.history(&item).err(), damaged(page));

    let unlock = Error::Damaged(Place::Head(HeadName::UnlockBox));
    let heads = &mut file.world.memory.heads;
    let whole = heads[&HeadName::UnlockBox].clone();
    heads.insert(HeadName::UnlockBox, whole[..100].to_vec());
    assert_eq!(file.first(|_| ()), Err(unlock));
    let by_code = |file: &File| {
        let reader = Reader::new(&file.world.memory);
        let code = RecoveryCode::new(&me.id, crate::crypto::Key::from_slice(&[3; 32]).unwrap());
        OpenFile::open(&reader, LastSeen::FirstUse, Unlock::Code(code))
            .map(|file| (file.unlock_box, file.home.contents.err()))
    };
    assert_eq!(by_code(&file), Ok((Err(unlock), None)));
    file.world.memory = good;

    // A wrong order or too few votes in stored records are damage. No command caused them.
    let head = file.home.head().unwrap();
    let skips = Save {
        revision: head.save.revision + 2,
        previous: Some(head.address),
        ..head.save.clone()
    };
    let skips = file.world.add(&me, &skips);
    file.set(HeadName::Section(file.home.section), skips);
    assert_eq!(by_code(&file), Ok((Ok(()), damaged(skips))));
}

/// Gives the identity and the owner new keys, as a stopped renewal leaves them.
fn change_keys(file: &mut File) -> Keyring {
    let next = renewed(&file.me);
    let (me, vault) = (file.me.clone(), file.home.vault);
    let before = file.head(HeadName::Identity);
    let mut record = Reader::new(&file.world.memory)
        .identity(before)
        .unwrap()
        .body
        .clone();
    record.previous = Some(before);
    (record.signing, record.opening) = (next.party().signing, next.party().opening);
    record.keyring = next.commitment().unwrap();
    let record = file.world.add(&me, &record);
    let owner = file.world.owner_record(&next, Some(vault));
    let owner = file.world.add(&me, &owner);
    file.set(HeadName::Identity, record);
    file.set(HeadName::Owner(vault), owner);
    file.world
        .memory
        .heads
        .insert(HeadName::UnlockBox, unlock_box(&next));
    let renewal = Next {
        receipt: Some(record),
        ..Next::new(owner, &next)
    };
    let home = file.home.clone();
    let home = file
        .world
        .change(vault, Some(&home), &renewal, NO_EDIT)
        .unwrap();
    file.set_line(&home);
    next
}

#[test]
fn a_section_that_is_not_renewed_opens_but_accepts_no_old_key() {
    let mut file = File::new();
    let old = file.me.clone();
    change_keys(&mut file);
    assert_eq!(file.side_result(), (None, vec![Warning::NotRenewed]));
    assert_eq!(
        file.first(|file| file.home.warnings.clone()),
        Ok(Vec::new())
    );
    let known = file.remembered();
    let side = file.side.clone();
    let late = file.world.check(&side, &old, |_| {}).unwrap();
    file.set_line(&late);
    let result = file.open(LastSeen::Known(&known), |file| {
        file.section(side.section).contents.err()
    });
    refused(
        "save under an old owner record",
        result.unwrap().map_or(Ok(()), Err),
    );
    // On first use, nothing shows that an old key signed it.
    assert_eq!(file.side_result().0, None);
}

#[test]
fn home_waits_until_it_names_the_newest_identity_record() {
    let mut file = File::new();
    let home = file.home.clone();
    change_keys(&mut file);
    file.set_line(&home);
    let warnings = file.first(|file| file.home.warnings.clone());
    assert_eq!(warnings, Ok(vec![Warning::NotRenewed]));
}

#[test]
fn a_longer_save_or_list_shows_the_one_before_it() {
    let mut file = File::new();
    let side = file.side.clone();
    let head = side.head().unwrap();
    let seed = file.me.current.signing.clone();
    let longer = |save: &Save| {
        encode(|positions| {
            positions.array(8)?;
            save.write(positions)?;
            positions.text("new rule")
        })
        .unwrap()
    };
    let next = Save {
        revision: head.save.revision + 1,
        previous: Some(head.address),
        ..head.save.clone()
    };
    let sealed = crate::wire::sign(&seed, SignLabel::Save, &longer(&next)).unwrap();
    let plain = seal(&seed, &next).unwrap();
    let later_method = [&[0x84], &plain[1..], &[0x41, 9]].concat();
    for save in [sealed, later_method] {
        let save = file.world.memory.add(save);
        file.set(HeadName::Section(side.section), save);
        let known = file.remembered();
        let point = known
            .sections
            .iter()
            .find(|point| point.section == side.section);
        // The rights of the longer save are unknown, so it does not count as seen.
        assert_eq!(point.unwrap().save, head.address);
        let shown = file.open(LastSeen::Known(&known), |file| {
            let section = file.section(side.section);
            (section.contents.unwrap().head.address, section.warnings)
        });
        assert_eq!(shown, Ok((head.address, vec![Warning::NeedsNewerApp])));
        let mut newer = known.clone();
        let point = |point: &&mut SectionPoint| point.section == side.section;
        let point = newer.sections.iter_mut().find(point).unwrap();
        (point.revision, point.save) = (next.revision, save);
        assert_eq!(file.remembered_after(&newer), newer);
    }

    // A longer identity or owner record closes the file.
    let good = file.world.memory.clone();
    let record = Reader::new(&good)
        .owner_record(side.vault)
        .unwrap()
        .body
        .clone();
    let record = encode(|positions| {
        positions.array(10)?;
        record.write(positions)?;
        positions.null()
    })
    .unwrap();
    let record = crate::wire::sign(&seed, SignLabel::Owner, &record).unwrap();
    let record = file.world.memory.add(record);
    file.set(HeadName::Owner(side.vault), record);
    assert_eq!(file.first(|_| ()), Err(Error::NeedsNewerApp));
}

#[test]
fn nobody_else_is_listed_in_home() {
    let mut file = File::new();
    let (home, me, eve) = (file.home.clone(), file.me.clone(), file.world.person());
    let shared = file.world.enroll(&home, &me, vec![row(&eve, Role::Reader)]);
    file.set_line(&shared);
    let error = file
        .first(|file| file.home.contents.as_ref().err().copied())
        .unwrap();
    refused("home has members", error.map_or(Ok(()), Err));
}

#[test]
fn a_device_copy_needs_the_device_key_and_the_factors() {
    let mut file = File::new();
    let (me, device) = (file.me.clone(), ring());
    let before = file.head(HeadName::Identity);
    let delivery = seal_delivery(&device.party().opening, &me.id, &unlock_box(&me)).unwrap();
    let mut record = Reader::new(&file.world.memory)
        .identity(before)
        .unwrap()
        .body
        .clone();
    let issuer = Person {
        ring: me.clone(),
        record: before,
    };
    let terms = Terms {
        role: 0,
        history: false,
        ..terms(Purpose::Device, &file.home, Role::Reader)
    };
    let target = Person {
        ring: device.clone(),
        record: before,
    };
    let receipt = file.world.receipt(&issuer, &target, terms, Lies::default());
    record.previous = Some(before);
    record.devices = vec![Device {
        public: device.party().opening,
        delivery: file.world.memory.add(delivery.clone()),
    }];
    let unproven = file.world.add(&me, &record);
    file.set(HeadName::Identity, unproven);
    let damaged = Error::Damaged(Place::Block(unproven));
    assert_eq!(file.first(|_| ()), Err(damaged));
    record.device_receipt = Some(receipt);
    let record = file.world.add(&me, &record);
    file.set(HeadName::Identity, record);
    file.world
        .memory
        .heads
        .insert(HeadName::UnlockBox, delivery);
    let reader = Reader::new(&file.world.memory);
    let open = |key| {
        let unlock = Unlock::Device(key, PASSWORD);
        OpenFile::open(&reader, LastSeen::FirstUse, unlock).map(|file| file.unlock_box)
    };
    assert_eq!(open(&device.current.opening), Ok(Ok(())));
    assert_eq!(open(&ring().current.opening).err(), Some(Error::DidNotOpen));
}

/// A file that also holds an organization: its first section and a section of its members.
#[test]
fn an_owner_opens_sections_with_the_keys_of_the_organization() {
    let mut file = File::new();
    let me = Person {
        ring: file.me.clone(),
        record: file.head(HeadName::Identity),
    };
    let entity = ring();
    let world = &mut file.world;
    let record = world.organization(&entity, None, &[&me], 1);
    let vault = world.add_voted(&entity, &record, &[&me]);
    let first = Next {
        rows: vec![row(&me, Role::Manager)],
        first_section: true,
        ..Next::new(vault, &entity)
    };
    let directory = world.change(vault, None, &first, NO_EDIT).unwrap();
    let team = world
        .change(vault, None, &Next::new(vault, &entity), NO_EDIT)
        .unwrap();
    let listed = bookmark(world, &directory.section, &team);
    let directory = world
        .write(&directory, &me.ring, vec![listed], Vec::new())
        .unwrap();
    let marks = vec![
        file.bookmark.clone(),
        bookmark(world, &file.home.section, &directory),
    ];
    let home = file.home.clone();
    let home = world.write(&home, &me.ring, marks, Vec::new()).unwrap();
    file.set(HeadName::Owner(vault), vault);
    for line in [&home, &directory, &team] {
        file.set_line(line);
    }
    let result = |file: &File, section| {
        file.first(|file| {
            let found = file.section(section);
            (found.contents.err(), found.warnings)
        })
        .unwrap()
    };
    assert_eq!(result(&file, directory.section), (None, Vec::new()));
    assert_eq!(result(&file, team.section), (None, Vec::new()));
    let empty = file
        .world
        .write(&directory, &me.ring, Vec::new(), Vec::new())
        .unwrap();
    file.set_line(&empty);
    let unconfirmed = vec![Warning::DoesNotFollowTheSaveBefore];
    assert_eq!(result(&file, directory.section), (None, unconfirmed));
    file.set_line(&directory);

    // An own row without history hides nothing from an owner.
    let own = Row {
        person: &me,
        role: Role::Reader,
        history: false,
    };
    let listed = file.world.enroll_by(&me, &team, &entity, vec![own]);
    file.set_line(&listed);
    let history = file.first(|file| {
        let contents = file.section(team.section).contents.unwrap();
        contents.history(&item_id(1)).is_ok()
    });
    assert_eq!(history, Ok(true));
    file.set_line(&team);

    let votes = HeadName::Votes(vault);
    let votes = file.world.memory.heads.insert(votes, vec![0x80]).unwrap();
    let damaged = Some(Error::Damaged(Place::Block(vault)));
    assert_eq!(result(&file, team.section).0, damaged);
    let name = HeadName::Votes(vault);
    file.world.memory.heads.insert(name, votes);

    // Only the sections of that vault close with its owner record.
    file.damage(vault);
    assert!(result(&file, team.section).0.is_some());
    assert!(result(&file, directory.section).0.is_some());
    assert_eq!(result(&file, file.side.section), (None, Vec::new()));
}

#[test]
fn the_vault_has_the_keys_of_the_newest_identity_record() {
    let mut file = File::new();
    let owner = file.head(HeadName::Owner(file.home.vault));
    change_keys(&mut file);
    file.set(HeadName::Owner(file.home.vault), owner);
    refused("vault keys differ from identity keys", file.first(|_| ()));
}

#[test]
fn a_code_of_an_earlier_record_opens_nothing() {
    let file = File::new();
    let reader = Reader::new(&file.world.memory);
    for (id, secret) in [(Hash([9; 32]), [3; 32]), (file.me.id, [9; 32])] {
        let code = RecoveryCode::new(&id, crate::crypto::Key::from_slice(&secret).unwrap());
        let result = OpenFile::open(&reader, LastSeen::FirstUse, Unlock::Code(code));
        refused("incorrect or replaced code", result);
    }
}
