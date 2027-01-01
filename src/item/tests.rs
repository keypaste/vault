#![allow(clippy::arithmetic_side_effects)]
use super::*;
use crate::crypto::Key;
use crate::testing::{Numbers, refused, sealer};
use crate::tree::{Content, open_object};
use crate::wire::encode;

fn id(numbers: &mut Numbers) -> Id {
    Id::new(numbers.bytes()).unwrap()
}

fn version_id(step: u64) -> VersionId {
    let mut bytes = [5; 24];
    bytes[..8].copy_from_slice(&step.to_be_bytes());
    VersionId::new(bytes).unwrap()
}

fn text(numbers: &mut Numbers) -> String {
    let words = [
        "",
        "a",
        "Example",
        "two\nlines",
        "https://example.com/é",
        "0123456789 0123456789",
    ];
    words[numbers.below(words.len())].to_owned()
}

fn texts(numbers: &mut Numbers) -> Vec<String> {
    numbers.list(3, text)
}

fn pointer(numbers: &mut Numbers) -> Pointer {
    Pointer {
        address: Hash(numbers.bytes()),
        key: Key::from_slice(&numbers.bytes::<32>()).unwrap(),
    }
}

fn other(numbers: &mut Numbers, first: u64) -> Other {
    let values: [&[u8]; 4] = [&[0x01], &[0xf6], &[0x82, 1, 0x61, b'x'], &[0xa1, 0, 0xf5]];
    let count = numbers.below(3) as u64;
    (0..count)
        .map(|at| {
            (
                first + at * 90,
                SecretBytes::new(values[numbers.below(4)].to_vec()),
            )
        })
        .collect()
}

fn secret_text(numbers: &mut Numbers) -> SecretText {
    SecretText::new(text(numbers))
}

fn secret_bytes(numbers: &mut Numbers) -> SecretBytes {
    SecretBytes::new(numbers.list(40, |numbers| numbers.next() as u8))
}

fn field(numbers: &mut Numbers) -> Field {
    let kind = FieldType::from_number(numbers.below(12) as u64).unwrap();
    let value = if kind == FieldType::Link {
        FieldValue::Link {
            section: Hash(numbers.bytes()),
            item: id(numbers),
            field: numbers.maybe(id),
        }
    } else if numbers.flip() {
        FieldValue::Text(secret_text(numbers))
    } else {
        FieldValue::Bytes(secret_bytes(numbers))
    };
    Field {
        id: id(numbers),
        name: text(numbers),
        kind,
        value,
        hidden: numbers.flip(),
        issuer: numbers.maybe(text),
        other_id: numbers.maybe(text),
        other: other(numbers, 9),
    }
}

fn imported(numbers: &mut Numbers) -> Imported {
    match numbers.below(3) {
        0 => Imported::Text(secret_text(numbers)),
        1 => Imported::Bytes(secret_bytes(numbers)),
        _ => Imported::Number(numbers.number()),
    }
}

fn item(numbers: &mut Numbers) -> Item {
    let (item, version) = (id(numbers), version_id(1 + numbers.below(900) as u64));
    let fields = numbers.list(3, field);
    let files = numbers.list(2, |numbers| FileName {
        id: id(numbers),
        name: text(numbers),
        file: pointer(numbers),
    });
    let names = fields.iter().map(|field| FieldName {
        id: field.id,
        name: field.name.clone(),
        kind: field.kind,
    });
    let count = numbers.below(3) as u64;
    Item {
        summary: Summary {
            item,
            version,
            kind: ItemKind::from_number(numbers.below(13) as u64).unwrap(),
            title: numbers.maybe(text),
            sites: texts(numbers),
            usernames: texts(numbers),
            tags: texts(numbers),
            folder: numbers.maybe(id),
            fields: names.collect(),
            has_files: !files.is_empty(),
            created: numbers.maybe(Numbers::number),
            changed: numbers.maybe(Numbers::number),
            expires: numbers.maybe(Numbers::number),
            trashed: numbers.maybe(Numbers::number),
            position: numbers.maybe(Numbers::number),
            project: numbers.maybe(id),
            other_ids: texts(numbers),
            other: other(numbers, 18),
        },
        details: Details {
            item,
            version,
            fields,
            files,
            notes: numbers.maybe(secret_text),
            former_names: numbers.list(2, |numbers| (id(numbers), vec![text(numbers)])),
            app: numbers.maybe(text),
            imported: (1..=count)
                .map(|key| (key * 40, imported(numbers)))
                .collect(),
            previous_folder: numbers.maybe(id),
            other: other(numbers, 18),
        },
    }
}

fn simple() -> Item {
    let mut simple = item(&mut Numbers::new(0));
    simple.summary.kind = ItemKind::Login;
    simple.summary.fields.clear();
    simple.summary.has_files = false;
    simple.details.fields.clear();
    simple.details.files.clear();
    simple.details.imported.clear();
    simple
}

fn decoded(item: &Item, summary: &[u8], details: &[u8]) -> Result<Item> {
    Item::decode(summary, details, &item.summary.item, &item.summary.version)
}

#[test]
fn an_item_has_one_encoded_form() {
    let mut accepted = 0;
    for seed in 0..120 {
        let mut numbers = Numbers::new(seed);
        let item = item(&mut numbers);
        let (summary, details) = item.encode().unwrap();
        let again = decoded(&item, summary.bytes(), details.bytes()).unwrap();
        let (summary_again, details_again) = again.encode().unwrap();
        assert_eq!(summary_again.bytes(), summary.bytes());
        assert_eq!(details_again.bytes(), details.bytes());
        let ids = (&item.summary.item, &item.summary.version);
        let alone = Summary::decode(summary.bytes(), ids.0, ids.1).unwrap();
        assert_eq!(alone.encode().unwrap().bytes(), summary.bytes());
        for _ in 0..100 {
            let (left, right) = if numbers.flip() {
                (numbers.change(summary.bytes()), details.bytes().to_vec())
            } else {
                (summary.bytes().to_vec(), numbers.change(details.bytes()))
            };
            if let Ok(found) = decoded(&item, &left, &right) {
                let (a, b) = (
                    found.summary.encode().unwrap(),
                    found.details.encode().unwrap(),
                );
                assert!(a.bytes() == left && b.bytes() == right);
                accepted += 1;
            }
        }
    }
    assert!(accepted > 1_000, "{accepted}");
}

/// Changes a valid item and requires that it does not decode.
fn breaks(change: impl FnOnce(&mut Item)) {
    let mut item = simple();
    let field = |numbers: &mut Numbers| loop {
        let found = field(numbers);
        if found.kind == FieldType::Text {
            return found;
        }
    };
    item.details.fields = vec![field(&mut Numbers::new(1)), field(&mut Numbers::new(2))];
    let names = item.details.fields.iter().map(|field| FieldName {
        id: field.id,
        name: field.name.clone(),
        kind: field.kind,
    });
    item.summary.fields = names.collect();
    assert!(item.encode().is_ok());
    change(&mut item);
    let (summary, details) = (
        item.summary.encode().unwrap(),
        item.details.encode().unwrap(),
    );
    refused(
        "item content",
        decoded(&item, summary.bytes(), details.bytes()),
    );
}

#[test]
fn each_rule_of_an_item_refuses() {
    let long = || "x".repeat(MAX_TEXT + 1);
    breaks(|item| item.summary.title = Some(long()));
    breaks(|item| item.summary.tags = vec![long()]);
    breaks(|item| item.summary.sites = vec![String::new(); 257]);
    breaks(|item| item.summary.other_ids = vec!["x".repeat(MAX_TEXT); 65]);
    breaks(|item| item.summary.has_files = true);
    breaks(|item| item.summary.fields[1].name = "another".into());
    breaks(|item| item.summary.fields[1].kind = FieldType::Secret);
    breaks(|item| item.summary.fields.swap(0, 1));
    breaks(|item| item.summary.fields.clear());
    breaks(|item| item.summary.fields[1].id = item.summary.fields[0].id);
    breaks(|item| item.details.app = Some(long()));
    breaks(|item| item.details.imported = vec![(0, Imported::Number(1))]);
    breaks(|item| {
        let id = item.summary.item;
        item.details.former_names = vec![(id, vec!["a".into()]), (id, vec!["b".into()])];
    });
    breaks(|item| item.summary.kind = ItemKind::Bookmark);
}

#[test]
fn another_item_or_version_is_refused() {
    let item = simple();
    let (summary, details) = item.encode().unwrap();
    let other = Id::new([1; 16]).unwrap();
    let (id, version) = (&item.summary.item, &item.summary.version);
    let decode = |id, version| Item::decode(summary.bytes(), details.bytes(), id, version);
    refused("version identity", decode(&other, version));
    refused("version identity", decode(id, &version_id(1_000)));
    refused(
        "version identity",
        Summary::decode(summary.bytes(), &other, version),
    );
}

/// Replaces the value of one key in an encoded map.
fn with_value(map: &[u8], key: u64, value: &[u8]) -> Vec<u8> {
    let mut entries = decode(map, Entries::read).unwrap().0;
    entries.retain(|(found, _)| *found != key);
    entries.push((key, value));
    entries.sort();
    encode(|encoder| {
        encoder.map(entries.len())?;
        entries.iter().try_for_each(|(key, value)| {
            encoder.uint(*key)?;
            encoder.raw(value)
        })
    })
    .unwrap()
}

#[test]
fn a_reserved_key_or_an_empty_array_is_refused() {
    let item = simple();
    let (summary, details) = item.encode().unwrap();
    let (summary, details) = (summary.bytes(), details.bytes());
    for (key, value) in [(0, 1), (9, 0x80), (10, 0xf4), (4, 0xf6), (11, 0x40)] {
        let changed = with_value(summary, key, &[value]);
        assert_eq!(
            decoded(&item, &changed, details).err(),
            Some(DAMAGED),
            "{key}"
        );
    }
    for (key, value) in [
        (0, 1),
        (3, 0x80),
        (4, 0x80),
        (6, 0x80),
        (8, 0xa0),
        (10, 1),
        (17, 1),
    ] {
        let changed = with_value(details, key, &[value]);
        assert_eq!(
            decoded(&item, summary, &changed).err(),
            Some(DAMAGED),
            "{key}"
        );
    }
    assert!(decoded(&item, &with_value(summary, 18, &[0xf6]), details).is_ok());
}

#[test]
fn a_later_kind_or_type_needs_a_newer_app_even_beside_other_faults() {
    let item = simple();
    let (summary, details) = item.encode().unwrap();
    let newer = Some(Error::NeedsNewerApp);
    let (id, version) = (&item.summary.item, &item.summary.version);
    let later_kind = with_value(summary.bytes(), 3, &[14]);
    let and_fault = with_value(&later_kind, 4, &[0xf6]);
    for summary in [&later_kind, &and_fault] {
        assert_eq!(decoded(&item, summary, details.bytes()).err(), newer);
        assert_eq!(Summary::decode(summary, id, version).err(), newer);
    }
    let later_type = with_value(details.bytes(), 3, &[0x82, 0xf6, 0xa1, 3, 12]);
    assert_eq!(decoded(&item, summary.bytes(), &later_type).err(), newer);
    let no_type = with_value(details.bytes(), 3, &[0x81, 0xa1, 4, 12]);
    let found = decoded(&item, summary.bytes(), &no_type).err();
    assert_eq!(found, Some(DAMAGED));
}

#[test]
fn a_bookmark_has_exactly_its_four_values_and_its_own_id() {
    let mut numbers = Numbers::new(4);
    let (vault, section, save) = (Hash([1; 32]), Hash([2; 32]), Hash([3; 32]));
    let bookmark = |revision| {
        let mut item = simple();
        let bytes = |hash: Hash| Imported::Bytes(SecretBytes::new(hash.0.to_vec()));
        item.summary.kind = ItemKind::Bookmark;
        item.summary.item = Id::new(bookmark_id(&section)).unwrap();
        item.details.item = item.summary.item;
        item.details.imported = vec![
            (1, bytes(vault)),
            (2, bytes(section)),
            (3, Imported::Number(revision)),
            (4, bytes(save)),
        ];
        item
    };
    let found = bookmark(5);
    assert!(found.encode().is_ok());
    let expected = Bookmark {
        vault,
        section,
        revision: 5,
        save,
    };
    assert_eq!(found.bookmark(), Some(expected));
    assert!(bookmark(0).encode().is_err());
    let mut wrong = bookmark(5);
    wrong.summary.item = id(&mut numbers);
    wrong.details.item = wrong.summary.item;
    assert!(wrong.encode().is_err());
    let mut wrong = bookmark(5);
    wrong.details.imported.push((5, Imported::Number(1)));
    assert!(wrong.encode().is_err());
}

#[test]
fn a_file_record_names_each_piece_once_and_gives_exact_lengths() {
    let mut numbers = Numbers::new(6);
    for (size, last) in [
        (0, None),
        (1, Some(1)),
        (262_144, Some(262_144)),
        (262_145, Some(1)),
    ] {
        let count = usize::try_from(size).unwrap().div_ceil(PIECE);
        let record = FileRecord {
            id: id(&mut numbers),
            size,
            pieces: (0..count).map(|_| pointer(&mut numbers)).collect(),
        };
        let bytes = record.encode().unwrap();
        let found = FileRecord::decode(bytes.bytes(), &record.id).unwrap();
        assert_eq!(found.encode().unwrap().bytes(), bytes.bytes());
        assert_eq!(found.lengths().map(|(_, length)| length).sum::<u64>(), size);
        assert_eq!(found.lengths().last().map(|(_, length)| length), last);
        let other = id(&mut numbers);
        refused("file", FileRecord::decode(bytes.bytes(), &other));
    }
    let piece = pointer(&mut numbers);
    let decode = |size, count| {
        let id = Id::new([1; 16]).unwrap();
        let pieces = vec![piece.clone(); count];
        let record = FileRecord { id, size, pieces };
        FileRecord::decode(record.encode().unwrap().bytes(), &id)
    };
    refused("repeated piece", decode(524_288, 2));
    refused("file size", decode(262_145, 1));
    refused("file size", decode(1, 2));
    refused("file size", decode(MAX_FILE + 1, 4_097));
    let mut growing = FileRecord {
        id: Id::new([1; 16]).unwrap(),
        size: MAX_FILE - 3,
        pieces: Vec::new(),
    };
    assert_eq!(growing.grow(4), Err(Error::TooLarge));
    assert_eq!(growing.grow(3), Ok(()));
    assert_eq!(growing.grow(1), Err(Error::TooLarge));
}

fn earlier(step: u64) -> Version {
    let mut numbers = Numbers::new(step);
    Version {
        id: version_id(step),
        content: Some(Content {
            summary: pointer(&mut numbers),
            details: pointer(&mut numbers),
        }),
    }
}

/// Reads the history of these pages beside one current version.
fn history(pages: &[(&[u64], &[u64])], current: u64) -> Result<History> {
    let item = Id::new([1; 16]).unwrap();
    let address = |at: usize| Pointer {
        address: Hash([at as u8 + 1; 32]),
        key: Key::from_slice(&[0; 32]).unwrap(),
    };
    let page = |at: usize| {
        let (versions, erased) = pages[at];
        HistoryPage {
            item,
            earlier: versions.iter().copied().map(earlier).collect(),
            erased: erased.iter().copied().map(version_id).collect(),
            next: (at + 1 < pages.len()).then(|| address(at + 1)),
        }
    };
    let row = CurrentRow {
        item,
        versions: vec![earlier(current)],
    };
    let open = |kind, pointer: &Pointer| {
        assert_eq!(kind, ObjectKind::HistoryPage);
        page(usize::from(pointer.address.0[0]) - 1).encode()
    };
    History::read(&item, &address(0), Some(&row), &open)
}

#[test]
fn history_pages_join_in_order_and_hold_each_version_once() {
    let found = history(&[(&[6, 5], &[4, 3]), (&[], &[2]), (&[], &[1])], 7).unwrap();
    assert_eq!(found.earlier.len(), 2);
    assert_eq!(found.erased, [4, 3, 2, 1].map(version_id));
    assert!(history(&[(&[], &[])], 7).is_ok());
    refused("overflow page", history(&[(&[6], &[4]), (&[3], &[2])], 7));
    refused("overflow page", history(&[(&[6], &[4]), (&[], &[])], 7));
    refused("earlier order", history(&[(&[5, 6], &[])], 7));
    refused("erased order", history(&[(&[6], &[3]), (&[], &[4])], 7));
    refused("earlier and erased", history(&[(&[6, 5], &[5])], 7));
    refused("retired version", history(&[(&[7, 5], &[])], 7));
    refused("retired version", history(&[(&[6], &[7])], 7));
}

#[test]
fn a_history_page_has_one_encoded_form() {
    let item = Id::new([1; 16]).unwrap();
    let mut numbers = Numbers::new(8);
    let page = HistoryPage {
        item,
        earlier: vec![earlier(9), earlier(8)],
        erased: vec![version_id(7), version_id(3)],
        next: Some(pointer(&mut numbers)),
    };
    let bytes = page.encode().unwrap();
    for _ in 0..4_000 {
        let changed = numbers.change(bytes.bytes());
        if let Ok(found) = HistoryPage::decode(&changed, &item) {
            assert_eq!(found.encode().unwrap().bytes(), changed);
        }
    }
    let other = Id::new([2; 16]).unwrap();
    refused("history", HistoryPage::decode(bytes.bytes(), &other));
    let extra = with_value(bytes.bytes(), 5, &[1]);
    refused("history", HistoryPage::decode(&extra, &item));
    let null = with_value(bytes.bytes(), 4, &[0xf6]);
    assert!(HistoryPage::decode(&null, &item).is_err());
}

#[test]
fn a_change_erases_beyond_the_limit_and_keeps_what_was_current() {
    let history = |kept: &[u64], erased: &[u64]| History {
        earlier: kept.iter().map(|step| earlier(*step)).collect(),
        erased: erased.iter().map(|step| version_id(*step)).collect(),
    };
    let steps = |history: &History| {
        let kept: Vec<_> = history.earlier.iter().map(|one| one.id.step()).collect();
        let erased: Vec<_> = history.erased.iter().map(VersionId::step).collect();
        (kept, erased)
    };
    let next = history(&[4, 3], &[2, 1]).after(&[earlier(5)], 2);
    assert_eq!(steps(&next), (vec![5, 4], vec![3, 2, 1]));
    let clash = history(&[2, 1], &[]).after(&[earlier(3), earlier(4)], 1);
    assert_eq!(steps(&clash), (vec![4, 3], vec![2, 1]));
    // An erased ID still takes its place.
    let next = history(&[2, 1], &[3]).after(&[earlier(4)], 2);
    assert_eq!(steps(&next), (vec![4], vec![3, 2, 1]));
}

#[test]
fn a_long_history_is_written_in_pages_that_read_as_one() {
    let (section, item) = (Hash([7; 32]), id(&mut Numbers::new(3)));
    for erased in [0, 1, 1_024, 1_025, 3_000] {
        let history = History {
            earlier: vec![earlier(5_001), earlier(5_000)],
            erased: (1..=erased).rev().map(version_id).collect(),
        };
        let blocks = std::cell::RefCell::default();
        let row = history.write(item, &sealer(&section, &blocks)).unwrap();
        let blocks = blocks.take();
        assert_eq!(blocks.len() as u64, erased.div_ceil(1_024).max(1));
        let current = CurrentRow {
            item,
            versions: vec![earlier(5_002)],
        };
        let open = |kind, pointer: &Pointer| {
            open_object(&section, kind, &pointer.key, &blocks[&pointer.address])
        };
        let found = History::read(&item, &row.first_page, Some(&current), &open).unwrap();
        assert!(found.earlier == history.earlier && found.erased == history.erased);
    }
}
