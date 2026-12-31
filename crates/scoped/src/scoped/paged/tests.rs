use super::{Layout, codec};
use crate::scoped::{
    Search, Ticket, authority::Checkpoint, budget::check_rows, envelope::Bytes, format::Pages,
    index::Entry, testing::scoped5_vector,
};
use serde_json::json;
use vault_base::{INVALID, Result, crypto};

pub(super) fn ticket(record: u8, version: u8, writer: u8) -> Ticket {
    fn sample<const N: usize>(seed: u8) -> Bytes<N> {
        Bytes(std::array::from_fn(|i| seed.wrapping_add((i * 73) as u8)))
    }
    serde_json::from_value(json!({
        "descriptor": {
            "kind": "record", "id": sample::<16>(record), "version": sample::<16>(version),
            "length": 256, "parts": [sample::<32>(version)]
        },
        "wrapped": sample::<72>(version),
        "proof": {"ed25519-v1": {"writer": sample::<32>(writer), "signature": sample::<64>(version)}}
    }))
    .unwrap()
}

impl Layout {
    pub(in crate::scoped) fn page_count(&self) -> usize {
        self.leaves.len()
    }

    pub(in crate::scoped) fn page_address(&self, index: usize) -> String {
        self.leaves[index].address.hex()
    }
}

#[test]
fn independent_plaintext_vectors_set_positions_widths_and_single_item_rule() -> Result<()> {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../../../../vectors/scoped4/index.json")).unwrap();
    let raw = |name: &str| vectors[name].as_str().unwrap();
    let root = crypto::unhex::<157>(raw("root"))?;
    let page = crypto::unhex::<304>(raw("current"))?;
    let past = crypto::unhex::<250>(raw("history"))?;

    let r = codec::read_root(&root)?;
    assert_eq!(r.previous, Some(Checkpoint::from_parts([8; 32], [9; 32])));
    assert_eq!(r.merged, None);
    assert_eq!(r.operation.bytes(), &[10; 16]);
    assert_eq!(r.authority.0, [11; 32]);
    assert_eq!(r.pages[0].0, [12; 32]);
    assert_eq!(&codec::root(&r)?[..], root);
    let mut entries = vec![];
    codec::read_page(Pages::Scoped4, &page, &mut entries)?;
    assert_eq!(check_rows(&entries, true)?, page.len() - 1);
    let row = &entries[0];
    assert_eq!(row.current.id().bytes(), &[1; 16]);
    assert_eq!(row.current.version().bytes(), &[2; 16]);
    assert_eq!(row.current.length(), 256);
    assert_eq!(row.current.parts()[0].0, [4; 32]);
    assert_eq!(row.current.writer(), [6; 32]);
    let mut encoded = keypaste_cbor::Encoder::sizing();
    row.current.encode_index(&mut encoded, None).unwrap();
    assert_eq!(encoded.finish().unwrap(), 247);
    assert_eq!(vault_base::json::encoded_size(&row.current)?, 608);
    assert_eq!(row.search.title, "雪");
    assert_eq!(row.search.sites, ["site"]);
    assert_eq!(row.prior.blocks[0].0, [13; 32]);
    assert_eq!(&codec::page(&entries)?[..], page);
    let revisions = codec::read_history(Pages::Scoped4, &past, row.current.id(), 1)?;
    assert_eq!(revisions[0].0.version().bytes(), &[3; 16]);
    assert_eq!(revisions[0].1, 0);
    assert_eq!(
        &codec::history(Pages::Scoped4, &[(&revisions[0].0, 0)])?[..],
        past
    );
    for profile in [Pages::Records, Pages::Scoped5] {
        let mut decoded = vec![];
        codec::read_page(profile, &page, &mut decoded)?;
        assert!(decoded[0].prior.profile == profile);
        assert_eq!(&codec::page_for(profile, &decoded)?[..], page);
        assert_eq!(&codec::history(profile, &[(&revisions[0].0, 0)])?[..], past);
    }

    for n in 0..page.len() {
        assert!(codec::read_page(Pages::Scoped4, &page[..n], &mut vec![]).is_err());
    }
    let mut extra = root.to_vec();
    extra.push(0);
    assert!(codec::read_root(&extra).is_err());
    let mut wide = past[..past.len() - 1].to_vec();
    wide.extend_from_slice(&[0x18, 0]);
    assert!(codec::read_history(Pages::Scoped4, &wide, row.current.id(), 1).is_err());
    assert!(codec::read_history(Pages::Scoped4, &past, row.current.version(), 1).is_err());
    assert!(codec::read_history(Pages::Scoped4, &past, row.current.id(), 2).is_err());
    Ok(())
}

#[test]
fn scoped5_examples_expand_indexed_writers_and_round_trip() -> Result<()> {
    let page = scoped5_vector::<511>("current5")?;
    let mut entries = vec![];
    codec::read_page(Pages::Scoped5, &page, &mut entries)?;
    assert_eq!(check_rows(&entries, true)?, page.len() - 1 + 33);
    let entry = &entries[0];
    assert_eq!(entry.alternatives[0].writer(), entry.current.writer());
    assert_eq!(entry.current.writer(), [6; 32]);
    assert_eq!(&*codec::page_for(Pages::Scoped5, &entries)?, &page);
    let bytes = scoped5_vector::<715>("history5")?;
    let history = codec::read_history(Pages::Scoped5, &bytes, entry.current.id(), 3)?;
    assert_eq!(history[0].0.writer(), [6; 32]);
    assert_eq!(history[1].0.writer(), [11; 32]);
    assert_eq!(history[2].0.writer(), [11; 32]);
    let items: Vec<_> = history
        .iter()
        .map(|(ticket, depth)| (ticket, *depth))
        .collect();
    assert_eq!(&*codec::history(Pages::Scoped5, &items)?, &bytes);
    Ok(())
}

// Derive exact expected bytes from the full-key layout, replacing only a writer slot.
fn replace_last_writer(bytes: &mut Vec<u8>, ticket: &Ticket, slot: &[u8]) {
    let mut key = vec![0x58, 0x20];
    key.extend_from_slice(&ticket.writer());
    let start = bytes.windows(key.len()).rposition(|v| v == key).unwrap();
    bytes.splice(start..start + key.len(), slot.iter().copied());
}

#[test]
fn scoped5_writer_indices_follow_current_then_alternatives_and_reset_per_page() -> Result<()> {
    let first = Entry {
        current: ticket(1, 10, 9),
        alternatives: vec![ticket(1, 11, 7), ticket(1, 12, 9)],
        search: Search::new(""),
        trashed: false,
        prior: Default::default(),
        history: vec![],
        depths: vec![],
    };
    let second = Entry {
        current: ticket(2, 13, 7),
        alternatives: vec![],
        ..first.clone()
    };
    let rows = [first, second];
    let expanded = check_rows(&rows, true)?;
    let legacy = codec::page(&rows)?;
    assert_eq!(legacy.len(), expanded + 1);
    let mut expected = legacy.to_vec();
    replace_last_writer(&mut expected, &rows[0].current, &[0]);
    replace_last_writer(&mut expected, &rows[1].current, &[1]);
    let indexed = codec::page_with_size(Pages::Scoped5, &rows, expanded)?;
    assert_eq!(indexed.as_slice(), expected);
    let mut decoded = vec![];
    codec::read_page(Pages::Scoped5, &indexed, &mut decoded)?;
    assert!(decoded == rows);
    assert_eq!(check_rows(&decoded, true)?, expanded);

    for profile in [Pages::Scoped4, Pages::Records] {
        assert_eq!(
            codec::page_for(profile, &rows)?.as_slice(),
            legacy.as_slice()
        );
        assert_eq!(
            codec::read_page(profile, &indexed, &mut vec![]),
            Err(INVALID)
        );
    }
    assert_eq!(
        codec::read_page(Pages::Scoped5, &legacy, &mut vec![]),
        Err(INVALID)
    );

    let next = codec::page_for(Pages::Scoped5, &rows[1..])?;
    codec::read_page(Pages::Scoped5, &next, &mut decoded)?;
    assert!(decoded[2] == rows[1]);
    let mut bad = next.to_vec();
    replace_last_writer(&mut bad, &rows[1].current, &[1]);
    assert_eq!(
        codec::read_page(Pages::Scoped5, &bad, &mut decoded),
        Err(INVALID)
    );
    Ok(())
}

#[test]
fn scoped5_page_sizing_respects_the_writer_index_width() -> Result<()> {
    let rows = [Entry {
        current: ticket(1, 2, 100),
        alternatives: (1..=24)
            .map(|i| ticket(1, 2 + i, 100 + i))
            .chain([ticket(1, 27, 123), ticket(1, 28, 124)])
            .collect(),
        search: Search::new(""),
        trashed: false,
        prior: Default::default(),
        history: vec![],
        depths: vec![],
    }];
    let mut expected = codec::page(&rows)?.to_vec();
    replace_last_writer(&mut expected, &rows[0].alternatives[24], &[23]);
    replace_last_writer(&mut expected, &rows[0].alternatives[25], &[0x18, 24]);
    let page = codec::page_for(Pages::Scoped5, &rows)?;
    assert_eq!(page.as_slice(), expected);
    let mut decoded = vec![];
    codec::read_page(Pages::Scoped5, &page, &mut decoded)?;
    assert!(decoded == rows);
    Ok(())
}

#[test]
fn scoped5_history_counts_distinct_writers_and_requires_canonical_references() -> Result<()> {
    let mut tickets = vec![ticket(1, 2, 100), ticket(1, 3, 100)];
    tickets.extend((1..=24).map(|i| ticket(1, i + 3, 100 + i)));
    tickets.push(ticket(1, 28, 124));
    let items: Vec<_> = tickets.iter().zip(0u16..).collect();
    let id = tickets[0].id();
    let legacy = codec::history(Pages::Scoped4, &items)?;
    let mut expected = legacy.to_vec();
    replace_last_writer(&mut expected, &tickets[1], &[0]);
    let last = tickets.last().unwrap();
    for bad in [&[0x18, 25][..], &[0x19, 0, 24], &[0x20], &[0xf6]] {
        let mut page = expected.clone();
        replace_last_writer(&mut page, last, bad);
        assert_eq!(
            codec::read_history(Pages::Scoped5, &page, id, items.len()).err(),
            Some(INVALID)
        );
    }
    replace_last_writer(&mut expected, last, &[0x18, 24]);
    let indexed = codec::history(Pages::Scoped5, &items)?;
    assert_eq!(indexed.as_slice(), expected);
    let decoded = codec::read_history(Pages::Scoped5, &indexed, id, items.len())?;
    assert!(
        decoded
            .iter()
            .map(|(ticket, d)| (ticket, *d))
            .eq(items.iter().copied())
    );
    for profile in [Pages::Scoped4, Pages::Records] {
        assert_eq!(
            codec::history(profile, &items)?.as_slice(),
            legacy.as_slice()
        );
        assert_eq!(
            codec::read_history(profile, &indexed, id, items.len()).err(),
            Some(INVALID)
        );
    }
    assert_eq!(
        codec::read_history(Pages::Scoped5, &legacy, id, items.len()).err(),
        Some(INVALID)
    );
    Ok(())
}

#[cfg(vault_lab_zstd)]
#[test]
fn framed_history_bounds_each_decoded_block_before_parsing_tickets() -> Result<()> {
    use super::{BLOCK, history_aad, read::BlockReader};
    use crate::scoped::{
        testing::{Memory, keys},
        version,
    };

    let (key, _, _) = keys()?;
    let store = Memory::default();
    let mut row = Entry {
        current: ticket(1, 10, 9),
        alternatives: vec![],
        search: Search::new(""),
        trashed: false,
        prior: Default::default(),
        history: vec![],
        depths: vec![],
    };
    row.prior.profile = Pages::CompactZstd;
    let aad = history_aad(row.prior.profile, &key, row.current.id(), 0);
    let mut reader = BlockReader::new(&key);
    let limit = 2 + BLOCK * 256;
    for length in [limit, limit + 1] {
        let frame = vault_base::zstd::encode(&vec![0; length])?;
        assert!(frame.len() < limit);
        let sealed = key.key.seal(&aad, &frame)?;
        row.prior.blocks = vec![version::stage(&store, &sealed)?].into();
        let opened = reader.history(&row, &store, 0);
        if length == limit {
            assert_eq!(opened?.len(), limit);
        } else {
            assert_eq!(opened.err(), Some(INVALID));
        }
    }
    Ok(())
}
