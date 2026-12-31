use super::*;
use crate::{
    IO,
    scoped::{
        Disclosure, Record, Search,
        testing::{Memory, keys},
    },
};

#[test]
fn independent_plaintext_vectors_set_positions_widths_and_single_item_rule() -> Result<()> {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../../../vectors/scoped4/index.json")).unwrap();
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
    codec::read_page(&page, &mut entries)?;
    assert_eq!(check_rows(&entries, true)?, page.len() - 1);
    let row = &entries[0];
    assert_eq!(row.current.id().bytes(), &[1; 16]);
    assert_eq!(row.current.version().bytes(), &[2; 16]);
    assert_eq!(row.current.length(), 256);
    assert_eq!(row.current.parts()[0].0, [4; 32]);
    assert_eq!(row.current.writer(), [6; 32]);
    let mut encoded = keypaste_cbor::Encoder::sizing();
    row.current.encode_index(&mut encoded).unwrap();
    assert_eq!(encoded.finish().unwrap(), 247);
    assert_eq!(crate::storage::encoded_size(&row.current)?, 608);
    assert_eq!(row.search.title, "雪");
    assert_eq!(row.search.sites, ["site"]);
    assert_eq!(row.prior.blocks[0].0, [13; 32]);
    assert_eq!(&codec::page(&entries)?[..], page);
    let revisions = codec::read_history(&past, row.current.id(), 1)?;
    assert_eq!(revisions[0].0.version().bytes(), &[3; 16]);
    assert_eq!(revisions[0].1, 0);
    assert_eq!(&codec::history(&[(&revisions[0].0, 0)])?[..], past);

    for n in 0..page.len() {
        assert!(codec::read_page(&page[..n], &mut vec![]).is_err());
    }
    let mut extra = root.to_vec();
    extra.push(0);
    assert!(codec::read_root(&extra).is_err());
    let mut wide = past[..past.len() - 1].to_vec();
    wide.extend_from_slice(&[0x18, 0]);
    assert!(codec::read_history(&wide, row.current.id(), 1).is_err());
    assert!(codec::read_history(&past, row.current.version(), 1).is_err());
    assert!(codec::read_history(&past, row.current.id(), 2).is_err());
    Ok(())
}

#[test]
fn the_final_history_slot_is_usable_and_another_edit_keeps_the_tip() -> Result<()> {
    let (key, writers, signer) = keys()?;
    let store = Memory::default();
    let mut group = Group::new_paged(key, writers);
    let row = Record::new(Search::new("last slot"))?;
    let id = row.id();
    group.put(&store, &signer, &row)?;

    // Exercise admission against a full-size index without materializing old ciphertext.
    let mut entry = group.rows[0].clone();
    entry.prior = Prior {
        count: HISTORY - 1,
        next: u16::MAX - 1,
        blocks: vec![Bytes([1; 32]); (HISTORY - 1).div_ceil(BLOCK)].into(),
    };
    let mut decoded = vec![];
    codec::read_page(&codec::page(&[entry])?, &mut decoded)?;
    group.replace_rows(decoded)?;
    assert_eq!(group.capacity(&store, id)?.record_versions_remaining, 1);
    let current = group.read(&store, id)?;
    let last = group.put(&store, &signer, &current)?;
    assert_eq!(group.rows[0].next_depth(), u16::MAX);
    let full = group.capacity(&store, id)?;
    assert_eq!(full.record_versions_remaining, 0);
    let current = group.read(&store, id)?;
    let count = store.objects.borrow().len();
    assert_eq!(group.put(&store, &signer, &current), Err(UNSUPPORTED));
    assert_eq!(group.capacity(&store, id)?, full);
    assert_eq!(group.current(&store, id)?, last);
    assert_eq!(store.objects.borrow().len(), count);
    Ok(())
}

#[test]
fn looking_up_the_first_version_still_checks_the_final_page() -> Result<()> {
    let (key, writers, signer) = keys()?;
    let store = Memory::default();
    let mut draft = Group::new_paged(key, writers);
    let row = Record::new(Search::new("two pages"))?;
    let id = row.id();
    let first = draft.put(&store, &signer, &row)?;
    let first_ticket = draft.rows[0].current.clone();
    let mut previous = vec![];
    for _ in 0..=BLOCK {
        let row = draft.read(&store, id)?;
        previous.push(row.revision().unwrap());
        draft.put(&store, &signer, &row)?;
    }
    assert_eq!(draft.rows[0].prior.count, BLOCK);
    assert_eq!(draft.rows[0].history.len(), 1);
    assert_eq!(draft.history(&store, id)?, previous);
    draft.save(&store, &signer)?;
    assert_eq!(draft.history(&store, id)?, previous);
    assert_eq!(
        draft.read_version(&store, id, first)?.revision(),
        Some(first)
    );
    let last = draft.rows[0].prior.blocks[1];
    let page = store.objects.borrow_mut().remove(&last.hex()).unwrap();
    assert_eq!(draft.read_version(&store, id, first).err(), Some(IO));
    store.put(&last.hex(), &page)?;

    // Repeat the first version in the final page at an otherwise valid depth.
    let bytes = codec::history(&[(&first_ticket, BLOCK as u16)])?;
    let aad = history_aad(&draft.key, id, 1);
    let duplicate = draft.key.key.seal(&aad, &bytes)?;
    let address = crate::scoped::version::stage(&store, &duplicate)?;
    Arc::make_mut(&mut draft.rows[0].prior.blocks)[1] = address;
    assert_eq!(draft.history(&store, id), Err(INVALID));
    assert_eq!(draft.read_version(&store, id, first).err(), Some(INVALID));

    Arc::make_mut(&mut draft.rows[0].prior.blocks)[1] = last;
    draft.rows[0].prior.next -= 1;
    assert_eq!(draft.history(&store, id), Err(INVALID));
    Ok(())
}

#[test]
fn page_sizing_matches_both_array_header_widths() -> Result<()> {
    let (key, writers, signer) = keys()?;
    let store = Memory::default();
    let mut draft = Group::new_paged(key, writers);
    for n in 1..=BLOCK {
        let mut search = Search::new(format!("item {n}"));
        search.usernames.push("sample".into());
        draft.put(&store, &signer, &Record::new(search)?)?;
        if matches!(n, 1 | 23 | 24 | BLOCK) {
            let page = codec::page_with_size(&draft.rows, draft.bytes)?;
            assert_eq!(page.len(), draft.bytes + if n < 24 { 1 } else { 2 });
            let mut copy = Vec::new();
            codec::read_page(&page, &mut copy)?;
            assert!(copy == draft.rows);
            assert!(codec::page_with_size(&draft.rows, draft.bytes + 1).is_err());
            assert!(codec::page_with_size(&draft.rows, draft.bytes - 1).is_err());
        }
    }
    Ok(())
}

#[test]
fn an_inspection_reads_shared_file_bytes_once_and_keeps_each_reference() -> Result<()> {
    let (key, writers, signer) = keys()?;
    let store = Memory::default();
    let mut draft = Group::new_paged(key.clone(), writers.clone());
    let mut row = Record::new(Search::new("stable attachment"))?;
    let id = row.id();
    draft.attach(&store, &signer, &mut row, "sample", b"shared")?;
    let part = row.files()[0].ticket.parts()[0].hex();
    draft.put(&store, &signer, &row)?;
    for _ in 0..65 {
        let row = draft.read(&store, id)?;
        draft.put(&store, &signer, &row)?;
    }
    let tip = draft.save(&store, &signer)?;
    let copy = Group::open(&store, key, writers, tip)?;
    store.reads.borrow_mut().clear();
    let counts = copy.check_all(&store, |_| panic!())?;
    assert_eq!((counts.files, counts.revisions), (66, 66));
    assert_eq!(
        store.reads.borrow().iter().filter(|s| **s == part).count(),
        1
    );
    store.objects.borrow_mut().remove(&part);
    let counts = copy.check_all(&store, |issue| assert_eq!(issue.reason, IO))?;
    assert_eq!(counts.issues, 66);
    Ok(())
}

#[cfg(feature = "keepass-exchange")]
#[test]
fn xml_export_visits_history_once_per_pass_instead_of_once_per_revision() -> Result<()> {
    use crate::scoped::exchange::Export;
    let (key, writers, signer) = keys()?;
    let store = Memory::default();
    let mut draft = Group::new_paged(key, writers);
    let mut row = Record::new(Search::new("export"))?;
    draft.attach(&store, &signer, &mut row, "example.bin", b"sample")?;
    draft.put(&store, &signer, &row)?;
    for _ in 0..65 {
        let current = draft.read(&store, row.id())?;
        draft.put(&store, &signer, &current)?;
    }
    draft.save(&store, &signer)?;
    let preview = Export::preview(&draft, &store)?;
    store.reads.borrow_mut().clear();
    preview.write(&mut std::io::sink())?;
    for block in draft.rows[0].prior.blocks.iter() {
        let address = block.hex();
        assert_eq!(
            store
                .reads
                .borrow()
                .iter()
                .filter(|s| **s == address)
                .count(),
            2
        );
    }
    Ok(())
}

#[test]
fn current_reads_and_current_only_rotation_skip_archive_but_save_verifies_reused_pages()
-> Result<()> {
    let (key, writers, signer) = keys()?;
    let store = Memory::default();
    let mut draft = Group::new_paged(key.clone(), writers.clone());
    for _ in 0..=64 {
        draft.put(&store, &signer, &Record::new(Search::new("test"))?)?;
    }
    let id = draft.rows[0].current.id();
    for _ in 0..64 {
        let row = draft.read(&store, id)?;
        draft.put(&store, &signer, &row)?;
    }
    let pin = draft.save(&store, &signer)?;
    let old = draft.rows[0].prior.blocks[0].hex();
    let second = draft.pages.as_ref().unwrap().leaves[1].address.hex();
    let archived = store.objects.borrow_mut().remove(&old).unwrap();
    store.reads.borrow_mut().clear();
    let mut view = Group::open(&store, key.clone(), writers.clone(), pin)?;
    assert_eq!(view.search(&store, "test")?.len(), 65);
    let row = view.read(&store, id)?;
    assert_eq!(store.reads.borrow().len(), 4);
    assert_eq!(view.history(&store, id), Err(IO));
    drop(view.rotate(&store, &signer, writers.clone(), Disclosure::Current)?);
    view.put(&store, &signer, &row)?;
    assert_eq!(view.save(&store, &signer), Err(IO));
    assert_eq!(view.checkpoint(), Some(pin));
    assert_eq!(view.history(&store, id), Err(IO));
    store.put(&old, &archived)?;
    let page = store.objects.borrow_mut().remove(&second).unwrap();
    assert_eq!(view.save(&store, &signer), Err(IO));
    assert_eq!(store.head(&view.scope().group.hex())?, Some(pin.address()));
    store.put(&second, &page)?;
    let tip = view.save(&store, &signer)?;
    let reopened = Group::open(&store, key, writers, tip)?;
    assert_eq!(reopened.history(&store, id)?.len(), 65);
    assert_eq!(reopened.rows[0].prior.blocks[0].hex(), old);
    assert_eq!(reopened.pages.unwrap().leaves[1].address.hex(), second);
    Ok(())
}

#[test]
fn uneven_branches_survive_257_separate_saves_and_keep_every_revision() -> Result<()> {
    let (key, writers, signer) = keys()?;
    let left = Memory::default();
    let mut draft = Group::new_paged(key.clone(), writers.clone());
    let mut row = Record::new(Search::new("long branch"))?;
    let id = row.id();
    let field = row.add_field("value", b"original")?;
    let first = draft.put(&left, &signer, &row)?;
    let base = draft.save(&left, &signer)?;
    let peer = Memory::default();
    *peer.objects.borrow_mut() = left.objects.borrow().clone();
    *peer.heads.borrow_mut() = left.heads.borrow().clone();
    let mut short = Group::open(&peer, key.clone(), writers.clone(), base)?;
    let mut other = short.read(&peer, id)?;
    other.set_value(field, b"chosen")?;
    let short_version = short.put(&peer, &signer, &other)?;
    let incoming = short.save(&peer, &signer)?;
    let mut past = vec![first];
    for i in 1..=257u16 {
        let mut row = draft.read(&left, id)?;
        row.set_value(field, &i.to_be_bytes())?;
        past.push(draft.put(&left, &signer, &row)?);
        let tip = draft.save(&left, &signer)?;
        draft = Group::open(&left, key.clone(), writers.clone(), tip)?;
        if matches!(i, 63..=65 | 256 | 257) {
            assert_eq!(draft.history(&left, id)?, &past[..i as usize]);
            assert_eq!(
                draft.capacity(&left, id)?.record_versions_remaining,
                65_535 - i as usize
            );
        }
    }
    let report = draft.merge_saved(&left, base, &peer, incoming)?;
    let saved = draft.save(&left, &signer)?;
    let mut merged = Group::open(&left, key.clone(), writers.clone(), saved)?;
    let chosen = merged.resolve_conflict(&left, &signer, &report.conflicts[0], short_version)?;
    let saved = merged.save(&left, &signer)?;
    let mut fresh = Group::open(&left, key, writers, saved)?;
    let mut expected = past;
    expected.insert(2, short_version);
    expected[1..=2].sort();
    assert_eq!(fresh.history(&left, id)?, expected);
    let row = fresh.read(&left, id)?;
    assert_eq!(row.value(field)?, b"chosen");
    assert_eq!(row.revision(), Some(chosen));
    let edit = fresh.put(&left, &signer, &row)?;
    fresh.restore(&left, &signer, id, edit, first)?;
    assert_eq!(fresh.read(&left, id)?.value(field)?, b"original");
    Ok(())
}
