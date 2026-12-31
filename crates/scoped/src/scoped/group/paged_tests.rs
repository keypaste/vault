use super::Group;
use crate::scoped::{
    Disclosure, Record, Search,
    testing::{Memory, keys},
};
use crate::{
    contract::Store,
    scoped::{
        envelope::Bytes,
        format::{Format, Pages},
        index::Prior,
        paged::{BLOCK, HISTORY, codec, history_aad},
    },
};
use std::sync::Arc;
use vault_base::IO;
use vault_base::{INVALID, Result, UNSUPPORTED};

#[test]
fn merge_requires_the_same_profile_at_both_tips_the_base_and_every_parent() -> Result<()> {
    check_profile_change(Format::Scoped5, Pages::Records)?;
    check_profile_change(Format::CompactLogin, Pages::Scoped5)
}

fn check_profile_change(format: Format, other: Pages) -> Result<()> {
    let (key, writers, signer) = keys()?;
    let local = Memory::default();
    let mut left = Group::with_format(key.clone(), writers.clone(), format);
    let base = left.save(&local, &signer)?;
    let peer = Memory {
        objects: local.objects.clone(),
        heads: local.heads.clone(),
        ..Memory::default()
    };
    let mut right = Group::open(&peer, key.clone(), writers.clone(), base)?;
    left.put(&local, &signer, &Record::new(Search::new("local"))?)?;
    let accepted = left.save(&local, &signer)?;

    // Only the fixture writer changes the signed profile in the middle of a chain.
    right.pages.as_mut().unwrap().profile = other;
    right.put(&peer, &signer, &Record::new(Search::new("middle"))?)?;
    let middle = right.save(&peer, &signer)?;
    assert_eq!(
        left.merge_saved(&local, base, &peer, middle).err(),
        Some(INVALID)
    );
    right.pages.as_mut().unwrap().profile = format.pages().unwrap();
    right.put(&peer, &signer, &Record::new(Search::new("tip"))?)?;
    let tip = right.save(&peer, &signer)?;
    assert_eq!(Group::open(&peer, key, writers, tip)?.len(), 2);
    for ancestor in [middle, base] {
        assert_eq!(
            left.merge_saved(&local, ancestor, &peer, tip).err(),
            Some(INVALID)
        );
    }
    assert_eq!(left.checkpoint(), Some(accepted));
    assert_eq!(left.len(), 1);
    assert!(!left.is_dirty());
    left.ensure_current(&local)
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
        profile: Pages::Scoped4,
        count: HISTORY - 1,
        next: u16::MAX - 1,
        blocks: vec![Bytes([1; 32]); (HISTORY - 1).div_ceil(BLOCK)].into(),
    };
    let mut decoded = vec![];
    codec::read_page(Pages::Scoped4, &codec::page(&[entry])?, &mut decoded)?;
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
    let bytes = codec::history(Pages::Scoped4, &[(&first_ticket, BLOCK as u16)])?;
    let aad = history_aad(Pages::Scoped4, &draft.key, id, 1);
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
            let full = draft.bytes + if n < 24 { 1 } else { 2 };
            for (profile, expected) in [
                (Pages::Scoped4, full),
                (Pages::Scoped5, full - 33 * (n - 1)),
                (Pages::CompactLogin, full - 33 * (n - 1)),
            ] {
                let page = codec::page_with_size(profile, &draft.rows, draft.bytes)?;
                assert_eq!(page.len(), expected);
                let mut copy = Vec::new();
                codec::read_page(profile, &page, &mut copy)?;
                assert!(copy == draft.rows);
                assert!(codec::page_with_size(profile, &draft.rows, draft.bytes + 1).is_err());
                assert!(codec::page_with_size(profile, &draft.rows, draft.bytes - 1).is_err());
            }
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
fn compact_writer_splits_the_ninth_row_and_keeps_the_unchanged_page() -> Result<()> {
    for (profile, count) in [(Format::Scoped5, 1), (Format::CompactLogin, 2)] {
        let (key, writers, signer) = keys()?;
        let store = Memory::default();
        let mut draft = Group::with_format(key.clone(), writers.clone(), profile);
        for _ in 0..9 {
            draft.put(&store, &signer, &Record::new(Search::new("test"))?)?;
        }
        let pin = draft.save(&store, &signer)?;
        let mut open = Group::open(&store, key.clone(), writers.clone(), pin)?;
        let layout = open.pages.as_ref().unwrap();
        assert_eq!(layout.page_count(), count);
        let first = layout.page_address(0);
        let last = layout.page_address(count - 1);
        let row = open.read(&store, open.rows[0].current.id())?;
        open.put(&store, &signer, &row)?;
        let tip = open.save(&store, &signer)?;
        let after = Group::open(&store, key, writers, tip)?.pages.unwrap();
        assert_eq!(after.page_count(), count);
        assert_ne!(after.page_address(0), first);
        if count == 2 {
            assert_eq!(after.page_address(1), last);
        }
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
    let second = draft.pages.as_ref().unwrap().page_address(1);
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
    assert_eq!(reopened.pages.unwrap().page_address(1), second);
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
