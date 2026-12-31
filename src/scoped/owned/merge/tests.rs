use super::*;
use crate::scoped::{Hardware, Record, Search, testing::Memory};
use std::cell::Cell;
use zeroize::Zeroizing;

#[derive(Default)]
struct Token(Cell<usize>);

impl Hardware for Token {
    fn respond(&self, _: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
        self.0.set(self.0.get() + 1);
        Ok(Zeroizing::new(vec![0x71; 32]))
    }
}

#[test]
fn either_replica_can_supply_the_base_after_a_portable_copy() -> Result<()> {
    let token = Token::default();
    let factors = Factors {
        password: Some(b"sample"),
        hardware: Some(&token),
        key_file: None,
    };
    let owner = Id::random()?;
    let vault = Id::random()?;
    let left = Memory::default();
    let right = Memory::default();
    let (mut local, shared) = OwnedVault::create(&left, owner, vault, &factors)?;
    local.publish()?;
    let (signer, mut groups) = local.unlock(&factors, &[shared])?;
    let mut row = Record::new(Search::new("sample"))?;
    let field = row.add_field("field", b"original")?;
    let original = groups[0].put(&local, &signer, &row)?;
    let base = local.save(&mut groups[0], &signer)?;
    local.copy_to(&right, &factors)?;
    let mut peer = OwnedVault::open(&right, owner, vault, base)?;
    let mut edits = vec![];
    let mut additions = vec![];
    for (root, value) in [
        (&mut local, b"left".as_slice()),
        (&mut peer, b"right".as_slice()),
    ] {
        let added = root.add_group(&factors)?;
        let (writer, mut groups) = root.unlock(&factors, &[shared, added])?;
        let mut edit = groups[0].read(root, row.id())?;
        edit.set_value(field, value)?;
        edits.push(groups[0].put(root, &writer, &edit)?);
        root.save(&mut groups[0], &writer)?;
        let mut extra = Record::new(Search::new("separate"))?;
        let mut meta = extra.metadata().clone();
        meta.folder = Some(Id::random()?);
        extra.set_metadata(meta)?;
        let file = groups[1].attach(root, &writer, &mut extra, "file", value)?;
        groups[1].put(root, &writer, &extra)?;
        root.save(&mut groups[1], &writer)?;
        additions.push((added, extra.id(), file, value));
    }
    edits.sort();
    let compact_left = Memory::default();
    let compact_right = Memory::default();
    let here = local.copy_to(&compact_left, &factors)?;
    let there = peer.copy_to(&compact_right, &factors)?;
    let mut snapshot = OwnedVault::open(&compact_left, owner, vault, here)?;
    let incoming = OwnedVault::open(&compact_right, owner, vault, there)?;
    let before = token.0.get();
    assert_eq!(snapshot.merge_saved(&factors, base, &incoming), Err(IO));
    let packet = left.get(&base.address())?;
    left.objects.borrow_mut().get_mut(&base.address()).unwrap()[12] ^= 1;
    assert_eq!(local.merge_saved(&factors, base, &peer), Err(INVALID));
    left.put(&base.address(), &packet)?;
    assert_eq!(token.0.get(), before);
    for (target, source, store) in [
        (&mut snapshot, &peer, &compact_left),
        (&mut local, &incoming, &left),
    ] {
        let before = token.0.get();
        let result = target.merge_saved(&factors, base, source)?;
        assert_eq!(token.0.get(), before + 1);
        assert_eq!(source.current()?, there);
        let exported = Memory::default();
        assert_eq!(
            target.copy_replica_to(&exported, &factors, base)?,
            result.checkpoint
        );
        assert_eq!(exported.get(&base.address())?, packet);
        let reopened = OwnedVault::open(store, owner, vault, result.checkpoint)?;
        assert!(
            reopened
                .groups()
                .eq(result.groups.iter().map(|(scope, _)| *scope))
        );
        assert_eq!(result.groups.len(), 3);
        let report = |id| &result.groups.iter().find(|(s, _)| s.group == id).unwrap().1;
        assert_eq!(report(shared).conflicts.len(), 1);
        assert_eq!(report(shared).conflicts[0].revisions, edits);
        let (_, groups) = reopened.unlock(&factors, &[shared, additions[0].0, additions[1].0])?;
        assert_eq!(groups[0].conflicts(&reopened)?, report(shared).conflicts);
        assert_eq!(
            groups[0]
                .read_version(&reopened, row.id(), original)?
                .value(field)?,
            b"original"
        );
        for (group, &(id, record, file, value)) in groups[1..].iter().zip(&additions) {
            assert_eq!(report(id).references[0].record, record);
            let extra = group.read(&reopened, record)?;
            assert_eq!(group.read_file(&reopened, &extra, file)?.as_slice(), value);
        }
    }
    Ok(())
}

#[test]
fn a_late_missing_file_blocks_the_whole_publication() -> Result<()> {
    let owner = Id::random()?;
    let vault = Id::random()?;
    let factors = Factors::password(b"synthetic");
    let left = Memory::default();
    let right = Memory::default();
    let calls = Cell::new(0);
    let journal = |_| {
        calls.set(calls.get() + 1);
        Ok(())
    };
    let (mut local, _) = OwnedVault::create(&left, owner, vault, &factors)?;
    local.publish()?;
    local.add_group(&factors)?;
    let base = local.copy_to(&right, &factors)?;
    local.journal(&journal);
    let mut peer = OwnedVault::open(&right, owner, vault, base)?;
    let ids = peer.groups().map(|scope| scope.group).collect::<Vec<_>>();
    let (writer, mut groups) = peer.unlock(&factors, &ids)?;
    let first = Record::new(Search::new("first"))?;
    groups[0].put(&peer, &writer, &first)?;
    peer.save(&mut groups[0], &writer)?;
    let staged = groups[0].checkpoint().unwrap().address();
    let mut last = Record::new(Search::new("last"))?;
    let file = groups[1].attach(&peer, &writer, &mut last, "file", b"old")?;
    let missing = last.files()[0].ticket.parts()[0].hex();
    groups[1].put(&peer, &writer, &last)?;
    let mut last = groups[1].read(&peer, last.id())?;
    groups[1].replace_file(&peer, &writer, &mut last, file, b"new")?;
    groups[1].put(&peer, &writer, &last)?;
    peer.save(&mut groups[1], &writer)?;

    let bytes = right.objects.borrow_mut().remove(&missing).unwrap();
    assert_eq!(local.merge_saved(&factors, base, &peer), Err(IO));
    assert!(left.objects.borrow().contains_key(&staged));
    assert_eq!(calls.get(), 0);
    assert_eq!(local.current()?, base);
    let original = OwnedVault::open(&left, owner, vault, base)?;
    assert!(
        original
            .unlock(&factors, &ids)?
            .1
            .iter()
            .all(|g| g.is_empty())
    );

    right.put(&missing, &bytes)?;
    let result = local.merge_saved(&factors, base, &peer)?;
    assert_eq!(calls.get(), 1);
    assert_eq!(original.current(), Err(STALE));
    let reopened = OwnedVault::open(&left, owner, vault, result.checkpoint)?;
    let (_, groups) = reopened.unlock(&factors, &ids)?;
    assert_eq!(groups[0].records(&reopened, false)?, [first.id()]);
    let prior = groups[1].history(&reopened, last.id())?[0];
    let restored = groups[1].read_version(&reopened, last.id(), prior)?;
    assert_eq!(
        groups[1].read_file(&reopened, &restored, file)?.as_slice(),
        b"old"
    );

    assert_eq!(local.merge_saved(&factors, base, &peer)?, result);
    assert_eq!(calls.get(), 1);
    peer.change_password(&factors, &Factors::password(b"replacement"))?;
    assert_eq!(local.merge_saved(&factors, base, &peer), Err(INVALID));
    assert_eq!(calls.get(), 1);
    Ok(())
}

#[test]
fn a_portable_merge_can_rejoin_through_its_retained_second_parent() -> Result<()> {
    let factors = Factors::password(b"synthetic");
    let owner = Id::random()?;
    let vault = Id::random()?;
    let left = Memory::default();
    let right = Memory::default();
    let (mut local, shared) = OwnedVault::create(&left, owner, vault, &factors)?;
    let base = local.publish()?;
    local.copy_to(&right, &factors)?;
    let mut peer = OwnedVault::open(&right, owner, vault, base)?;
    let (signer, mut local_groups) = local.unlock(&factors, &[shared])?;
    let (writer, mut peer_groups) = peer.unlock(&factors, &[shared])?;
    let first = Record::new(Search::new("from left"))?;
    let second = Record::new(Search::new("from right"))?;
    let later = Record::new(Search::new("later"))?;
    local_groups[0].put(&local, &signer, &first)?;
    local.save(&mut local_groups[0], &signer)?;
    let left_parent = local_groups[0].checkpoint().unwrap().address();
    peer_groups[0].put(&peer, &writer, &second)?;
    let common = peer.save(&mut peer_groups[0], &writer)?;
    local.merge_saved(&factors, base, &peer)?;

    // Only the peer retains an index on the path to the next common base.
    let compact = Memory::default();
    let pin = local.copy_to(&compact, &factors)?;
    assert_eq!(compact.get(&left_parent), Err(IO));
    assert_eq!(right.get(&left_parent), Err(IO));
    peer_groups[0].put(&peer, &writer, &later)?;
    let peer_pin = peer.save(&mut peer_groups[0], &writer)?;
    let mut snapshot = OwnedVault::open(&compact, owner, vault, pin)?;
    let incoming = OwnedVault::open(&right, owner, vault, peer_pin)?;
    let result = snapshot.merge_saved(&factors, common, &incoming)?;
    assert_eq!(incoming.current()?, peer_pin);
    assert_eq!(compact.get(&left_parent), Err(IO));
    let reopened = OwnedVault::open(&compact, owner, vault, result.checkpoint)?;
    let (_, groups) = reopened.unlock(&factors, &[shared])?;
    assert!(groups[0].conflicts(&reopened)?.is_empty());
    assert_eq!(groups[0].records(&reopened, false)?.len(), 3);
    for row in [first, second, later] {
        assert!(groups[0].read(&reopened, row.id())?.search() == row.search());
    }
    Ok(())
}
