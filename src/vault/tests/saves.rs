//! Ordinary use: save, read, move and the rules that keep each change whole.
use super::*;
use crate::vault::change::NextList;
use std::io::{self, Read};

#[test]
fn a_vault_can_move_to_another_thread() {
    fn moves<T: Send>() {}
    moves::<Vault>();
    moves::<Backup>();
}

#[test]
fn what_is_saved_is_there_after_the_next_unlock() {
    let Mine {
        folder: _folder,
        path,
        mut vault,
        home,
        ..
    } = made();
    let item = vault.add(&home, "first");
    vault.set(&home, item, "second").unwrap();
    assert_eq!(vault.secret(&home, item), Ok("second".into()));
    let known = vault.remembered();
    vault.lock().unwrap();

    let opened = Vault::unlock(
        &path,
        LastSeen::Known(&known),
        by(PASSWORD),
        AcceptedBy::ThisFile,
    )
    .unwrap();
    assert_eq!(opened.remember, known);
    let mut vault = opened.value;
    let home = vault.open(vault.home());
    assert_eq!(vault.secret(&home, item), Ok("second".into()));
    let list = vault.items(&home).unwrap();
    assert!(list.damaged.is_empty() && list.items.len() == 1);
    let shown = list.items[0].versions[0].summary.as_ref().unwrap();
    let shown = shown.as_ref().unwrap();
    assert_eq!(shown.title.as_deref(), Some("Example"));
    assert_eq!(shown.fields[0].name, "Password");
    let history = vault.history(&home, item).unwrap();
    let first = history.earlier[0].0;
    assert_eq!(
        vault.secret_of(&home, item, Some(first)),
        Ok("first".into())
    );

    let current = vault.current(&home, item);
    vault
        .save(&home, vec![Edit::delete(item, current)])
        .unwrap();
    assert_eq!(vault.secret(&home, item), Err(Error::Missing));
    assert!(vault.items(&home).unwrap().items[0].is_deleted());
}

#[test]
fn a_closed_section_gives_nothing() {
    let mut mine = made();
    let side = mine.vault.side();
    let item = mine.vault.add(&side, "one");
    let (id, second) = (side.id(), mine.vault.open(side.id()));
    mine.vault.close_section(side);
    assert_eq!(mine.vault.secret(&second, item), Err(Error::Locked));
    let edit = vec![Edit::add(login("two"))];
    assert_eq!(mine.vault.save(&second, edit).err(), Some(Error::Locked));
    let again = mine.vault.open(id);
    assert_eq!(mine.vault.secret(&again, item), Ok("one".into()));
}

#[test]
fn a_change_that_the_person_has_not_seen_stays() {
    let mut mine = made();
    let item = mine.vault.add(&mine.home, "one");
    let known = mine.vault.remembered();
    let mut other = Vault::unlock(
        &mine.path,
        LastSeen::Known(&known),
        by(PASSWORD),
        AcceptedBy::ThisFile,
    )
    .unwrap()
    .value;
    let theirs = other.open(other.home());
    other.set(&theirs, item, "theirs").unwrap();

    let old = vec![VersionId::new([1; 24]).unwrap()];
    let edit = || vec![Edit::replace(item, old.clone(), login("mine"))];
    let refused = mine.vault.save(&mine.home, edit()).err();
    assert_eq!(refused, Some(Error::OutOfDate));
    assert_eq!(mine.vault.secret(&mine.home, item), Err(Error::OutOfDate));
    let home = mine.vault.open(mine.vault.home());
    assert_eq!(mine.vault.save(&home, edit()).err(), Some(Error::Clash));
    let unseen = vec![Edit::replace(item, Vec::new(), login("mine"))];
    assert_eq!(mine.vault.save(&home, unseen).err(), Some(Error::Clash));
    assert_eq!(mine.vault.secret(&home, item), Ok("theirs".into()));
    mine.vault.set(&home, item, "mine").unwrap();

    // New keys by another process lock this one out until the next unlock.
    let theirs = other.open(other.home());
    other.change_keys(&lock(PASSWORD), None).unwrap();
    assert_eq!(other.secret(&theirs, item), Ok("mine".into()));
    assert_eq!(mine.vault.secret(&home, item), Err(Error::OutOfDate));
    assert_eq!(mine.vault.set_any(&home), Err(Error::OutOfDate));
}

impl Vault {
    pub(super) fn set_any(&mut self, section: &Section) -> Result<()> {
        self.save(section, vec![Edit::add(login("any"))])
            .map(|_| ())
    }
}

#[test]
fn a_save_takes_all_edits_or_none() {
    let mut mine = made();
    let item = mine.vault.add(&mine.home, "one");
    let before = mine.vault.remembered();
    let mut long = login("long");
    long.summary.title = Some("x".repeat(4_097));
    let unknown = Id::new([7; 16]).unwrap();
    let version = mine.vault.current(&mine.home, item);
    let cases = [
        (Edit::add(long), Error::InvalidInput),
        (Edit::replace(unknown, version, login("x")), Error::Missing),
        (
            Edit::add(Item::new(ItemKind::Bookmark).unwrap()),
            Error::NotAllowed,
        ),
    ];
    for (bad, expected) in cases {
        let edits = vec![Edit::add(login("good")), bad];
        assert_eq!(mine.vault.save(&mine.home, edits).err(), Some(expected));
    }
    let twice = login("x");
    let edit = |item: &Item| {
        Edit::add({
            let mut copy = login("y");
            copy.summary.item = item.summary.item;
            copy
        })
    };
    let edits = vec![edit(&twice), edit(&twice)];
    let invalid = Some(Error::InvalidInput);
    assert_eq!(mine.vault.save(&mine.home, edits).err(), invalid);
    assert_eq!(mine.vault.save(&mine.home, Vec::new()).err(), invalid);
    assert_eq!(mine.vault.remembered(), before);
    assert_eq!(mine.vault.items(&mine.home).unwrap().items.len(), 1);
}

#[test]
fn a_person_cannot_change_a_bookmark() {
    let mut mine = made();
    let side = mine.vault.side();
    let mark = Id::new(bookmark_id(&side.id())).unwrap();
    let seen = mine.vault.current(&mine.home, mark);
    let edits = [
        Edit::delete(mark, seen.clone()),
        Edit::replace(mark, seen, login("x")),
    ];
    for edit in edits {
        let refused = mine.vault.save(&mine.home, vec![edit]).err();
        assert_eq!(refused, Some(Error::NotAllowed));
    }
}

/// Gives a pattern of any size and notes the largest piece that one call asks for.
struct Pattern {
    left: usize,
    largest: usize,
    fails: bool,
}

impl Read for Pattern {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 && self.fails {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.largest = self.largest.max(bytes.len());
        // Short reads, as a pipe gives.
        let count = self.left.min(bytes.len()).min(70_001);
        bytes[..count].fill(0x5a);
        self.left -= count;
        Ok(count)
    }
}

fn pattern(left: usize) -> Pattern {
    Pattern {
        left,
        largest: 0,
        fails: false,
    }
}

fn size_of(vault: &Vault, section: &Section, item: Id) -> Result<(usize, usize)> {
    let file = vault.item(section, item, None)?.details.files[0].id;
    let (mut size, mut pieces) = (0, 0);
    vault.read_file(section, item, None, file, |piece| {
        assert!(piece.len() <= PIECE && piece.iter().all(|byte| *byte == 0x5a));
        size += piece.len();
        pieces += 1;
        Ok(())
    })?;
    Ok((size, pieces))
}

#[test]
fn a_file_is_saved_and_read_piece_by_piece() {
    let mut mine = made();
    for size in [0, 1, PIECE, PIECE + 1, 3 * PIECE] {
        let mut source = pattern(size);
        let edit = Edit::add(login("x")).with_file("a.bin", &mut source);
        let item = mine.vault.save(&mine.home, vec![edit]).unwrap().value[0].0;
        assert!(source.left == 0 && source.largest <= PIECE);
        let found = size_of(&mine.vault, &mine.home, item);
        assert_eq!(found, Ok((size, size.div_ceil(PIECE))));
    }

    // A source that fails in the middle saves nothing.
    let before = mine.vault.remembered();
    let stored = |vault: &Vault| vault.store.read(|view| view.addresses()).unwrap().len();
    let count = stored(&mine.vault);
    let mut source = Pattern {
        fails: true,
        ..pattern(2 * PIECE)
    };
    let edit = Edit::add(login("x")).with_file("a.bin", &mut source);
    let failed = mine.vault.save(&mine.home, vec![edit]).err();
    assert_eq!(failed, Some(Error::Storage));
    assert_eq!(
        (mine.vault.remembered(), stored(&mine.vault)),
        (before, count)
    );
}

#[test]
fn a_file_stays_with_the_next_version_and_belongs_to_its_section() {
    let mut mine = made();
    let side = mine.vault.side();
    let mut source = pattern(10);
    let edit = Edit::add(login("x")).with_file("a.bin", &mut source);
    let item = mine.vault.save(&side, vec![edit]).unwrap().value[0].0;
    let mut content = mine.vault.item(&side, item, None).unwrap();
    content.summary.title = Some("Next".into());
    let seen = mine.vault.current(&side, item);
    let edit = Edit::replace(item, seen, content);
    mine.vault.save(&side, vec![edit]).unwrap();
    assert_eq!(size_of(&mine.vault, &side, item), Ok((10, 1)));

    let content = mine.vault.item(&side, item, None).unwrap();
    let elsewhere = mine.vault.save(&mine.home, vec![Edit::add(content)]).err();
    assert_eq!(elsewhere, Some(Error::InvalidInput));
}

#[test]
fn a_move_changes_both_sections_in_one_save() {
    let mut mine = made();
    let (side, known) = (mine.vault.side(), mine.vault.remembered());
    let mut source = pattern(PIECE + 5);
    let edit = Edit::add(login("moved")).with_file("a.bin", &mut source);
    let item = mine.vault.save(&side, vec![edit]).unwrap().value[0].0;
    let version = mine.vault.current(&side, item)[0];
    let old = [VersionId::new([1; 24]).unwrap(), version];
    let clash = mine.vault.move_item(&side, item, old[0], &mine.home).err();
    assert_eq!(clash, Some(Error::Clash));
    let moved = mine.vault.move_item(&side, item, version, &mine.home);
    let moved = moved.unwrap().value;
    assert_ne!(moved, item);
    assert_eq!(mine.vault.secret(&mine.home, moved), Ok("moved".into()));
    assert_eq!(size_of(&mine.vault, &mine.home, moved), Ok((PIECE + 5, 2)));
    assert_eq!(mine.vault.secret(&side, item), Err(Error::Missing));
    let earlier = mine.vault.secret_of(&side, item, Some(version));
    assert_eq!(earlier, Ok("moved".into()));
    let seen = |id| known.sections.iter().find(|one| one.section == id).unwrap();
    for section in [&side, &mine.home] {
        let compared = mine.vault.compare(section, seen(section.id()));
        assert_eq!(compared, Ok(Seen::Extended));
    }
    let now = mine.vault.head_of(side.id()).point();
    assert_eq!(mine.vault.compare(&side, &now), Ok(Seen::Same));
    let later = SectionPoint {
        revision: now.revision + 1,
        ..now
    };
    let result = mine.vault.compare(&side, &later);
    assert_eq!(result, Err(Error::OlderThanLastSeen));
    let rival = SectionPoint {
        save: Hash([1; 32]),
        ..now
    };
    let result = mine.vault.compare(&side, &rival);
    assert_eq!(result, Err(Error::DoesNotMatchLastSeen));
}

#[test]
fn the_history_limit_decides_what_cleanup_erases() {
    let mut mine = made();
    let item = mine.vault.add(&mine.home, "0");
    for limit in [0, 1_001] {
        let result = mine.vault.change_history_limit(&mine.home, limit).err();
        assert_eq!(result, Some(Error::InvalidInput));
    }
    for number in 1..=12 {
        mine.vault
            .set(&mine.home, item, &number.to_string())
            .unwrap();
    }
    // What was current stays for one more change.
    let count = |vault: &Vault, home: &Section| {
        let history = vault.history(home, item).unwrap();
        (history.earlier.len(), history.erased.len())
    };
    assert_eq!(count(&mine.vault, &mine.home), (10, 2));
    let old = mine.vault.history(&mine.home, item).unwrap().earlier[5].0;
    let block = mine.vault.blocks_of(mine.home.id(), item, Some(old))[1];
    mine.vault.change_history_limit(&mine.home, 1).unwrap();
    mine.vault.set(&mine.home, item, "13").unwrap();
    assert_eq!(count(&mine.vault, &mine.home), (1, 12));
    assert!(mine.vault.has(block));
    let audit = mine.vault.check(mine.home.id()).unwrap();
    assert_eq!(audit.erased, 12);
    assert!(mine.vault.clean_up().unwrap().deleted > 0);
    assert!(!mine.vault.has(block));
    assert_eq!(mine.vault.secret(&mine.home, item), Ok("13".into()));
}

#[test]
fn a_fault_of_the_engine_cannot_save_a_list_that_lost_its_items() {
    let mut mine = made();
    let item = mine.vault.add(&mine.home, "one");
    let refused = mine.vault.change(|change| {
        let open = change.seen(mine.home.id())?;
        change.new_list(&open, &(None, None), NextList::default(), &[])
    });
    assert_eq!(refused.err(), Some(Error::InvalidInput));
    assert_eq!(mine.vault.secret(&mine.home, item), Ok("one".into()));
}

#[test]
fn two_handles_keep_the_later_point_of_each_section() {
    let mut mine = made();
    let side = mine.vault.side();
    let item = mine.vault.add(&mine.home, "one");
    let older = fs::read(&mine.path).unwrap();
    let known = mine.vault.remembered();
    let seen = LastSeen::Known(&known);
    let mut other = Vault::unlock(&mine.path, seen, by(PASSWORD), AcceptedBy::ThisFile)
        .unwrap()
        .value;
    mine.vault.set(&mine.home, item, "two").unwrap();
    let stored = mine.vault.remembered();
    let late = other.open_section(side.id()).unwrap().remember;
    assert_ne!(late, stored);
    // Each order gives the same value, and so does the handle that has seen everything.
    assert_eq!(other.joined(&stored), Ok(stored.clone()));
    assert_eq!(mine.vault.joined(&late), Ok(stored.clone()));
    assert_eq!(mine.vault.joined(&known), Ok(stored.clone()));
    other.lock().unwrap();

    // What this file does not prove stays as it was stored.
    let mut false_point = stored.clone();
    for point in &mut false_point.sections {
        point.revision += 1;
    }
    assert_eq!(mine.vault.joined(&false_point), Ok(false_point.clone()));
    let mut false_save = stored.clone();
    for point in &mut false_save.sections {
        point.save = Hash([2; 32]);
    }
    assert_eq!(mine.vault.joined(&false_save), Ok(false_save.clone()));
    let mut other_record = stored.clone();
    other_record.identity_record = Hash([1; 32]);
    let refused = Err(Error::DoesNotMatchLastSeen);
    assert_eq!(mine.vault.joined(&other_record), refused);

    mine.vault.lock().unwrap();
    fs::write(&mine.path, older).unwrap();
    let vault = Vault::unlock(
        &mine.path,
        LastSeen::Known(&stored),
        by(PASSWORD),
        AcceptedBy::ThisFile,
    );
    let state = vault.unwrap().value.sections().unwrap().remove(0).state;
    assert_eq!(state.err(), Some(Error::OlderThanLastSeen));
}
