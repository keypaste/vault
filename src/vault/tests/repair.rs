//! Owner checks, going back and giving up.
use super::*;
use crate::verify::GivenUp;

/// Stores an item with this raw content, as another app would.
fn raw_item(change: &mut Change<'_>, open: &Open, item: Id, kind: u64) -> Hash {
    use crate::tree::Content;
    let section = open.line.section;
    let id = VersionId::new(std::array::from_fn(|at| u8::from(at > 6))).unwrap();
    let map = |kind: Option<u64>| {
        crate::wire::encode(|map| {
            map.map(2 + usize::from(kind.is_some()))?;
            map.uint(1)?;
            map.bytes(item.bytes())?;
            map.uint(2)?;
            map.bytes(id.bytes())?;
            kind.map_or(Ok(()), |kind| {
                map.uint(3)?;
                map.uint(kind)
            })
        })
        .unwrap()
    };
    let seal = |kind, bytes: &[u8]| change.sealed(&section, kind, bytes);
    let content = Content {
        summary: seal(ObjectKind::Summary, &map(Some(kind))).unwrap(),
        details: seal(ObjectKind::Details, &map(None)).unwrap(),
    };
    let row = CurrentRow {
        item,
        versions: vec![Version {
            id,
            content: Some(content),
        }],
    };
    with_rows(change, open, vec![row])
}

#[test]
fn an_owner_goes_back_over_a_save_that_lost_everything() {
    let mut mine = made();
    let id = mine.home.id();
    let side = mine.vault.side();
    let item = mine.vault.add(&mine.home, "good");
    let good = mine.vault.revision(id);
    mine.vault
        .forge(id, |change, open| empty_save(change, open));
    // A later save on it looks correct.
    mine.vault
        .forge(id, |change, open| bare_save(change, open, |_| {}));
    let home = mine.vault.open(id);
    let warning = [Warning::DoesNotFollowTheSaveBefore];
    assert_eq!(mine.vault.warnings(id), warning);
    assert_eq!(mine.vault.secret(&home, item), Ok("good".into()));
    assert_eq!(mine.vault.set(&home, item, "x"), Err(Error::NotAllowed));
    assert_eq!(mine.vault.review(id).err(), Some(Error::NotAllowed));
    // Nothing is damaged, so only going back brings the items back.
    assert_eq!(mine.vault.loss(id), Ok(None));
    let line = mine.vault.sections[&id].line.clone();
    let bad = line.at(good + 1).unwrap().address;
    let signed = mine.vault.look(|view, file| {
        let reader = Reader::new(view);
        crate::verify::audit(&reader, &line, &file.keyring)
    });
    assert_eq!(signed.err(), Some(damaged(bad)));

    let kept = mine.vault.kept_saves(id).unwrap();
    let source = kept.iter().find(|one| one.point.revision == good).unwrap();
    let undone = mine.vault.go_back(source, &[]).unwrap().value;
    let me = mine.vault.identity();
    let all = Undone {
        revision: good + 1,
        signer: me,
        items: undone[0].items.clone(),
    };
    assert!(undone[0] == all && all.items.unwrap().contains(&item));
    assert_eq!(mine.vault.warnings(id), Vec::new());
    assert_eq!(mine.vault.warnings(side.id()), Vec::new());
    let audit = mine.vault.check(id).unwrap();
    assert_eq!(audit.undone, undone);
    let home = mine.vault.open(id);
    assert_eq!(mine.vault.secret(&home, item), Ok("good".into()));
    // The check covers itself, so nothing before it is kept.
    assert_eq!(mine.vault.kept_saves(id).unwrap().len(), 1);
    let gone = mine.vault.go_back(source, &[]).err();
    assert_eq!(gone, Some(Error::OutOfDate));
}

#[test]
fn a_return_keeps_bookmarks_and_lists_what_it_undoes() {
    let mut mine = made();
    let id = mine.home.id();
    let item = mine.vault.add(&mine.home, "one");
    let side = mine.vault.side().id();
    let later = mine.vault.add(&mine.home, "later");
    let kept = mine.vault.kept_saves(id).unwrap();
    let source = kept.iter().find(|one| one.point.revision == 2).unwrap();
    let undone = mine.vault.go_back(source, &[]).unwrap().value;
    let items: Vec<_> = undone
        .iter()
        .flat_map(|one| one.items.clone().unwrap())
        .collect();
    let mark = Id::new(bookmark_id(&side)).unwrap();
    assert_eq!(items, [mark, later]);
    assert_eq!(mine.vault.warnings(side), Vec::new());
    let home = mine.vault.open(id);
    assert_eq!(mine.vault.secret(&home, item), Ok("one".into()));
    assert_eq!(mine.vault.secret(&home, later), Err(Error::Missing));
    // The bookmark still counts after the next unlock.
    let known = mine.vault.remembered();
    let vault = Vault::unlock(
        &mine.path,
        LastSeen::Known(&known),
        by(PASSWORD),
        AcceptedBy::ThisFile,
    );
    assert_eq!(vault.unwrap().value.warnings(side), Vec::new());
}

#[test]
fn a_check_is_signed_only_for_the_save_that_was_reviewed() {
    let mut mine = made();
    let id = mine.home.id();
    let item = mine.vault.add(&mine.home, "one");
    let review = mine.vault.review(id).unwrap();
    mine.vault.set(&mine.home, item, "two").unwrap();
    let late = mine.vault.sign_check(review).err();
    assert_eq!(late, Some(Error::OutOfDate));
    assert_eq!(mine.vault.check(id).unwrap(), Audit::default());
    let state = mine.vault.sections().unwrap().remove(0).state.unwrap();
    assert!(state.is_checked && state.saves_since_check() == 0);

    // A check of a section raises its bookmark.
    let side = mine.vault.side();
    mine.vault.add(&side, "x");
    mine.vault.check(side.id()).unwrap();
    let point = mine.vault.head_of(side.id()).point();
    let bookmark = mine.vault.session.bookmarks.by_section[&side.id()][0];
    assert_eq!(
        (bookmark.revision, bookmark.save),
        (point.revision, point.save)
    );
}

#[test]
fn a_damaged_current_value_stops_a_check_until_it_is_replaced() {
    let mut mine = made();
    let id = mine.home.id();
    let (item, other) = (
        mine.vault.add(&mine.home, "one"),
        mine.vault.add(&mine.home, "2"),
    );
    let [_, details] = mine.vault.blocks_of(id, item, None);
    let old = mine.vault.current(&mine.home, item)[0];
    mine.vault.spoil(details);
    assert_eq!(mine.vault.review(id).err(), Some(damaged(details)));
    let found = mine.vault.check_vault(None).unwrap();
    assert_eq!(found[0].faults[0].value, Some((item, old)));
    assert_eq!(found[0].faults[0].error, damaged(details));
    assert_eq!(mine.vault.secret(&mine.home, other), Ok("2".into()));
    // No warning: the damaged item is no bookmark.
    assert_eq!(mine.vault.warnings(id), Vec::new());

    mine.vault.set(&mine.home, item, "two").unwrap();
    let audit = mine.vault.check(id).unwrap();
    assert_eq!(audit.lost, [(item, old)].into());
    assert_eq!(mine.vault.secret(&mine.home, item), Ok("two".into()));
    // The confirmed loss still holds cleanup back, because it can hide a file.
    assert_eq!(mine.vault.clean_up().unwrap().waiting, [id]);
}

#[test]
fn an_older_value_with_a_file_holds_cleanup_until_it_is_given_up() {
    let mut mine = made();
    let id = mine.home.id();
    let mut source: &[u8] = b"contents";
    let edit = Edit::add(login("old")).with_file("a.txt", &mut source);
    let item = mine.vault.save(&mine.home, vec![edit]).unwrap().value[0].0;
    let file = mine.vault.item(&mine.home, item, None).unwrap();
    let file = file.details.files[0].file.address;
    let old = mine.vault.current(&mine.home, item)[0];
    let [_, details] = mine.vault.blocks_of(id, item, None);
    mine.vault.set(&mine.home, item, "new").unwrap();
    mine.vault.check(id).unwrap();
    assert_eq!(mine.vault.loss(id), Ok(None));
    mine.vault.spoil(details);
    assert_eq!(mine.vault.clean_up().unwrap().waiting, [id]);
    assert!(mine.vault.has(file));

    let loss = mine.vault.loss(id).unwrap().unwrap();
    let Loss::Parts(parts) = &loss else {
        panic!("a whole section")
    };
    assert_eq!(parts.versions, [(item, old)]);
    assert!(parts.older.is_empty() && parts.lost.is_empty() && parts.unnamed == Some(0));
    mine.vault.give_up(&loss).unwrap();
    let audit = mine.vault.check(id).unwrap();
    assert!(audit.given_up.contains(&GivenUp::Version(item, old)));
    let cleaned = mine.vault.clean_up().unwrap();
    assert!(cleaned.deleted > 0 && cleaned.waiting.is_empty());
    assert!(!mine.vault.has(file));
    let home = mine.vault.open(id);
    assert_eq!(mine.vault.secret(&home, item), Ok("new".into()));
}

#[test]
fn a_section_that_never_opens_is_given_up_with_a_signed_deletion() {
    let mut mine = made();
    let (side, good) = (mine.vault.side().id(), mine.vault.side());
    let item = mine.vault.add(&good, "good");
    mine.vault.check(side).unwrap();
    mine.vault.clean_up().unwrap();
    let revision = mine.vault.revision(mine.home.id());
    let top = mine.vault.head_of(side).save.current_top;
    mine.vault.spoil(top);
    let known = mine.vault.remembered();
    assert_eq!(mine.vault.clean_up().unwrap().waiting, [side]);
    let loss = mine.vault.loss(side).unwrap().unwrap();
    let reason = damaged(top);
    assert_eq!(
        loss,
        Loss::Section {
            section: side,
            reason
        }
    );
    let other = Loss::Section {
        section: side,
        reason: Error::Missing,
    };
    assert_eq!(mine.vault.give_up(&other).err(), Some(Error::OutOfDate));
    mine.vault.give_up(&loss).unwrap();
    let joined = mine.vault.joined(&known).unwrap();
    assert!(joined.sections.iter().all(|point| point.section != side));
    assert!(mine.vault.clean_up().unwrap().waiting.is_empty());
    assert_eq!(mine.vault.secret(&good, item), Ok("good".into()));

    let sections = |known: &Remembered| -> Vec<_> {
        let seen = LastSeen::Known(known);
        let vault = Vault::unlock(&mine.path, seen, by(PASSWORD), AcceptedBy::ThisFile).unwrap();
        let all = vault.value.sections().unwrap().into_iter();
        all.map(|one| (one.section, one.state.is_ok())).collect()
    };
    let expected = [(mine.home.id(), true), (good.id(), true)];
    assert_eq!(sections(&known), expected);
    // Going back before the deletion keeps it.
    let kept = mine.vault.kept_saves(mine.home.id()).unwrap();
    let source = kept.iter().find(|one| one.point.revision == revision);
    mine.vault.go_back(source.unwrap(), &[]).unwrap();
    assert_eq!(sections(&known), expected);
    // Without the deletion, a missing section is a loss.
    mine.vault
        .store
        .save(|writer| {
            let name = HeadName::Section(good.id());
            writer.set_head(name, writer.head(name)?, None)
        })
        .unwrap();
    assert_eq!(
        sections(&known),
        [(mine.home.id(), true), (good.id(), false)]
    );
}

#[test]
fn giving_up_parts_keeps_everything_that_a_kept_save_opens() {
    let mut mine = made();
    let id = mine.home.id();
    let edits = (0..90).map(|_| Edit::add(login("first"))).collect();
    let all: Vec<_> = mine.vault.save(&mine.home, edits).unwrap().value;
    let all: Vec<_> = all.into_iter().map(|one| one.0).collect();
    for item in &all[..8] {
        mine.vault.set(&mine.home, *item, "second").unwrap();
    }
    mine.vault.check(id).unwrap();
    mine.vault.clean_up().unwrap();
    let leaf_of = |vault: &Vault, item| *vault.way_to(id, Top::Current, item).last().unwrap();
    let leaf = leaf_of(&mine.vault, all[0]);
    let under: Vec<_> = all
        .iter()
        .filter(|item| leaf_of(&mine.vault, **item) == leaf)
        .collect();
    let other: Vec<_> = all[1..8]
        .iter()
        .filter(|item| !under.contains(item))
        .collect();
    let (paged, worn) = (*other[0], *other[1]);
    let page = *mine.vault.way_to(id, Top::History, paged).last().unwrap();
    let [_, details] = mine.vault.blocks_of(id, worn, None);
    for block in [leaf, page, details] {
        mine.vault.spoil(block);
    }
    assert!(mine.vault.review(id).is_err());
    let newest = mine.vault.kept_saves(id).unwrap().remove(0);
    assert!(mine.vault.go_back(&newest, &[]).is_err());

    let loss = mine.vault.loss(id).unwrap().unwrap();
    let expected = PartsLost {
        section: id,
        unnamed: Some(under.len() as u64),
        older: vec![worn],
        lost: Vec::new(),
        histories: vec![paged],
        versions: Vec::new(),
        damaged_saves: Vec::new(),
    };
    assert_eq!(loss, Loss::Parts(expected));
    mine.vault.give_up(&loss).unwrap();
    let home = mine.vault.open(id);
    assert_eq!(mine.vault.secret(&home, paged), Ok("second".into()));
    assert_eq!(mine.vault.secret(&home, worn), Ok("first".into()));
    let left = mine.vault.items(&home).unwrap();
    assert!(left.damaged.is_empty() && left.items.len() == all.len() - under.len());
    let audit = mine.vault.check(id).unwrap();
    assert!(
        audit
            .given_up
            .contains(&GivenUp::Unnamed(under.len() as u64))
    );
    assert!(mine.vault.clean_up().unwrap().waiting.is_empty());
    assert!(mine.vault.check_vault(None).unwrap().is_empty());
}

#[test]
fn a_home_that_never_opens_starts_empty_and_finds_its_sections_again() {
    let mut mine = made();
    let id = mine.home.id();
    let side = mine.vault.side();
    let item = mine.vault.add(&side, "side");
    mine.vault.check(id).unwrap();
    mine.vault.clean_up().unwrap();
    let top = mine.vault.head_of(id).save.current_top;
    mine.vault.spoil(top);
    let vault = Vault::unlock(
        &mine.path,
        LastSeen::FirstUse,
        by(PASSWORD),
        AcceptedBy::ThisFile,
    );
    let mut vault = vault.unwrap().value;
    let done = vault.change_keys(&lock("next"), None).unwrap();
    assert_eq!(done.value, [id]);
    let loss = vault.loss(id).unwrap().unwrap();
    assert!(matches!(&loss, Loss::Parts(parts) if parts.unnamed.is_none()));
    vault.give_up(&loss).unwrap();
    let unconfirmed = [Warning::NotConfirmedByHome];
    assert_eq!(vault.warnings(side.id()), unconfirmed);
    let side = vault.open(side.id());
    vault.set(&side, item, "again").unwrap();
    assert_eq!(vault.warnings(side.id()), Vec::new());
    vault.check(id).unwrap();
    assert!(vault.clean_up().unwrap().waiting.is_empty());
    let known = vault.remembered();
    let found = Vault::unlock(
        &mine.path,
        LastSeen::Known(&known),
        by("next"),
        AcceptedBy::ThisFile,
    );
    assert_eq!(found.unwrap().value.warnings(side.id()), Vec::new());
}

#[test]
fn an_item_of_a_newer_app_is_not_replaced_checked_or_lost() {
    let mut mine = made();
    let id = mine.home.id();
    let other = mine.vault.add(&mine.home, "one");
    let newer = Id::new([6; 16]).unwrap();
    mine.vault
        .forge(id, |change, open| raw_item(change, open, newer, 14));
    let home = mine.vault.open(id);
    let current = mine.vault.current(&home, newer);
    for edit in [
        Edit::replace(newer, current.clone(), login("lost")),
        Edit::delete(newer, current),
    ] {
        let refused = mine.vault.save(&home, vec![edit]).err();
        assert_eq!(refused, Some(Error::NeedsNewerApp));
    }
    mine.vault.set(&home, other, "two").unwrap();
    assert_eq!(mine.vault.review(id).err(), Some(Error::NeedsNewerApp));
    assert_eq!(mine.vault.clean_up().unwrap().waiting, [id]);
    assert_eq!(mine.vault.loss(id).err(), Some(Error::NeedsNewerApp));
    let done = mine.vault.change_keys(&lock(PASSWORD), None).unwrap();
    assert!(done.value.is_empty());
    assert_eq!(mine.vault.secret(&home, other), Ok("two".into()));
}

#[test]
fn a_save_of_a_newer_app_stays_and_its_section_is_read_only() {
    let mut mine = made();
    let side = mine.vault.side();
    let (id, item) = (side.id(), mine.vault.add(&side, "known"));
    let other = mine.vault.add(&mine.home, "home");
    mine.vault.forge(id, |change, open| {
        let bytes = crate::wire::encode(|save| {
            let head = open.line.head().unwrap();
            save.array(8)?;
            let fields = &head.save;
            save.bytes(&fields.section.0)?;
            save.uint(fields.revision + 1)?;
            save.bytes(&head.address.0)?;
            save.bytes(&fields.list.0)?;
            save.bytes(&fields.current_top.0)?;
            save.bytes(&fields.history_top.0)?;
            save.null()?;
            save.text("later rule")
        });
        let seed = &change.session.keyring.current.signing;
        let sealed = crate::wire::sign(seed, crate::wire::SignLabel::Save, &bytes.unwrap());
        change.writer.add_block(&sealed.unwrap()).unwrap()
    });
    assert_eq!(mine.vault.warnings(id), [Warning::NeedsNewerApp]);
    let side = mine.vault.open(id);
    let newer = Some(Error::NeedsNewerApp);
    assert_eq!(mine.vault.secret(&side, item), Ok("known".into()));
    assert_eq!(mine.vault.set(&side, item, "x").err(), newer);
    assert_eq!(mine.vault.review(id).err(), newer);
    let kept = mine.vault.kept_saves(id).unwrap().remove(0);
    assert_eq!(mine.vault.go_back(&kept, &[]).err(), newer);
    assert_eq!(mine.vault.loss(id).err(), newer);
    assert_eq!(mine.vault.clean_up().unwrap().waiting, [id]);
    mine.vault.set(&mine.home, other, "still changes").unwrap();
    let newest = mine.vault.sections[&id].newest;
    let done = mine.vault.change_keys(&lock(PASSWORD), None).unwrap();
    assert_eq!(done.value, [id]);
    assert!(mine.vault.has(newest));
}

#[test]
fn an_earlier_save_gives_back_what_the_newest_one_lost() {
    let mut mine = made();
    let id = mine.home.id();
    let edits = (0..70).map(|_| Edit::add(login("first"))).collect();
    let all = mine.vault.save(&mine.home, edits).unwrap().value;
    let (item, old) = all[0];
    mine.vault.check(id).unwrap();
    mine.vault.set(&mine.home, item, "second").unwrap();
    let leaf = *mine.vault.way_to(id, Top::Current, item).last().unwrap();
    mine.vault.spoil(leaf);
    let Some(Loss::Parts(parts)) = mine.vault.loss(id).unwrap() else {
        panic!("nothing is lost")
    };
    // The earlier save still names every item of the damaged part.
    assert_eq!(parts.unnamed, Some(0));
    assert!(parts.older.contains(&item) && parts.lost.is_empty());
    mine.vault.give_up(&Loss::Parts(parts)).unwrap();
    let home = mine.vault.open(id);
    assert_eq!(mine.vault.secret(&home, item), Ok("first".into()));
    assert_eq!(mine.vault.items(&home).unwrap().items.len(), all.len());
    let history = mine.vault.history(&home, item).unwrap();
    assert!(history.earlier.iter().any(|one| one.0 == old));
}

#[test]
fn a_damaged_save_between_two_checks_is_given_up_and_listed() {
    let mut mine = made();
    let id = mine.home.id();
    let item = mine.vault.add(&mine.home, "one");
    mine.vault.check(id).unwrap();
    mine.vault.set(&mine.home, item, "two").unwrap();
    let (top, revision) = (
        mine.vault.head_of(id).save.current_top,
        mine.vault.revision(id),
    );
    mine.vault.set(&mine.home, item, "three").unwrap();
    mine.vault.spoil(top);
    assert_eq!(mine.vault.review(id).err(), Some(damaged(top)));
    let loss = mine.vault.loss(id).unwrap().unwrap();
    assert!(matches!(&loss, Loss::Parts(parts) if parts.damaged_saves == [revision]));
    mine.vault.give_up(&loss).unwrap();
    let audit = mine.vault.check(id).unwrap();
    assert!(audit.damaged_saves.contains(&revision));
    assert!(mine.vault.clean_up().unwrap().waiting.is_empty());
    let home = mine.vault.open(id);
    assert_eq!(mine.vault.secret(&home, item), Ok("three".into()));
}

/// Saves this, then goes back to the save before it.
fn undone(vault: &mut Vault, save: impl FnOnce(&mut Vault)) {
    let home = vault.home();
    let good = vault.revision(home);
    save(vault);
    let kept = vault.kept_saves(home).unwrap();
    let source = kept.iter().find(|one| one.point.revision == good).unwrap();
    vault.go_back(source, &[]).unwrap();
}

#[test]
fn giving_up_brings_nothing_back_that_a_return_undid() {
    let mut mine = made();
    let id = mine.home.id();
    let edits = (0..70).map(|_| Edit::add(login("good"))).collect();
    let all = mine.vault.save(&mine.home, edits).unwrap().value;
    let item = all[0].0;
    let mut planted = None;
    undone(&mut mine.vault, |vault| {
        let home = vault.open(id);
        vault.set(&home, item, "attacker").unwrap();
        planted = Some(vault.add(&home, "planted"));
    });
    assert_eq!(mine.vault.loss(id), Ok(None));

    // The value that the return wrote.
    let [_, details] = mine.vault.blocks_of(id, item, None);
    mine.vault.spoil(details);
    let loss = mine.vault.loss(id).unwrap().unwrap();
    assert!(matches!(&loss, Loss::Parts(parts) if parts.older == [item]));
    mine.vault.give_up(&loss).unwrap();
    let home = mine.vault.open(id);
    assert_eq!(mine.vault.secret(&home, item), Ok("good".into()));

    // The part of the list that would name the planted item.
    let planted = planted.unwrap();
    let way = mine.vault.way_to(id, Top::Current, item);
    let damaged = |mine: &Mine| {
        let items = mine.vault.items(&mine.home).unwrap();
        let is_under =
            |(path, _): &(ListPath, Error)| ListPath::of(&planted, path.depth()) == Some(*path);
        items.damaged.iter().any(is_under)
    };
    mine.vault.spoil(way[0]);
    mine.home = mine.vault.open(id);
    assert!(damaged(&mine));
    let loss = mine.vault.loss(id).unwrap().unwrap();
    mine.vault.give_up(&loss).unwrap();
    let home = mine.vault.open(id);
    assert_eq!(mine.vault.items(&home).unwrap().items.len(), all.len());
    assert_eq!(mine.vault.secret(&home, item), Ok("good".into()));
    assert_eq!(mine.vault.secret(&home, planted), Err(Error::Missing));
}

#[test]
fn giving_up_keeps_a_bookmark_that_only_an_undone_save_still_shows() {
    let mut mine = made();
    let id = mine.home.id();
    let mut side = None;
    undone(&mut mine.vault, |vault| side = Some(vault.side().id()));
    let side = side.unwrap();
    let mark = Id::new(bookmark_id(&side)).unwrap();
    for block in [
        mine.vault.blocks_of(id, mark, None)[1],
        mine.vault.way_to(id, Top::Current, mark)[0],
    ] {
        mine.vault.spoil(block);
        let loss = mine.vault.loss(id).unwrap().unwrap();
        assert!(matches!(&loss, Loss::Parts(parts) if parts.lost.is_empty()));
        mine.vault.give_up(&loss).unwrap();
        assert_eq!(mine.vault.warnings(side), Vec::new());
    }
}

#[test]
fn cleanup_waits_for_a_section_whose_newest_save_is_gone_or_older() {
    let mut mine = made();
    let side = mine.vault.side();
    let item = mine.vault.add(&side, "one");
    let older = mine.vault.head_of(side.id()).address;
    mine.vault.set(&side, item, "two").unwrap();
    for (section, value) in [
        (side.id(), None),
        (side.id(), Some(older)),
        (mine.home.id(), None),
    ] {
        let name = HeadName::Section(section);
        let put = |vault: &mut Vault, value: Option<Vec<u8>>| {
            let set = |writer: &crate::store::Writer<'_>| {
                let good = writer.head(name)?;
                writer.set_head(name, good.clone(), value)?;
                Ok(good)
            };
            vault.store.save(set).unwrap()
        };
        let good = put(&mut mine.vault, value.map(|older| older.0.to_vec()));
        let waiting = vec![section];
        let cleaned = mine.vault.clean_up().unwrap();
        assert_eq!(
            cleaned,
            Cleaned {
                deleted: 0,
                waiting
            }
        );
        put(&mut mine.vault, good);
    }
    assert!(mine.vault.clean_up().unwrap().waiting.is_empty());
    let side = mine.vault.open(side.id());
    assert_eq!(mine.vault.secret(&side, item), Ok("two".into()));
}
