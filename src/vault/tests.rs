//! The commands on real files. Every value is invented.
// Only some tests look at the points.
#![allow(unused_must_use, clippy::arithmetic_side_effects)]
use super::change::Change;
use super::*;
use crate::contract::{HeadName, PIECE, Place};
use crate::crypto::{Cost, SecretText};
use crate::item::{FieldType, FieldValue, ItemKind, bookmark_id};
use crate::record::{Save, seal};
use crate::testing::Folder;
use crate::tree::{ObjectKind, Top};
use crate::wire::Factors;
use std::fs;
use std::path::PathBuf;

mod company;
mod copies;
mod crowd;
mod damage;
mod devices;
mod exchange;
mod keys;
mod random;
mod repair;
mod saves;
mod service;
mod sharing;
mod size;
mod sync;

const PASSWORD: &str = "invented password";

fn factors(password: &str) -> Factors<'_> {
    Factors {
        password: Some(password),
        ..Factors::default()
    }
}

fn by(password: &str) -> Unlock<'_> {
    Unlock::Factors(factors(password))
}

fn lock(password: &str) -> NewLock<'_> {
    NewLock {
        factors: factors(password),
        cost: Cost::new(3, 65_536).unwrap(),
        challenge: None,
    }
}

/// A file of this device with its home open.
struct Mine {
    folder: Folder,
    path: PathBuf,
    vault: Vault,
    home: Section,
    code: String,
}

fn made() -> Mine {
    let folder = Folder::new();
    let path = folder.path("a.vault");
    let new = NewVault::prepare();
    let code = new.code().print().text().to_owned();
    let vault = new.create(&path, &code, &lock(PASSWORD)).unwrap().value;
    let mut mine = Mine {
        folder,
        path,
        home: Section(vault.home(), Part::Newest),
        vault,
        code,
    };
    mine.home = mine.vault.open(mine.vault.home());
    mine
}

impl Vault {
    fn open(&mut self, section: SectionId) -> Section {
        self.open_section(section).unwrap().value.0
    }

    fn warnings(&mut self, section: SectionId) -> Vec<Warning> {
        self.open_section(section).unwrap().value.1
    }

    fn side(&mut self) -> Section {
        let section = self.create_section().unwrap().value;
        self.open(section)
    }

    fn add(&mut self, section: &Section, secret: &str) -> Id {
        let edit = Edit::add(login(secret));
        self.save(section, vec![edit]).unwrap().value[0].0
    }

    fn set(&mut self, section: &Section, item: Id, secret: &str) -> Result<VersionId> {
        let seen = self.current(section, item);
        let edit = Edit::replace(item, seen, login(secret));
        Ok(self.save(section, vec![edit])?.value[0].1)
    }

    fn current(&self, section: &Section, item: Id) -> Vec<VersionId> {
        let history = self.history(section, item).unwrap();
        history.current.iter().map(|one| one.0).collect()
    }

    fn secret(&self, section: &Section, item: Id) -> Result<String> {
        self.secret_of(section, item, None)
    }

    fn secret_of(&self, section: &Section, item: Id, version: Option<VersionId>) -> Result<String> {
        match self.value(section, item, version, field())?.value {
            FieldValue::Text(text) => Ok(text.text().to_owned()),
            _ => panic!("another value"),
        }
    }

    fn head_of(&self, section: SectionId) -> Arc<Head> {
        self.sections[&section].line.head().unwrap().clone()
    }

    fn revision(&self, section: SectionId) -> u64 {
        self.head_of(section).save.revision
    }

    fn check(&mut self, section: SectionId) -> Result<Audit> {
        let review = self.review(section)?;
        let audit = review.audit().clone();
        self.sign_check(review)?;
        Ok(audit)
    }

    /// The addresses of one version: the summary and the details.
    fn blocks_of(&self, section: SectionId, item: Id, version: Option<VersionId>) -> [Hash; 2] {
        let head = self.sections[&section].shown.clone();
        self.look(|_, file| {
            let contents = file.contents_of(&head)?;
            let content = version_of(&contents, &item, version)?.content.unwrap();
            Ok([content.summary.address, content.details.address])
        })
        .unwrap()
    }

    /// Every block that one object names on the way to it, from the root of a list.
    fn way_to(&self, section: SectionId, top: Top, item: Id) -> Vec<Hash> {
        let head = self.sections[&section].shown.clone();
        self.look(|_, file| {
            let contents = file.contents_of(&head)?;
            let way = std::cell::RefCell::new(Vec::new());
            let open = |kind, pointer: &crate::tree::Pointer| {
                way.borrow_mut().push(pointer.address);
                contents.object(kind, pointer)
            };
            let roots = contents.roots();
            match top {
                Top::Current => {
                    crate::tree::lookup::<CurrentRow>(&roots.0, &item, &open)?.unwrap();
                }
                Top::History => {
                    let row =
                        crate::tree::lookup::<crate::tree::HistoryRow>(&roots.1, &item, &open)?;
                    way.borrow_mut().push(row.unwrap().first_page.address);
                }
            }
            Ok(way.into_inner())
        })
        .unwrap()
    }

    /// Writes a save that no honest app writes, and opens the section again.
    fn forge(&mut self, section: SectionId, write: impl FnOnce(&mut Change<'_>, &Open) -> Hash) {
        self.change(|change| {
            let open = change.seen(section)?;
            let save = write(change, &open);
            let name = HeadName::Section(section);
            change
                .writer
                .set_head(name, Some(open.newest.0.to_vec()), Some(save.0.to_vec()))
        })
        .unwrap();
        // The result can be that it does not open.
        let _ = self.load(section);
    }

    fn spoil(&self, address: Hash) -> Vec<u8> {
        self.store.spoil(address, Some(&[0])).unwrap()
    }

    fn has(&self, address: Hash) -> bool {
        self.store.read(|view| view.block(address)).is_ok()
    }
}

/// A save with these lists under the present access list.
fn bare_save(change: &Change<'_>, open: &Open, edit: impl FnOnce(&mut Save)) -> Hash {
    let head = open.line.head().unwrap();
    let mut save = Save {
        revision: head.save.revision + 1,
        previous: Some(head.address),
        ..head.save.clone()
    };
    edit(&mut save);
    let seed = &change.session.keyring.current.signing;
    change
        .writer
        .add_block(&seal(seed, &save).unwrap())
        .unwrap()
}

/// A save that adds these rows to the current list, without a look at what they name.
fn with_rows(change: &Change<'_>, open: &Open, rows: Vec<CurrentRow>) -> Hash {
    let head = open.line.head().unwrap();
    let contents = change.contents(head).unwrap();
    let section = open.line.section;
    let read = |kind, pointer: &crate::tree::Pointer| contents.object(kind, pointer);
    let seal = |kind, bytes: &[u8]| change.sealed(&section, kind, bytes);
    let root = crate::tree::update(&contents.roots().0, rows, &read, &seal).unwrap();
    let keys = crate::verify::open_keys(change.reader, head, &change.session.keyring).unwrap();
    let list = &head.save.list;
    let top = crate::tree::seal_top(Top::Current, &keys.current, &section, list, &root).unwrap();
    let top = change.writer.add_block(&top).unwrap();
    bare_save(change, open, |save| save.current_top = top)
}

/// A save that lost every item.
fn empty_save(change: &Change<'_>, open: &Open) -> Hash {
    let head = open.line.head().unwrap();
    let keys = crate::verify::open_keys(change.reader, head, &change.session.keyring).unwrap();
    let top = |top, key: &crate::crypto::Key| {
        let (section, list) = (&head.save.section, &head.save.list);
        let bytes = crate::tree::seal_top(top, key, section, list, &None).unwrap();
        change.writer.add_block(&bytes).unwrap()
    };
    let current = top(Top::Current, &keys.current);
    let history = top(Top::History, keys.history.as_ref().unwrap());
    bare_save(change, open, |save| {
        save.current_top = current;
        save.history_top = history;
    })
}

fn field() -> Id {
    Id::new([9; 16]).unwrap()
}

fn login(secret: &str) -> Item {
    let mut item = Item::new(ItemKind::Login).unwrap();
    item.summary.title = Some("Example".into());
    item.details.fields.push(Field {
        id: field(),
        name: "Password".into(),
        kind: FieldType::Secret,
        value: FieldValue::Text(SecretText::new(secret.into())),
        hidden: true,
        issuer: None,
        other_id: None,
        other: Vec::new(),
    });
    item
}

fn damaged(address: Hash) -> Error {
    Error::Damaged(Place::Block(address))
}
