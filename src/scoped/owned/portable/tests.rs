use super::*;
use crate::{
    platform,
    scoped::{
        DirectoryStore, Hardware, Id, ItemKind, Metadata, Record, Search, Trash, testing::Memory,
    },
};
use std::{cell::Cell, collections::HashSet, fs, path::PathBuf};
use zeroize::Zeroizing;

struct Directory(PathBuf);

impl Drop for Directory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[derive(Default)]
struct Token(Cell<usize>);

impl Hardware for Token {
    fn respond(&self, _: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
        self.0.set(self.0.get() + 1);
        Ok(Zeroizing::new(vec![0x53; 32]))
    }
}

#[test]
fn a_private_copy_reopens_from_the_pin_and_factors_alone() -> Result<()> {
    let owner = Id::random()?;
    let vault = Id::random()?;
    let path = std::env::temp_dir().join(format!("vault-copy-{}", Id::random()?.hex()));
    platform::create_test_dir(&path);
    let dir = Directory(path);
    let token = Token::default();
    let factors = Factors {
        password: Some(b"synthetic sample"),
        key_file: Some(b"synthetic second factor"),
        hardware: Some(&token),
    };
    let pin = {
        let source = Memory::default();
        let (mut root, first) = OwnedVault::create(&source, owner, vault, &factors)?;
        root.publish()?;
        let second = root.add_group(&factors)?;
        // Both empty indexes and every enrollment catalog will be superseded.
        let mut obsolete = source
            .objects
            .borrow()
            .keys()
            .cloned()
            .collect::<HashSet<_>>();
        let (writer, mut groups) = root.unlock(&factors, &[first, second])?;
        let mut row = Record::new(Search::new("sample"))?;
        let field = row.add_field("field", b"before")?;
        let file = groups[0].attach(&root, &writer, &mut row, "file", b"old file")?;
        groups[0].put(&root, &writer, &row)?;
        let mut row = groups[0].read(&root, row.id())?;
        row.set_value(field, b"after")?;
        groups[0].replace_file(&root, &writer, &mut row, file, b"new file")?;
        groups[0].put(&root, &writer, &row)?;
        obsolete.insert(root.save(&mut groups[0], &writer)?.address());

        let mut deleted = Record::new(Search::new("deleted"))?;
        let mut meta = Metadata::new(ItemKind::SecureNote);
        meta.trash = Some(Trash {
            deleted_at: Some(13),
            original_folder: None,
        });
        deleted.set_metadata(meta)?;
        groups[1].attach(&root, &writer, &mut deleted, "note", b"in trash")?;
        groups[1].put(&root, &writer, &deleted)?;
        let saved = root.save(&mut groups[1], &writer)?;
        let mut expected = source.objects.borrow().clone();
        expected.retain(|id, _| !obsolete.contains(id));
        let draft = Record::new(Search::new("unsaved"))?;
        groups[0].put(&root, &writer, &draft)?;

        let destination = DirectoryStore::open(&dir.0)?;
        let before = token.0.get();
        assert_eq!(root.copy_to(&destination, &factors)?, saved);
        assert_eq!(root.copy_to(&destination, &factors), Err(STALE));
        assert_eq!(token.0.get(), before + 1);
        for entry in fs::read_dir(&dir.0).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|ext| ext == "object") {
                let name = path.file_stem().unwrap().to_str().unwrap();
                assert_eq!(fs::read(&path).unwrap(), expected.remove(name).unwrap());
            } else if path.extension().is_some_and(|ext| ext == "head") {
                assert_eq!(path.file_stem().unwrap().to_str().unwrap(), vault.hex());
            }
        }
        assert!(expected.is_empty());
        saved
    };

    let store = DirectoryStore::open(&dir.0)?;
    let root = OwnedVault::open(&store, owner, vault, pin)?;
    let ids = root.groups().map(|scope| scope.group).collect::<Vec<_>>();
    assert_eq!(ids.len(), 2);
    let (_, groups) = root.unlock(&factors, &ids)?;
    let (live, trash) = if groups[0].records(&root, false)?.is_empty() {
        (&groups[1], &groups[0])
    } else {
        (&groups[0], &groups[1])
    };
    let id = live.records(&root, false)?[0];
    let prior = live.history(&root, id)?;
    assert_eq!(prior.len(), 1);
    for (revision, value, contents) in [
        (prior[0], &b"before"[..], b"old file"),
        (live.current(&root, id)?, &b"after"[..], b"new file"),
    ] {
        let row = live.read_version(&root, id, revision)?;
        let field = row.fields().next().unwrap().0;
        let file = row.attachments().next().unwrap().0;
        assert_eq!(row.value(field)?, value);
        assert_eq!(live.read_file(&root, &row, file)?.as_slice(), contents);
    }
    let row = trash.read(&root, trash.records(&root, true)?[0])?;
    let file = row.attachments().next().unwrap().0;
    assert_eq!(trash.read_file(&root, &row, file)?.as_slice(), b"in trash");
    Ok(())
}

enum Fault<'a> {
    Corrupt(&'a str),
    Refuse(&'a str),
    RemoveSourceHead(&'a Memory, &'a str),
    LostReply,
}

struct Target<'a> {
    memory: Memory,
    fault: Fault<'a>,
}

impl Store for Target<'_> {
    fn get(&self, object: &str) -> Result<Vec<u8>> {
        self.memory.get(object)
    }

    fn put(&self, object: &str, bytes: &[u8]) -> Result<()> {
        assert!(!self.memory.objects.borrow().contains_key(object));
        if matches!(self.fault, Fault::Refuse(id) if object == id) {
            return Err(IO);
        }
        self.memory.put(object, bytes)?;
        match self.fault {
            Fault::Corrupt(id) if object == id => {
                self.memory.objects.borrow_mut().get_mut(id).unwrap()[0] ^= 1;
            }
            Fault::RemoveSourceHead(source, id) if object == id => {
                source.heads.borrow_mut().clear();
            }
            _ => {}
        }
        Ok(())
    }

    fn head(&self, id: &str) -> Result<Option<String>> {
        self.memory.head(id)
    }

    fn compare_exchange(&self, id: &str, expected: Option<&str>, next: &str) -> Result<()> {
        assert_eq!(expected, None);
        self.memory.compare_exchange(id, expected, next)?;
        if matches!(self.fault, Fault::LostReply) {
            return Err(COMMIT_UNCERTAIN);
        }
        Ok(())
    }
}

#[test]
fn damage_and_interruption_cannot_publish_a_partial_vault() -> Result<()> {
    let source = Memory::default();
    let owner = Id::random()?;
    let vault = Id::random()?;
    let factors = Factors::password(b"synthetic password");
    let (mut root, group) = OwnedVault::create(&source, owner, vault, &factors)?;
    let empty = Memory::default();
    assert_eq!(root.copy_to(&empty, &factors), Err("unpublished_vault"));
    let initial = root.publish()?;
    let old = OwnedVault::open(&source, owner, vault, initial)?;
    let (writer, mut groups) = root.unlock(&factors, &[group])?;
    let group = &mut groups[0];
    let mut row = Record::new(Search::new("sample"))?;
    group.attach(&root, &writer, &mut row, "shared", b"same file")?;
    group.put(&root, &writer, &row)?;
    let mut row = group.read(&root, row.id())?;
    row.add_field("field", b"new value")?;
    group.put(&root, &writer, &row)?;
    let pin = root.save(group, &writer)?;
    let catalog = pin.address();
    let file = row.files()[0].ticket.parts()[0].hex();
    let history = group.entry(row.id())?.history[0].parts()[0].hex();

    assert_eq!(old.copy_to(&empty, &factors), Err(STALE));
    assert!(root.copy_to(&empty, &Factors::password(b"wrong")).is_err());
    let packet = source.get(&catalog)?;
    source.objects.borrow_mut().get_mut(&catalog).unwrap()[12] ^= 1;
    assert_eq!(root.copy_to(&empty, &factors), Err(INVALID));
    assert!(empty.objects.borrow().is_empty());
    source.put(&catalog, &packet)?;

    for object in [&history, &file] {
        let bytes = source.objects.borrow_mut().remove(object).unwrap();
        let destination = Memory::default();
        assert_eq!(root.copy_to(&destination, &factors), Err(IO));
        assert!(destination.heads.borrow().is_empty());
        assert!(!destination.objects.borrow().contains_key(&catalog));
        source.put(object, &bytes)?;
    }

    for (fault, error) in [
        (Fault::Corrupt(&file), INVALID),
        (Fault::Refuse(&catalog), IO),
        (Fault::Corrupt(&catalog), INVALID),
        (Fault::RemoveSourceHead(&source, &catalog), STALE),
    ] {
        let target = Target {
            memory: Memory::default(),
            fault,
        };
        assert_eq!(root.copy_to(&target, &factors), Err(error));
        assert!(target.memory.heads.borrow().is_empty());
    }
    source.compare_exchange(&vault.hex(), None, &catalog)?;

    let target = Target {
        memory: Memory::default(),
        fault: Fault::LostReply,
    };
    assert_eq!(root.copy_to(&target, &factors), Err(COMMIT_UNCERTAIN));
    let recovered = OwnedVault::open(&target, owner, vault, pin)?;
    let (_, groups) = recovered.unlock(&factors, &[group.scope().group])?;
    assert_eq!(groups[0].check_all(&recovered, |_| {})?.issues, 0);
    assert_eq!(root.checkpoint(), Some(pin));
    assert_eq!(root.pending(), None);
    Ok(())
}
