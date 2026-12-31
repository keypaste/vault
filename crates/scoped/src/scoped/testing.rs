//! Synthetic examples and store fixtures shared by scoped tests.
use super::{Backup, DirectoryStore, FileStore, Format, Store};
use crate::test_dir;
use std::path::Path;
use std::{cell::RefCell, collections::HashMap};
use vault_base::STALE;
use vault_base::{INVALID, IO, Result, crypto};

pub(super) fn scoped5_vector<const N: usize>(name: &str) -> Result<[u8; N]> {
    let values: serde_json::Value =
        serde_json::from_str(include_str!("../../../../vectors/scoped5/examples.json")).unwrap();
    crypto::unhex(values[name].as_str().unwrap())
}

#[derive(Default)]
pub(super) struct Memory {
    pub objects: RefCell<HashMap<String, Vec<u8>>>,
    pub heads: RefCell<HashMap<String, String>>,
    pub reads: RefCell<Vec<String>>,
}

impl Store for Memory {
    fn get(&self, id: &str) -> Result<Vec<u8>> {
        self.reads.borrow_mut().push(id.to_owned());
        self.objects.borrow().get(id).cloned().ok_or(IO)
    }
    fn put(&self, id: &str, data: &[u8]) -> Result<()> {
        if crypto::fingerprint(data)? != id {
            return Err(INVALID);
        }
        self.objects
            .borrow_mut()
            .insert(id.to_owned(), data.to_vec());
        Ok(())
    }
    fn head(&self, group: &str) -> Result<Option<String>> {
        Ok(self.heads.borrow().get(group).cloned())
    }
    fn compare_exchange(&self, group: &str, expected: Option<&str>, next: &str) -> Result<()> {
        if self.head(group)?.as_deref() != expected {
            return Err(STALE);
        }
        if !self.objects.borrow().contains_key(next) {
            return Err(IO);
        }
        self.heads
            .borrow_mut()
            .insert(group.to_owned(), next.to_owned());
        Ok(())
    }
}

use super::{GroupKey, Id, SigningKey, Writers};
pub(super) fn keys() -> Result<(GroupKey, Writers, SigningKey)> {
    let signer = SigningKey::generate()?;
    Ok((
        GroupKey::generate(Id::random()?, Id::random()?)?,
        Writers::new(1, vec![signer.writer()])?,
        signer,
    ))
}

pub(super) trait TestDisk: Store {
    fn predecessor(&self, vault: Id) -> Result<Backup<'_>>;
}

impl TestDisk for DirectoryStore {
    fn predecessor(&self, vault: Id) -> Result<Backup<'_>> {
        self.backup(&vault.hex())?.ok_or(IO)
    }
}

impl TestDisk for FileStore {
    fn predecessor(&self, vault: Id) -> Result<Backup<'_>> {
        self.backup(&vault.hex())?.ok_or(IO)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LocalTarget {
    Scoped3,
    CompactDirectory,
    CompactFile,
}

impl LocalTarget {
    pub(super) fn format(self) -> Format {
        match self {
            Self::Scoped3 => Format::Scoped3,
            Self::CompactDirectory | Self::CompactFile => Format::CompactLogin,
        }
    }

    pub(super) fn open(self, path: &Path) -> Result<Box<dyn TestDisk>> {
        match self {
            Self::CompactFile => Ok(Box::new(FileStore::open(path)?)),
            _ => Ok(Box::new(DirectoryStore::open(path)?)),
        }
    }

    pub(super) fn prepare(self, path: &Path) {
        if self != Self::CompactFile {
            test_dir::create_test_dir(path);
        }
    }
}
