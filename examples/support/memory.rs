//! Volatile synthetic fixture. Trusts object IDs supplied by the library.
use std::{cell::RefCell, collections::HashMap};
use vault::{INVALID, IO, Result, recovery::STALE, scoped::Store};

#[derive(Clone, Default)]
pub struct Memory {
    pub objects: RefCell<HashMap<String, Vec<u8>>>,
    heads: RefCell<HashMap<String, String>>,
}

impl Store for Memory {
    fn get(&self, id: &str) -> Result<Vec<u8>> {
        self.objects.borrow().get(id).cloned().ok_or(IO)
    }

    fn put(&self, id: &str, bytes: &[u8]) -> Result<()> {
        let mut objects = self.objects.borrow_mut();
        let stored = objects
            .entry(id.to_owned())
            .or_insert_with(|| bytes.to_vec());
        if stored.as_slice() != bytes {
            return Err(INVALID);
        }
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
