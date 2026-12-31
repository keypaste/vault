//! Writer indices follow the first appearance of each public key on one page.
use crate::scoped::{authority::MAX_WRITERS, envelope::Bytes, format::Pages};
use std::collections::HashMap;
use vault_base::{INVALID, Result};

#[derive(Default)]
pub(super) struct PageWriters {
    // A private vault has exactly one writer. That case needs no heap storage.
    first: Option<Bytes<32>>,
    indices: HashMap<Bytes<32>, usize>,
    others: Vec<Bytes<32>>,
}

impl PageWriters {
    pub(super) fn for_page(profile: Pages) -> Option<Self> {
        profile.uses_writer_table().then(Self::default)
    }

    /// None introduces the key. Every later occurrence must use the returned index.
    pub(super) fn reference(&mut self, key: Bytes<32>) -> Result<Option<usize>> {
        let Some(first) = self.first else {
            self.first = Some(key);
            return Ok(None);
        };
        if key == first {
            return Ok(Some(0));
        }
        if let Some(&index) = self.indices.get(&key) {
            return Ok(Some(index));
        }
        let next = self.others.len() + 1;
        if next >= MAX_WRITERS {
            return Err(INVALID);
        }
        self.indices.insert(key, next);
        self.others.push(key);
        Ok(None)
    }

    pub(super) fn lookup(&self, index: u64) -> Result<Bytes<32>> {
        match usize::try_from(index).map_err(|_| INVALID)? {
            0 => self.first,
            i => self.others.get(i - 1).copied(),
        }
        .ok_or(INVALID)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_enrolled_writer_has_a_stable_index() -> Result<()> {
        let mut page = PageWriters::default();
        assert_eq!(page.lookup(0), Err(INVALID));
        for i in 0..MAX_WRITERS {
            let mut bytes = [1; 32];
            bytes[..8].copy_from_slice(&(i as u64).to_be_bytes());
            assert_eq!(page.reference(Bytes(bytes))?, None);
        }
        assert_eq!(page.reference(Bytes([2; 32])), Err(INVALID));
        assert_eq!(page.lookup(MAX_WRITERS as u64), Err(INVALID));
        assert_eq!(page.lookup(u64::MAX), Err(INVALID));
        for i in [0, 1, 23, 24, 255, 256, MAX_WRITERS - 1] {
            let key = page.lookup(i as u64)?;
            assert_eq!(page.reference(key)?, Some(i));
        }
        Ok(())
    }
}
