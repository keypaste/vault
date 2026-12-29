//! Anonymous pages for transient plaintext. Dropping the mapping releases its
//! pages before the next password derivation, even when the heap caches blocks.
use crate::{IO, Result, crypto::wipe};
use memmap2::MmapMut;
use std::ops::{Deref, DerefMut};

pub(crate) struct Buffer {
    pages: MmapMut,
    len: usize,
}

impl Buffer {
    pub(crate) fn new(len: usize) -> Result<Self> {
        Ok(Self {
            pages: MmapMut::map_anon(len).map_err(|_| IO)?,
            len,
        })
    }

    // A serializer advances the slice as it writes. On error the entire reservation is wiped.
    pub(crate) fn fill(
        capacity: usize,
        write: impl FnOnce(&mut &mut [u8]) -> Result<()>,
    ) -> Result<Self> {
        let mut data = Self::new(capacity)?;
        let mut remaining = &mut data.pages[..];
        write(&mut remaining)?;
        data.len = capacity - remaining.len();
        Ok(data)
    }
}

impl Deref for Buffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.pages[..self.len]
    }
}

impl DerefMut for Buffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.pages[..self.len]
    }
}

impl Drop for Buffer {
    fn drop(&mut self) {
        wipe(self);
    }
}
