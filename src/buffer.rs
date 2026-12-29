//! Anonymous pages for transient plaintext. Dropping the mapping releases its
//! pages before the next password derivation, even when the heap caches blocks.
use crate::{IO, LIMIT, Result, crypto::wipe};
use memmap2::MmapMut;
use std::io::{self, Read};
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

    pub(crate) fn read(mut input: impl Read) -> Result<Self> {
        // Reserve an address range once. Touch and clear only the bytes received.
        let mut data = Self::new(LIMIT + 1)?;
        data.len = 0;
        loop {
            match input.read(&mut data.pages[data.len..]) {
                Ok(0) => return Ok(data),
                Ok(n) => {
                    data.len += n;
                    if data.len > LIMIT {
                        return Err(IO);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(IO),
            }
        }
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
