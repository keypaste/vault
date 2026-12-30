//! Single-process benchmark adapter. Only the test driver saves a pack to disk.
//! Individual puts stay in RAM until save. Never use this as a durable provider.
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    fs::File,
    io::{BufWriter, Read, Write},
    path::Path,
};
use vault::{INVALID, IO, Result, grouped::Store, recovery::STALE};

const MAX_PACK: u64 = 16 * 1024 * 1024;
const HEAD: usize = 64;

pub struct Pack<'a> {
    group: &'a str,
    head: RefCell<Option<String>>,
    base: HashMap<String, Vec<u8>>,
    added: RefCell<HashMap<String, Vec<u8>>>,
    reads: Cell<usize>,
}

fn take<'a>(input: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    let (front, rest) = input.split_at_checked(len).ok_or(INVALID)?;
    *input = rest;
    Ok(front)
}

fn address(input: &mut &[u8]) -> Result<String> {
    let bytes = take(input, HEAD)?;
    if !bytes.iter().all(u8::is_ascii_hexdigit) {
        return Err(INVALID);
    }
    String::from_utf8(bytes.to_vec()).map_err(|_| INVALID)
}

impl<'a> Pack<'a> {
    pub fn new(group: &'a str) -> Self {
        Self {
            group,
            head: RefCell::new(None),
            base: HashMap::new(),
            added: RefCell::default(),
            reads: Cell::new(0),
        }
    }

    // Read one initial pack or overlay a two-object edit onto that original.
    pub fn load(&mut self, path: &Path, objects: usize) -> Result<()> {
        let mut bytes = Vec::new();
        File::open(path)
            .map_err(|_| IO)?
            .take(MAX_PACK + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| IO)?;
        if bytes.len() as u64 > MAX_PACK {
            return Err(INVALID);
        }
        let mut input = bytes.as_slice();
        let head = address(&mut input)?;
        self.base.reserve(objects);
        for _ in 0..objects {
            let key = address(&mut input)?;
            let len =
                u32::from_be_bytes(take(&mut input, 4)?.try_into().map_err(|_| INVALID)?) as usize;
            if len == 0
                || self
                    .base
                    .insert(key, take(&mut input, len)?.to_vec())
                    .is_some()
            {
                return Err(INVALID);
            }
        }
        if !input.is_empty() || !self.base.contains_key(&head) {
            return Err(INVALID);
        }
        *self.head.get_mut() = Some(head);
        self.reads.set(0);
        Ok(())
    }

    pub fn save(&self, path: &Path, objects: usize, bytes: usize) -> Result<()> {
        let entries = self.added.borrow();
        let head = self.head.borrow();
        let head = head.as_deref().ok_or(INVALID)?;
        if entries.len() != objects
            || !entries.contains_key(head)
            || entries.values().map(Vec::len).sum::<usize>() != bytes
        {
            return Err(INVALID);
        }
        let mut output = BufWriter::new(File::create_new(path).map_err(|_| IO)?);
        output.write_all(head.as_bytes()).map_err(|_| IO)?;
        for (id, body) in entries.iter() {
            let len = u32::try_from(body.len()).map_err(|_| INVALID)?;
            output.write_all(id.as_bytes()).map_err(|_| IO)?;
            output.write_all(&len.to_be_bytes()).map_err(|_| IO)?;
            output.write_all(body).map_err(|_| IO)?;
        }
        output.flush().map_err(|_| IO)?;
        output.get_ref().sync_all().map_err(|_| IO)
    }

    pub fn reads(&self) -> usize {
        self.reads.get()
    }
}

impl Store for Pack<'_> {
    fn get(&self, id: &str) -> Result<Vec<u8>> {
        // The engine checks the ciphertext address and authenticates every returned object.
        self.reads.set(self.reads.get() + 1);
        self.base
            .get(id)
            .cloned()
            .or_else(|| self.added.borrow().get(id).cloned())
            .ok_or(IO)
    }

    fn put(&self, id: &str, bytes: &[u8]) -> Result<()> {
        let mut added = self.added.borrow_mut();
        if let Some(existing) = self.base.get(id).or_else(|| added.get(id)) {
            return if existing == bytes {
                Ok(())
            } else {
                Err(INVALID)
            };
        }
        added.insert(id.to_owned(), bytes.to_vec());
        Ok(())
    }

    fn head(&self, group: &str) -> Result<Option<String>> {
        if self.group != group {
            return Err(INVALID);
        }
        Ok(self.head.borrow().clone())
    }

    fn compare_exchange(&self, group: &str, expected: Option<&str>, next: &str) -> Result<()> {
        if self.head(group)?.as_deref() != expected {
            return Err(STALE);
        }
        if !self.added.borrow().contains_key(next) {
            return Err(INVALID);
        }
        *self.head.borrow_mut() = Some(next.to_owned());
        Ok(())
    }
}
