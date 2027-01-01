//! Helpers of the tests.
#![allow(clippy::arithmetic_side_effects)]
use crate::contract::{Error, Hash, HeadName, MAX_ROWS, Result, SectionId, Source};
use crate::crypto::sha256;
use crate::tree::{Edge, Node, ObjectKind, Path as ListPath, Pointer, Row, seal_object};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub fn hex(text: &str) -> Vec<u8> {
    let digit = |byte: u8| char::from(byte).to_digit(16).unwrap() as u8;
    text.as_bytes()
        .chunks(2)
        .map(|pair| (digit(pair[0]) << 4) | digit(pair[1]))
        .collect()
}

/// Repeatable numbers, so a failure comes back.
pub struct Numbers(u64);

impl Numbers {
    pub fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    pub fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }

    pub fn flip(&mut self) -> bool {
        self.next() & 256 == 0
    }

    pub fn bytes<const N: usize>(&mut self) -> [u8; N] {
        std::array::from_fn(|_| (self.next() >> 24) as u8)
    }

    pub fn maybe<T>(&mut self, make: impl FnOnce(&mut Self) -> T) -> Option<T> {
        self.flip().then(|| make(self))
    }

    pub fn list<T>(&mut self, limit: usize, mut make: impl FnMut(&mut Self) -> T) -> Vec<T> {
        (0..self.below(limit + 1)).map(|_| make(self)).collect()
    }

    /// A number of any encoded length.
    pub fn number(&mut self) -> u64 {
        let bits = self.below(64) as u32;
        self.next() >> bits
    }

    /// One small change: a changed, missing or added byte.
    pub fn change(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut changed = bytes.to_vec();
        // Most changes near the start hit the structure.
        let end = if self.flip() {
            bytes.len()
        } else {
            bytes.len().min(64)
        };
        let at = self.below(end);
        match self.below(4) {
            0 => {
                changed.remove(at);
            }
            1 => changed.insert(at, self.next() as u8),
            2 => changed[at] = self.next() as u8,
            _ => changed[at] ^= 1 << self.below(8),
        }
        changed
    }
}

thread_local!(static REASON: Cell<&'static str> = const { Cell::new("") });

pub fn note(reason: &'static str) {
    REASON.set(reason);
}

/// Requires a refusal by the rule with this reason.
#[track_caller]
pub fn refused<T>(reason: &str, result: Result<T>) {
    assert!(result.is_err(), "accepted in spite of: {reason}");
    assert_eq!(REASON.replace(""), reason);
}

/// Blocks and heads without a file. It notes which blocks are read.
#[derive(Clone, Default)]
pub struct Memory {
    pub blocks: BTreeMap<Hash, Vec<u8>>,
    pub heads: BTreeMap<HeadName, Vec<u8>>,
    pub reads: RefCell<Vec<Hash>>,
}

impl Source for Memory {
    fn block(&self, address: Hash) -> Result<Vec<u8>> {
        self.reads.borrow_mut().push(address);
        let block = self.blocks.get(&address).ok_or(Error::Missing)?;
        if sha256(&[block]) != address {
            return Err(Error::Damaged(crate::contract::Place::Block(address)));
        }
        Ok(block.clone())
    }

    fn head(&self, name: HeadName) -> Result<Option<Vec<u8>>> {
        Ok(self.heads.get(&name).cloned())
    }
}

impl Memory {
    pub fn add(&mut self, block: Vec<u8>) -> Hash {
        let address = sha256(&[&block]);
        self.blocks.insert(address, block);
        address
    }

    pub fn object(&mut self, section: &SectionId, kind: ObjectKind, content: &[u8]) -> Pointer {
        let (block, pointer) = seal_object(section, kind, content).unwrap();
        assert_eq!(self.add(block), pointer.address);
        pointer
    }

    /// Writes a whole list. A node that is too large becomes a branch.
    pub fn tree<R: Row>(&mut self, section: &SectionId, mut rows: Vec<R>) -> Option<Edge> {
        rows.sort_by_key(Row::item);
        self.subtree(section, rows, ListPath::default())
    }

    fn subtree<R: Row>(
        &mut self,
        section: &SectionId,
        rows: Vec<R>,
        path: ListPath,
    ) -> Option<Edge> {
        if rows.is_empty() {
            return None;
        }
        let count = rows.len() as u32;
        let leaf = Node::Leaf(rows.clone());
        let bytes = match leaf.encode(&path) {
            Ok(bytes) if rows.len() <= MAX_ROWS => bytes,
            _ => {
                let edges = (0..16).map(|side| {
                    let child = path.child(side).unwrap();
                    let here = |row: &&R| ListPath::of(&row.item(), child.depth()) == Some(child);
                    self.subtree(section, rows.iter().filter(here).cloned().collect(), child)
                });
                Node::<R>::Branch(edges.collect()).encode(&path).unwrap()
            }
        };
        let pointer = self.object(section, R::KIND, bytes.bytes());
        Some(Edge { count, pointer })
    }
}

/// A folder of one test. A drop removes it.
pub struct Folder(PathBuf);

impl Folder {
    pub fn new() -> Self {
        let name = format!("vault-{:?}", crate::contract::Hash(crate::crypto::random()));
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl AsRef<Path> for Folder {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
