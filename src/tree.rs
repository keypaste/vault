//! Encrypted objects, list tops and the tree of a list.
use crate::contract::{
    Error, Hash, Id, MAX_CURRENT_VERSIONS, MAX_NODE, MAX_ROWS, Place, Result, SectionId, VersionId,
    need,
};
use crate::crypto::{self, Key, SecretBytes, sha256};
use crate::wire::{
    LockLabel, array, decode, encode_secret, fixed, hash, list, lock, optional, pad, unlock, unpad,
    write_list,
};
use keypaste_cbor::{Decoder, Encoder};
use std::cmp::Ordering;
use std::collections::BTreeMap;

#[cfg(test)]
mod tests;

const MAGIC: &[u8; 4] = b"KPV2";
const MAX_DEPTH: u8 = 16;
const SIDES: usize = 16;

/// What an object holds. The position of its pointer gives it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectKind {
    CurrentNode = 1,
    Summary = 2,
    Details = 3,
    File = 4,
    Piece = 5,
    HistoryNode = 6,
    HistoryPage = 7,
}

/// The address and the key of an object.
#[derive(Clone)]
pub struct Pointer {
    pub address: Hash,
    pub key: Key,
}

impl PartialEq for Pointer {
    fn eq(&self, other: &Self) -> bool {
        self.address == other.address && crypto::same(self.key.bytes(), other.key.bytes())
    }
}

impl Pointer {
    pub fn read(pointer: &mut Decoder<'_>) -> Result<Self> {
        array(pointer, 2)?;
        Ok(Self {
            address: hash(pointer)?,
            key: Key::from_slice(pointer.bytes()?)?,
        })
    }

    pub fn write(&self, pointer: &mut Encoder<'_>) -> keypaste_cbor::Result<()> {
        pointer.array(2)?;
        pointer.bytes(&self.address.0)?;
        pointer.bytes(self.key.bytes())
    }
}

fn object_context(section: &SectionId, kind: ObjectKind) -> Vec<u8> {
    [b"KPV2 object", section.0.as_slice(), &[kind as u8]].concat()
}

/// Encrypts content under a new key. Returns the block and its pointer.
pub fn seal_object(
    section: &SectionId,
    kind: ObjectKind,
    content: &[u8],
) -> Result<(Vec<u8>, Pointer)> {
    let (key, nonce) = (Key::random(), crypto::random());
    let plain = pad(content)?;
    let cipher = crypto::encrypt(&key, &nonce, &object_context(section, kind), plain.bytes());
    let block = [MAGIC.as_slice(), &nonce, &cipher].concat();
    let address = sha256(&[&block]);
    Ok((block, Pointer { address, key }))
}

pub fn open_object(
    section: &SectionId,
    kind: ObjectKind,
    key: &Key,
    block: &[u8],
) -> Result<SecretBytes> {
    let damaged = Error::Damaged(Place::Input);
    let rest = block.strip_prefix(MAGIC).ok_or(damaged)?;
    let (nonce, cipher) = rest.split_first_chunk().ok_or(damaged)?;
    let plain = crypto::decrypt(key, nonce, &object_context(section, kind), cipher)?;
    Ok(SecretBytes::new(unpad(plain.bytes())?.to_vec()))
}

/// A subtree: the number of its rows and its first node.
#[derive(Clone, PartialEq)]
pub struct Edge {
    pub count: u32,
    pub pointer: Pointer,
}

impl Edge {
    fn read(edge: &mut Decoder<'_>) -> Result<Self> {
        array(edge, 2)?;
        let count = u32::try_from(edge.uint()?).unwrap_or(0);
        need(count > 0, "list count")?;
        Ok(Self {
            count,
            pointer: Pointer::read(edge)?,
        })
    }

    fn write(&self, edge: &mut Encoder<'_>) -> keypaste_cbor::Result<()> {
        edge.array(2)?;
        edge.uint(self.count.into())?;
        self.pointer.write(edge)
    }
}

fn write_edge(encoder: &mut Encoder<'_>, edge: &Option<Edge>) -> keypaste_cbor::Result<()> {
    match edge {
        Some(edge) => edge.write(encoder),
        None => encoder.null(),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Top {
    Current,
    History,
}

impl Top {
    fn label(self) -> LockLabel {
        match self {
            Self::Current => LockLabel::Current,
            Self::History => LockLabel::History,
        }
    }
}

/// Locks the root of a list. `None` is an empty list.
pub fn seal_top(
    top: Top,
    key: &Key,
    section: &SectionId,
    list: &Hash,
    root: &Option<Edge>,
) -> Result<Vec<u8>> {
    let plain = encode_secret(|encoder| write_edge(encoder, root))?;
    let context = [section.0, list.0].concat();
    lock(key, top.label(), &context, pad(plain.bytes())?.bytes())
}

pub fn open_top(
    top: Top,
    key: &Key,
    section: &SectionId,
    list: &Hash,
    locked: &[u8],
) -> Result<Option<Edge>> {
    let context = [section.0, list.0].concat();
    // The copy of this holder has opened, so another key is damage here.
    let plain =
        unlock(key, top.label(), &context, locked).map_err(|_| Error::Damaged(Place::Input))?;
    decode(unpad(plain.bytes())?, |root| optional(root, Edge::read))
}

/// The two objects of a version.
#[derive(Clone, PartialEq)]
pub struct Content {
    pub summary: Pointer,
    pub details: Pointer,
}

/// A version without content is a deletion.
#[derive(Clone, PartialEq)]
pub struct Version {
    pub id: VersionId,
    pub content: Option<Content>,
}

pub fn read_version_id(decoder: &mut Decoder<'_>) -> Result<VersionId> {
    VersionId::new(fixed(decoder)?).map_err(|_| Error::Damaged(Place::Input))
}

pub fn read_id(decoder: &mut Decoder<'_>) -> Result<Id> {
    Id::new(fixed(decoder)?).map_err(|_| Error::Damaged(Place::Input))
}

impl Version {
    pub fn read(version: &mut Decoder<'_>) -> Result<Self> {
        array(version, 3)?;
        let id = read_version_id(version)?;
        let summary = optional(version, Pointer::read)?;
        let details = optional(version, Pointer::read)?;
        need(summary.is_some() == details.is_some(), "version pointers")?;
        Ok(Self {
            id,
            content: summary
                .zip(details)
                .map(|(summary, details)| Content { summary, details }),
        })
    }

    pub fn write(&self, version: &mut Encoder<'_>) -> keypaste_cbor::Result<()> {
        version.array(3)?;
        version.bytes(self.id.bytes())?;
        match &self.content {
            Some(content) => {
                content.summary.write(version)?;
                content.details.write(version)
            }
            None => {
                version.null()?;
                version.null()
            }
        }
    }
}

/// One row of a list.
pub trait Row: Clone + PartialEq {
    const KIND: ObjectKind;
    fn item(&self) -> Id;
    fn read(row: &mut Decoder<'_>) -> Result<Self>;
    fn write(&self, row: &mut Encoder<'_>) -> keypaste_cbor::Result<()>;
}

/// The current versions of an item, in increasing order of their IDs.
#[derive(Clone, PartialEq)]
pub struct CurrentRow {
    pub item: Id,
    pub versions: Vec<Version>,
}

impl CurrentRow {
    pub fn is_clash(&self) -> bool {
        self.versions.len() > 1 && !self.is_deleted()
    }

    pub fn is_deleted(&self) -> bool {
        self.versions
            .iter()
            .all(|version| version.content.is_none())
    }
}

impl Row for CurrentRow {
    const KIND: ObjectKind = ObjectKind::CurrentNode;

    fn item(&self) -> Id {
        self.item
    }

    fn read(row: &mut Decoder<'_>) -> Result<Self> {
        array(row, 2)?;
        let found = Self {
            item: read_id(row)?,
            versions: list(row, Version::read)?,
        };
        let count = 1..=MAX_CURRENT_VERSIONS;
        need(count.contains(&found.versions.len()), "versions")?;
        need(
            found.versions.is_sorted_by(|a, b| a.id < b.id),
            "version order",
        )?;
        Ok(found)
    }

    fn write(&self, row: &mut Encoder<'_>) -> keypaste_cbor::Result<()> {
        row.array(2)?;
        row.bytes(self.item.bytes())?;
        write_list(row, &self.versions, |row, version| version.write(row))
    }
}

#[derive(Clone, PartialEq)]
pub struct HistoryRow {
    pub item: Id,
    pub first_page: Pointer,
}

impl Row for HistoryRow {
    const KIND: ObjectKind = ObjectKind::HistoryNode;

    fn item(&self) -> Id {
        self.item
    }

    fn read(row: &mut Decoder<'_>) -> Result<Self> {
        array(row, 2)?;
        Ok(Self {
            item: read_id(row)?,
            first_page: Pointer::read(row)?,
        })
    }

    fn write(&self, row: &mut Encoder<'_>) -> keypaste_cbor::Result<()> {
        row.array(2)?;
        row.bytes(self.item.bytes())?;
        self.first_page.write(row)
    }
}

/// The first half-bytes of a hashed item ID.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Path {
    depth: u8,
    /// The rest is zero.
    bytes: [u8; 8],
}

fn half_byte(hash: &[u8], at: u8) -> Option<u8> {
    let byte = hash.get(usize::from(at / 2))?;
    Some(if at.is_multiple_of(2) {
        byte >> 4
    } else {
        byte & 15
    })
}

impl Path {
    pub fn of(item: &Id, depth: u8) -> Option<Self> {
        let hash = sha256(&[item.bytes()]);
        (0..depth).try_fold(Self::default(), |path, at| {
            path.child(half_byte(&hash.0, at)?)
        })
    }

    pub fn depth(&self) -> u8 {
        self.depth
    }

    /// The stored form: two half-bytes in each byte.
    pub fn prefix(&self) -> &[u8] {
        let length = usize::from(self.depth.div_ceil(2));
        self.bytes.get(..length).unwrap_or_default()
    }

    pub fn child(&self, side: u8) -> Option<Self> {
        let mut child = *self;
        let byte = child.bytes.get_mut(usize::from(self.depth / 2))?;
        *byte |= if self.depth.is_multiple_of(2) {
            side << 4
        } else {
            side
        };
        child.depth = self.depth.checked_add(1)?;
        Some(child)
    }
}

/// One node of a list.
pub enum Node<R> {
    /// In increasing order of the item IDs.
    Leaf(Vec<R>),
    /// One edge for each next half-byte.
    Branch(Vec<Option<Edge>>),
}

impl<R: Row> Node<R> {
    pub fn encode(&self, path: &Path) -> Result<SecretBytes> {
        let bytes = encode_secret(|node| {
            node.map(3)?;
            node.uint(1)?;
            node.uint(path.depth.into())?;
            node.uint(2)?;
            node.bytes(path.prefix())?;
            match self {
                Self::Leaf(rows) => {
                    node.uint(3)?;
                    write_list(node, rows, |node, row| row.write(node))
                }
                Self::Branch(edges) => {
                    node.uint(4)?;
                    write_list(node, edges, write_edge)
                }
            }
        })?;
        if bytes.bytes().len() > MAX_NODE {
            return Err(Error::TooLarge);
        }
        Ok(bytes)
    }

    /// Reads the node that an edge with this count names at this place.
    pub fn decode(bytes: &[u8], path: &Path, count: u32) -> Result<Self> {
        need(bytes.len() <= MAX_NODE, "node bytes")?;
        let node = decode(bytes, |node| {
            need(node.map()? == 3, "node keys")?;
            need(node.uint()? == 1, "node keys")?;
            let depth = node.uint()?;
            need(node.uint()? == 2, "node keys")?;
            let prefix = node.bytes()?;
            need(
                depth == u64::from(path.depth) && prefix == path.prefix(),
                "wrong list depth or prefix",
            )?;
            match node.uint()? {
                3 => list(node, R::read).map(Self::Leaf),
                4 => list(node, |edge| optional(edge, Edge::read)).map(Self::Branch),
                _ => Err(crate::contract::refusal("node keys")),
            }
        })?;
        let count = u64::from(count);
        match &node {
            Self::Leaf(rows) => {
                need(rows.len() as u64 == count, "leaf count")?;
                need(rows.len() <= MAX_ROWS, "leaf rows")?;
                need(rows.is_sorted_by(|a, b| a.item() < b.item()), "item order")?;
                let here = |row: &R| Path::of(&row.item(), path.depth) == Some(*path);
                need(rows.iter().all(here), "misplaced item")?;
            }
            Self::Branch(edges) => {
                need(
                    path.depth < MAX_DEPTH && edges.len() == SIDES,
                    "branch shape",
                )?;
                let counts = edges.iter().flatten().map(|edge| u64::from(edge.count));
                need(counts.sum::<u64>() == count, "child counts")?;
            }
        }
        Ok(node)
    }
}

/// Opens the object of a node.
pub type OpenNode<'a> = dyn Fn(ObjectKind, &Pointer) -> Result<SecretBytes> + 'a;

fn read_node<R: Row>(edge: &Edge, path: &Path, open: &OpenNode<'_>) -> Result<Node<R>> {
    let bytes = open(R::KIND, &edge.pointer)?;
    Node::decode(bytes.bytes(), path, edge.count)
        .map_err(|error| error.at(Place::Block(edge.pointer.address)))
}

fn children(path: Path, edges: Vec<Option<Edge>>) -> impl Iterator<Item = (Path, Option<Edge>)> {
    (0_u8..)
        .zip(edges)
        .filter_map(move |(side, edge)| Some((path.child(side)?, edge)))
}

/// The rows of a list, and the places that are damaged.
pub struct Listing<R> {
    pub rows: Vec<R>,
    pub faults: Vec<(Path, Error)>,
}

impl<R> Listing<R> {
    /// Requires a list without damage.
    pub fn whole(self) -> Result<Vec<R>> {
        match self.faults.first() {
            Some((_, error)) => Err(*error),
            None => Ok(self.rows),
        }
    }
}

/// The damaged place that can hide the item.
pub fn hides<'a>(faults: &'a [(Path, Error)], item: &Id) -> Option<&'a (Path, Error)> {
    let hides = |place: &Path| Path::of(item, place.depth()) == Some(*place);
    faults.iter().find(|(place, _)| hides(place))
}

pub fn walk<R: Row>(root: &Option<Edge>, open: &OpenNode<'_>) -> Listing<R> {
    walk_from(root.as_ref(), Path::default(), open)
}

fn walk_from<R: Row>(root: Option<&Edge>, path: Path, open: &OpenNode<'_>) -> Listing<R> {
    let mut found = Listing {
        rows: Vec::new(),
        faults: Vec::new(),
    };
    let mut waiting: Vec<(Path, Edge)> =
        root.map(|edge| (path, edge.clone())).into_iter().collect();
    while let Some((path, edge)) = waiting.pop() {
        match read_node(&edge, &path, open) {
            Ok(Node::Leaf(rows)) => found.rows.extend(rows),
            Ok(Node::Branch(edges)) => {
                let first = waiting.len();
                waiting
                    .extend(children(path, edges).filter_map(|(path, edge)| Some((path, edge?))));
                if let Some(new) = waiting.get_mut(first..) {
                    new.reverse();
                }
            }
            Err(error) => found.faults.push((path, error)),
        }
    }
    found
}

/// Finds one row. It opens only the nodes on the way.
pub fn lookup<R: Row>(root: &Option<Edge>, item: &Id, open: &OpenNode<'_>) -> Result<Option<R>> {
    let hash = sha256(&[item.bytes()]);
    let (mut next, mut path) = (root.clone(), Path::default());
    while let Some(edge) = next {
        match read_node::<R>(&edge, &path, open)? {
            Node::Leaf(rows) => return Ok(rows.into_iter().find(|row| row.item() == *item)),
            Node::Branch(mut edges) => {
                let damaged = Error::Damaged(Place::Block(edge.pointer.address));
                let side = half_byte(&hash.0, path.depth).ok_or(damaged)?;
                path = path.child(side).ok_or(damaged)?;
                next = edges.get_mut(usize::from(side)).and_then(Option::take);
            }
        }
    }
    Ok(None)
}

/// Stores the object of a node and returns its pointer.
pub type SealNode<'a> = dyn Fn(ObjectKind, &[u8]) -> Result<Pointer> + 'a;

/// Adds or replaces rows. It writes only the nodes on the way to them.
pub fn update<R: Row>(
    root: &Option<Edge>,
    rows: Vec<R>,
    open: &OpenNode<'_>,
    seal: &SealNode<'_>,
) -> Result<Option<Edge>> {
    let rows = rows.into_iter().map(|row| (row.item(), row)).collect();
    rewrite(root.clone(), rows, Path::default(), open, seal)
}

fn rewrite<R: Row>(
    edge: Option<Edge>,
    mut new: BTreeMap<Id, R>,
    path: Path,
    open: &OpenNode<'_>,
    seal: &SealNode<'_>,
) -> Result<Option<Edge>> {
    if new.is_empty() {
        return Ok(edge);
    }
    let node = edge.map(|edge| read_node::<R>(&edge, &path, open));
    let edges = match node.transpose()? {
        Some(Node::Branch(edges)) => edges,
        leaf => {
            if let Some(Node::Leaf(rows)) = leaf {
                for row in rows {
                    new.entry(row.item()).or_insert(row);
                }
            }
            if new.len() <= MAX_ROWS {
                let leaf = Node::Leaf(new.values().cloned().collect());
                match leaf.encode(&path) {
                    Err(Error::TooLarge) if new.len() > 1 && path.depth < MAX_DEPTH => {}
                    bytes => {
                        let pointer = seal(R::KIND, bytes?.bytes())?;
                        return Ok(Some(edge_to(new.len() as u64, pointer)?));
                    }
                }
            }
            if path.depth >= MAX_DEPTH {
                return Err(Error::TooLarge);
            }
            vec![None; SIDES]
        }
    };
    let mut parts: BTreeMap<u8, BTreeMap<Id, R>> = BTreeMap::new();
    for (item, row) in new {
        let hash = sha256(&[item.bytes()]);
        let side = half_byte(&hash.0, path.depth).ok_or(Error::TooLarge)?;
        parts.entry(side).or_default().insert(item, row);
    }
    let edges = (0_u8..)
        .zip(edges)
        .map(|(side, edge)| {
            let path = path.child(side).ok_or(Error::TooLarge)?;
            rewrite(
                edge,
                parts.remove(&side).unwrap_or_default(),
                path,
                open,
                seal,
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let count = edges.iter().flatten().map(|edge| u64::from(edge.count));
    let count = count.sum();
    let bytes = Node::<R>::Branch(edges).encode(&path)?;
    Ok(Some(edge_to(count, seal(R::KIND, bytes.bytes())?)?))
}

fn edge_to(count: u64, pointer: Pointer) -> Result<Edge> {
    let count = u32::try_from(count).map_err(|_| Error::TooLarge)?;
    Ok(Edge { count, pointer })
}

/// A row before and after.
pub type RowChange<R> = (Option<R>, Option<R>);

/// The rows that differ. Equal pointers need no reading.
pub fn changes<R: Row>(
    old: &Option<Edge>,
    new: &Option<Edge>,
    open_old: &OpenNode<'_>,
    open_new: &OpenNode<'_>,
) -> Result<Vec<RowChange<R>>> {
    let mut found = Vec::new();
    let mut waiting = vec![(Path::default(), old.clone(), new.clone())];
    while let Some((path, old, new)) = waiting.pop() {
        if old == new {
            continue;
        }
        let read = |edge: &Option<Edge>, open| {
            edge.as_ref()
                .map(|edge| read_node::<R>(edge, &path, open))
                .transpose()
        };
        match (read(&old, open_old)?, read(&new, open_new)?) {
            (Some(Node::Branch(old)), Some(Node::Branch(new))) => waiting.extend(
                children(path, old)
                    .zip(new)
                    .map(|((path, old), new)| (path, old, new)),
            ),
            (left, right) => {
                let rows = |node, open| rows_below(node, path, open);
                merge(rows(left, open_old)?, rows(right, open_new)?, &mut found);
            }
        }
    }
    Ok(found)
}

fn rows_below<R: Row>(node: Option<Node<R>>, path: Path, open: &OpenNode<'_>) -> Result<Vec<R>> {
    let mut rows = match node {
        None => Vec::new(),
        Some(Node::Leaf(rows)) => rows,
        Some(Node::Branch(edges)) => {
            let mut rows = Vec::new();
            for (path, edge) in children(path, edges) {
                rows.extend(walk_from(edge.as_ref(), path, open).whole()?);
            }
            rows
        }
    };
    rows.sort_by_key(Row::item);
    Ok(rows)
}

fn merge<R: Row>(old: Vec<R>, new: Vec<R>, found: &mut Vec<RowChange<R>>) {
    let (mut old, mut new) = (old.into_iter().peekable(), new.into_iter().peekable());
    loop {
        let order = match (old.peek(), new.peek()) {
            (None, None) => return,
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (Some(old), Some(new)) => old.item().cmp(&new.item()),
        };
        let before = if order.is_le() { old.next() } else { None };
        let after = if order.is_ge() { new.next() } else { None };
        if before != after {
            found.push((before, after));
        }
    }
}
