//! Signed root and authenticated radix nodes. A node's location is part of its binding.
use crate::{
    contract::Store,
    scoped::{
        authority::{Checkpoint, Writers},
        budget::check_rows,
        envelope::{Bytes, GroupKey, Id, OVERHEAD},
        format::Pages,
        index::Entry,
        paged::{BLOCK, codec},
        sign::SigningKey,
        version,
        wire::values::{fixed, list},
    },
};
use keypaste_cbor::{Decoder, Encoder, Result as Encoded};
use std::collections::BTreeMap;
use vault_base::{INVALID, LIMIT, Result, UNSUPPORTED, crypto};
use zeroize::Zeroizing;

const HEADER: &[u8; 8] = b"VLTUPD\x06\x01";
const NODE_TAG: u8 = 15;
const MAX_ROOT: usize = 512;
const MAX_RECORDS: u64 = 1 << 26;
pub(super) const LEVELS: u8 = 3;
const MAX_LEVELS: u8 = 10;
pub(super) const WIDTH: usize = 64;
const MASK: u64 = 63;

#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub(super) struct Edge {
    pub(super) rows: u64,
    pub(super) address: Bytes<32>,
}

impl Edge {
    fn read(d: &mut Decoder<'_>) -> Result<Self> {
        if d.array() != Ok(2) {
            return Err(INVALID);
        }
        let rows = d.uint().map_err(|_| INVALID)?;
        if !(1..=MAX_RECORDS).contains(&rows) {
            return Err(UNSUPPORTED);
        }
        Ok(Self {
            rows,
            address: fixed(d)?,
        })
    }
    fn write(self, e: &mut Encoder<'_>) -> Encoded<()> {
        e.array(2)?;
        e.uint(self.rows)?;
        e.bytes(&self.address.0)
    }
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub(super) struct Root {
    pub(super) parent: Option<Checkpoint>,
    pub(super) merged: Option<Checkpoint>,
    pub(super) renewed_from: Option<Checkpoint>,
    pub(super) tree: Option<Edge>,
}

impl Root {
    pub(super) fn stage(
        self,
        store: &dyn Store,
        key: &GroupKey,
        writers: &Writers,
        signer: &SigningKey,
    ) -> Result<Checkpoint> {
        writers.check(&signer.writer())?;
        let operation = Id::random()?;
        let body = codec::encode(|e| {
            e.array(6)?;
            codec::write_pin(e, self.parent)?;
            codec::write_pin(e, self.merged)?;
            codec::write_pin(e, self.renewed_from)?;
            e.bytes(operation.bytes())?;
            e.bytes(&writers.stamp().0)?;
            match self.tree {
                Some(edge) => edge.write(e),
                None => e.null(),
            }
        })?;
        let packet = key.seal_signed(signer, &body, HEADER)?;
        let pin = Checkpoint::from_parts(version::stage(store, &packet)?.0, signer.writer());
        if Self::decode(key, writers, pin, &packet)? != self {
            return Err(INVALID);
        }
        Ok(pin)
    }

    pub(super) fn load(
        store: &dyn Store,
        key: &GroupKey,
        writers: &Writers,
        pin: Checkpoint,
    ) -> Result<Self> {
        let packet = store.get_published(&pin.address())?;
        Self::decode(key, writers, pin, &packet)
    }

    pub(super) fn decode(
        key: &GroupKey,
        writers: &Writers,
        pin: Checkpoint,
        packet: &[u8],
    ) -> Result<Self> {
        writers.check(&pin.writer())?;
        if packet.len() > MAX_ROOT || crypto::sha256(packet)? != pin.digest() {
            return Err(INVALID);
        }
        let body = key.open_signed(&pin.writer(), packet, HEADER)?;
        let mut d = Decoder::new(&body);
        if d.array() != Ok(6) {
            return Err(INVALID);
        }
        let parent = codec::pin(&mut d)?;
        let merged = codec::pin(&mut d)?;
        let renewed_from = codec::pin(&mut d)?;
        // A former writer need not belong to the new generation. The host must match
        // this pin against the authenticated prior generation before replacing it.
        if let Some(old) = renewed_from
            && (parent.is_some()
                || key.scope().generation <= 1
                || old.writer() == [0; 32]
                || old.digest() == pin.digest())
        {
            return Err(INVALID);
        }
        if merged.is_some() && (parent.is_none() || parent == merged) {
            return Err(INVALID);
        }
        for prev in [parent, merged].into_iter().flatten() {
            writers.check(&prev.writer())?;
            if prev.digest() == pin.digest() {
                return Err(INVALID);
            }
        }
        Id::from_bytes(fixed(&mut d)?.0)?;
        writers.check_stamp(fixed(&mut d)?)?;
        let tree = if d.is_null() {
            d.null().map_err(|_| INVALID)?;
            None
        } else {
            Some(Edge::read(&mut d)?)
        };
        d.finish().map_err(|_| INVALID)?;
        Ok(Self {
            parent,
            merged,
            renewed_from,
            tree,
        })
    }
}

pub(super) fn route(id: Id) -> Result<u64> {
    let digest = crypto::sha256(id.bytes())?;
    Ok(u64::from_be_bytes(
        digest[..8].try_into().map_err(|_| INVALID)?,
    ))
}

#[derive(Clone, Copy, Default)]
pub(super) struct Path {
    pub(super) depth: u8,
    prefix: u64,
}

impl Path {
    pub(super) fn child(self, slot: u8) -> Result<Self> {
        if self.depth >= MAX_LEVELS || slot >= WIDTH as u8 {
            return Err(UNSUPPORTED);
        }
        Ok(Self {
            depth: self.depth + 1,
            prefix: (self.prefix << 6) | u64::from(slot),
        })
    }
    pub(super) fn slot(self, hash: u64) -> Result<u8> {
        if self.depth >= MAX_LEVELS {
            return Err(UNSUPPORTED);
        }
        Ok(((hash >> (64 - 6 * (self.depth + 1))) & MASK) as u8)
    }
    fn aad(self, key: &GroupKey) -> Vec<u8> {
        let mut bytes = key.scope.context(NODE_TAG);
        bytes.push(self.depth);
        bytes.extend_from_slice(&self.prefix.to_be_bytes());
        bytes
    }
    fn check(self, items: &[Entry]) -> Result<usize> {
        if self.depth < LEVELS || items.is_empty() || items.len() > BLOCK {
            return Err(INVALID);
        }
        for item in items {
            if route(item.current.id())? >> (64 - 6 * self.depth) != self.prefix {
                return Err(INVALID);
            }
        }
        check_rows(items, true)
    }
}

pub(super) type Children = BTreeMap<u8, Edge>;
pub(super) enum Node {
    Branch(Children),
    Leaf(Vec<Entry>),
}

fn count(children: &Children) -> Result<u64> {
    let rows = children.values().map(|item| item.rows).sum::<u64>();
    if !(1..=MAX_RECORDS).contains(&rows) {
        return Err(UNSUPPORTED);
    }
    Ok(rows)
}

impl Node {
    pub(super) fn load(store: &dyn Store, key: &GroupKey, path: Path, edge: Edge) -> Result<Self> {
        let packet = store.get_published(&edge.address.hex())?;
        if !(OVERHEAD + 1..=LIMIT).contains(&packet.len())
            || crypto::sha256(&packet)? != edge.address.0
        {
            return Err(INVALID);
        }
        let mut bytes = Zeroizing::new(vec![0u8; packet.len() - OVERHEAD]);
        key.key.open(&path.aad(key), &packet, &mut bytes)?;
        let mut d = Decoder::new(&bytes);
        if d.array() != Ok(2) {
            return Err(INVALID);
        }
        let result = match d.uint().map_err(|_| INVALID)? {
            0 if path.depth < MAX_LEVELS => {
                let n = list(&mut d, WIDTH)?;
                let mut kids = Children::new();
                for _ in 0..n {
                    if d.array() != Ok(2) {
                        return Err(INVALID);
                    }
                    let index = d.uint().map_err(|_| INVALID)?;
                    if index >= WIDTH as u64
                        || kids
                            .last_key_value()
                            .is_some_and(|(&last, _)| u64::from(last) >= index)
                    {
                        return Err(INVALID);
                    }
                    kids.insert(index as u8, Edge::read(&mut d)?);
                }
                if count(&kids)? != edge.rows {
                    return Err(INVALID);
                }
                Self::Branch(kids)
            }
            1 if path.depth >= LEVELS => {
                let mut entries = Vec::new();
                codec::read_page(
                    Pages::CompactLogin,
                    d.bytes().map_err(|_| INVALID)?,
                    &mut entries,
                )?;
                if entries.len() as u64 != edge.rows {
                    return Err(INVALID);
                }
                path.check(&entries)?;
                Self::Leaf(entries)
            }
            _ => return Err(INVALID),
        };
        d.finish().map_err(|_| INVALID)?;
        Ok(result)
    }

    pub(super) fn stage(&self, store: &dyn Store, key: &GroupKey, path: Path) -> Result<Edge> {
        let (rows, plain) = match self {
            Self::Branch(children) => {
                if path.depth == MAX_LEVELS {
                    return Err(UNSUPPORTED);
                }
                let total = count(children)?;
                let bytes = codec::encode(|e| {
                    e.array(2)?;
                    e.uint(0)?;
                    e.array(children.len())?;
                    for (digit, pointer) in children {
                        e.array(2)?;
                        e.uint(u64::from(*digit))?;
                        pointer.write(e)?;
                    }
                    Ok(())
                })?;
                (total, bytes)
            }
            Self::Leaf(entries) => {
                let size = path.check(entries)?;
                let data = codec::page_with_size(Pages::CompactLogin, entries, size)?;
                let bytes = codec::encode(|e| {
                    e.array(2)?;
                    e.uint(1)?;
                    e.bytes(&data)
                })?;
                (entries.len() as u64, bytes)
            }
        };
        let packet = key.key.seal(&path.aad(key), &plain)?;
        let address = version::stage(store, &packet)?;
        Ok(Edge { rows, address })
    }
}
